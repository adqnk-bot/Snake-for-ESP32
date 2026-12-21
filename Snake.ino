#include <WiFi.h>
#include <WebServer.h>
#include <DNSServer.h>
#include <Preferences.h>
#include <esp_now.h>
#include <esp_wifi.h>
#include "mbedtls/md.h"   // SHA256 aus ESP-IDF (auf jedem ESP32-Core vorhanden, keine extra Library)
#include <esp_system.h>    // esp_random() für Session-Tokens

// ---------------------------------------------------------------------------
// Konfiguration
// ---------------------------------------------------------------------------
const char* ssid = "Snake_Game_WLAN";
const char* password = "12345678"; // TODO: vor dem Produktiveinsatz ändern!
#define AP_CHANNEL 1

// Salt für Passwort-Hashes. Bei Änderung werden alte Passwörter ungültig.
// Am besten pro Gerät einmal zufällig setzen (z.B. 32 Hex-Zeichen).
const char* PASS_SALT = "ESP-Snake-v1-bitte-aendern-7f3a9c";

#define MAX_USERS 20
#define MAX_SESSIONS 20
#define SESSION_TTL_MS (12UL * 3600UL * 1000UL) // Sessions gelten 12h
#define SCORE_MAX 400                            // Klassik-Board 20x20 -> max ~399
#define SYNC_MAGIC "SNK1:"                      // ESP-NOW-Pakete ohne Magic werden ignoriert

WebServer server(80);
DNSServer dnsServer;
Preferences preferences;

const byte DNS_PORT = 53;
IPAddress apIP(192, 168, 4, 1);

// ---------------------------------------------------------------------------
// Datenstrukturen (RAM + NVS)
// ---------------------------------------------------------------------------
struct User {
  String name;
  String passHash; // SHA256-Hex (64 Zeichen), NIEMALS Klartext
};
User users[MAX_USERS];
int userCount = 0;

struct HOFEntry {
  String name;
  int score;
  // ACHTUNG: kein Passwort mehr hier! Besitz wird über users[] + Session-Token geprüft.
};
HOFEntry hallOfFame[5];

struct Session {
  String name;
  String token; // 32 Hex-Zeichen
  unsigned long created;
  bool used = false;
};
Session sessions[MAX_SESSIONS];

uint8_t broadcastAddress[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
esp_now_peer_info_t peerInfo;
unsigned long lastBroadcastTime = 0;
const long broadcastInterval = 15000;
unsigned long lastLoginAttempt = 0; // simples globales Rate-Limit für /login

// ---------------------------------------------------------------------------
// Validierung + Helfer
// ---------------------------------------------------------------------------

// Basisname vom User: 2-15 Zeichen, kein | ; " etc.
bool isValidBaseName(const String& n) {
  if (n.length() < 2 || n.length() > 15) return false;
  for (size_t i = 0; i < n.length(); i++) {
    char c = n.charAt(i);
    bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == ' ';
    if (!ok) return false;
  }
  if (n.charAt(0) == ' ' || n.charAt(n.length() - 1) == ' ') return false;
  return true;
}

// Voller Name inkl. Suffix " (n)": bis 20 Zeichen, Klammern erlaubt.
bool isValidFullName(const String& n) {
  if (n.length() < 2 || n.length() > 20) return false;
  for (size_t i = 0; i < n.length(); i++) {
    char c = n.charAt(i);
    bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == ' ' ||
              c == '(' || c == ')';
    if (!ok) return false;
  }
  if (n.charAt(0) == ' ' || n.charAt(n.length() - 1) == ' ') return false;
  return true;
}

bool isValidPassword(const String& p) {
  if (p.length() < 4 || p.length() > 40) return false;
  for (size_t i = 0; i < p.length(); i++) {
    unsigned char c = (unsigned char)p.charAt(i);
    if (c < 0x20 || c == 0x7F) return false; // keine Steuerzeichen
  }
  return true;
}

// JSON-String escapen (schützt /highscores + /login vor JSON-Bruch/XSS).
String jsonEscape(const String& s) {
  String o;
  o.reserve(s.length() + 4);
  for (size_t i = 0; i < s.length(); i++) {
    char c = s.charAt(i);
    switch (c) {
      case '"':  o += "\\\""; break;
      case '\\': o += "\\\\"; break;
      case '\b': o += "\\b"; break;
      case '\f': o += "\\f"; break;
      case '\n': o += "\\n"; break;
      case '\r': o += "\\r"; break;
      case '\t': o += "\\t"; break;
      default:
        if (c >= 0 && c < 0x20) {
          char buf[7];
          snprintf(buf, sizeof(buf), "\\u%04x", c);
          o += buf;
        } else {
          o += c;
        }
    }
  }
  return o;
}

// SHA256-Hex über mbedtls (ESP-IDF-Bestandteil, keine extra Library nötig)
String sha256hex(const uint8_t* data, size_t len) {
  unsigned char out[32];
  mbedtls_md_context_t ctx;
  const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  mbedtls_md_init(&ctx);
  if (info == 0 || mbedtls_md_setup(&ctx, info, 0) != 0) {
    mbedtls_md_free(&ctx);
    return "";
  }
  mbedtls_md_starts(&ctx);
  mbedtls_md_update(&ctx, data, len);
  mbedtls_md_finish(&ctx, out);
  mbedtls_md_free(&ctx);
  static const char* hexd = "0123456789abcdef";
  String hex;
  hex.reserve(64);
  for (int i = 0; i < 32; i++) {
    hex += hexd[out[i] >> 4];
    hex += hexd[out[i] & 0xF];
  }
  return hex;
}

String hashPassword(const String& name, const String& pass) {
  String msg = String(PASS_SALT) + "|" + name + "|" + pass;
  return sha256hex((const uint8_t*)msg.c_str(), msg.length());
}

String makeToken() {
  uint8_t rnd[16];
  for (int i = 0; i < 16; i += 4) {
    uint32_t r = esp_random();
    rnd[i]     = r & 0xFF;
    rnd[i + 1] = (r >> 8) & 0xFF;
    rnd[i + 2] = (r >> 16) & 0xFF;
    rnd[i + 3] = (r >> 24) & 0xFF;
  }
  static const char* hex = "0123456789abcdef";
  String t;
  t.reserve(32);
  for (int i = 0; i < 16; i++) {
    t += hex[rnd[i] >> 4];
    t += hex[rnd[i] & 0xF];
  }
  return t;
}

int findUser(const String& name) {
  for (int i = 0; i < userCount; i++) {
    if (users[i].name == name) return i;
  }
  return -1;
}

String issueToken(const String& name) {
  String tok = makeToken();
  unsigned long now = millis();
  // Bestehende Session desselben Spielers aktualisieren
  for (int i = 0; i < MAX_SESSIONS; i++) {
    if (sessions[i].used && sessions[i].name == name) {
      sessions[i].token = tok;
      sessions[i].created = now;
      return tok;
    }
  }
  // Freien oder abgelaufenen Slot suchen
  for (int i = 0; i < MAX_SESSIONS; i++) {
    if (!sessions[i].used || (now - sessions[i].created > SESSION_TTL_MS)) {
      sessions[i].used = true;
      sessions[i].name = name;
      sessions[i].token = tok;
      sessions[i].created = now;
      return tok;
    }
  }
  // Sonst älteste Session verdrängen
  int oldest = 0;
  for (int i = 1; i < MAX_SESSIONS; i++) {
    if (sessions[i].created < sessions[oldest].created) oldest = i;
  }
  sessions[oldest].used = true;
  sessions[oldest].name = name;
  sessions[oldest].token = tok;
  sessions[oldest].created = now;
  return tok;
}

String nameForToken(const String& tok) {
  if (tok.length() != 32) return "";
  unsigned long now = millis();
  for (int i = 0; i < MAX_SESSIONS; i++) {
    if (sessions[i].used && sessions[i].token == tok) {
      if (now - sessions[i].created > SESSION_TTL_MS) {
        sessions[i].used = false; // abgelaufen
        return "";
      }
      return sessions[i].name;
    }
  }
  return "";
}

void invalidateToken(const String& tok) {
  for (int i = 0; i < MAX_SESSIONS; i++) {
    if (sessions[i].used && sessions[i].token == tok) sessions[i].used = false;
  }
}

// ---------------------------------------------------------------------------
// Klassik-Highscores (ohne Passwörter)
// ---------------------------------------------------------------------------
void sortHighscores() {
  for (int i = 0; i < 4; i++) {
    for (int j = 0; j < 4 - i; j++) {
      if (hallOfFame[j].score < hallOfFame[j + 1].score) {
        HOFEntry temp = hallOfFame[j];
        hallOfFame[j] = hallOfFame[j + 1];
        hallOfFame[j + 1] = temp;
      }
    }
  }
}

void saveHOF() {
  preferences.begin("snake_hof", false);
  for (int i = 0; i < 5; i++) {
    char kn[4], ks[4];
    snprintf(kn, sizeof(kn), "n%d", i);
    snprintf(ks, sizeof(ks), "s%d", i);
    preferences.putString(kn, hallOfFame[i].name);
    preferences.putInt(ks, hallOfFame[i].score);
  }
  preferences.end();
}

void saveUsers() {
  preferences.begin("snake_user", false);
  preferences.putInt("cnt", userCount);
  for (int i = 0; i < userCount; i++) {
    char kn[8], kh[8];
    snprintf(kn, sizeof(kn), "n%d", i);
    snprintf(kh, sizeof(kh), "h%d", i);
    preferences.putString(kn, users[i].name);
    preferences.putString(kh, users[i].passHash);
  }
  // Alte Keys jenseits von userCount aufräumen
  for (int i = userCount; i < MAX_USERS; i++) {
    char kn[8], kh[8];
    snprintf(kn, sizeof(kn), "n%d", i);
    snprintf(kh, sizeof(kh), "h%d", i);
    preferences.remove(kn);
    preferences.remove(kh);
  }
  preferences.end();
}

void addOrUpdateHighscore(const String& name, int newScore) {
  if (!isValidFullName(name)) return;
  if (newScore <= 0 || newScore > SCORE_MAX) return;

  // Eigener Eintrag? Nur verbessern, nie verschlechtern.
  for (int i = 0; i < 5; i++) {
    if (hallOfFame[i].name == name) {
      if (newScore > hallOfFame[i].score) {
        hallOfFame[i].score = newScore;
        sortHighscores();
        saveHOF();
      }
      return;
    }
  }
  // Freier Slot?
  for (int i = 0; i < 5; i++) {
    if (hallOfFame[i].name == "" && hallOfFame[i].score == 0) {
      hallOfFame[i].name = name;
      hallOfFame[i].score = newScore;
      sortHighscores();
      saveHOF();
      return;
    }
  }
  // Sonst schlechtesten ersetzen, wenn besser.
  int lowestIdx = 0;
  for (int i = 1; i < 5; i++) {
    if (hallOfFame[i].score < hallOfFame[lowestIdx].score) lowestIdx = i;
  }
  if (newScore > hallOfFame[lowestIdx].score) {
    hallOfFame[lowestIdx].name = name;
    hallOfFame[lowestIdx].score = newScore;
    sortHighscores();
    saveHOF();
  }
}

// Lädt HOF + User aus NVS und migriert EINMALIG alte Klartext-Passwörter
// (Keys p0..p4) zu gehashten User-Einträgen. Alte p-Keys werden gelöscht.
void loadAll() {
  String pendingPass[5];

  preferences.begin("snake_hof", false); // RW nötig für Migrations-Cleanup
  for (int i = 0; i < 5; i++) {
    char kn[4], ks[4], kp[4];
    snprintf(kn, sizeof(kn), "n%d", i);
    snprintf(ks, sizeof(ks), "s%d", i);
    snprintf(kp, sizeof(kp), "p%d", i);
    hallOfFame[i].name = preferences.getString(kn, "");
    hallOfFame[i].score = preferences.getInt(ks, 0);
    pendingPass[i] = preferences.getString(kp, "");
    if (pendingPass[i].length() > 0) preferences.remove(kp); // Klartext weg
    // Ungültige Alt-Einträge (z.B. mit Sonderzeichen) verwerfen
    if (hallOfFame[i].name == "" && hallOfFame[i].score == 0) {
      // leerer Slot, ok
    } else if (!isValidFullName(hallOfFame[i].name) ||
               hallOfFame[i].score <= 0 || hallOfFame[i].score > SCORE_MAX) {
      hallOfFame[i].name = "";
      hallOfFame[i].score = 0;
      pendingPass[i] = "";
    }
  }
  preferences.end();
  sortHighscores();

  preferences.begin("snake_user", true);
  userCount = preferences.getInt("cnt", 0);
  if (userCount < 0 || userCount > MAX_USERS) userCount = 0;
  for (int i = 0; i < userCount; i++) {
    char kn[8], kh[8];
    snprintf(kn, sizeof(kn), "n%d", i);
    snprintf(kh, sizeof(kh), "h%d", i);
    users[i].name = preferences.getString(kn, "");
    users[i].passHash = preferences.getString(kh, "");
  }
  preferences.end();

  // Ungültige User-Einträge kompaktieren
  int w = 0;
  for (int r = 0; r < userCount; r++) {
    if (isValidFullName(users[r].name) && users[r].passHash.length() == 64) {
      if (w != r) users[w] = users[r];
      w++;
    }
  }
  userCount = w;

  // Migration: alte HOF-Passwörter -> User mit Hash
  for (int i = 0; i < 5; i++) {
    if (pendingPass[i].length() > 0 && hallOfFame[i].name != "" &&
        findUser(hallOfFame[i].name) < 0 && userCount < MAX_USERS) {
      String oldPass = pendingPass[i];
      oldPass.trim();
      if (isValidPassword(oldPass)) {
        users[userCount].name = hallOfFame[i].name;
        users[userCount].passHash = hashPassword(hallOfFame[i].name, oldPass);
        userCount++;
      }
    }
  }

  saveHOF();
  saveUsers();
}

// ---------------------------------------------------------------------------
// ESP-NOW Sync Klassik (NUR Name|Score, KEINE Passwörter!)
// ---------------------------------------------------------------------------
String getHOFString() {
  String data = SYNC_MAGIC;
  bool any = false;
  for (int i = 0; i < 5; i++) {
    if (hallOfFame[i].score > 0 && hallOfFame[i].name != "") {
      data += hallOfFame[i].name + "|" + String(hallOfFame[i].score) + ";";
      any = true;
    }
  }
  return any ? data : "";
}

void syncRemoteData(const String& remoteData) {
  if (!remoteData.startsWith(SYNC_MAGIC)) return;
  int start = strlen(SYNC_MAGIC);
  while (start < (int)remoteData.length()) {
    int end = remoteData.indexOf(';', start);
    if (end == -1) break;
    String entry = remoteData.substring(start, end);
    int p1 = entry.indexOf('|');
    // Format: Name|Score  (kein Passwort mehr)
    if (p1 > 0 && entry.indexOf('|', p1 + 1) == -1) {
      String rName = entry.substring(0, p1);
      rName.trim();
      int rScore = entry.substring(p1 + 1).toInt();
      if (isValidFullName(rName) && rScore > 0 && rScore <= SCORE_MAX) {
        addOrUpdateHighscore(rName, rScore);
      }
    }
    start = end + 1;
  }
}

// ---------------------------------------------------------------------------
// ARENA-MODUS: Multiplayer auf einem 200x200-Feld (alle Spieler desselben ESPs)
// Server ist autoritativ: Ticks, Kollisionen und Scores laufen auf dem ESP,
// Clients pollen den Zustand und schicken nur Richtungswechsel.
// ---------------------------------------------------------------------------
#define MP_WORLD 200
#define MP_MAX_PLAYERS 8
#define MP_MAX_LEN 100
#define MP_FOOD_MAX 90
#define MP_FOOD_TARGET 50
#define MP_TICK_MS 140
#define MP_TIMEOUT_MS 6000
#define MP_SPAWN_BOX 15        // Spawn in der Mitte ±15 Zellen, damit man sich trifft
#define MP_SCORE_MAX 5000
#define MP_SYNC_MAGIC "SNK2:"  // eigene ESP-NOW-Kennung für Arena-Scores
#define CUBE_SYNC_MAGIC "SNK3:"  // ESP-NOW-Kennung fuer Wuerfel-Highscores

struct MPSeg { uint8_t x, y; };
struct MPPlayer {
  bool used = false;
  bool alive = false;
  String name;
  uint8_t slot = 0;
  MPSeg segs[MP_MAX_LEN];
  uint8_t len = 0;
  int8_t dx = 1, dy = 0;    // aktuelle Richtung
  int8_t ndx = 1, ndy = 0;  // gewünschte Richtung (wird im Tick übernommen)
  int score = 0;
  unsigned long lastSeen = 0;
};
MPPlayer mpPlayers[MP_MAX_PLAYERS];
struct MPFood { bool used = false; uint8_t x, y; };
MPFood mpFood[MP_FOOD_MAX];
HOFEntry mpHOF[5];
unsigned long lastMPTick = 0;
unsigned long mpTickCount = 0;

int mpFindByName(const String& n) {
  for (int i = 0; i < MP_MAX_PLAYERS; i++)
    if (mpPlayers[i].used && mpPlayers[i].name == n) return i;
  return -1;
}

int mpFreeSlot() {
  for (int i = 0; i < MP_MAX_PLAYERS; i++)
    if (!mpPlayers[i].used) return i;
  return -1;
}

bool mpCellOnSnake(int x, int y) {
  for (int i = 0; i < MP_MAX_PLAYERS; i++) {
    if (!mpPlayers[i].used || !mpPlayers[i].alive) continue;
    for (int k = 0; k < mpPlayers[i].len; k++)
      if (mpPlayers[i].segs[k].x == x && mpPlayers[i].segs[k].y == y) return true;
  }
  return false;
}

bool mpCellHasFood(int x, int y) {
  for (int i = 0; i < MP_FOOD_MAX; i++)
    if (mpFood[i].used && mpFood[i].x == x && mpFood[i].y == y) return true;
  return false;
}

bool mpFoodAt(int x, int y) {
  if (x < 0 || y < 0 || x >= MP_WORLD || y >= MP_WORLD) return false;
  return mpCellHasFood(x, y);
}

void mpRemoveFood(int x, int y) {
  for (int i = 0; i < MP_FOOD_MAX; i++)
    if (mpFood[i].used && mpFood[i].x == x && mpFood[i].y == y) { mpFood[i].used = false; return; }
}

int mpFoodCount() {
  int c = 0;
  for (int i = 0; i < MP_FOOD_MAX; i++) if (mpFood[i].used) c++;
  return c;
}

void mpAddFood(int count) {
  for (int n = 0; n < count; n++) {
    int slot = -1;
    for (int i = 0; i < MP_FOOD_MAX; i++) if (!mpFood[i].used) { slot = i; break; }
    if (slot < 0) return;
    for (int t = 0; t < 40; t++) {
      uint8_t x = esp_random() % MP_WORLD, y = esp_random() % MP_WORLD;
      if (!mpCellOnSnake(x, y) && !mpCellHasFood(x, y)) {
        mpFood[slot].used = true; mpFood[slot].x = x; mpFood[slot].y = y;
        break;
      }
    }
  }
}

// Freie Spawn-Position suchen: erst in der Mitte (Begegnungen!), dann überall.
bool mpSpawnPos(uint8_t &ox, uint8_t &oy, int8_t &odx, int8_t &ody) {
  const int C = MP_WORLD / 2;
  for (int pass = 0; pass < 2; pass++) {
    for (int t = 0; t < 80; t++) {
      int x, y;
      if (pass == 0) {
        x = C + (int)(esp_random() % (2 * MP_SPAWN_BOX + 1)) - MP_SPAWN_BOX;
        y = C + (int)(esp_random() % (2 * MP_SPAWN_BOX + 1)) - MP_SPAWN_BOX;
      } else {
        x = esp_random() % MP_WORLD;
        y = esp_random() % MP_WORLD;
      }
      int8_t dx = 0, dy = 0;
      switch (esp_random() % 4) {
        case 0: dx = 1; break;
        case 1: dx = -1; break;
        case 2: dy = 1; break;
        default: dy = -1; break;
      }
      bool ok = true;
      for (int k = 0; k < 4; k++) { // Kopf + 3 Zellen dahinter frei?
        int cx = x - dx * k, cy = y - dy * k;
        if (cx < 0 || cy < 0 || cx >= MP_WORLD || cy >= MP_WORLD || mpCellOnSnake(cx, cy)) { ok = false; break; }
      }
      if (ok) { ox = (uint8_t)x; oy = (uint8_t)y; odx = dx; ody = dy; return true; }
    }
  }
  return false;
}

void mpSortHOF() {
  for (int i = 0; i < 4; i++) {
    for (int j = 0; j < 4 - i; j++) {
      if (mpHOF[j].score < mpHOF[j + 1].score) {
        HOFEntry temp = mpHOF[j];
        mpHOF[j] = mpHOF[j + 1];
        mpHOF[j + 1] = temp;
      }
    }
  }
}

void saveMP() {
  preferences.begin("snake_mp", false);
  for (int i = 0; i < 5; i++) {
    char kn[4], ks[4];
    snprintf(kn, sizeof(kn), "n%d", i);
    snprintf(ks, sizeof(ks), "s%d", i);
    preferences.putString(kn, mpHOF[i].name);
    preferences.putInt(ks, mpHOF[i].score);
  }
  preferences.end();
}

void loadMP() {
  preferences.begin("snake_mp", true);
  for (int i = 0; i < 5; i++) {
    char kn[4], ks[4];
    snprintf(kn, sizeof(kn), "n%d", i);
    snprintf(ks, sizeof(ks), "s%d", i);
    mpHOF[i].name = preferences.getString(kn, "");
    mpHOF[i].score = preferences.getInt(ks, 0);
    if (mpHOF[i].name == "" && mpHOF[i].score == 0) {
      // leerer Slot, ok
    } else if (!isValidFullName(mpHOF[i].name) || mpHOF[i].score <= 0 || mpHOF[i].score > MP_SCORE_MAX) {
      mpHOF[i].name = "";
      mpHOF[i].score = 0;
    }
  }
  preferences.end();
  mpSortHOF();
}

// Arena-Score speichern (Bestleistung pro Name). Wird vom Server bei Tod/
// Verlassen automatisch aufgerufen UND für ESP-NOW-Merges benutzt.
void mpRecordScore(const String& name, int score) {
  if (!isValidFullName(name)) return;
  if (score <= 0 || score > MP_SCORE_MAX) return;
  for (int i = 0; i < 5; i++) {
    if (mpHOF[i].name == name) {
      if (score > mpHOF[i].score) {
        mpHOF[i].score = score;
        mpSortHOF();
        saveMP();
      }
      return;
    }
  }
  for (int i = 0; i < 5; i++) {
    if (mpHOF[i].name == "" && mpHOF[i].score == 0) {
      mpHOF[i].name = name;
      mpHOF[i].score = score;
      mpSortHOF();
      saveMP();
      return;
    }
  }
  int low = 0;
  for (int i = 1; i < 5; i++) {
    if (mpHOF[i].score < mpHOF[low].score) low = i;
  }
  if (score > mpHOF[low].score) {
    mpHOF[low].name = name;
    mpHOF[low].score = score;
    mpSortHOF();
    saveMP();
  }
}

int mpJoinPlayer(const String& name) {
  uint8_t x, y;
  int8_t dx, dy;
  if (!mpSpawnPos(x, y, dx, dy)) return -1;
  int idx = mpFindByName(name);
  if (idx < 0) {
    idx = mpFreeSlot();
    if (idx < 0) return -1;
  }
  MPPlayer &p = mpPlayers[idx];
  p.used = true;
  p.slot = (uint8_t)idx;
  p.name = name;
  p.len = 3;
  for (int k = 0; k < 3; k++) {
    p.segs[k].x = (uint8_t)(x - dx * k);
    p.segs[k].y = (uint8_t)(y - dy * k);
  }
  p.dx = dx; p.dy = dy; p.ndx = dx; p.ndy = dy;
  p.score = 0;
  p.alive = true;
  p.lastSeen = millis();
  return idx;
}

bool mpSetDir(int idx, const String& dir) {
  if (idx < 0 || idx >= MP_MAX_PLAYERS) return false;
  MPPlayer &p = mpPlayers[idx];
  if (!p.used || !p.alive) return false;
  int8_t dx = p.dx, dy = p.dy;
  if (dir == "up") { dx = 0; dy = -1; }
  else if (dir == "down") { dx = 0; dy = 1; }
  else if (dir == "left") { dx = -1; dy = 0; }
  else if (dir == "right") { dx = 1; dy = 0; }
  else return false;
  if (dx == -p.dx && dy == -p.dy) return true; // 180°-Wende ignoriert
  p.ndx = dx; p.ndy = dy;
  return true;
}

// Tod: Körper verwandelt sich in Futter, Score wird gespeichert.
void mpKill(int idx) {
  if (idx < 0 || idx >= MP_MAX_PLAYERS) return;
  MPPlayer &p = mpPlayers[idx];
  if (!p.used || !p.alive) return;
  for (int k = 0; k < p.len; k++) {
    if (mpCellHasFood(p.segs[k].x, p.segs[k].y)) continue;
    for (int i = 0; i < MP_FOOD_MAX; i++) {
      if (!mpFood[i].used) {
        mpFood[i].used = true;
        mpFood[i].x = p.segs[k].x;
        mpFood[i].y = p.segs[k].y;
        break;
      }
    }
  }
  mpRecordScore(p.name, p.score);
  p.alive = false;
  p.len = 0;
}

void mpTick() {
  mpTickCount++;
  int16_t nx[MP_MAX_PLAYERS], ny[MP_MAX_PLAYERS];
  bool growing[MP_MAX_PLAYERS];
  bool active[MP_MAX_PLAYERS];
  for (int i = 0; i < MP_MAX_PLAYERS; i++) {
    active[i] = mpPlayers[i].used && mpPlayers[i].alive && mpPlayers[i].len > 0;
    growing[i] = false;
    nx[i] = 0; ny[i] = 0;
    if (!active[i]) continue;
    MPPlayer &p = mpPlayers[i];
    p.dx = p.ndx; p.dy = p.ndy;
    nx[i] = (int16_t)p.segs[0].x + p.dx;
    ny[i] = (int16_t)p.segs[0].y + p.dy;
    growing[i] = mpFoodAt(nx[i], ny[i]);
  }

  bool die[MP_MAX_PLAYERS] = {false};
  for (int i = 0; i < MP_MAX_PLAYERS; i++) {
    if (!active[i]) continue;
    MPPlayer &p = mpPlayers[i];
    if (nx[i] < 0 || ny[i] < 0 || nx[i] >= MP_WORLD || ny[i] >= MP_WORLD) { die[i] = true; continue; } // Wand
    int lim = growing[i] ? p.len : p.len - 1; // eigene Schwanzspitze ok, außer beim Wachsen
    for (int k = 0; k < lim; k++) {
      if (p.segs[k].x == nx[i] && p.segs[k].y == ny[i]) { die[i] = true; break; }
    }
    if (die[i]) continue;
    for (int j = 0; j < MP_MAX_PLAYERS; j++) { // an die Seite eines anderen -> tot
      if (j == i || !active[j]) continue;
      for (int k = 0; k < mpPlayers[j].len; k++) {
        if (mpPlayers[j].segs[k].x == nx[i] && mpPlayers[j].segs[k].y == ny[i]) { die[i] = true; break; }
      }
      if (die[i]) break;
    }
  }
  for (int i = 0; i < MP_MAX_PLAYERS; i++) // Kopf-an-Kopf: beide tot
    for (int j = i + 1; j < MP_MAX_PLAYERS; j++)
      if (active[i] && active[j] && nx[i] == nx[j] && ny[i] == ny[j]) { die[i] = true; die[j] = true; }

  for (int i = 0; i < MP_MAX_PLAYERS; i++) {
    if (!active[i]) continue;
    if (die[i]) { mpKill(i); continue; }
    MPPlayer &p = mpPlayers[i];
    if (growing[i]) {
      mpRemoveFood(nx[i], ny[i]);
      p.score++;
      if (p.len < MP_MAX_LEN) p.len++;
    }
    memmove(&p.segs[1], &p.segs[0], (p.len - 1) * sizeof(MPSeg));
    p.segs[0].x = (uint8_t)nx[i];
    p.segs[0].y = (uint8_t)ny[i];
  }

  int fc = mpFoodCount(); // Futter nachfüllen
  if (fc < MP_FOOD_TARGET) mpAddFood(MP_FOOD_TARGET - fc);

  unsigned long now = millis(); // Timeouts: stille Spieler entfernen
  for (int i = 0; i < MP_MAX_PLAYERS; i++) {
    if (mpPlayers[i].used && now - mpPlayers[i].lastSeen > MP_TIMEOUT_MS) {
      if (mpPlayers[i].alive) mpRecordScore(mpPlayers[i].name, mpPlayers[i].score);
      mpPlayers[i].used = false;
      mpPlayers[i].alive = false;
      mpPlayers[i].len = 0;
    }
  }
}

String mpStateJSON(int youIdx) {
  String j;
  j.reserve(2048);
  MPPlayer &me = mpPlayers[youIdx];
  int hx = me.len > 0 ? me.segs[0].x : 0;
  int hy = me.len > 0 ? me.segs[0].y : 0;
  j += "{\"t\":";
  j += String((int)(mpTickCount & 0x7FFFFFFF));
  j += ",\"w\":";
  j += String(MP_WORLD);
  j += ",\"you\":{\"a\":";
  j += me.alive ? "1" : "0";
  j += ",\"s\":";
  j += String(me.score);
  j += ",\"x\":";
  j += String(hx);
  j += ",\"y\":";
  j += String(hy);
  j += "},\"p\":[";
  bool first = true;
  for (int i = 0; i < MP_MAX_PLAYERS; i++) {
    if (!mpPlayers[i].used) continue;
    MPPlayer &p = mpPlayers[i];
    if (!first) j += ",";
    first = false;
    j += "{\"i\":";
    j += String(p.slot);
    j += ",\"n\":\"";
    j += jsonEscape(p.name);
    j += "\",\"s\":";
    j += String(p.score);
    j += ",\"a\":";
    j += p.alive ? "1" : "0";
    j += ",\"b\":[";
    for (int k = 0; k < p.len; k++) {
      if (k > 0) j += ",";
      j += "[";
      j += String(p.segs[k].x);
      j += ",";
      j += String(p.segs[k].y);
      j += "]";
    }
    j += "]}";
  }
  j += "],\"f\":[";
  first = true;
  for (int i = 0; i < MP_FOOD_MAX; i++) {
    if (!mpFood[i].used) continue;
    if (!first) j += ",";
    first = false;
    j += "[";
    j += String(mpFood[i].x);
    j += ",";
    j += String(mpFood[i].y);
    j += "]";
  }
  j += "]}";
  return j;
}

String getMPString() {
  String data = MP_SYNC_MAGIC;
  bool any = false;
  for (int i = 0; i < 5; i++) {
    if (mpHOF[i].score > 0 && mpHOF[i].name != "") {
      data += mpHOF[i].name + "|" + String(mpHOF[i].score) + ";";
      any = true;
    }
  }
  return any ? data : "";
}

void syncMPData(const String& remoteData) {
  if (!remoteData.startsWith(MP_SYNC_MAGIC)) return;
  int start = strlen(MP_SYNC_MAGIC);
  while (start < (int)remoteData.length()) {
    int end = remoteData.indexOf(';', start);
    if (end == -1) break;
    String entry = remoteData.substring(start, end);
    int p1 = entry.indexOf('|');
    if (p1 > 0 && entry.indexOf('|', p1 + 1) == -1) {
      String rName = entry.substring(0, p1);
      rName.trim();
      int rScore = entry.substring(p1 + 1).toInt();
      if (isValidFullName(rName) && rScore > 0 && rScore <= MP_SCORE_MAX) {
        mpRecordScore(rName, rScore);
      }
    }
    start = end + 1;
  }
}

// Token aus POST-Body prüfen (für alle MP-Routen). Gibt "" bei Fehler zurück.
String mpAuthName() {
  if (!server.hasArg("token")) return "";
  String tok = server.arg("token");
  tok.trim();
  return nameForToken(tok);
}

void handleMPJoin() {
  String name = mpAuthName();
  if (name == "") {
    server.send(401, "application/json", "{\"status\":\"error\",\"msg\":\"Session abgelaufen\"}");
    return;
  }
  int idx = mpJoinPlayer(name);
  if (idx < 0) {
    server.send(503, "application/json", "{\"status\":\"error\",\"msg\":\"Arena voll, später nochmal\"}");
    return;
  }
  Serial.println("Arena-Join: " + name);
  server.sendHeader("Cache-Control", "no-store");
  server.send(200, "application/json", "{\"status\":\"ok\",\"id\":" + String(idx) + "}");
}

void handleMPInput() {
  String name = mpAuthName();
  if (name == "") {
    server.send(401, "text/plain", "Session abgelaufen");
    return;
  }
  int idx = mpFindByName(name);
  if (idx < 0 || !mpPlayers[idx].alive) {
    server.send(404, "text/plain", "Nicht in der Arena");
    return;
  }
  if (!server.hasArg("dir") || !mpSetDir(idx, server.arg("dir"))) {
    server.send(400, "text/plain", "Bad dir");
    return;
  }
  mpPlayers[idx].lastSeen = millis();
  server.send(200, "text/plain", "OK");
}

void handleMPState() {
  String name = mpAuthName();
  if (name == "") {
    server.send(401, "application/json", "{\"status\":\"error\",\"msg\":\"Session abgelaufen\"}");
    return;
  }
  int idx = mpFindByName(name);
  if (idx < 0) {
    server.send(404, "application/json", "{\"status\":\"error\",\"msg\":\"Nicht in der Arena\"}");
    return;
  }
  mpPlayers[idx].lastSeen = millis();
  server.sendHeader("Cache-Control", "no-store");
  server.send(200, "application/json", mpStateJSON(idx));
}

void handleMPLeave() {
  String name = mpAuthName();
  if (name != "") {
    int idx = mpFindByName(name);
    if (idx >= 0) {
      if (mpPlayers[idx].alive) mpRecordScore(mpPlayers[idx].name, mpPlayers[idx].score);
      mpPlayers[idx].used = false;
      mpPlayers[idx].alive = false;
      mpPlayers[idx].len = 0;
      Serial.println("Arena-Leave: " + name);
    }
  }
  server.send(200, "text/plain", "OK");
}

void handleMPScores() {
  String json = "[";
  bool first = true;
  for (int i = 0; i < 5; i++) {
    if (mpHOF[i].score > 0 && mpHOF[i].name != "") {
      if (!first) json += ",";
      first = false;
      json += "{\"name\":\"" + jsonEscape(mpHOF[i].name) + "\",\"score\":" + String(mpHOF[i].score) + "}";
    }
  }
  json += "]";
  server.sendHeader("Cache-Control", "no-store");
  server.send(200, "application/json", json);
}

// ---------------------------------------------------------------------------
// Wuerfel-Modus: Multiplayer auf sechs 20x20-Flaechen mit echten Kanten-
// Uebergaengen. Beim Falten wird auch die Bewegungsrichtung neu ausgerichtet.
// ---------------------------------------------------------------------------
#define CUBE_SIDE 20
#define CUBE_FACE_COUNT 6
#define CUBE_MAX_PLAYERS MP_MAX_PLAYERS
#define CUBE_MAX_LEN MP_MAX_LEN
#define CUBE_FOOD_MAX MP_FOOD_MAX
#define CUBE_FOOD_PER_FACE 1 // Maximal ein Futterstueck pro Flaeche, auch mit Todesresten.
#define CUBE_SCORE_MAX MP_SCORE_MAX

// Vorne(+Z), Rechts(+X), Hinten(-Z), Links(-X), Oben(+Y), Unten(-Y).
// right/down sind die lokalen Bildschirmachsen der jeweiligen Flaeche.
struct CubeVec { int8_t x, y, z; };
struct CubeBasis { CubeVec normal, right, down; };
static const CubeBasis cubeBasis[CUBE_FACE_COUNT] = {
  {{ 0, 0, 1}, { 1, 0, 0}, { 0,-1, 0}},
  {{ 1, 0, 0}, { 0, 0,-1}, { 0,-1, 0}},
  {{ 0, 0,-1}, {-1, 0, 0}, { 0,-1, 0}},
  {{-1, 0, 0}, { 0, 0, 1}, { 0,-1, 0}},
  {{ 0, 1, 0}, { 1, 0, 0}, { 0, 0, 1}},
  {{ 0,-1, 0}, { 1, 0, 0}, { 0, 0,-1}}
};
struct CubeSeg { uint8_t face, x, y; };
struct CubePlayer {
  bool used = false, alive = false;
  String name;
  uint8_t slot = 0;
  uint8_t face = 0;  // zuletzt betretene Flaeche, auch nach dem Tod sichtbar
  uint8_t viewRotation = 0;  // Drehung der aktuellen Ansicht gegenueber den Flaechenkoordinaten
  CubeSeg segs[CUBE_MAX_LEN];
  uint8_t len = 0;
  int8_t dx = 1, dy = 0, ndx = 1, ndy = 0;
  int score = 0;
  unsigned long lastSeen = 0;
};
struct CubeFood { bool used = false, remains = false; uint8_t face, x, y; };

// Declare helpers that use sketch-local types explicitly. Arduino's .ino
// preprocessor may otherwise emit their prototypes before these types exist.
static CubeVec cubeNeg(const CubeVec& v);
static bool cubeVecEq(const CubeVec& a, const CubeVec& b);
static int cubeFaceForNormal(const CubeVec& n);
static CubeVec cubeDirVector(uint8_t face, int8_t dx, int8_t dy);
static bool cubeVectorDir(uint8_t face, const CubeVec& v, int8_t& dx, int8_t& dy);
static void cubeRotateDir(int8_t dx, int8_t dy, uint8_t rotation, int8_t& outDx, int8_t& outDy);
static void cubeRotateCell(uint8_t x, uint8_t y, uint8_t rotation, uint8_t& outX, uint8_t& outY);
static uint8_t cubeRotationForDirection(int8_t localDx, int8_t localDy, int8_t viewDx, int8_t viewDy);
static bool cubeStep(const CubeSeg& from, int8_t dx, int8_t dy,
                     CubeSeg& to, int8_t& nextDx, int8_t& nextDy);
static bool cubeStepView(const CubeSeg& from, int8_t dx, int8_t dy, uint8_t viewRotation,
                         CubeSeg& to, int8_t& nextDx, int8_t& nextDy, uint8_t& nextRotation);
static bool cubeSameCell(const CubeSeg& a, const CubeSeg& b);
static bool cubeSpawnPos(CubeSeg& head, int8_t& dx, int8_t& dy);

static CubePlayer cubePlayers[CUBE_MAX_PLAYERS];
static CubeFood cubeFood[CUBE_FOOD_MAX];
static HOFEntry cubeHOF[5];
static unsigned long cubeTickCount = 0;

static CubeVec cubeNeg(const CubeVec& v) {
  CubeVec r = {(int8_t)-v.x, (int8_t)-v.y, (int8_t)-v.z}; return r;
}
static bool cubeVecEq(const CubeVec& a, const CubeVec& b) {
  return a.x == b.x && a.y == b.y && a.z == b.z;
}
static int cubeFaceForNormal(const CubeVec& n) {
  for (int i = 0; i < CUBE_FACE_COUNT; i++)
    if (cubeVecEq(cubeBasis[i].normal, n)) return i;
  return -1;
}
static CubeVec cubeDirVector(uint8_t face, int8_t dx, int8_t dy) {
  if (dx > 0) return cubeBasis[face].right;
  if (dx < 0) return cubeNeg(cubeBasis[face].right);
  if (dy > 0) return cubeBasis[face].down;
  return cubeNeg(cubeBasis[face].down);
}
static bool cubeVectorDir(uint8_t face, const CubeVec& v, int8_t& dx, int8_t& dy) {
  const CubeBasis& b = cubeBasis[face];
  if (cubeVecEq(v, b.right)) { dx = 1; dy = 0; return true; }
  if (cubeVecEq(v, cubeNeg(b.right))) { dx = -1; dy = 0; return true; }
  if (cubeVecEq(v, b.down)) { dx = 0; dy = 1; return true; }
  if (cubeVecEq(v, cubeNeg(b.down))) { dx = 0; dy = -1; return true; }
  return false;
}
static void cubeRotateDir(int8_t dx, int8_t dy, uint8_t rotation, int8_t& outDx, int8_t& outDy) {
  switch (rotation & 3) {
    case 1: outDx = (int8_t)-dy; outDy = dx; break;       // clockwise
    case 2: outDx = (int8_t)-dx; outDy = (int8_t)-dy; break;
    case 3: outDx = dy; outDy = (int8_t)-dx; break;       // counter-clockwise
    default: outDx = dx; outDy = dy; break;
  }
}
static void cubeRotateCell(uint8_t x, uint8_t y, uint8_t rotation, uint8_t& outX, uint8_t& outY) {
  switch (rotation & 3) {
    case 1: outX = (uint8_t)(CUBE_SIDE - 1 - y); outY = x; break;
    case 2: outX = (uint8_t)(CUBE_SIDE - 1 - x); outY = (uint8_t)(CUBE_SIDE - 1 - y); break;
    case 3: outX = y; outY = (uint8_t)(CUBE_SIDE - 1 - x); break;
    default: outX = x; outY = y; break;
  }
}
static uint8_t cubeRotationForDirection(int8_t localDx, int8_t localDy, int8_t viewDx, int8_t viewDy) {
  for (uint8_t rotation = 0; rotation < 4; rotation++) {
    int8_t outDx, outDy; cubeRotateDir(localDx, localDy, rotation, outDx, outDy);
    if (outDx == viewDx && outDy == viewDy) return rotation;
  }
  return 0xFF;
}
static bool cubeStep(const CubeSeg& from, int8_t dx, int8_t dy,
                     CubeSeg& to, int8_t& nextDx, int8_t& nextDy) {
  if (from.face >= CUBE_FACE_COUNT || from.x >= CUBE_SIDE || from.y >= CUBE_SIDE) return false;
  if (!((dx == 1 && dy == 0) || (dx == -1 && dy == 0) ||
        (dx == 0 && dy == 1) || (dx == 0 && dy == -1))) return false;
  int nx = (int)from.x + dx, ny = (int)from.y + dy;
  if (nx >= 0 && nx < CUBE_SIDE && ny >= 0 && ny < CUBE_SIDE) {
    to.face = from.face; to.x = (uint8_t)nx; to.y = (uint8_t)ny;
    nextDx = dx; nextDy = dy; return true;
  }
  const CubeBasis& a = cubeBasis[from.face];
  int targetFace = cubeFaceForNormal(cubeDirVector(from.face, dx, dy));
  if (targetFace < 0) return false;
  const CubeBasis& b = cubeBasis[targetFace];
  int targetX = -1, targetY = -1;
  if (cubeVecEq(a.normal, b.right)) targetX = CUBE_SIDE - 1;
  else if (cubeVecEq(a.normal, cubeNeg(b.right))) targetX = 0;
  else if (cubeVecEq(a.normal, b.down)) targetY = CUBE_SIDE - 1;
  else if (cubeVecEq(a.normal, cubeNeg(b.down))) targetY = 0;
  else return false;
  bool verticalEdge = (dx != 0);
  int edgeIndex = verticalEdge ? from.y : from.x;
  CubeVec sourceTangent = verticalEdge ? a.down : a.right;
  CubeVec targetTangent = (targetX >= 0) ? b.down : b.right;
  if (cubeVecEq(sourceTangent, cubeNeg(targetTangent))) edgeIndex = CUBE_SIDE - 1 - edgeIndex;
  else if (!cubeVecEq(sourceTangent, targetTangent)) return false;
  to.face = (uint8_t)targetFace;
  if (targetX >= 0) { to.x = (uint8_t)targetX; to.y = (uint8_t)edgeIndex; }
  else { to.x = (uint8_t)edgeIndex; to.y = (uint8_t)targetY; }
  // Die Vorwaertsrichtung auf der Nachbarflaeche ist die negative Normale
  // der alten Flaeche (korrekte Drehung beim Ueberqueren der Wuerfelkante).
  return cubeVectorDir(to.face, cubeNeg(a.normal), nextDx, nextDy);
}
static bool cubeStepView(const CubeSeg& from, int8_t dx, int8_t dy, uint8_t viewRotation,
                         CubeSeg& to, int8_t& nextDx, int8_t& nextDy, uint8_t& nextRotation) {
  if (!cubeStep(from, dx, dy, to, nextDx, nextDy)) return false;
  nextRotation = (uint8_t)(viewRotation & 3);
  if (to.face == from.face) return true;
  int8_t viewDx, viewDy; cubeRotateDir(dx, dy, nextRotation, viewDx, viewDy);
  nextRotation = cubeRotationForDirection(nextDx, nextDy, viewDx, viewDy);
  return nextRotation < 4;
}
static bool cubeSameCell(const CubeSeg& a, const CubeSeg& b) {
  return a.face == b.face && a.x == b.x && a.y == b.y;
}
static int cubeFindByName(const String& name) {
  for (int i = 0; i < CUBE_MAX_PLAYERS; i++)
    if (cubePlayers[i].used && cubePlayers[i].name == name) return i;
  return -1;
}
static int cubeFreeSlot() {
  for (int i = 0; i < CUBE_MAX_PLAYERS; i++) if (!cubePlayers[i].used) return i;
  return -1;
}
static bool cubeCellOnSnake(uint8_t face, int x, int y) {
  for (int i = 0; i < CUBE_MAX_PLAYERS; i++) {
    if (!cubePlayers[i].used || !cubePlayers[i].alive) continue;
    for (int k = 0; k < cubePlayers[i].len; k++) {
      const CubeSeg& s = cubePlayers[i].segs[k];
      if (s.face == face && s.x == x && s.y == y) return true;
    }
  }
  return false;
}
static bool cubeCellHasFood(uint8_t face, int x, int y) {
  for (int i = 0; i < CUBE_FOOD_MAX; i++)
    if (cubeFood[i].used && cubeFood[i].face == face && cubeFood[i].x == x && cubeFood[i].y == y) return true;
  return false;
}
static bool cubeFoodAt(uint8_t face, int x, int y) {
  return face < CUBE_FACE_COUNT && x >= 0 && y >= 0 && x < CUBE_SIDE && y < CUBE_SIDE &&
         cubeCellHasFood(face, x, y);
}
static void cubeRemoveFood(uint8_t face, int x, int y) {
  for (int i = 0; i < CUBE_FOOD_MAX; i++) {
    if (cubeFood[i].used && cubeFood[i].face == face && cubeFood[i].x == x && cubeFood[i].y == y) {
      cubeFood[i].used = false; return;
    }
  }
}
static int cubeFoodCount() {
  int n = 0; for (int i = 0; i < CUBE_FOOD_MAX; i++) if (cubeFood[i].used) n++; return n;
}
// Zaehlt normales Futter und Todesreste fuer dasselbe Flaechenlimit.
static int cubeFoodCountOnFace(uint8_t face) {
  int n = 0;
  for (int i = 0; i < CUBE_FOOD_MAX; i++)
    if (cubeFood[i].used && cubeFood[i].face == face) n++;
  return n;
}
static void cubeClearRegularFood() {
  for (int i = 0; i < CUBE_FOOD_MAX; i++)
    if (cubeFood[i].used && !cubeFood[i].remains) cubeFood[i].used = false;
}
static void cubeClearAllFood() {
  for (int i = 0; i < CUBE_FOOD_MAX; i++) cubeFood[i].used = false;
}
static void cubeAddFood() {
  for (uint8_t face = 0; face < CUBE_FACE_COUNT; face++) {
    if (cubeFoodCountOnFace(face) >= CUBE_FOOD_PER_FACE) continue;
    if (cubeFoodCount() >= CUBE_FOOD_MAX) return;
    int slot = -1;
    for (int i = 0; i < CUBE_FOOD_MAX; i++) if (!cubeFood[i].used) { slot = i; break; }
    if (slot < 0) return;
    for (int t = 0; t < 80; t++) {
      uint8_t x = (uint8_t)(esp_random() % CUBE_SIDE), y = (uint8_t)(esp_random() % CUBE_SIDE);
      if (!cubeCellOnSnake(face, x, y) && !cubeCellHasFood(face, x, y)) {
        cubeFood[slot].used = true; cubeFood[slot].remains = false;
        cubeFood[slot].face = face; cubeFood[slot].x = x; cubeFood[slot].y = y;
        break;
      }
    }
  }
}
static bool cubeSpawnPos(CubeSeg& head, int8_t& dx, int8_t& dy) {
  static const int8_t dirs[4][2] = {{1,0},{-1,0},{0,1},{0,-1}};
  for (int t = 0; t < 180; t++) {
    uint8_t face = (uint8_t)(esp_random() % CUBE_FACE_COUNT);
    int x = 3 + (int)(esp_random() % 14), y = 3 + (int)(esp_random() % 14);
    int d = (int)(esp_random() % 4); int8_t sx = dirs[d][0], sy = dirs[d][1];
    bool ok = true;
    for (int k = 0; k < 3; k++) {
      int cx = x - sx * k, cy = y - sy * k;
      if (cx < 0 || cy < 0 || cx >= CUBE_SIDE || cy >= CUBE_SIDE || cubeCellOnSnake(face, cx, cy)) { ok = false; break; }
    }
    if (ok) { head.face = face; head.x = (uint8_t)x; head.y = (uint8_t)y; dx = sx; dy = sy; return true; }
  }
  return false;
}
static int cubeJoinPlayer(const String& name) {
  CubeSeg head; int8_t dx, dy;
  if (!cubeSpawnPos(head, dx, dy)) return -1;
  int idx = cubeFindByName(name);
  if (idx < 0) { idx = cubeFreeSlot(); if (idx < 0) return -1; }
  bool anotherAlive = false;
  for (int i = 0; i < CUBE_MAX_PLAYERS; i++)
    if (cubePlayers[i].used && cubePlayers[i].alive) { anotherAlive = true; break; }
  if (!anotherAlive) cubeClearAllFood(); // old remains end with the previous round
  CubePlayer& p = cubePlayers[idx];
  p.used = true; p.slot = (uint8_t)idx; p.name = name; p.face = head.face; p.len = 3;
  for (int k = 0; k < 3; k++) {
    p.segs[k].face = head.face;
    p.segs[k].x = (uint8_t)(head.x - dx * k);
    p.segs[k].y = (uint8_t)(head.y - dy * k);
  }
  p.dx = dx; p.dy = dy; p.ndx = dx; p.ndy = dy; p.viewRotation = 0;
  p.score = 0; p.alive = true; p.lastSeen = millis();
  return idx;
}
static bool cubeSetDir(int idx, const String& dir) {
  if (idx < 0 || idx >= CUBE_MAX_PLAYERS) return false;
  CubePlayer& p = cubePlayers[idx]; if (!p.used || !p.alive) return false;
  int8_t viewDx = 0, viewDy = 0, dx, dy;
  if (dir == "up") { viewDx = 0; viewDy = -1; }
  else if (dir == "down") { viewDx = 0; viewDy = 1; }
  else if (dir == "left") { viewDx = -1; viewDy = 0; }
  else if (dir == "right") { viewDx = 1; viewDy = 0; }
  else return false;
  cubeRotateDir(viewDx, viewDy, (uint8_t)((4 - p.viewRotation) & 3), dx, dy);
  if ((dx == -p.dx && dy == -p.dy) || (dx == -p.ndx && dy == -p.ndy)) return true;
  p.ndx = dx; p.ndy = dy; return true;
}
static void cubeSortHOF() {
  for (int i = 0; i < 4; i++) for (int j = 0; j < 4 - i; j++)
    if (cubeHOF[j].score < cubeHOF[j + 1].score) {
      HOFEntry tmp = cubeHOF[j]; cubeHOF[j] = cubeHOF[j + 1]; cubeHOF[j + 1] = tmp;
    }
}
static void saveCubeHOF() {
  preferences.begin("snake_cube", false);
  for (int i = 0; i < 5; i++) {
    char kn[4], ks[4]; snprintf(kn, sizeof(kn), "n%d", i); snprintf(ks, sizeof(ks), "s%d", i);
    preferences.putString(kn, cubeHOF[i].name); preferences.putInt(ks, cubeHOF[i].score);
  }
  preferences.end();
}
static void loadCubeHOF() {
  preferences.begin("snake_cube", true);
  for (int i = 0; i < 5; i++) {
    char kn[4], ks[4]; snprintf(kn, sizeof(kn), "n%d", i); snprintf(ks, sizeof(ks), "s%d", i);
    cubeHOF[i].name = preferences.getString(kn, ""); cubeHOF[i].score = preferences.getInt(ks, 0);
    if (cubeHOF[i].name == "" && cubeHOF[i].score == 0) continue;
    if (!isValidFullName(cubeHOF[i].name) || cubeHOF[i].score <= 0 || cubeHOF[i].score > CUBE_SCORE_MAX) {
      cubeHOF[i].name = ""; cubeHOF[i].score = 0;
    }
  }
  preferences.end(); cubeSortHOF();
}
static void cubeRecordScore(const String& name, int score) {
  if (!isValidFullName(name) || score <= 0 || score > CUBE_SCORE_MAX) return;
  for (int i = 0; i < 5; i++) if (cubeHOF[i].name == name) {
    if (score > cubeHOF[i].score) { cubeHOF[i].score = score; cubeSortHOF(); saveCubeHOF(); }
    return;
  }
  for (int i = 0; i < 5; i++) if (cubeHOF[i].name == "" && cubeHOF[i].score == 0) {
    cubeHOF[i].name = name; cubeHOF[i].score = score; cubeSortHOF(); saveCubeHOF(); return;
  }
  int low = 0; for (int i = 1; i < 5; i++) if (cubeHOF[i].score < cubeHOF[low].score) low = i;
  if (score > cubeHOF[low].score) { cubeHOF[low].name = name; cubeHOF[low].score = score; cubeSortHOF(); saveCubeHOF(); }
}
static void cubeKill(int idx) {
  if (idx < 0 || idx >= CUBE_MAX_PLAYERS) return;
  CubePlayer& p = cubePlayers[idx]; if (!p.used || !p.alive) return;
  for (int k = 0; k < p.len; k++) {
    const CubeSeg& s = p.segs[k];
    if (cubeFoodCountOnFace(s.face) >= CUBE_FOOD_PER_FACE) continue;
    for (int i = 0; i < CUBE_FOOD_MAX; i++) if (!cubeFood[i].used) {
      cubeFood[i].used = true; cubeFood[i].remains = true; cubeFood[i].face = s.face; cubeFood[i].x = s.x; cubeFood[i].y = s.y; break;
    }
  }
  cubeRecordScore(p.name, p.score); p.alive = false; p.len = 0;
}
static void cubeTick() {
  cubeTickCount++;
  CubeSeg next[CUBE_MAX_PLAYERS]; int8_t nextDx[CUBE_MAX_PLAYERS], nextDy[CUBE_MAX_PLAYERS];
  uint8_t nextRotation[CUBE_MAX_PLAYERS] = {0};
  bool growing[CUBE_MAX_PLAYERS] = {false}, active[CUBE_MAX_PLAYERS] = {false}, die[CUBE_MAX_PLAYERS] = {false};
  for (int i = 0; i < CUBE_MAX_PLAYERS; i++) {
    active[i] = cubePlayers[i].used && cubePlayers[i].alive && cubePlayers[i].len > 0;
    if (!active[i]) continue;
    CubePlayer& p = cubePlayers[i]; p.dx = p.ndx; p.dy = p.ndy;
    if (!cubeStepView(p.segs[0], p.dx, p.dy, p.viewRotation,
                      next[i], nextDx[i], nextDy[i], nextRotation[i])) { die[i] = true; continue; }
    growing[i] = cubeFoodAt(next[i].face, next[i].x, next[i].y);
  }
  for (int i = 0; i < CUBE_MAX_PLAYERS; i++) {
    if (!active[i] || die[i]) continue;
    CubePlayer& p = cubePlayers[i]; int ownLimit = growing[i] ? p.len : p.len - 1;
    for (int k = 0; k < ownLimit; k++) if (cubeSameCell(p.segs[k], next[i])) { die[i] = true; break; }
    if (die[i]) continue;
    for (int j = 0; j < CUBE_MAX_PLAYERS; j++) {
      if (j == i || !active[j]) continue;
      for (int k = 0; k < cubePlayers[j].len; k++)
        if (cubeSameCell(cubePlayers[j].segs[k], next[i])) { die[i] = true; break; }
      if (die[i]) break;
    }
  }
  for (int i = 0; i < CUBE_MAX_PLAYERS; i++) for (int j = i + 1; j < CUBE_MAX_PLAYERS; j++)
    if (active[i] && active[j] && !die[i] && !die[j] && cubeSameCell(next[i], next[j])) { die[i] = true; die[j] = true; }
  for (int i = 0; i < CUBE_MAX_PLAYERS; i++) {
    if (!active[i]) continue;
    if (die[i]) { cubeKill(i); continue; }
    CubePlayer& p = cubePlayers[i];
    if (growing[i]) { cubeRemoveFood(next[i].face, next[i].x, next[i].y); p.score++; if (p.len < CUBE_MAX_LEN) p.len++; }
    memmove(&p.segs[1], &p.segs[0], (size_t)(p.len - 1) * sizeof(CubeSeg));
    p.segs[0] = next[i]; p.face = next[i].face;
    p.dx = nextDx[i]; p.dy = nextDy[i]; p.ndx = nextDx[i]; p.ndy = nextDy[i];
    p.viewRotation = nextRotation[i];
  }
  unsigned long now = millis();
  for (int i = 0; i < CUBE_MAX_PLAYERS; i++) if (cubePlayers[i].used && now - cubePlayers[i].lastSeen > MP_TIMEOUT_MS) {
    if (cubePlayers[i].alive) cubeRecordScore(cubePlayers[i].name, cubePlayers[i].score);
    cubePlayers[i].used = false; cubePlayers[i].alive = false; cubePlayers[i].len = 0;
  }
  bool anyoneAlive = false;
  for (int i = 0; i < CUBE_MAX_PLAYERS; i++)
    if (cubePlayers[i].used && cubePlayers[i].alive) { anyoneAlive = true; break; }
  if (anyoneAlive) cubeAddFood();
  else cubeClearRegularFood();
}
static String cubeStateJSON(int youIdx) {
  String j; j.reserve(12000); CubePlayer& me = cubePlayers[youIdx];
  int hx = me.len ? me.segs[0].x : 0, hy = me.len ? me.segs[0].y : 0, hf = me.len ? me.segs[0].face : me.face;
  j += "{\"t\":"; j += String((int)(cubeTickCount & 0x7FFFFFFF));
  j += ",\"w\":"; j += String(CUBE_SIDE); j += ",\"faces\":"; j += String(CUBE_FACE_COUNT);
  j += ",\"you\":{\"a\":"; j += me.alive ? "1" : "0"; j += ",\"s\":"; j += String(me.score);
  j += ",\"face\":"; j += String(hf); j += ",\"rot\":"; j += String(me.viewRotation); j += ",\"x\":"; j += String(hx); j += ",\"y\":"; j += String(hy);
  j += ",\"dx\":"; j += String(me.dx); j += ",\"dy\":"; j += String(me.dy); j += "},\"p\":[";
  bool first = true;
  for (int i = 0; i < CUBE_MAX_PLAYERS; i++) if (cubePlayers[i].used) {
    CubePlayer& p = cubePlayers[i]; if (!first) j += ","; first = false;
    j += "{\"i\":"; j += String(p.slot); j += ",\"n\":\""; j += jsonEscape(p.name);
    j += "\",\"s\":"; j += String(p.score); j += ",\"a\":"; j += p.alive ? "1" : "0";
    j += ",\"b\":[";
    for (int k = 0; k < p.len; k++) {
      if (k) j += ",";
      j += "["; j += String(p.segs[k].face); j += ",";
      j += String(p.segs[k].x); j += ","; j += String(p.segs[k].y); j += "]";
    }
    j += "]}";
  }
  j += "],\"f\":["; first = true;
  for (int i = 0; i < CUBE_FOOD_MAX; i++) if (cubeFood[i].used) {
    if (!first) j += ",";
    first = false; j += "["; j += String(cubeFood[i].face); j += ",";
    j += String(cubeFood[i].x); j += ","; j += String(cubeFood[i].y); j += "]";
  }
  j += "]}"; return j;
}
static String getCubeString() {
  String data = CUBE_SYNC_MAGIC; bool any = false;
  for (int i = 0; i < 5; i++) if (cubeHOF[i].score > 0 && cubeHOF[i].name != "") {
    data += cubeHOF[i].name + "|" + String(cubeHOF[i].score) + ";"; any = true;
  }
  return any ? data : "";
}
static void syncCubeData(const String& remoteData) {
  if (!remoteData.startsWith(CUBE_SYNC_MAGIC)) return;
  int start = strlen(CUBE_SYNC_MAGIC);
  while (start < (int)remoteData.length()) {
    int end = remoteData.indexOf(';', start); if (end < 0) break;
    String e = remoteData.substring(start, end); int p1 = e.indexOf('|');
    if (p1 > 0 && e.indexOf('|', p1 + 1) < 0) {
      String name = e.substring(0, p1); name.trim(); int score = e.substring(p1 + 1).toInt();
      if (isValidFullName(name) && score > 0 && score <= CUBE_SCORE_MAX) cubeRecordScore(name, score);
    }
    start = end + 1;
  }
}
void handleCubeJoin() {
  String name = mpAuthName();
  if (name == "") { server.send(401, "application/json", "{\"status\":\"error\",\"msg\":\"Session abgelaufen\"}"); return; }
  int idx = cubeJoinPlayer(name);
  if (idx < 0) { server.send(503, "application/json", "{\"status\":\"error\",\"msg\":\"Wuerfel-Arena voll, spaeter nochmal\"}"); return; }
  Serial.println("Wuerfel-Join: " + name); server.sendHeader("Cache-Control", "no-store");
  server.send(200, "application/json", "{\"status\":\"ok\",\"id\":" + String(idx) + "}");
}
void handleCubeInput() {
  String name = mpAuthName();
  if (name == "") { server.send(401, "text/plain", "Session abgelaufen"); return; }
  int idx = cubeFindByName(name);
  if (idx < 0 || !cubePlayers[idx].alive) { server.send(404, "text/plain", "Nicht im Wuerfel"); return; }
  if (!server.hasArg("face") || !server.hasArg("rot")) { server.send(400, "text/plain", "Missing view"); return; }
  String faceArg = server.arg("face"); faceArg.trim();
  String rotationArg = server.arg("rot"); rotationArg.trim();
  if (faceArg.length() != 1 || !isDigit(faceArg.charAt(0)) ||
      rotationArg.length() != 1 || !isDigit(rotationArg.charAt(0))) {
    server.send(400, "text/plain", "Bad view"); return;
  }
  int inputFace = faceArg.toInt(), inputRotation = rotationArg.toInt();
  if (inputFace >= CUBE_FACE_COUNT || inputRotation >= 4) { server.send(400, "text/plain", "Bad view"); return; }
  if (inputFace != cubePlayers[idx].face || inputRotation != cubePlayers[idx].viewRotation) {
    server.send(409, "text/plain", "Cube view changed"); return;
  }
  if (!server.hasArg("dir") || !cubeSetDir(idx, server.arg("dir"))) { server.send(400, "text/plain", "Bad dir"); return; }
  cubePlayers[idx].lastSeen = millis(); server.send(200, "text/plain", "OK");
}
void handleCubeState() {
  String name = mpAuthName();
  if (name == "") { server.send(401, "application/json", "{\"status\":\"error\",\"msg\":\"Session abgelaufen\"}"); return; }
  int idx = cubeFindByName(name);
  if (idx < 0) { server.send(404, "application/json", "{\"status\":\"error\",\"msg\":\"Nicht im Wuerfel\"}"); return; }
  cubePlayers[idx].lastSeen = millis(); server.sendHeader("Cache-Control", "no-store");
  server.send(200, "application/json", cubeStateJSON(idx));
}
void handleCubeLeave() {
  String name = mpAuthName();
  if (name != "") {
    int idx = cubeFindByName(name);
    if (idx >= 0) {
      if (cubePlayers[idx].alive) cubeRecordScore(cubePlayers[idx].name, cubePlayers[idx].score);
      cubePlayers[idx].used = false; cubePlayers[idx].alive = false; cubePlayers[idx].len = 0;
      Serial.println("Wuerfel-Leave: " + name);
    }
  }
  server.send(200, "text/plain", "OK");
}
void handleCubeScores() {
  String json = "["; bool first = true;
  for (int i = 0; i < 5; i++) if (cubeHOF[i].score > 0 && cubeHOF[i].name != "") {
    if (!first) json += ",";
    first = false;
    json += "{\"name\":\"" + jsonEscape(cubeHOF[i].name) + "\",\"score\":" + String(cubeHOF[i].score) + "}";
  }
  json += "]"; server.sendHeader("Cache-Control", "no-store"); server.send(200, "application/json", json);
}

void OnDataRecv(const esp_now_recv_info *info, const uint8_t *incomingData, int len) {
  (void)info;
  if (len <= 0 || len > 250) return;
  bool classic = len >= (int)strlen(SYNC_MAGIC) && memcmp(incomingData, SYNC_MAGIC, strlen(SYNC_MAGIC)) == 0;
  bool arena = len >= (int)strlen(MP_SYNC_MAGIC) && memcmp(incomingData, MP_SYNC_MAGIC, strlen(MP_SYNC_MAGIC)) == 0;
  bool cube = len >= (int)strlen(CUBE_SYNC_MAGIC) &&
               memcmp(incomingData, CUBE_SYNC_MAGIC, strlen(CUBE_SYNC_MAGIC)) == 0;
  if (!classic && !arena && !cube) return;
  String str;
  str.reserve(len);
  for (int i = 0; i < len; i++) {
    char c = (char)incomingData[i];
    if (c == '\0') break;
    if ((unsigned char)c < 0x20) return; // Steuerzeichen -> Paket verwerfen
    str += c;
  }
  if (str.length() == 0) return;
  if (classic) syncRemoteData(str);
  else if (arena) syncMPData(str);
  else syncCubeData(str);
}

// ---------------------------------------------------------------------------
// Web-Interface
// ---------------------------------------------------------------------------
const char index_html[] PROGMEM = R"HTMLCODE(
<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, user-scalable=yes">
<title>Snake Game</title>
<style>
body{font-family:Arial;text-align:center;background:#2c3e50;color:#fff;margin:0;padding:20px;touch-action:manipulation}
canvas{background:#34495e;border:3px solid #ecf0f1;display:block;margin:15px auto;touch-action:none;max-width:100%;height:auto}
h1{color:#2ecc71}
input{padding:14px;font-size:18px;border-radius:8px;border:none;margin:8px 0;width:220px}
button{padding:14px 28px;font-size:17px;background:#27ae60;color:#fff;border:none;border-radius:8px;margin:10px 5px 0 5px}
button.secondary{background:#2980b9}
button.cube-button{background:#8e44ad}
#msgBox{color:#f1c40f;font-weight:bold;min-height:28px;margin:12px 0}
#modeMsg{color:#e74c3c;font-weight:bold;min-height:24px;margin:8px 0}
#highscoreList,#arenaScoreList,#cubeScoreList{list-style:none;padding:0;max-width:320px;margin:20px auto}
#highscoreList li,#arenaScoreList li,#cubeScoreList li{background:#34495e;margin:6px 0;padding:12px;border-radius:8px;display:flex;justify-content:space-between}
.score-val{color:#f1c40f;font-weight:bold}
.hint{font-size:12px;color:#95a5a6}
a.logout{color:#95a5a6;font-size:13px}
</style>
</head>
<body>
<h1>🐍 Snake Game</h1>
<div id="startScreen">
<h2>Login / Registrieren</h2>
<input type="text" id="playerName" placeholder="Name" maxlength="15" minlength="2" autocomplete="username"><br>
<input type="password" id="playerPass" placeholder="Passwort" maxlength="40" minlength="4" autocomplete="current-password"><br>
<div id="msgBox"></div>
<button onclick="loginUser()">Anmelden</button>
<p class="hint">Name: 2&ndash;15 Zeichen (Buchstaben, Zahlen, _ - Leerzeichen)<br>Passwort: 4&ndash;40 Zeichen</p>
</div>
<div id="modeScreen" style="display:none">
<h2>Hallo, <span id="helloName"></span>!</h2>
<div id="modeMsg"></div>
<button onclick="startGame()">🐍 Klassik</button>
<button class="secondary" onclick="joinArena()">⚔️ Arena (Multiplayer)</button>
<button class="cube-button" onclick="joinCube()">🧊 Würfel (Multiplayer)</button>
<p class="hint">Arena: Alle Spieler dieses Geräts auf einem 200&times;200-Feld. Würfel: Multiplayer auf sechs Seiten mit je 20&times;20 Feldern; Kanten führen passend auf die Nachbarseite. Pfeile gelten relativ zur aktuellen Seite. Zusammenstoß mit einer anderen Schlange = Futter!</p>
<h2>🏆 Klassik-Bestenliste</h2>
<ul id="highscoreList">Lade...</ul>
<h2>⚔️ Arena-Bestenliste</h2>
<ul id="arenaScoreList">Lade...</ul>
<h2>🧊 Würfel-Bestenliste</h2>
<ul id="cubeScoreList">Lade...</ul>
<p><a href="#" class="logout" onclick="toLogin('');return false;">Abmelden / anderer Spieler</a></p>
</div>
<div id="gameContainer" style="display:none">
<p>Spieler: <span id="displayPlayer"></span> | Punkte: <span id="score">0</span></p>
<p id="arenaHud" style="display:none">👥 Am Leben: <span id="aliveCount">0</span> | 🌍 Arena 200&times;200</p>
<p id="cubeHud" style="display:none">👥 Am Leben: <span id="cubeAliveCount">0</span> | Pfeile relativ zur Ansicht (dreht an Kanten)</p>
<canvas id="gameCanvas" width="400" height="400"></canvas><br>
<button id="leaveBtn" class="secondary" style="display:none" onclick="leaveArena()">Arena verlassen</button>
<button id="cubeLeaveBtn" class="secondary" style="display:none" onclick="leaveCube()">Würfel verlassen</button>
</div>
<div id="gameOverScreen" style="display:none">
<h2>Game Over!</h2>
<p>Punkte: <span id="finalScore">0</span></p>
<button onclick="saveScore()">Speichern</button>
<button class="secondary" onclick="startGame()">Nochmal spielen</button>
<button class="secondary" onclick="showMode()">Modus</button>
</div>
<div id="arenaOverScreen" style="display:none">
<h2>Game Over!</h2>
<p>Punkte: <span id="finalArenaScore">0</span> <span class="hint">(automatisch gespeichert)</span></p>
<button onclick="joinArena()">Respawn</button>
<button class="secondary" onclick="showMode()">Modus wählen</button>
</div>
<div id="cubeOverScreen" style="display:none">
<h2>Game Over!</h2>
<p>Punkte: <span id="finalCubeScore">0</span> <span class="hint">(automatisch gespeichert)</span></p>
<button onclick="joinCube()">Respawn</button>
<button class="secondary" onclick="showMode()">Modus wählen</button>
</div>
<script>
let playerName="",authToken="",isDead=false,gameStarted=false,mode="";
const canvas=document.getElementById("gameCanvas"),ctx=canvas.getContext("2d"),box=20;
let snake=[],food={},score=0,d="",nextD="",changingDir=false,game=null,touchStartX=0,touchStartY=0;
let mpAlive=false,mpDir="",mpPoll=null,mpId=-1,lastCam={x:90,y:90};
const MW=200,VIEWC=20;
const PLAYER_COLORS={self:{head:"#58d68d",body:"#2ecc71"},other:{head:"#ec7063",body:"#e74c3c"}};
let cubeAlive=false,cubeDir="",cubePoll=null,cubeId=-1,cubeInputFace=-1,cubeInputRotation=0,cubeLastTick=-1;
const CUBE_CELL=20,CUBE_BOARD_SIZE=CUBE_CELL*20;
function setCanvasSize(w,h){if(canvas.width!==w||canvas.height!==h){canvas.width=w;canvas.height=h}canvas.style.width=w+"px";canvas.style.height="auto";}
const clampN=(v,a,b)=>v<a?a:(v>b?b:v);
function mpCam(hx,hy){return {x:clampN(hx-10,0,MW-VIEWC),y:clampN(hy-10,0,MW-VIEWC)};}

function showEl(id){document.getElementById(id).style.display="block";}
function hideEl(id){document.getElementById(id).style.display="none";}
function updateDpad(){}

// Touch nur auf dem Canvas (Seite bleibt scrollbar)
canvas.addEventListener("touchstart",e=>{touchStartX=e.changedTouches[0].screenX;touchStartY=e.changedTouches[0].screenY},{passive:true});
canvas.addEventListener("touchmove",e=>{e.preventDefault()},{passive:false});
canvas.addEventListener("touchend",e=>{if(document.getElementById("gameContainer").style.display==="none")return;if(mode==="classic"&&isDead)return;let dx=e.changedTouches[0].screenX-touchStartX,dy=e.changedTouches[0].screenY-touchStartY;if(Math.abs(dx)>8||Math.abs(dy)>8){let dir;if(Math.abs(dx)>Math.abs(dy)){dir=dx>8?"right":"left"}else{dir=dy>8?"down":"up"}if(mode==="arena")mpInput(dir);else if(mode==="cube")cubeInput(dir);else changeDir(dir)}});

// Bestenlisten XSS-sicher via textContent aufbauen (kein innerHTML)
function renderScores(listId,data){const list=document.getElementById(listId);list.textContent="";if(!Array.isArray(data)||data.length===0){const li=document.createElement("li");li.textContent="Noch keine Einträge";list.appendChild(li);return}data.forEach((e,i)=>{const li=document.createElement("li");const left=document.createElement("span");left.textContent=(i+1)+". "+e.name;const right=document.createElement("span");right.className="score-val";right.textContent=e.score;li.appendChild(left);li.appendChild(right);list.appendChild(li)})}
function loadHighscores(){fetch("/highscores",{cache:"no-store"}).then(r=>r.json()).then(data=>renderScores("highscoreList",data)).catch(()=>{const list=document.getElementById("highscoreList");list.textContent="";const li=document.createElement("li");li.textContent="Fehler beim Laden";list.appendChild(li)})}
function loadArenaScores(){fetch("/mp/scores",{cache:"no-store"}).then(r=>r.json()).then(data=>renderScores("arenaScoreList",data)).catch(()=>{const list=document.getElementById("arenaScoreList");list.textContent="";const li=document.createElement("li");li.textContent="Fehler beim Laden";list.appendChild(li)})}
function loadCubeScores(){fetch("/cube/scores",{cache:"no-store"}).then(r=>r.json()).then(data=>renderScores("cubeScoreList",data)).catch(()=>{const list=document.getElementById("cubeScoreList");list.textContent="";const li=document.createElement("li");li.textContent="Fehler beim Laden";list.appendChild(li)})}

function loginUser(){let n=document.getElementById("playerName").value.trim(),p=document.getElementById("playerPass").value.trim(),msg=document.getElementById("msgBox");msg.innerText="";if(n.length<2||n.length>15){msg.style.color="#e74c3c";msg.innerText="Name: 2-15 Zeichen!";return}if(p.length<4){msg.style.color="#e74c3c";msg.innerText="Passwort: mind. 4 Zeichen!";return}fetch("/login",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({name:n,password:p})}).then(r=>r.json().then(data=>({ok:r.ok,data:data}))).then(res=>{if(res.ok&&res.data.status==="ok"){playerName=res.data.playName;authToken=res.data.token;document.getElementById("playerPass").value="";msg.style.color="#2ecc71";msg.innerText="Angemeldet als: "+playerName;setTimeout(showMode,600)}else{msg.style.color="#e74c3c";msg.innerText=(res.data&&res.data.msg)||"Fehler"}}).catch(()=>{msg.style.color="#e74c3c";msg.innerText="Netzwerkfehler"})}

function showMode(){
  mode="";if(game){clearInterval(game);game=null}
  if(mpPoll){clearInterval(mpPoll);mpPoll=null}if(cubePoll){clearInterval(cubePoll);cubePoll=null}
  mpAlive=false;mpDir="";mpId=-1;cubeAlive=false;cubeDir="";cubeId=-1;cubeInputFace=-1;cubeInputRotation=0;cubeLastTick=-1;mpLeave();cubeLeave();
  hideEl("startScreen");hideEl("gameContainer");hideEl("gameOverScreen");hideEl("arenaOverScreen");hideEl("cubeOverScreen");
  hideEl("arenaHud");hideEl("cubeHud");hideEl("leaveBtn");hideEl("cubeLeaveBtn");showEl("modeScreen");
  document.getElementById("helloName").textContent=playerName;document.getElementById("modeMsg").innerText="";
  loadHighscores();loadArenaScores();loadCubeScores();
}

function toLogin(msg){
  mode="";if(game){clearInterval(game);game=null}
  if(mpPoll){clearInterval(mpPoll);mpPoll=null}if(cubePoll){clearInterval(cubePoll);cubePoll=null}
  mpLeave();cubeLeave();mpAlive=false;cubeAlive=false;authToken="";playerName="";
  document.getElementById("playerName").value="";document.getElementById("playerPass").value="";
  hideEl("modeScreen");hideEl("gameContainer");hideEl("gameOverScreen");hideEl("arenaOverScreen");hideEl("cubeOverScreen");
  showEl("startScreen");const m=document.getElementById("msgBox");m.style.color="#f1c40f";m.innerText=msg||"";
}

function startGame(){
  mode="classic";if(mpPoll){clearInterval(mpPoll);mpPoll=null}if(cubePoll){clearInterval(cubePoll);cubePoll=null}
  mpLeave();cubeLeave();mpAlive=false;cubeAlive=false;mpDir="";cubeDir="";setCanvasSize(400,400);
  hideEl("startScreen");hideEl("modeScreen");hideEl("gameOverScreen");hideEl("arenaOverScreen");hideEl("cubeOverScreen");
  showEl("gameContainer");hideEl("arenaHud");hideEl("cubeHud");hideEl("leaveBtn");hideEl("cubeLeaveBtn");updateDpad();
  document.getElementById("displayPlayer").textContent=playerName;snake=[{x:200,y:200}];score=0;d="";nextD="";changingDir=false;isDead=false;gameStarted=false;
  placeFood();document.getElementById("score").textContent=score;if(game)clearInterval(game);game=setInterval(draw,110);
}

function placeFood(){if(snake.length>=400){food={x:-20,y:-20};return}let valid=false,tries=0;while(!valid&&tries<2000){tries++;food={x:Math.floor(Math.random()*20)*20,y:Math.floor(Math.random()*20)*20};valid=!snake.some(s=>s.x===food.x&&s.y===food.y)}if(!valid){outer:for(let yy=0;yy<400;yy+=20){for(let xx=0;xx<400;xx+=20){if(!snake.some(s=>s.x===xx&&s.y===yy)){food={x:xx,y:yy};break outer}}}}}

function changeDir(dir){if(isDead)return;if(!gameStarted){gameStarted=true;d=dir;return}if(changingDir)return;let opposite={"up":"down","down":"up","left":"right","right":"left"};if(dir!==opposite[d]){nextD=dir;changingDir=true}}

document.addEventListener("keydown",e=>{
  const vis=document.getElementById("gameContainer").style.display!=="none";
  if(["ArrowUp","ArrowDown","ArrowLeft","ArrowRight"," "].includes(e.key)&&vis)e.preventDefault();
  // Key auto-repeat after a seam would reinterpret the held arrow on the new face.
  if(mode==="cube"&&e.repeat)return;
  let dir=null;if(["ArrowUp","w","W"].includes(e.key))dir="up";else if(["ArrowDown","s","S"].includes(e.key))dir="down";else if(["ArrowLeft","a","A"].includes(e.key))dir="left";else if(["ArrowRight","d","D"].includes(e.key))dir="right";
  if(!dir)return;if(mode==="arena"){if(vis)mpInput(dir)}else if(mode==="cube"){if(vis)cubeInput(dir)}else changeDir(dir);
});

function collision(head,ignoreLast){const n=ignoreLast?snake.length-1:snake.length;for(let i=0;i<n;i++){if(snake[i].x===head.x&&snake[i].y===head.y)return true}return false}

function drawGrid(){ctx.strokeStyle="#2d3d4f";for(let i=0;i<=400;i+=20){ctx.beginPath();ctx.moveTo(i,0);ctx.lineTo(i,400);ctx.stroke();ctx.beginPath();ctx.moveTo(0,i);ctx.lineTo(400,i);ctx.stroke()}}

function draw(){if(nextD){d=nextD;nextD=""}changingDir=false;ctx.clearRect(0,0,400,400);drawGrid();for(let i=0;i<snake.length;i++){ctx.fillStyle=i===0?"#2ecc71":"#27ae60";ctx.fillRect(snake[i].x,snake[i].y,20,20)}ctx.fillStyle="#e74c3c";ctx.fillRect(food.x,food.y,20,20);if(!gameStarted||d==="")return;let head={x:snake[0].x,y:snake[0].y};if(d==="up")head.y-=20;if(d==="down")head.y+=20;if(d==="left")head.x-=20;if(d==="right")head.x+=20;let willEat=(head.x===food.x&&head.y===food.y);if(head.x<0||head.x>=400||head.y<0||head.y>=400||collision(head,!willEat)){clearInterval(game);isDead=true;ctx.fillStyle="#e74c3c";snake.forEach(s=>ctx.fillRect(s.x,s.y,20,20));setTimeout(()=>{document.getElementById("gameContainer").style.display="none";document.getElementById("gameOverScreen").style.display="block";document.getElementById("finalScore").textContent=score},600);return}if(willEat){score++;document.getElementById("score").textContent=score;placeFood()}else{snake.pop()}snake.unshift(head)}

function saveScore(){fetch("/submit",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({token:authToken,score:String(score)})}).then(r=>{if(!r.ok)throw new Error("submit");showMode()}).catch(()=>{alert("Speichern fehlgeschlagen – bitte neu einloggen")})}

function mpLeave(){if(!authToken)return;fetch("/mp/leave",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({token:authToken})}).catch(()=>{})}

function joinArena(){
  mode="arena";if(game){clearInterval(game);game=null}if(cubePoll){clearInterval(cubePoll);cubePoll=null}cubeLeave();setCanvasSize(400,400);
  fetch("/mp/join",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({token:authToken})})
    .then(r=>r.json().then(data=>({ok:r.ok,st:r.status,data:data})))
    .then(res=>{
      if(res.ok&&res.data.status==="ok"){
        mpId=res.data.id;mpAlive=true;mpDir="";cubeAlive=false;
        hideEl("startScreen");hideEl("modeScreen");hideEl("gameOverScreen");hideEl("arenaOverScreen");hideEl("cubeOverScreen");
        showEl("gameContainer");showEl("arenaHud");showEl("leaveBtn");hideEl("cubeHud");hideEl("cubeLeaveBtn");
        updateDpad();document.getElementById("displayPlayer").textContent=playerName;document.getElementById("modeMsg").innerText="";
        if(mpPoll)clearInterval(mpPoll);mpPoll=setInterval(mpFetch,150);mpFetch();
      }else if(res.st===401){toLogin("Session abgelaufen – bitte neu einloggen")}
      else{document.getElementById("modeMsg").innerText=(res.data&&res.data.msg)||"Arena voll – später nochmal!"}
    }).catch(()=>{document.getElementById("modeMsg").innerText="Netzwerkfehler"})
}

function leaveArena(){mpLeave();showMode()}

function mpFetch(){fetch("/mp/state",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({token:authToken})}).then(r=>{if(mode!=="arena")throw new Error("mode");if(r.status===401){toLogin("Session abgelaufen – bitte neu einloggen");throw new Error("auth")}return r.json()}).then(st=>{if(mode!=="arena"||!st||st.status==="error")return;renderArena(st);document.getElementById("score").textContent=st.you.s;document.getElementById("aliveCount").textContent=(st.p||[]).filter(p=>p.a===1).length;if(st.you.a===1){mpAlive=true}else if(mpAlive){mpAlive=false;onArenaDeath(st.you.s)}}).catch(()=>{})}

function onArenaDeath(s){if(mpPoll){clearInterval(mpPoll);mpPoll=null}document.getElementById("finalArenaScore").textContent=s;showEl("arenaOverScreen")}

function mpInput(dir){if(!mpAlive)return;if(dir===mpDir)return;mpDir=dir;fetch("/mp/input",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({token:authToken,dir:dir})}).catch(()=>{})}

function renderArena(st){const me=st.you||{a:0,s:0,x:0,y:0};if(me.a===1)lastCam=mpCam(me.x,me.y);const cam=lastCam,ox=-cam.x*20,oy=-cam.y*20;ctx.fillStyle="#1a252f";ctx.fillRect(0,0,400,400);ctx.fillStyle="#34495e";ctx.fillRect(ox,oy,MW*20,MW*20);ctx.strokeStyle="#2d3d4f";ctx.lineWidth=1;ctx.beginPath();for(let gx=cam.x;gx<=cam.x+VIEWC;gx++){ctx.moveTo(ox+gx*20,oy+cam.y*20);ctx.lineTo(ox+gx*20,oy+(cam.y+VIEWC)*20)}for(let gy=cam.y;gy<=cam.y+VIEWC;gy++){ctx.moveTo(ox+cam.x*20,oy+gy*20);ctx.lineTo(ox+(cam.x+VIEWC)*20,oy+gy*20)}ctx.stroke();ctx.fillStyle="#c0392b";if(cam.x===0)ctx.fillRect(ox-6,oy-6,6,MW*20+12);if(cam.y===0)ctx.fillRect(ox-6,oy-6,MW*20+12,6);if(cam.x+VIEWC>=MW)ctx.fillRect(ox+MW*20,oy-6,6,MW*20+12);if(cam.y+VIEWC>=MW)ctx.fillRect(ox-6,oy+MW*20,MW*20+12,6);ctx.fillStyle="#e74c3c";(st.f||[]).forEach(c=>{const px=ox+c[0]*20,py=oy+c[1]*20;if(px>-20&&px<400&&py>-20&&py<400)ctx.fillRect(px,py,20,20)});const ps=st.p||[];const drawP=(p,isMe)=>{if(!p.a||!p.b)return;const colors=isMe?PLAYER_COLORS.self:PLAYER_COLORS.other;p.b.forEach((c,k)=>{const px=ox+c[0]*20,py=oy+c[1]*20;if(px>-20&&px<400&&py>-20&&py<400){ctx.fillStyle=k===0?colors.head:colors.body;ctx.fillRect(px,py,20,20)}});};ps.filter(p=>p.i!==mpId).forEach(p=>drawP(p,false));ps.filter(p=>p.i===mpId).forEach(p=>drawP(p,true))}

window.addEventListener("beforeunload",()=>{if(authToken){try{const endpoint=mode==="cube"?"/cube/leave":"/mp/leave";navigator.sendBeacon(endpoint,new URLSearchParams({token:authToken}))}catch(e){}}});
function cubeLeave(){if(!authToken)return;fetch("/cube/leave",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({token:authToken})}).catch(()=>{})}
function joinCube(){
  mode="cube";cubeInputFace=-1;cubeInputRotation=0;cubeLastTick=-1;
  if(game){clearInterval(game);game=null}
  if(mpPoll){clearInterval(mpPoll);mpPoll=null}
  mpAlive=false;mpDir="";mpLeave();
  setCanvasSize(400,400);
  fetch("/cube/join",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({token:authToken})})
    .then(r=>r.json().then(data=>({ok:r.ok,st:r.status,data:data})))
    .then(res=>{
      if(res.ok&&res.data.status==="ok"){
        cubeId=res.data.id;cubeAlive=true;cubeDir="";
        hideEl("startScreen");hideEl("modeScreen");hideEl("gameOverScreen");hideEl("arenaOverScreen");hideEl("cubeOverScreen");
        showEl("gameContainer");showEl("cubeHud");showEl("cubeLeaveBtn");hideEl("arenaHud");hideEl("leaveBtn");
        updateDpad();document.getElementById("displayPlayer").textContent=playerName;
        document.getElementById("modeMsg").innerText="";
        if(cubePoll)clearInterval(cubePoll);cubePoll=setInterval(cubeFetch,150);cubeFetch();
      }else if(res.st===401){toLogin("Session abgelaufen – bitte neu einloggen")}
      else{document.getElementById("modeMsg").innerText=(res.data&&res.data.msg)||"Würfel-Arena voll – später nochmal!"}
    }).catch(()=>{document.getElementById("modeMsg").innerText="Netzwerkfehler"})
}
function leaveCube(){cubeLeave();showMode()}
function cubeFetch(){
  fetch("/cube/state",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({token:authToken})})
    .then(r=>{if(mode!=="cube")throw new Error("mode");if(r.status===401){toLogin("Session abgelaufen – bitte neu einloggen");throw new Error("auth")}if(!r.ok)throw new Error("cube state");return r.json()})
    .then(st=>{
      if(mode!=="cube"||!st)return;
      const tick=Number(st.t);
      if(Number.isFinite(tick)&&cubeLastTick>=0&&tick<cubeLastTick)return;
      if(Number.isFinite(tick))cubeLastTick=tick;
      const face=Number(st.you&&st.you.face),rotation=Number(st.you&&st.you.rot);
      if(Number.isInteger(face)&&face>=0&&face<6)cubeInputFace=face;
      if(Number.isInteger(rotation)&&rotation>=0&&rotation<4)cubeInputRotation=rotation;
      renderCube(st);
      document.getElementById("score").textContent=st.you.s;
      document.getElementById("cubeAliveCount").textContent=(st.p||[]).filter(p=>p.a===1).length;
      if(st.you.a===1)cubeAlive=true;else if(cubeAlive){cubeAlive=false;onCubeDeath(st.you.s)}
    }).catch(()=>{})
}
function onCubeDeath(s){if(cubePoll){clearInterval(cubePoll);cubePoll=null}document.getElementById("finalCubeScore").textContent=s;showEl("cubeOverScreen")}
function cubeInput(dir){
  if(!cubeAlive||cubeInputFace<0||cubeInputFace>=6||cubeInputRotation<0||cubeInputRotation>=4)return;
  // Die Seite verhindert, dass ein verspaeteter Tastendruck auf der Nachbarflaeche falsch interpretiert wird.
  cubeDir=dir;
  fetch("/cube/input",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({token:authToken,dir:dir,face:String(cubeInputFace),rot:String(cubeInputRotation)})}).catch(()=>{})
}
function cubeViewCell(x,y,rotation){
  switch(rotation&3){
    case 1:return {x:CUBE_CELL-1-y,y:x};
    case 2:return {x:CUBE_CELL-1-x,y:CUBE_CELL-1-y};
    case 3:return {x:y,y:CUBE_CELL-1-x};
    default:return {x:x,y:y};
  }
}
function renderCube(st){
  const me=st.you||{a:0,s:0,face:0};
  const face=Math.max(0,Math.min(5,Number(me.face)||0));
  const rotation=((Number(me.rot)||0)%4+4)%4;
  const cell=CUBE_CELL,boardSize=CUBE_BOARD_SIZE;

  // Nur die aktuelle Flaeche zeichnen; keine Netzansicht und keine Labels.
  ctx.fillStyle="#34495e";ctx.fillRect(0,0,boardSize,boardSize);
  ctx.strokeStyle="#2d3d4f";ctx.lineWidth=1;ctx.beginPath();
  for(let i=0;i<=20;i++){
    const pos=i*cell;
    ctx.moveTo(pos,0);ctx.lineTo(pos,boardSize);
    ctx.moveTo(0,pos);ctx.lineTo(boardSize,pos);
  }
  ctx.stroke();
  ctx.strokeStyle="#ecf0f1";ctx.lineWidth=2;ctx.strokeRect(1,1,boardSize-2,boardSize-2);

  // cubeKill verwandelt die Segmente eines gestorbenen Spielers in Futter;
  // diese Reste liegen wie normales Futter im State und bleiben gut sichtbar.
  (st.f||[]).forEach(c=>{
    if(!Array.isArray(c)||Number(c[0])!==face)return;
    const x=Number(c[1]),y=Number(c[2]);
    if(x<0||x>=20||y<0||y>=20)return;
    const view=cubeViewCell(x,y,rotation);
    ctx.fillStyle="#e74c3c";ctx.fillRect(view.x*cell,view.y*cell,cell,cell);
  });
  const ps=st.p||[];
  const drawPlayer=p=>{
    if(!p.a||!Array.isArray(p.b))return;
    const colors=p.i===cubeId?PLAYER_COLORS.self:PLAYER_COLORS.other;
    for(let k=p.b.length-1;k>=0;k--){
      const c=p.b[k];
      if(!Array.isArray(c)||Number(c[0])!==face)continue;
      const x=Number(c[1]),y=Number(c[2]);
      if(x<0||x>=20||y<0||y>=20)continue;
      const view=cubeViewCell(x,y,rotation),px=view.x*cell,py=view.y*cell;
      ctx.fillStyle=k===0?colors.head:colors.body;
      ctx.fillRect(px,py,cell,cell);
    }
  };
  ps.filter(p=>p.i!==cubeId).forEach(drawPlayer);
  ps.filter(p=>p.i===cubeId).forEach(drawPlayer);
}

</script>
</body>
</html>
)HTMLCODE";

void handleRoot() {
  server.sendHeader("Cache-Control", "no-store, no-cache, must-revalidate");
  server.sendHeader("Pragma", "no-cache");
  server.sendHeader("Expires", "0");
  server.send_P(200, "text/html", index_html);
}

void handleHighscores() {
  String json = "[";
  bool first = true;
  for (int i = 0; i < 5; i++) {
    if (hallOfFame[i].score > 0 && hallOfFame[i].name != "") {
      if (!first) json += ",";
      first = false;
      json += "{\"name\":\"" + jsonEscape(hallOfFame[i].name) + "\",\"score\":" + String(hallOfFame[i].score) + "}";
    }
  }
  json += "]";
  server.sendHeader("Cache-Control", "no-store");
  server.send(200, "application/json", json);
}

void handleLogin() {
  // Simples Rate-Limit gegen Brute-Force (1 Versuch / 500ms global)
  unsigned long now = millis();
  if (lastLoginAttempt != 0 && now - lastLoginAttempt < 500) {
    server.send(429, "application/json", "{\"status\":\"error\",\"msg\":\"Zu viele Versuche, kurz warten\"}");
    return;
  }
  lastLoginAttempt = now;

  if (!server.hasArg("name") || !server.hasArg("password")) {
    server.send(400, "application/json", "{\"status\":\"error\",\"msg\":\"Fehlende Daten\"}");
    return;
  }

  String baseName = server.arg("name");
  baseName.trim();
  String reqPass = server.arg("password");
  reqPass.trim();

  if (!isValidBaseName(baseName)) {
    server.send(400, "application/json", "{\"status\":\"error\",\"msg\":\"Ungueltiger Name (2-15 Zeichen, A-Z 0-9 _ - Leerzeichen)\"}");
    return;
  }
  if (!isValidPassword(reqPass)) {
    server.send(400, "application/json", "{\"status\":\"error\",\"msg\":\"Passwort: 4-40 Zeichen\"}");
    return;
  }
  // Schutz vor überlangen Args (Heap-Schutz)
  if (server.arg("name").length() > 32 || server.arg("password").length() > 64) {
    server.send(400, "application/json", "{\"status\":\"error\",\"msg\":\"Eingabe zu lang\"}");
    return;
  }

  // 1) Bestehenden User einloggen (alle Suffix-Varianten prüfen)
  String realName = "";
  for (int suffix = 0; suffix < 10; suffix++) {
    String tryName = (suffix == 0) ? baseName : baseName + " (" + String(suffix) + ")";
    int ui = findUser(tryName);
    if (ui >= 0 && users[ui].passHash == hashPassword(tryName, reqPass)) {
      realName = tryName;
      break;
    }
  }
  if (realName != "") {
    String tok = issueToken(realName);
    Serial.println("Login: " + realName);
    server.sendHeader("Cache-Control", "no-store");
    server.send(200, "application/json",
                "{\"status\":\"ok\",\"playName\":\"" + jsonEscape(realName) + "\",\"token\":\"" + tok + "\"}");
    return;
  }

  // 2) Neu registrieren: freie Variante suchen.
  //    Verwaiste HOF-Namen (ohne User, z.B. nach Migration) dürfen adoptiert werden.
  String newName = "";
  for (int suffix = 0; suffix < 10; suffix++) {
    String tryName = (suffix == 0) ? baseName : baseName + " (" + String(suffix) + ")";
    if (!isValidFullName(tryName)) continue;
    if (findUser(tryName) >= 0) continue; // von anderem User belegt
    // HOF belegt, aber kein User -> Adoption erlauben (newName = tryName)
    newName = tryName;
    break;
  }
  // Falls alle Varianten durch andere User belegt sind:
  if (newName == "") {
    server.send(400, "application/json", "{\"status\":\"error\",\"msg\":\"Name nicht verfügbar\"}");
    return;
  }
  if (userCount >= MAX_USERS) {
    server.send(400, "application/json", "{\"status\":\"error\",\"msg\":\"Zu viele Benutzer\"}");
    return;
  }
  users[userCount].name = newName;
  users[userCount].passHash = hashPassword(newName, reqPass);
  userCount++;
  saveUsers();

  String tok = issueToken(newName);
  Serial.println("Registriert: " + newName);
  server.sendHeader("Cache-Control", "no-store");
  server.send(200, "application/json",
              "{\"status\":\"ok\",\"playName\":\"" + jsonEscape(newName) + "\",\"token\":\"" + tok + "\"}");
}

void handleSubmit() {
  if (!server.hasArg("token") || !server.hasArg("score")) {
    server.send(400, "text/plain", "Bad Request");
    return;
  }
  String tok = server.arg("token");
  tok.trim();
  String authName = nameForToken(tok);
  if (authName == "") {
    server.send(401, "text/plain", "Session abgelaufen, bitte neu einloggen");
    return;
  }
  // Optional mitgesendeter Name muss zum Token passen (verhindert Verwechslung)
  if (server.hasArg("name")) {
    String n = server.arg("name");
    n.trim();
    if (n != authName) {
      server.send(403, "text/plain", "Name passt nicht zum Token");
      return;
    }
  }
  String scoreStr = server.arg("score");
  scoreStr.trim();
  if (scoreStr.length() == 0 || scoreStr.length() > 4) {
    server.send(400, "text/plain", "Ungueltiger Score");
    return;
  }
  for (size_t i = 0; i < scoreStr.length(); i++) {
    if (!isDigit(scoreStr.charAt(i))) {
      server.send(400, "text/plain", "Ungueltiger Score");
      return;
    }
  }
  int scoreVal = scoreStr.toInt();
  if (scoreVal < 0 || scoreVal > SCORE_MAX) {
    server.send(400, "text/plain", "Ungueltiger Score");
    return;
  }

  if (scoreVal > 0) addOrUpdateHighscore(authName, scoreVal);
  Serial.println("Submit: " + authName + " = " + String(scoreVal));
  server.send(200, "text/plain", "OK");
}

void handleLogout() {
  if (server.hasArg("token")) invalidateToken(server.arg("token"));
  server.send(200, "text/plain", "OK");
}

void handleMethodNotAllowed() {
  server.send(405, "application/json", "{\"status\":\"error\",\"msg\":\"Bitte Seite neu laden (POST erforderlich)\"}");
}

void handleNotFound() {
  server.sendHeader("Location", "/", true);
  server.send(302, "text/plain", "");
}

void setup() {
  Serial.begin(115200);
  for (int i = 0; i < MAX_SESSIONS; i++) sessions[i].used = false;

  loadAll();
  loadMP();
  loadCubeHOF();

  WiFi.mode(WIFI_AP_STA);
  WiFi.softAPConfig(apIP, apIP, IPAddress(255, 255, 255, 0));
  WiFi.softAP(ssid, password, AP_CHANNEL);

  dnsServer.start(DNS_PORT, "*", apIP);

  Serial.print("AP IP: ");
  Serial.println(WiFi.softAPIP());

  server.on("/", HTTP_GET, handleRoot);
  server.on("/highscores", HTTP_GET, handleHighscores);
  server.on("/login", HTTP_POST, handleLogin);
  server.on("/login", HTTP_GET, handleMethodNotAllowed);
  server.on("/submit", HTTP_POST, handleSubmit);
  server.on("/submit", HTTP_GET, handleMethodNotAllowed);
  server.on("/logout", HTTP_POST, handleLogout);
  server.on("/mp/join", HTTP_POST, handleMPJoin);
  server.on("/mp/join", HTTP_GET, handleMethodNotAllowed);
  server.on("/mp/input", HTTP_POST, handleMPInput);
  server.on("/mp/input", HTTP_GET, handleMethodNotAllowed);
  server.on("/mp/state", HTTP_POST, handleMPState);
  server.on("/mp/state", HTTP_GET, handleMethodNotAllowed);
  server.on("/mp/leave", HTTP_POST, handleMPLeave);
  server.on("/mp/scores", HTTP_GET, handleMPScores);
  server.on("/cube/join", HTTP_POST, handleCubeJoin);
  server.on("/cube/join", HTTP_GET, handleMethodNotAllowed);
  server.on("/cube/input", HTTP_POST, handleCubeInput);
  server.on("/cube/input", HTTP_GET, handleMethodNotAllowed);
  server.on("/cube/state", HTTP_POST, handleCubeState);
  server.on("/cube/state", HTTP_GET, handleMethodNotAllowed);
  server.on("/cube/leave", HTTP_POST, handleCubeLeave);
  server.on("/cube/scores", HTTP_GET, handleCubeScores);
  // Captive-Portal-Erkennung div. Betriebssysteme -> zum Spiel umleiten
  server.on("/generate_204", handleNotFound);
  server.on("/gen_204", handleNotFound);
  server.on("/connecttest.txt", handleNotFound);
  server.on("/hotspot-detect.html", handleNotFound);
  server.on("/fwlink", handleNotFound);
  server.on("/redirect", handleNotFound);
  server.onNotFound(handleNotFound);
  server.begin();

  if (esp_now_init() == ESP_OK) {
    Serial.println("ESP-NOW OK");
    memset(&peerInfo, 0, sizeof(peerInfo));
    memcpy(peerInfo.peer_addr, broadcastAddress, 6);
    peerInfo.channel = AP_CHANNEL;
    peerInfo.encrypt = false;
    peerInfo.ifidx = WIFI_IF_AP;
    // Empfang auch dann aktivieren, wenn der Broadcast-Peer nicht angelegt wird.
    esp_now_register_recv_cb(OnDataRecv);
    if (esp_now_add_peer(&peerInfo) == ESP_OK) {
      Serial.println("ESP-NOW broadcast peer OK");
    } else {
      Serial.println("ESP-NOW peer failed");
    }
  } else {
    Serial.println("ESP-NOW init failed");
  }

  Serial.println("Snake Game gestartet!");
}

void loop() {
  dnsServer.processNextRequest();
  server.handleClient();

  if (millis() - lastMPTick > (unsigned long)MP_TICK_MS) {
    lastMPTick = millis();
    mpTick();
    cubeTick();
  }

  if (millis() - lastBroadcastTime > (unsigned long)broadcastInterval) {
    String data = getHOFString();
    if (data.length() > 0) {
      esp_now_send(broadcastAddress, (const uint8_t *)data.c_str(), data.length());
    }
    String mpd = getMPString();
    if (mpd.length() > 0) {
      esp_now_send(broadcastAddress, (const uint8_t *)mpd.c_str(), mpd.length());
    }
    String cubd = getCubeString();
    if (cubd.length() > 0) {
      esp_now_send(broadcastAddress, (const uint8_t *)cubd.c_str(), cubd.length());
    }
    lastBroadcastTime = millis();
  }
}