#include <Arduino.h>
#ifdef ESP8266
#include <ESP8266WiFi.h>
#include <EEPROM.h>
extern "C" {
#include <user_interface.h>
}
#else
#include <WiFi.h>
#include <Preferences.h>
#include <esp_system.h>
#endif
#include <WiFiUdp.h>
#include <core.h>

using namespace sinkhole;
namespace {
constexpr uint32_t kTimeoutMs = 2500;
#ifdef ESP8266
constexpr size_t kPending = 6;
#else
constexpr size_t kPending = 12;
#endif
const char* const kSeeds[] = {"doubleclick.net", "googlesyndication.com", "googleadservices.com",
                            "google-analytics.com", "ads.example.test"};
Blocklist blocks;
WiFiUDP server, upstream;
#ifndef ESP8266
Preferences prefs;
#endif
struct WifiSettings { uint32_t magic; char ssid[33]; char password[64]; };
constexpr uint32_t kSettingsMagic = 0x45534831;
bool saveWifi(const char* ssid, const char* password) {
#ifdef ESP8266
  WifiSettings settings = {};
  settings.magic = kSettingsMagic;
  strlcpy(settings.ssid, ssid, sizeof(settings.ssid));
  strlcpy(settings.password, password, sizeof(settings.password));
  EEPROM.begin(512);
  EEPROM.put(0, settings);
  bool saved = EEPROM.commit();
  EEPROM.end();
  memset(&settings, 0, sizeof(settings));
  return saved;
#else
  if (!prefs.begin("esphole", false)) return false;
  bool saved = prefs.putString("ssid", ssid) == strlen(ssid) &&
               prefs.putString("pass", password) == strlen(password);
  prefs.end();
  return saved;
#endif
}
WifiSettings loadWifi() {
  WifiSettings settings = {};
#ifdef ESP8266
  EEPROM.begin(512);
  EEPROM.get(0, settings);
  EEPROM.end();
  if (settings.magic != kSettingsMagic) memset(&settings, 0, sizeof(settings));
#else
  if (prefs.begin("esphole", true)) {
    prefs.getString("ssid", settings.ssid, sizeof(settings.ssid));
    prefs.getString("pass", settings.password, sizeof(settings.password));
    prefs.end();
  }
#endif
  settings.ssid[32] = 0; settings.password[63] = 0;
  return settings;
}
uint32_t random32() {
#ifdef ESP8266
  return os_random();
#else
  return esp_random();
#endif
}
IPAddress resolver(1, 1, 1, 1);
uint8_t packet[kPacketSize], reply[kPacketSize];
struct Pending {
  bool active = false;
  uint16_t upstreamId = 0, clientId = 0, port = 0, receiveLimit = 512;
  IPAddress client;
  uint32_t started = 0;
  size_t length = 0;
  uint8_t query[271] = {}; // Maximum uncompressed question: 12 + 255 + 4.
} pending[kPending];
struct Counters { uint32_t queries = 0, blocked = 0, forwarded = 0, answered = 0,
                 timeouts = 0, rejected = 0, busy = 0; } stats;
bool listening = false;
wl_status_t lastState = WL_IDLE_STATUS;
char serialLine[384] = {};
size_t serialUsed = 0;
bool serialOverflow = false;

void seed() { for (const char* d : kSeeds) blocks.add(d); }
void sendClient(IPAddress ip, uint16_t port, const uint8_t* data, size_t n) {
  if (n && server.beginPacket(ip, port)) { server.write(data, n); server.endPacket(); }
}
void fail(Pending& p, uint8_t code) {
  size_t n = response(reply, p.query, p.length, code);
  write16(reply, p.clientId);
  sendClient(p.client, p.port, reply, n);
  p.active = false;
}
void cancelPending() { for (auto& p : pending) if (p.active) fail(p, 2); }
void applyBlocksToPending() {
  for (auto& p : pending) {
    Question q;
    if (p.active && parseQuestion(p.query, p.length, q) && blocks.blocked(q.name)) fail(p, 3);
  }
}
void status() {
  Serial.printf("wifi=%s ip=%s dns=%s upstream=%s heap=%u domains=%u max_domains=%u domain_bytes=%u max_domain_bytes=%u pending=",
    WiFi.status() == WL_CONNECTED ? "connected" : "disconnected",
    WiFi.localIP().toString().c_str(), listening ? "ready" : "stopped", resolver.toString().c_str(),
    ESP.getFreeHeap(), unsigned(blocks.count()), unsigned(kMaxDomains), unsigned(blocks.bytes()), unsigned(kDomainBytes));
  unsigned active = 0;
  for (const auto& p : pending) active += p.active;
  Serial.printf("%u queries=%u blocked=%u forwarded=%u answered=%u timeouts=%u rejected=%u busy=%u\n",
    active, stats.queries, stats.blocked, stats.forwarded, stats.answered, stats.timeouts, stats.rejected, stats.busy);
}

void handleClient() {
  int size = server.parsePacket();
  if (size <= 0) return;
  IPAddress ip = server.remoteIP();
  uint16_t port = server.remotePort();
  int n = server.read(packet, sizeof(packet));
#ifndef ESP8266
  server.flush();
#endif
  ++stats.queries;
  if (size > int(sizeof(packet)) || n != size || n < 12 || (packet[2] & 0x80)) {
    ++stats.rejected;
    return;
  }
  Question q;
  uint16_t receiveLimit;
  if (!isQuery(packet, n) || !parseQuestion(packet, n, q) || !queryLimit(packet, n, q, receiveLimit)) {
    ++stats.rejected;
    sendClient(ip, port, reply, response(reply, packet, n, (packet[2] & 0x78) ? 4 : 1));
    return;
  }
  if (blocks.blocked(q.name)) {
    ++stats.blocked;
    sendClient(ip, port, reply, response(reply, packet, n, 3));
    return;
  }
  Pending* slot = nullptr;
  for (auto& p : pending) if (!p.active) { slot = &p; break; }
  if (!slot) {
    ++stats.busy;
    sendClient(ip, port, reply, response(reply, packet, n, 2));
    return;
  }
  uint16_t id;
  bool collision;
  do {
    id = random32();
    collision = false;
    for (const auto& p : pending) if (p.active && p.upstreamId == id) collision = true;
  } while (collision);
  slot->active = true;
  slot->upstreamId = id;
  slot->clientId = read16(packet);
  slot->client = ip;
  slot->port = port;
  slot->receiveLimit = receiveLimit;
  slot->started = millis();
  slot->length = q.end;
  memcpy(slot->query, packet, q.end);
  if (read16(packet + 10) == 1) write16(packet + q.end + 3, receiveLimit);
  write16(packet, id);
  if (!upstream.beginPacket(resolver, 53) || upstream.write(packet, n) != size_t(n) || !upstream.endPacket()) {
    fail(*slot, 2);
    return;
  }
  ++stats.forwarded;
}

void handleUpstream() {
  int size = upstream.parsePacket();
  if (size <= 0) return;
  IPAddress ip = upstream.remoteIP();
  uint16_t port = upstream.remotePort();
  int n = upstream.read(packet, sizeof(packet));
#ifndef ESP8266
  upstream.flush();
#endif
  if (ip != resolver || port != 53 || n < 12 || !(packet[2] & 0x80) || (packet[2] & 0x78)) return;
  for (auto& p : pending) {
    if (!p.active || p.upstreamId != read16(packet)) continue;
    Question sent, received;
    if (!parseQuestion(p.query, p.length, sent) || !parseQuestion(packet, n, received) ||
        !sameQuestion(sent, received)) return;
    if (size > p.receiveLimit || n != size) {
      n = response(packet, p.query, p.length, 0, true);
    }
    write16(packet, p.clientId);
    sendClient(p.client, p.port, packet, n);
    p.active = false;
    ++stats.answered;
    return;
  }
}

void connectWifi(const String& ssid, const String& password) {
  cancelPending();
  server.stop(); upstream.stop(); listening = false;
  WiFi.disconnect();
  WiFi.begin(ssid.c_str(), password.c_str());
  Serial.println("Wi-Fi connection started; use status to check.");
}

void command(char* line) {
  if (!strcmp(line, "help")) {
    Serial.println("help | status | block DOMAIN | unblock DOMAIN | check DOMAIN | list | clear | defaults");
    Serial.println("upstream IPv4 | wifi SSID<TAB>PASSWORD | forget-wifi | reboot");
  } else if (!strcmp(line, "status")) status();
  else if (!strncmp(line, "block ", 6)) {
    auto result = blocks.add(line + 6);
    Serial.println(result == Blocklist::Result::Added ? "OK added" : result == Blocklist::Result::Exists ?
      "OK already present" : result == Blocklist::Result::Full ? "ERROR blocklist full" : "ERROR invalid domain");
    // A newly blocked name must not escape through a previously outstanding query.
    applyBlocksToPending();
  } else if (!strncmp(line, "unblock ", 8)) Serial.println(blocks.remove(line + 8) ? "OK removed" : "ERROR not present");
  else if (!strncmp(line, "check ", 6)) {
    char normalized[254];
    if (!normalize(line + 6, normalized)) Serial.println("ERROR invalid domain");
    else Serial.println(blocks.blocked(normalized) ? "BLOCKED" : "ALLOWED");
  } else if (!strcmp(line, "list")) {
    for (size_t i = 0; i < blocks.count(); ++i) Serial.println(blocks.at(i));
    Serial.printf("OK %u domains\n", unsigned(blocks.count()));
  } else if (!strcmp(line, "clear")) { blocks.clear(); Serial.println("OK cleared RAM blocklist"); }
  else if (!strcmp(line, "defaults")) { seed(); applyBlocksToPending(); Serial.println("OK defaults added"); }
  else if (!strncmp(line, "upstream ", 9)) {
    IPAddress next;
    if (!next.fromString(line + 9) || next[0] == 0 || next[0] == 127 || next[0] >= 224 ||
        next == WiFi.localIP()) { Serial.println("ERROR invalid upstream IPv4"); return; }
    cancelPending();
    resolver = next;
    Serial.println("OK upstream changed (RAM only)");
  } else if (!strncmp(line, "wifi ", 5)) {
    char* password = strchr(line + 5, '\t');
    if (!password) { Serial.println("ERROR use tools/manage.py wifi"); return; }
    *password++ = 0;
    size_t ssidLen = strlen(line + 5), passLen = strlen(password);
    if (!ssidLen || ssidLen > 32 || (passLen && (passLen < 8 || passLen > 63))) {
      Serial.println("ERROR SSID must be 1-32 bytes; password empty or 8-63 bytes"); return;
    }
    if (!saveWifi(line + 5, password)) { Serial.println("ERROR saving Wi-Fi settings"); return; }
    connectWifi(String(line + 5), String(password));
  } else if (!strcmp(line, "forget-wifi")) {
    cancelPending();
    if (!saveWifi("", "")) { Serial.println("ERROR clearing Wi-Fi settings"); return; }
    WiFi.disconnect(true, true);
    server.stop(); upstream.stop(); listening = false;
    Serial.println("OK Wi-Fi credentials removed");
  } else if (!strcmp(line, "reboot")) { Serial.println("Rebooting"); Serial.flush(); ESP.restart(); }
  else if (*line) Serial.println("ERROR unknown command; type help");
}

void handleSerial() {
  // Limit work per iteration so incoming serial cannot starve DNS.
  for (size_t i = 0; i < 128 && Serial.available(); ++i) {
    char c = Serial.read();
    if (c == '\r') continue;
    if (c == '\n') {
      if (serialOverflow) Serial.println("ERROR command too long");
      else { serialLine[serialUsed] = 0; command(serialLine); }
      memset(serialLine, 0, sizeof(serialLine)); // Do not retain passwords in the command buffer.
      serialUsed = 0; serialOverflow = false;
    } else if (c == '\b' || c == 127) { if (serialUsed) --serialUsed; }
    else if (!serialOverflow) {
      if (c == 0 || serialUsed == sizeof(serialLine) - 1) serialOverflow = true;
      else serialLine[serialUsed++] = c;
    }
  }
}
} // namespace

void setup() {
  Serial.begin(115200);
  WiFi.persistent(false);
#ifdef ESP8266
  WiFi.hostname("esphole");
#else
  WiFi.setHostname("esphole");
#endif
  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
#ifdef ESP8266
  WiFi.setSleepMode(WIFI_NONE_SLEEP);
#else
  WiFi.setSleep(false);
#endif
  seed();
  Serial.println("\nESP-Hole: RAM DNS sinkhole. Type help. Wi-Fi setup: tools/manage.py wifi");
  WifiSettings settings = loadWifi();
  if (settings.ssid[0]) connectWifi(String(settings.ssid), String(settings.password));
  memset(&settings, 0, sizeof(settings));
}

void loop() {
  handleSerial();
  wl_status_t state = WiFi.status();
  if (state != lastState) {
    lastState = state;
    if (state != WL_CONNECTED) {
      for (auto& p : pending) p.active = false;
      server.stop(); upstream.stop(); listening = false;
      Serial.println("Wi-Fi disconnected; waiting for connection.");
    }
  }
  if (state == WL_CONNECTED && !listening) {
    // Random source port plus random transaction IDs; station mode exposes only the LAN interface.
#ifdef ESP8266
    bool bound = server.begin(53);
#else
    bool bound = server.begin(WiFi.localIP(), 53);
#endif
    if (bound && upstream.begin(uint16_t(49152 + random32() % 16384))) {
      listening = true;
      Serial.printf("DNS ready: %s:53 -> %s:53\n", WiFi.localIP().toString().c_str(), resolver.toString().c_str());
    } else { server.stop(); upstream.stop(); delay(100); }
  }
  if (listening) {
    handleUpstream();
    handleClient();
    for (auto& p : pending) if (p.active && uint32_t(millis() - p.started) >= kTimeoutMs) {
      ++stats.timeouts;
      fail(p, 2);
    }
  }
  delay(1);
}
