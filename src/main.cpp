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
#include <nvs.h>
#endif
#include <WiFiUdp.h>
#include <LittleFS.h>
#include <core.h>
#include <flash_index.h>
#include <network_config.h>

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
Allowlist allows;
struct FlashReader {
  File file;
  bool read(uint32_t offset, uint8_t* bytes, size_t length) {
    return file && file.seek(offset, SeekSet) && file.read(bytes, length) == length;
  }
} flashReader;
FlashBlocklist<FlashReader> flashBlocks;
bool flashEnabled = true;
uint32_t flashBytes = 0;

void loadFlashBlocks() {
#ifdef ESP8266
  LittleFS.setConfig(LittleFSConfig(false)); // Upload a filesystem explicitly; never format on a failed mount.
  bool mounted = LittleFS.begin();
#else
  bool mounted = LittleFS.begin(false);
#endif
  if (!mounted) { Serial.println("Flash blocklist filesystem missing; upload with PlatformIO uploadfs."); return; }
  flashReader.file = LittleFS.open("/blocklist.bin", "r");
  if (!flashReader.file) { Serial.println("Flash blocklist missing; RAM policy remains available."); return; }
  flashBytes = flashReader.file.size();
  bool loaded = flashBlocks.load(flashReader, flashBytes, []() { delay(0); });
  Serial.printf("Flash blocklist %s: %u domains, %u bytes\n", loaded ? "ready" : "INVALID", flashBlocks.count(), flashBytes);
}

bool policyBlocked(const char* domain) {
  if (allows.blocked(domain)) return false;
  return blocks.blocked(domain) || (flashEnabled && flashBlocks.blocked(domain));
}

WiFiUDP server, upstream;
#ifndef ESP8266
Preferences prefs;
#endif
struct WifiSettings { uint32_t magic; char ssid[33]; char password[64]; };
static_assert(sizeof(WifiSettings) <= kIpEepromOffset, "IP settings must not overwrite existing Wi-Fi credentials");
constexpr uint32_t kSettingsMagic = 0x45534831;
bool wifiSaved = false;
IpConfig ipConfig;
const char* ipStorageState = "default";

IPAddress ipAddress(uint32_t value) { return IPAddress(uint8_t(value >> 24), uint8_t(value >> 16), uint8_t(value >> 8), uint8_t(value)); }
void loadIpSettings() {
  uint8_t bytes[kIpRecordBytes] = {};
#ifdef ESP8266
  EEPROM.begin(512);
  if (EEPROM.length() != 512) { EEPROM.end(); ipStorageState = "unavailable"; return; }
  for (size_t i = 0; i < sizeof(bytes); ++i) bytes[i] = EEPROM.read(kIpEepromOffset + i);
  EEPROM.end();
  bool present = false;
  for (uint8_t byte : bytes) if (byte != 0xff) present = true;
#else
  // Preferences::begin returns only a bool, losing the distinction between a
  // missing first-boot namespace and a broken NVS store. Keep this read-only.
  nvs_handle_t handle;
  esp_err_t error = nvs_open("esphole", NVS_READONLY, &handle);
  if (error == ESP_ERR_NVS_NOT_FOUND) return;
  if (error != ESP_OK) {
    ipStorageState = "unavailable";
    Serial.println("IP settings storage unavailable; using DHCP.");
    return;
  }
  size_t length = sizeof(bytes);
  error = nvs_get_blob(handle, "ipconfig", bytes, &length);
  nvs_close(handle);
  if (error == ESP_ERR_NVS_NOT_FOUND) return;
  if (error != ESP_OK && error != ESP_ERR_NVS_TYPE_MISMATCH && error != ESP_ERR_NVS_INVALID_LENGTH) {
    ipStorageState = "unavailable";
    Serial.println("IP settings read failed; using DHCP.");
    return;
  }
  bool present = true;
  // Wrong-type or incomplete records use the same invalid-record fallback below.
  if (error != ESP_OK || length != sizeof(bytes)) memset(bytes, 0, sizeof(bytes));
#endif
  if (!present) return;
  if (decodeIpConfig(bytes, ipConfig)) ipStorageState = "saved";
  else { ipStorageState = "invalid"; Serial.println("Saved IP settings invalid; using DHCP. Type ip dhcp to repair."); }
}
bool saveIpSettings(const IpConfig& next) {
  uint8_t bytes[kIpRecordBytes];
  if (!encodeIpConfig(next, bytes)) return false;
#ifdef ESP8266
  EEPROM.begin(512);
  if (EEPROM.length() != 512) { EEPROM.end(); return false; }
  for (size_t i = 0; i < sizeof(bytes); ++i) EEPROM.write(kIpEepromOffset + i, bytes[i]);
  bool saved = EEPROM.commit();
  EEPROM.end();
#else
  if (!prefs.begin("esphole", false)) return false;
  bool saved = prefs.putBytes("ipconfig", bytes, sizeof(bytes)) == sizeof(bytes);
  prefs.end();
#endif
  if (saved) { ipConfig = next; ipStorageState = "saved"; }
  return saved;
}
bool saveWifi(const char* ssid, const char* password) {
#ifdef ESP8266
  WifiSettings settings = {};
  settings.magic = kSettingsMagic;
  strlcpy(settings.ssid, ssid, sizeof(settings.ssid));
  strlcpy(settings.password, password, sizeof(settings.password));
  EEPROM.begin(512);
  if (EEPROM.length() != 512) { EEPROM.end(); memset(&settings, 0, sizeof(settings)); return false; }
  EEPROM.put(0, settings);
  bool saved = EEPROM.commit();
  EEPROM.end();
  memset(&settings, 0, sizeof(settings));
#else
  if (!prefs.begin("esphole", false)) return false;
  bool saved = prefs.putString("ssid", ssid) == strlen(ssid) &&
               prefs.putString("pass", password) == strlen(password);
  saved = saved && prefs.isKey("ssid") && prefs.isKey("pass") &&
          prefs.getString("ssid") == ssid && prefs.getString("pass") == password;
  prefs.end();
#endif
  if (saved) wifiSaved = *ssid != 0;
  return saved;
}
WifiSettings loadWifi() {
  WifiSettings settings = {};
#ifdef ESP8266
  EEPROM.begin(512);
  if (EEPROM.length() != 512) { EEPROM.end(); return settings; }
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
                 timeouts = 0, rejected = 0, busy = 0, servfail = 0; } stats;
bool listening = false;
wl_status_t lastState = WL_IDLE_STATUS;
char serialLine[384] = {};
size_t serialUsed = 0;
bool serialOverflow = false;
struct ProbeResult { bool active = false, ready = false; uint8_t rcode = 0; uint16_t answers = 0; size_t bytes = 0; } probeResult;

size_t seed() {
  size_t missing = 0;
  for (const char* d : kSeeds) if (blocks.add(d) == Blocklist::Result::Full) ++missing;
  return missing;
}
void sendClient(IPAddress ip, uint16_t port, const uint8_t* data, size_t n) {
  // Count reply attempts, including upstream failures and USB probes; UDP has no acknowledgement.
  if (n >= 12 && (data[3] & 15) == 2) ++stats.servfail;
  if (probeResult.active && port == 0 && ip == WiFi.localIP() && n >= 12) {
    probeResult.ready = true;
    probeResult.rcode = data[3] & 15;
    probeResult.answers = read16(data + 6);
    probeResult.bytes = n;
    return;
  }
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
    if (p.active && parseQuestion(p.query, p.length, q)) {
      bool blocked = policyBlocked(q.name);
      if (flashEnabled && flashBlocks.fault()) {
        cancelPending();
        return;
      }
      if (blocked) fail(p, 3);
    }
  }
}
void status() {
  Serial.printf("wifi=%s ip=%s dns=%s upstream=%s heap=%u domains=%u max_domains=%u domain_bytes=%u max_domain_bytes=%u pending=",
    WiFi.status() == WL_CONNECTED ? "connected" : "disconnected",
    WiFi.localIP().toString().c_str(), listening ? "ready" : "stopped", resolver.toString().c_str(),
    ESP.getFreeHeap(), unsigned(blocks.count()), unsigned(kMaxDomains), unsigned(blocks.bytes()), unsigned(kDomainBytes));
  unsigned active = 0;
  for (const auto& p : pending) active += p.active;
  Serial.printf("%u queries=%u blocked=%u forwarded=%u answered=%u timeouts=%u rejected=%u busy=%u servfail=%u\n",
    active, stats.queries, stats.blocked, stats.forwarded, stats.answered, stats.timeouts, stats.rejected, stats.busy, stats.servfail);
  Serial.printf("flash_status=%s flash_enabled=%u flash_domains=%u flash_capacity=%u flash_bytes=%u flash_reads=%u cache_hits=%u allow_domains=%u\n",
    flashBlocks.stateName(), unsigned(flashEnabled), flashBlocks.count(), kMaxFlashDomains,
    flashBytes, flashBlocks.reads(), flashBlocks.cacheHits(), unsigned(allows.count()));
  Serial.printf("mac=%s ip_mode=%s wifi_saved=%s ip_settings=%s uptime_s=%u\n", WiFi.macAddress().c_str(),
    ipConfig.isStatic ? "static" : "dhcp", wifiSaved ? "yes" : "no", ipStorageState, uint32_t(millis() / 1000));
}

void processClient(IPAddress ip, uint16_t port, int size, int n) {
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
  bool blocked = policyBlocked(q.name);
  if (flashEnabled && flashBlocks.fault()) {
    sendClient(ip, port, reply, response(reply, packet, n, 2));
    return; // A broken index must not silently allow domains.
  }
  if (blocked) {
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

void handleClient() {
  int size = server.parsePacket();
  if (size <= 0) return;
  IPAddress ip = server.remoteIP();
  uint16_t port = server.remotePort();
  int n = server.read(packet, sizeof(packet));
#ifndef ESP8266
  server.flush();
#endif
  if (port) processClient(ip, port, size, n); // Port zero is reserved for the USB diagnostic.
}

void handleUpstream() {
  // A fault discovered by any lookup also invalidates outstanding decisions.
  // Still drain replies below so failed queries cannot be revived by stale data.
  if (flashEnabled && flashBlocks.fault()) cancelPending();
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
  WiFi.disconnect(false, false);
  bool configured = ipConfig.isStatic ?
    WiFi.config(ipAddress(ipConfig.address), ipAddress(ipConfig.gateway), ipAddress(ipConfig.subnet), resolver) :
    WiFi.config(IPAddress(0, 0, 0, 0), IPAddress(0, 0, 0, 0), IPAddress(0, 0, 0, 0));
  if (!configured) { Serial.println("ERROR applying IP settings; use ip dhcp to recover"); return; }
  WiFi.begin(ssid.c_str(), password.c_str());
  Serial.println("Wi-Fi connection started; use status to check.");
}

void showIp() {
  Serial.printf("mac=%s mode=%s current_ip=%s gateway=%s subnet=%s wifi_saved=%s ip_settings=%s\n",
    WiFi.macAddress().c_str(), ipConfig.isStatic ? "static" : "dhcp", WiFi.localIP().toString().c_str(),
    WiFi.gatewayIP().toString().c_str(), WiFi.subnetMask().toString().c_str(), wifiSaved ? "yes" : "no", ipStorageState);
  if (ipConfig.isStatic) Serial.printf("saved_ip=%s saved_gateway=%s saved_subnet=%s\n",
    ipAddress(ipConfig.address).toString().c_str(), ipAddress(ipConfig.gateway).toString().c_str(),
    ipAddress(ipConfig.subnet).toString().c_str());
}

void reconnectSavedWifi() {
  WifiSettings settings = loadWifi();
  if (settings.ssid[0]) connectWifi(String(settings.ssid), String(settings.password));
  else Serial.println("IP settings saved. No Wi-Fi credentials saved yet; run tools/manage.py wifi.");
  memset(&settings, 0, sizeof(settings));
}

void setIp(char* arguments) {
  IpConfig next;
  if (strcmp(arguments, "dhcp")) {
    char* context = nullptr;
    char* mode = strtok_r(arguments, " \t", &context);
    char* address = strtok_r(nullptr, " \t", &context);
    char* gateway = strtok_r(nullptr, " \t", &context);
    char* subnet = strtok_r(nullptr, " \t", &context);
    if (!mode || strcmp(mode, "static") || !address || !gateway || !subnet || strtok_r(nullptr, " \t", &context)) {
      Serial.println("ERROR use ip static ADDRESS GATEWAY SUBNET, or ip dhcp"); return;
    }
    if (!parseStaticIp(address, gateway, subnet, next)) {
      Serial.println("ERROR invalid static IP: use host addresses in the same subnet, a contiguous /1-/30 mask, and distinct IP/gateway"); return;
    }
  }
  if (!saveIpSettings(next)) { Serial.println("ERROR saving IP settings; current settings unchanged"); return; }
  Serial.printf("OK %s IP settings saved to flash; reconnecting Wi-Fi\n", next.isStatic ? "static" : "DHCP");
  reconnectSavedWifi();
}

void expirePending() {
  for (auto& p : pending) if (p.active && uint32_t(millis() - p.started) >= kTimeoutMs) {
    ++stats.timeouts;
    fail(p, 2);
  }
}

// Exercise the server's actual packet handler and upstream from USB. ESP8266's
// bundled lwIP disables UDP loopback, so this injects at the receive boundary.
void probe(const char* name) {
  char domain[254];
  if (!normalize(name, domain)) { Serial.println("ERROR invalid domain"); return; }
  if (!listening) { Serial.println("ERROR DNS is not ready; connect Wi-Fi first"); return; }
  uint8_t query[271] = {};
  uint16_t id = random32();
  write16(query, id); query[2] = 1; write16(query + 4, 1);
  size_t end = 12;
  const char* label = domain;
  do {
    const char* dot = strchr(label, '.');
    size_t length = dot ? size_t(dot - label) : strlen(label);
    query[end++] = length;
    memcpy(query + end, label, length); end += length;
    label = dot ? dot + 1 : nullptr;
  } while (label);
  query[end++] = 0;
  write16(query + end, 1); write16(query + end + 2, 1); end += 4;
  probeResult = {};
  probeResult.active = true;
  uint32_t started = millis();
  memcpy(packet, query, end);
  processClient(WiFi.localIP(), 0, end, end);
  while (uint32_t(millis() - started) < 4000) {
    handleUpstream(); handleClient(); expirePending();
    if (probeResult.ready) {
      Serial.printf("PROBE domain=%s rcode=%u answers=%u bytes=%u elapsed_ms=%u mode=packet-handler\n", domain,
        probeResult.rcode, probeResult.answers, unsigned(probeResult.bytes), uint32_t(millis() - started));
      probeResult.active = false;
      return;
    }
    delay(1);
  }
  probeResult.active = false;
  Serial.println("ERROR DNS probe timed out");
}

void command(char* line) {
  if (!strcmp(line, "help")) {
    Serial.println("help | status | block DOMAIN | unblock DOMAIN | allow DOMAIN | unallow DOMAIN");
    Serial.println("check DOMAIN | probe DOMAIN | list | clear | defaults | flash on | flash off");
    Serial.println("upstream IPv4 | wifi SSID<TAB>PASSWORD | forget-wifi | reboot");
    Serial.println("mac | ip | ip static ADDRESS GATEWAY SUBNET | ip dhcp | wifi status");
  } else if (!strcmp(line, "status")) status();
  else if (!strcmp(line, "mac")) Serial.printf("mac=%s\n", WiFi.macAddress().c_str());
  else if (!strcmp(line, "ip")) showIp();
  else if (!strncmp(line, "ip ", 3)) setIp(line + 3);
  else if (!strcmp(line, "wifi status")) {
    Serial.printf("wifi=%s wifi_saved=%s credentials_storage=flash password=hidden\n",
      WiFi.status() == WL_CONNECTED ? "connected" : "disconnected", wifiSaved ? "yes" : "no");
  }
  else if (!strncmp(line, "block ", 6)) {
    auto result = blocks.add(line + 6);
    Serial.println(result == Blocklist::Result::Added ? "OK added" : result == Blocklist::Result::Exists ?
      "OK already present" : result == Blocklist::Result::Full ? "ERROR blocklist full" : "ERROR invalid domain");
    // A newly blocked name must not escape through a previously outstanding query.
    applyBlocksToPending();
  } else if (!strncmp(line, "unblock ", 8)) {
    if (blocks.remove(line + 8)) Serial.println("OK removed RAM block; use check to see effective policy");
    else Serial.println("ERROR no RAM block; use allow DOMAIN to override a flash entry");
  } else if (!strncmp(line, "allow ", 6)) {
    auto result = allows.add(line + 6);
    Serial.println(result == Allowlist::Result::Added ? "OK allowed domain and subdomains (RAM)" :
      result == Allowlist::Result::Exists ? "OK already allowed" : result == Allowlist::Result::Full ?
      "ERROR allowlist full (32 domains / 2048 bytes)" : "ERROR invalid domain");
  } else if (!strncmp(line, "unallow ", 8)) {
    Serial.println(allows.remove(line + 8) ? "OK exception removed" : "ERROR no exception");
    applyBlocksToPending();
  } else if (!strcmp(line, "flash off")) { flashEnabled = false; Serial.println("OK flash blocking disabled until reboot"); }
  else if (!strcmp(line, "flash on")) {
    if (flashBlocks.fault()) Serial.println("ERROR flash list invalid; rebuild and upload filesystem");
    else {
      flashEnabled = true;
      applyBlocksToPending();
      Serial.println(flashBlocks.fault() ? "ERROR flash blocklist unreadable; DNS fails closed" : "OK flash blocking enabled");
    }
  }
  else if (!strncmp(line, "check ", 6)) {
    char normalized[254];
    if (!normalize(line + 6, normalized)) Serial.println("ERROR invalid domain");
    else {
      bool blocked = policyBlocked(normalized);
      if (flashEnabled && flashBlocks.fault()) Serial.println("ERROR flash blocklist unreadable");
      else Serial.println(blocked ? "BLOCKED" : "ALLOWED");
    }
  } else if (!strncmp(line, "probe ", 6)) {
    probe(line + 6);
  } else if (!strcmp(line, "list")) {
    for (size_t i = 0; i < blocks.count(); ++i) Serial.println(blocks.at(i));
    Serial.printf("OK %u domains\n", unsigned(blocks.count()));
    Serial.printf("Flash: %u hashed domains; names are in build/blocklist-domains.txt on the host.\n", flashBlocks.count());
    Serial.println("RAM exceptions:");
    for (size_t i = 0; i < allows.count(); ++i) Serial.println(allows.at(i));
  } else if (!strcmp(line, "clear")) { blocks.clear(); Serial.println("OK cleared RAM blocklist"); }
  else if (!strcmp(line, "defaults")) {
    size_t missing = seed();
    applyBlocksToPending();
    if (missing) Serial.printf("ERROR RAM blocklist full; %u defaults not added\n", unsigned(missing));
    else Serial.println("OK defaults added");
  }
  else if (!strncmp(line, "upstream ", 9)) {
    uint32_t next;
    if (!parseIpv4(line + 9, next) || !unicastIpv4(next) ||
        ipAddress(next) == WiFi.localIP()) { Serial.println("ERROR invalid upstream IPv4"); return; }
    cancelPending();
    resolver = ipAddress(next);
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
    Serial.println("OK Wi-Fi credentials saved to flash; reconnects after restart");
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
  Serial.println("\nESP-Hole: flash + RAM DNS sinkhole. Type help. Wi-Fi setup: tools/manage.py wifi");
  loadIpSettings();
  loadFlashBlocks();
  WifiSettings settings = loadWifi();
  wifiSaved = settings.ssid[0] != 0;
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
    expirePending();
  }
  delay(1);
}
