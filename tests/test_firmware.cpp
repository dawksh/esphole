// Compile the actual firmware so regressions cover commands and packet handling,
// with host adapters for hardware rather than copies of production functions.
#include "../src/main.cpp"
#include <cassert>
#include <iostream>

namespace {
const IPAddress client(192,168,1,35);

void resetFirmware() {
  blocks.clear(); allows.clear(); flashEnabled = true;
  flashBlocks = decltype(flashBlocks){}; flashReader = FlashReader{};
  server = WiFiUDP{}; upstream = WiFiUDP{}; stats = Counters{};
  for (auto& p : pending) p = Pending{};
  resolver = IPAddress(1,1,1,1); probeResult = ProbeResult{};
  Serial.output.clear(); testMillis = 0; testRandom = 0;
  ipConfig = IpConfig{}; ipStorageState = "default"; wifiSaved = false;
  testNvs = NvsStorage{}; EEPROM = EepromAdapter{};
#ifndef ESP8266
  prefs = Preferences{};
#endif
}

void runCommand(const char* text) {
  std::vector<char> line(text, text + std::strlen(text) + 1);
  command(line.data());
}

std::shared_ptr<FileData> loadList() {
  constexpr uint32_t count = 1025;
  uint64_t base = domainHash("blocked.example") - 1;
  auto data = std::make_shared<FileData>();
  data->bytes.resize(kFlashHeaderBytes + count * kHashBytes);
  auto* bytes = data->bytes.data();
  std::memcpy(bytes, "ESPHBL1\0", 8);
  writeLittle32(bytes + 8, 1); writeLittle32(bytes + 12, kHashBytes);
  writeLittle32(bytes + 16, count); writeLittle32(bytes + 24, count);
  for (uint32_t i = 0; i < count; ++i)
    for (size_t j = 0; j < kHashBytes; ++j) bytes[32 + i * kHashBytes + j] = (base + i) >> (8 * j);
  writeLittle32(bytes + 20, updateCrc32(0xffffffffu, bytes + 32, count * kHashBytes) ^ 0xffffffffu);
  flashReader.file = File(data);
  assert(flashBlocks.load(flashReader, data->bytes.size()));
  return data;
}

void ask(const char* domain, uint16_t id) {
  std::memset(packet, 0, sizeof(packet));
  write16(packet, id); packet[2] = 1; write16(packet + 4, 1);
  size_t end = 12;
  for (const char* label = domain; label;) {
    const char* dot = std::strchr(label, '.');
    size_t length = dot ? size_t(dot - label) : std::strlen(label);
    packet[end++] = length;
    std::memcpy(packet + end, label, length); end += length;
    label = dot ? dot + 1 : nullptr;
  }
  packet[end++] = 0;
  write16(packet + end, 1); write16(packet + end + 2, 1); end += 4;
  processClient(client, 53000, int(end), int(end));
}

void queueAnswer(size_t index = 0) {
  auto bytes = upstream.sent.at(index).bytes;
  bytes[2] = 0x81; bytes[3] = 0x80;
  upstream.incoming.push_back({resolver, 53, std::move(bytes)});
}

void assertReply(size_t index, uint16_t id, uint8_t rcode) {
  const auto& reply = server.sent.at(index);
  assert(reply.ip == client && reply.port == 53000);
  assert(read16(reply.bytes.data()) == id && (reply.bytes[3] & 15) == rcode);
}

void testHealthyRecheck() {
  resetFirmware(); loadList(); runCommand("flash off");
  ask("blocked.example", 77); queueAnswer();
  assert(pending[0].active);
  runCommand("flash on");
  assert(!pending[0].active && server.sent.size() == 1);
  assertReply(0, 77, 3);
  handleUpstream();
  assert(server.sent.size() == 1 && stats.answered == 0);
}

void testFaultDuringRecheck(bool allowFirst) {
  resetFirmware(); auto data = loadList(); runCommand("flash off");
  runCommand("allow allowed.example");
  ask(allowFirst ? "allowed.example" : "blocked.example", 77);
  ask(allowFirst ? "blocked.example" : "allowed.example", 78);
  queueAnswer(); queueAnswer(1);
  data->failed = true;
  runCommand("flash on");
  assert(flashBlocks.fault());
  assert(server.sent.size() == 2);
  assertReply(0, 77, 2); assertReply(1, 78, 2);
  for (const auto& p : pending) assert(!p.active);
  handleUpstream(); handleUpstream();
  assert(server.sent.size() == 2 && stats.answered == 0);
  assert(Serial.output.find("ERROR flash blocklist unreadable") != std::string::npos);
}

void testFaultBeforeAnswer() {
  resetFirmware(); auto data = loadList();
  runCommand("allow allowed.example");
  ask("allowed.example", 77); queueAnswer();
  data->failed = true;
  ask("blocked.example", 78); // A different query discovers the backing-file fault.
  assert(flashBlocks.fault()); assertReply(0, 78, 2);
  handleUpstream();
  assertReply(1, 77, 2);
  assert(!pending[0].active && stats.answered == 0);
  assert(upstream.incoming.empty());
}

void testExplicitDisableAfterFault() {
  resetFirmware(); auto data = loadList(); data->failed = true;
  ask("blocked.example", 76); assertReply(0, 76, 2);
  runCommand("flash off");
  ask("blocked.example", 77); queueAnswer(); handleUpstream();
  assertReply(1, 77, 0);
  assert(stats.answered == 1 && !pending[0].active);
}

void testUpstreamValidation() {
  resetFirmware();
  ask("allowed.example", 77);
  assert(pending[0].active);
  const IPAddress original = resolver;
  for (const char* invalid : {"1..1.1", "1.1.1.", "1.1.1.0001", "1.1.1", "1.1.1.1junk",
                             "::1", "0.1.1.1", "127.0.0.1", "224.0.0.1", "255.255.255.255",
                             "192.168.1.37", ""}) {
    Serial.output.clear();
    runCommand((std::string("upstream ") + invalid).c_str());
    assert(Serial.output.find("ERROR invalid upstream IPv4") != std::string::npos);
    assert(resolver == original && pending[0].active && server.sent.empty());
  }
  Serial.output.clear();
  runCommand("upstream 8.8.4.4");
  assert(resolver == IPAddress(8,8,4,4) && !pending[0].active);
  assertReply(0, 77, 2);
  assert(Serial.output.find("OK upstream changed") != std::string::npos);
  ask("allowed.example", 78);
  assert(upstream.sent.back().ip == IPAddress(8,8,4,4));
}

void testSavedIpCompatibility() {
  resetFirmware(); loadIpSettings();
  assert(!ipConfig.isStatic && std::string(ipStorageState) == "default");
  IpConfig saved;
  assert(parseStaticIp("192.168.1.37", "192.168.1.1", "255.255.255.0", saved));
#ifdef ESP8266
  EEPROM.bytes[0] = 0xa5; // Existing credential bytes must survive IP operations.
#else
  prefs.strings["ssid"] = "stored-network";
  prefs.strings["pass"] = "test-password";
#endif
  assert(saveIpSettings(saved));
  uint8_t encoded[kIpRecordBytes];
  assert(encodeIpConfig(saved, encoded));
#ifdef ESP8266
  assert(EEPROM.bytes[0] == 0xa5);
  assert(std::memcmp(EEPROM.bytes.data() + kIpEepromOffset, encoded, sizeof(encoded)) == 0);
#else
  assert(testNvs.blob == std::vector<uint8_t>(encoded, encoded + sizeof(encoded)));
#endif
  ipConfig = IpConfig{}; ipStorageState = "default";
  loadIpSettings();
  assert(std::string(ipStorageState) == "saved");
  assert(ipConfig.isStatic && ipConfig.address == saved.address && ipConfig.gateway == saved.gateway && ipConfig.subnet == saved.subnet);
#ifdef ESP8266
  EEPROM.bytes[kIpEepromOffset + 28] ^= 1;
#else
  assert(prefs.strings["ssid"] == "stored-network" && prefs.strings["pass"] == "test-password");
  testNvs.blob[28] ^= 1;
#endif
  ipConfig = IpConfig{}; ipStorageState = "default";
  loadIpSettings();
  assert(std::string(ipStorageState) == "invalid" && !ipConfig.isStatic);
}

#ifndef ESP8266
void testNvsDiagnostics() {
  resetFirmware();
  testNvs.openError = ESP_ERR_NVS_NOT_INITIALIZED;
  loadIpSettings();
  assert(std::string(ipStorageState) == "unavailable" && !ipConfig.isStatic);
  assert(!testNvs.opened && testNvs.closes == 0);

  resetFirmware(); loadIpSettings(); // First boot must not create a namespace.
  assert(std::string(ipStorageState) == "default" && !testNvs.namespacePresent);
  assert(testNvs.lastMode == NVS_READONLY && testNvs.closes == 0);

  resetFirmware(); testNvs.namespacePresent = true;
  loadIpSettings(); // Existing credentials, but no saved IP record.
  assert(std::string(ipStorageState) == "default" && !testNvs.opened && testNvs.closes == 1);

  resetFirmware(); testNvs.namespacePresent = true; testNvs.readError = ESP_FAIL;
  loadIpSettings();
  assert(std::string(ipStorageState) == "unavailable" && !testNvs.opened && testNvs.closes == 1);

  resetFirmware(); testNvs.namespacePresent = true; testNvs.readError = ESP_ERR_NVS_TYPE_MISMATCH;
  loadIpSettings();
  assert(std::string(ipStorageState) == "invalid" && !testNvs.opened && testNvs.closes == 1);

  for (size_t length : {size_t(0), kIpRecordBytes - 1, kIpRecordBytes + 1}) {
    resetFirmware(); testNvs.namespacePresent = true; testNvs.hasBlob = true;
    testNvs.blob.resize(length, 0);
    loadIpSettings();
    assert(std::string(ipStorageState) == "invalid" && !ipConfig.isStatic);
    assert(!testNvs.opened && testNvs.closes == 1);
  }
}
#endif
void testDefaultsCapacity() {
  resetFirmware();
  for (size_t i = 0; i < kMaxDomains; ++i)
    assert(blocks.add((std::to_string(i) + ".test").c_str()) == Blocklist::Result::Added);
  runCommand("defaults");
  assert(Serial.output.find("ERROR RAM blocklist full") != std::string::npos);
  assert(Serial.output.find("OK defaults added") == std::string::npos);
  assert(blocks.count() == kMaxDomains);
  for (size_t i = 0; i < 5; ++i)
    assert(blocks.remove((std::to_string(i) + ".test").c_str()));
  Serial.output.clear();
  runCommand("defaults");
  assert(Serial.output.find("OK defaults added") != std::string::npos);
  assert(blocks.count() == kMaxDomains);
  for (const char* seed : kSeeds) assert(blocks.blocked(seed));
  Serial.output.clear();
  runCommand("defaults");
  assert(Serial.output.find("OK defaults added") != std::string::npos);
  assert(blocks.count() == kMaxDomains);
}

void testServfailCounter() {
  resetFirmware();
  ask("allowed.example", 1); queueAnswer(); handleUpstream();
  runCommand("block blocked.example");
  ask("blocked.example", 2);
  runCommand("status");
  assert(Serial.output.find("servfail=0") != std::string::npos);

  ask("allowed.example", 3);
  testMillis = kTimeoutMs;
  expirePending();
  assertReply(2, 3, 2);
  Serial.output.clear(); runCommand("status");
  assert(Serial.output.find("servfail=1") != std::string::npos);
  assert(stats.timeouts == 1);

  resetFirmware(); auto data = loadList(); data->failed = true;
  ask("blocked.example", 4); // Fail closed before allocating an upstream slot.
  Serial.output.clear(); runCommand("status");
  assert(Serial.output.find("servfail=1") != std::string::npos);
  assert(stats.timeouts == 0 && stats.busy == 0 && stats.forwarded == 0);

  resetFirmware();
  for (size_t i = 0; i <= kPending; ++i) ask("allowed.example", uint16_t(i));
  assertReply(0, kPending, 2);
  Serial.output.clear(); runCommand("status");
  assert(Serial.output.find("servfail=1") != std::string::npos);
  assert(stats.busy == 1);
  cancelPending();
  Serial.output.clear(); runCommand("status");
  assert(Serial.output.find("servfail=" + std::to_string(kPending + 1)) != std::string::npos);
  cancelPending(); // Cancelled clients must not be counted twice.
  Serial.output.clear(); runCommand("status");
  assert(Serial.output.find("servfail=" + std::to_string(kPending + 1)) != std::string::npos);

  resetFirmware(); ask("allowed.example", 5); queueAnswer();
  upstream.incoming.back().bytes[3] = 0x82; // Upstream SERVFAIL is a failed reply too.
  handleUpstream();
  Serial.output.clear(); runCommand("status");
  assert(Serial.output.find("servfail=1") != std::string::npos);
  assert(stats.answered == 1);
}
} // namespace

int main() {
  testHealthyRecheck(); testFaultDuringRecheck(false); testFaultDuringRecheck(true);
  testFaultBeforeAnswer(); testExplicitDisableAfterFault();
  testUpstreamValidation();
  testSavedIpCompatibility();
  testDefaultsCapacity();
  testServfailCounter();
#ifndef ESP8266
  testNvsDiagnostics();
#endif
  std::cout << "PASS: firmware pending faults, stale replies, upstream validation, IP storage compatibility and settings diagnostics\n";
}
