#include <network_config.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <initializer_list>

using namespace sinkhole;
void testIpv4() {
  uint32_t value = 123;
  assert(parseIpv4("192.168.1.37", value) && value == 0xc0a80125u);
  for (const char* invalid : {"", "1", "1.2.3", "1.2.3.4.5", "256.1.2.3", "999999999.1.2.3",
                            "1.2.-1.4", "1.2..4", "1..1.1", "1.1.1.", "1.1.1.0001",
                            " 1.2.3.4", "1.2.3.4 ", "1.2.3.4/24", "a.b.c.d"}) {
    value = 123;
    assert(!parseIpv4(invalid, value) && value == 123);
  }
}
void testValidation() {
  IpConfig config;
  assert(validIpConfig(config));
  assert(parseStaticIp("192.168.1.37", "192.168.1.1", "255.255.255.0", config));
  assert(config.isStatic && config.address == 0xc0a80125u);
  assert(parseStaticIp("10.0.0.2", "10.0.0.1", "255.0.0.0", config));
  struct Bad { const char* ip; const char* gateway; const char* mask; } bad[] = {
    {"192.168.1.0", "192.168.1.1", "255.255.255.0"},
    {"192.168.1.255", "192.168.1.1", "255.255.255.0"},
    {"192.168.1.37", "192.168.1.0", "255.255.255.0"},
    {"192.168.1.37", "192.168.1.255", "255.255.255.0"},
    {"192.168.1.37", "192.168.2.1", "255.255.255.0"},
    {"192.168.1.37", "192.168.1.37", "255.255.255.0"},
    {"192.168.1.37", "192.168.1.1", "255.0.255.0"},
    {"192.168.1.37", "192.168.1.1", "0.0.0.0"},
    {"192.168.1.37", "192.168.1.1", "255.255.255.255"},
    {"192.168.1.37", "192.168.1.36", "255.255.255.254"},
    {"0.0.0.37", "0.0.0.1", "255.255.255.0"},
    {"127.0.0.37", "127.0.0.1", "255.255.255.0"},
    {"224.0.0.37", "224.0.0.1", "255.255.255.0"},
    {"255.255.255.255", "192.168.1.1", "255.255.255.0"},
  };
  for (const auto& item : bad) {
    IpConfig unchanged;
    assert(!parseStaticIp(item.ip, item.gateway, item.mask, unchanged));
    assert(!unchanged.isStatic && unchanged.address == 0);
  }
}
void testStorage() {
  IpConfig config;
  assert(parseStaticIp("192.168.1.37", "192.168.1.1", "255.255.255.0", config));
  uint8_t bytes[kIpRecordBytes];
  assert(encodeIpConfig(config, bytes));
  assert(memcmp(bytes, "ESPHIP1\0", 8) == 0 && bytes[8] == 1 && bytes[9] == 1);
  assert(bytes[12] == 37 && bytes[13] == 1 && bytes[14] == 168 && bytes[15] == 192);
  IpConfig restored;
  assert(decodeIpConfig(bytes, restored));
  assert(restored.isStatic && restored.address == config.address && restored.gateway == config.gateway && restored.subnet == config.subnet);
  for (size_t i = 0; i < sizeof(bytes); ++i) {
    bytes[i] ^= 1;
    IpConfig unchanged;
    assert(!decodeIpConfig(bytes, unchanged) && !unchanged.isStatic && unchanged.address == 0);
    bytes[i] ^= 1;
  }
  bytes[8] = 2; // A valid checksum must not make an unsupported version acceptable.
  writeLittle32(bytes + 28, updateCrc32(0xffffffffu, bytes, 28) ^ 0xffffffffu);
  assert(!decodeIpConfig(bytes, restored));
  assert(encodeIpConfig(config, bytes));
  writeLittle32(bytes + 20, 0xff00ff00u);
  writeLittle32(bytes + 28, updateCrc32(0xffffffffu, bytes, 28) ^ 0xffffffffu);
  assert(!decodeIpConfig(bytes, restored));
  IpConfig dhcp;
  assert(encodeIpConfig(dhcp, bytes) && decodeIpConfig(bytes, restored));
  assert(!restored.isStatic && restored.address == 0 && restored.gateway == 0 && restored.subnet == 0);
  dhcp.address = 1;
  assert(!encodeIpConfig(dhcp, bytes));
  memset(bytes, 0xff, sizeof(bytes));
  assert(!decodeIpConfig(bytes, restored));
  memset(bytes, 0, sizeof(bytes));
  assert(!decodeIpConfig(bytes, restored));
}
int main() {
  testIpv4(); testValidation(); testStorage();
  puts("PASS: IPv4 parsing, subnet/gateway validation, persistent static/DHCP records, corruption/version checks");
}
