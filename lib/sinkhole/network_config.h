#pragma once

#include <storage_codec.h>
#include <string.h>

namespace sinkhole {
struct IpConfig {
  bool isStatic = false;
  // IPv4 values use the first octet in the most-significant byte, independent of CPU endianness.
  uint32_t address = 0, gateway = 0, subnet = 0;
};
constexpr size_t kIpRecordBytes = 32;
constexpr size_t kIpEepromOffset = 128; // Legacy Wi-Fi credentials occupy bytes 0..103.

inline bool parseIpv4(const char* text, uint32_t& output) {
  uint32_t value = 0;
  for (unsigned part = 0; part < 4; ++part) {
    unsigned octet = 0, digits = 0;
    while (*text >= '0' && *text <= '9') {
      octet = octet * 10 + unsigned(*text++ - '0');
      if (++digits > 3 || octet > 255) return false;
    }
    if (!digits) return false;
    value = (value << 8) | octet;
    if (part < 3) { if (*text++ != '.') return false; }
    else if (*text) return false;
  }
  output = value;
  return true;
}
inline bool unicastIpv4(uint32_t ip) {
  uint32_t first = ip >> 24;
  return first != 0 && first != 127 && first < 224;
}
inline bool validIpConfig(const IpConfig& config) {
  if (!config.isStatic) return config.address == 0 && config.gateway == 0 && config.subnet == 0;
  uint32_t hostMask = ~config.subnet;
  if (!config.subnet || hostMask < 3 || (hostMask & (hostMask + 1)) != 0) return false;
  if (!unicastIpv4(config.address) || !unicastIpv4(config.gateway) || config.address == config.gateway) return false;
  if ((config.address & config.subnet) != (config.gateway & config.subnet)) return false;
  uint32_t host = config.address & hostMask, gatewayHost = config.gateway & hostMask;
  return host != 0 && host != hostMask && gatewayHost != 0 && gatewayHost != hostMask;
}
inline bool parseStaticIp(const char* address, const char* gateway, const char* subnet, IpConfig& output) {
  IpConfig candidate;
  candidate.isStatic = true;
  if (!parseIpv4(address, candidate.address) || !parseIpv4(gateway, candidate.gateway) ||
      !parseIpv4(subnet, candidate.subnet) || !validIpConfig(candidate)) return false;
  output = candidate;
  return true;
}
inline bool encodeIpConfig(const IpConfig& config, uint8_t (&bytes)[kIpRecordBytes]) {
  if (!validIpConfig(config)) return false;
  memset(bytes, 0, sizeof(bytes));
  memcpy(bytes, "ESPHIP1\0", 8);
  bytes[8] = 1;
  bytes[9] = config.isStatic ? 1 : 0;
  writeLittle32(bytes + 12, config.address);
  writeLittle32(bytes + 16, config.gateway);
  writeLittle32(bytes + 20, config.subnet);
  writeLittle32(bytes + 28, updateCrc32(0xffffffffu, bytes, 28) ^ 0xffffffffu);
  return true;
}
inline bool decodeIpConfig(const uint8_t (&bytes)[kIpRecordBytes], IpConfig& output) {
  if (memcmp(bytes, "ESPHIP1\0", 8) || bytes[8] != 1 || bytes[9] > 1 || bytes[10] || bytes[11] ||
      little32(bytes + 24) != 0 || little32(bytes + 28) != (updateCrc32(0xffffffffu, bytes, 28) ^ 0xffffffffu)) return false;
  IpConfig candidate;
  candidate.isStatic = bytes[9] == 1;
  candidate.address = little32(bytes + 12);
  candidate.gateway = little32(bytes + 16);
  candidate.subnet = little32(bytes + 20);
  if (!validIpConfig(candidate)) return false;
  output = candidate;
  return true;
}
} // namespace sinkhole
