#pragma once
#include <stddef.h>
#include <stdint.h>

namespace sinkhole {
inline uint32_t little32(const uint8_t* p) {
  return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}
inline void writeLittle32(uint8_t* p, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i) p[i] = value >> (i * 8);
}
inline uint32_t updateCrc32(uint32_t crc, const uint8_t* bytes, size_t length) {
  while (length--) {
    crc ^= *bytes++;
    for (unsigned bit = 0; bit < 8; ++bit) crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
  }
  return crc;
}
} // namespace sinkhole
