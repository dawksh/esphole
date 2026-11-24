#pragma once

#include <core.h>

namespace sinkhole {
constexpr uint32_t kFlashHeaderBytes = 32;
constexpr uint32_t kHashBytes = 5;
constexpr uint32_t kMaxFlashDomains = 600000;
constexpr size_t kFlashIndexEntries = 512;
constexpr size_t kFlashCacheEntries = 64;

inline uint32_t little32(const uint8_t* p) {
  return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}
inline uint64_t unpackHash(const uint8_t* p) {
  uint64_t hash = 0;
  for (size_t i = 0; i < kHashBytes; ++i) hash |= uint64_t(p[i]) << (i * 8);
  return hash;
}
inline uint64_t domainHash(const char* name) {
  uint64_t hash = UINT64_C(0xcbf29ce484222325);
  while (*name) { hash ^= uint8_t(*name++); hash *= UINT64_C(0x100000001b3); }
  return hash & UINT64_C(0xffffffffff);
}
inline uint32_t updateCrc32(uint32_t crc, const uint8_t* bytes, size_t length) {
  while (length--) {
    crc ^= *bytes++;
    for (unsigned bit = 0; bit < 8; ++bit) crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
  }
  return crc;
}

// Reader exposes bool read(uint32_t offset, uint8_t* out, size_t length).
// Only samples and a bounded cache live in RAM. Both searches cover their full range;
// no bucket is truncated when the input list grows.
template <class Reader>
class FlashBlocklist {
 public:
  enum class State { Missing, Ready, Invalid, IoError };
  bool load(Reader& reader, uint32_t fileBytes, void (*idle)() = nullptr) {
    reader_ = &reader;
    count_ = samples_ = stride_ = reads_ = cacheHits_ = 0;
    memset(cacheValid_, 0, sizeof(cacheValid_));
    state_ = State::Invalid;
    uint8_t header[kFlashHeaderBytes];
    if (fileBytes < sizeof(header)) return false;
    if (!read(0, header, sizeof(header))) return false;
    if (memcmp(header, "ESPHBL1\0", 8) || little32(header + 8) != 1 ||
        little32(header + 12) != kHashBytes || little32(header + 28) != 0) return false;
    uint32_t count = little32(header + 16);
    if (!count || count > kMaxFlashDomains || fileBytes != kFlashHeaderBytes + count * kHashBytes ||
        little32(header + 24) < count) return false;
    stride_ = (count + kFlashIndexEntries - 1) / kFlashIndexEntries;
    uint32_t crc = 0xffffffffu;
    uint64_t previous = 0;
    uint8_t buffer[128 * kHashBytes];
    for (uint32_t first = 0; first < count; first += 128) {
      uint32_t entries = count - first < 128 ? count - first : 128;
      if (!read(kFlashHeaderBytes + first * kHashBytes, buffer, entries * kHashBytes)) return false;
      crc = updateCrc32(crc, buffer, entries * kHashBytes);
      for (uint32_t i = 0; i < entries; ++i) {
        uint64_t hash = unpackHash(buffer + i * kHashBytes);
        if ((first + i) && hash <= previous) return false;
        previous = hash;
        if ((first + i) % stride_ == 0) index_[samples_++] = hash;
      }
      if (idle) idle();
    }
    if ((crc ^ 0xffffffffu) != little32(header + 20)) return false;
    count_ = count;
    state_ = State::Ready;
    reads_ = 0;
    return true;
  }

  bool blocked(const char* name) {
    if (state_ != State::Ready) return false;
    char domain[254];
    if (!normalize(name, domain)) return false;
    const char* suffix = domain;
    do {
      if (contains(domainHash(suffix))) return true;
      suffix = strchr(suffix, '.');
      if (suffix) ++suffix;
    } while (suffix && state_ == State::Ready);
    return false;
  }

  bool contains(uint64_t hash) {
    if (state_ != State::Ready) return false;
    size_t slot = hash % kFlashCacheEntries;
    if (cacheValid_[slot] && cacheKeys_[slot] == hash) { ++cacheHits_; return cacheResults_[slot]; }
    bool found = search(hash);
    if (state_ == State::Ready) {
      cacheKeys_[slot] = hash;
      cacheResults_[slot] = found;
      cacheValid_[slot] = true;
    }
    return found;
  }
  State state() const { return state_; }
  bool fault() const { return state_ == State::Invalid || state_ == State::IoError; }
  uint32_t count() const { return count_; }
  uint32_t reads() const { return reads_; }
  uint32_t cacheHits() const { return cacheHits_; }
  const char* stateName() const {
    return state_ == State::Ready ? "ready" : state_ == State::Missing ? "missing" :
           state_ == State::Invalid ? "invalid" : "io-error";
  }
 private:
  bool read(uint32_t offset, uint8_t* bytes, size_t length) {
    ++reads_;
    if (!reader_->read(offset, bytes, length)) { state_ = State::IoError; return false; }
    return true;
  }
  bool search(uint64_t hash) {
    uint32_t lo = 0, hi = samples_;
    while (lo < hi) {
      uint32_t mid = lo + (hi - lo) / 2;
      if (index_[mid] < hash) lo = mid + 1;
      else hi = mid;
    }
    if (lo < samples_ && index_[lo] == hash) return true;
    if (!lo) return false;
    uint32_t first = (lo - 1) * stride_ + 1;
    uint32_t end = lo * stride_;
    if (end > count_) end = count_;
    while (first < end) {
      uint32_t mid = first + (end - first) / 2;
      uint8_t bytes[kHashBytes];
      if (!read(kFlashHeaderBytes + mid * kHashBytes, bytes, sizeof(bytes))) return false;
      uint64_t value = unpackHash(bytes);
      if (value == hash) return true;
      if (value < hash) first = mid + 1;
      else end = mid;
    }
    return false;
  }
  Reader* reader_ = nullptr;
  State state_ = State::Missing;
  uint32_t count_ = 0, samples_ = 0, stride_ = 0, reads_ = 0, cacheHits_ = 0;
  uint64_t index_[kFlashIndexEntries] = {};
  uint64_t cacheKeys_[kFlashCacheEntries] = {};
  bool cacheResults_[kFlashCacheEntries] = {}, cacheValid_[kFlashCacheEntries] = {};
};
} // namespace sinkhole
