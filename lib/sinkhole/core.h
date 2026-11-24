#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace sinkhole {
constexpr size_t kPacketSize = 1232;
#ifdef ESP8266
constexpr size_t kMaxDomains = 512;
constexpr size_t kDomainBytes = 16384;
#else
constexpr size_t kMaxDomains = 1024;
constexpr size_t kDomainBytes = 32768;
#endif

inline uint16_t read16(const uint8_t* p) { return uint16_t(p[0]) << 8 | p[1]; }
inline void write16(uint8_t* p, uint16_t v) { p[0] = v >> 8; p[1] = v; }

// Domain names are ASCII/Punycode. One trailing dot is accepted.
inline bool normalize(const char* input, char (&out)[254]) {
  size_t n = strlen(input);
  if (n && input[n - 1] == '.') --n;
  if (!n || n > 253) return false;
  size_t label = 0;
  for (size_t i = 0; i < n; ++i) {
    char c = input[i];
    if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    if (c == '.') {
      if (!label || label > 63) return false;
      label = 0;
    } else {
      if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
      ++label;
    }
    out[i] = c;
  }
  if (!label || label > 63) return false;
  out[n] = 0;
  return true;
}

// Sorted offsets into a packed arena: deterministic RAM, exact matches, no hash collisions.
template <size_t MaxDomains, size_t DomainBytes>
class DomainList {
 public:
  enum class Result { Added, Exists, Invalid, Full };
  Result add(const char* name) {
    char domain[254];
    if (!normalize(name, domain)) return Result::Invalid;
    size_t pos = lowerBound(domain);
    if (pos < count_ && strcmp(at(pos), domain) == 0) return Result::Exists;
    size_t bytes = strlen(domain) + 1;
    if (count_ == MaxDomains || used_ + bytes > DomainBytes) return Result::Full;
    memmove(offsets_ + pos + 1, offsets_ + pos, (count_ - pos) * sizeof(offsets_[0]));
    offsets_[pos] = used_;
    memcpy(arena_ + used_, domain, bytes);
    used_ += bytes;
    ++count_;
    return Result::Added;
  }
  bool remove(const char* name) {
    char domain[254];
    if (!normalize(name, domain)) return false;
    size_t pos = lowerBound(domain);
    if (pos == count_ || strcmp(at(pos), domain)) return false;
    size_t offset = offsets_[pos], bytes = strlen(at(pos)) + 1;
    memmove(arena_ + offset, arena_ + offset + bytes, used_ - offset - bytes);
    memmove(offsets_ + pos, offsets_ + pos + 1, (count_ - pos - 1) * sizeof(offsets_[0]));
    --count_;
    used_ -= bytes;
    for (size_t i = 0; i < count_; ++i) if (offsets_[i] > offset) offsets_[i] -= bytes;
    return true;
  }
  bool blocked(const char* name) const {
    char domain[254];
    if (!normalize(name, domain)) return false;
    const char* suffix = domain;
    do {
      size_t pos = lowerBound(suffix);
      if (pos < count_ && strcmp(at(pos), suffix) == 0) return true;
      suffix = strchr(suffix, '.');
      if (suffix) ++suffix;
    } while (suffix);
    return false;
  }
  const char* at(size_t i) const { return arena_ + offsets_[i]; }
  size_t count() const { return count_; }
  size_t bytes() const { return used_; }
  void clear() { count_ = used_ = 0; }
 private:
  size_t lowerBound(const char* name) const {
    size_t lo = 0, hi = count_;
    while (lo < hi) {
      size_t mid = lo + (hi - lo) / 2;
      if (strcmp(at(mid), name) < 0) lo = mid + 1;
      else hi = mid;
    }
    return lo;
  }
  char arena_[DomainBytes] = {};
  uint16_t offsets_[MaxDomains] = {};
  size_t count_ = 0, used_ = 0;
};
using Blocklist = DomainList<kMaxDomains, kDomainBytes>;
using Allowlist = DomainList<32, 2048>;

struct Question {
  char name[254] = {};
  uint16_t type = 0, klass = 0;
  size_t end = 0;
};

// A single uncompressed question. Compression in the answer section is forwarded unchanged.
inline bool parseQuestion(const uint8_t* p, size_t n, Question& q) {
  if (n < 17 || read16(p + 4) != 1) return false;
  size_t pos = 12, out = 0;
  while (pos < n) {
    uint8_t len = p[pos++];
    if (!len) {
      if (pos + 4 > n) return false;
      q.name[out] = 0;
      q.type = read16(p + pos);
      q.klass = read16(p + pos + 2);
      q.end = pos + 4;
      return true; // The root question has an empty name and is never blocked.
    }
    if (len > 63 || pos + len > n || out + len + (out ? 1 : 0) > 253) return false;
    if (out) q.name[out++] = '.';
    for (size_t i = 0; i < len; ++i) {
      uint8_t c = p[pos++];
      // Preserve label boundaries: a literal dot or NUL cannot become a suffix separator.
      if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
      q.name[out++] = c >= 'A' && c <= 'Z' ? c + 32 : c;
    }
  }
  return false;
}

inline bool isQuery(const uint8_t* p, size_t n) {
  return n >= 12 && !(p[2] & 0xf8) && !(p[3] & 0x4f) &&
         read16(p + 6) == 0 && read16(p + 8) == 0;
}

// Support no additional records or a single root-owned EDNS OPT record.
inline bool queryLimit(const uint8_t* p, size_t n, const Question& q, uint16_t& limit) {
  limit = 512;
  uint16_t additional = read16(p + 10);
  if (!additional) return q.end == n;
  size_t pos = q.end;
  if (additional != 1 || pos + 11 > n || p[pos] != 0 || read16(p + pos + 1) != 41 ||
      pos + 11 + read16(p + pos + 9) != n) return false;
  limit = read16(p + pos + 3);
  if (limit < 512) limit = 512;
  if (limit > kPacketSize) limit = kPacketSize;
  return true;
}

// Build NXDOMAIN, SERVFAIL, FORMERR, NOTIMP, or a truncated response.
// Copy just the validated question; never echo EDNS or untrusted trailing sections.
inline size_t response(uint8_t* out, const uint8_t* query, size_t n,
                       uint8_t rcode, bool truncated = false) {
  if (n < 12) return 0;
  Question q;
  bool valid = parseQuestion(query, n, q);
  size_t length = valid ? q.end : 12;
  memmove(out, query, length);
  out[2] = 0x80 | (query[2] & 0x79) | (truncated ? 0x02 : 0);
  out[3] = 0x80 | (query[3] & 0x10) | (rcode & 0x0f); // RA, echo CD; never assert AD.
  write16(out + 4, valid ? 1 : 0);
  memset(out + 6, 0, 6);
  return length;
}

inline bool sameQuestion(const Question& a, const Question& b) {
  return a.type == b.type && a.klass == b.klass && strcmp(a.name, b.name) == 0;
}
} // namespace sinkhole
