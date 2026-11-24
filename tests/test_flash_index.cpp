#include <flash_index.h>
#include <algorithm>
#include <assert.h>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

using namespace sinkhole;
struct MemoryReader {
  std::vector<uint8_t> bytes;
  bool failed = false;
  bool read(uint32_t offset, uint8_t* out, size_t length) {
    if (failed || offset > bytes.size() || length > bytes.size() - offset) return false;
    memcpy(out, bytes.data() + offset, length);
    return true;
  }
};
void put32(uint8_t* p, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i) p[i] = value >> (i * 8);
}
MemoryReader synthetic(uint32_t count) {
  MemoryReader reader;
  reader.bytes.resize(kFlashHeaderBytes + count * kHashBytes);
  auto* p = reader.bytes.data();
  memcpy(p, "ESPHBL1\0", 8);
  put32(p + 8, 1); put32(p + 12, kHashBytes); put32(p + 16, count); put32(p + 24, count);
  for (uint32_t i = 0; i < count; ++i) {
    uint64_t value = uint64_t(i) * 7 + 100;
    for (unsigned j = 0; j < kHashBytes; ++j) p[kFlashHeaderBytes + i * kHashBytes + j] = value >> (j * 8);
  }
  put32(p + 20, updateCrc32(0xffffffffu, p + kFlashHeaderBytes, count * kHashBytes) ^ 0xffffffffu);
  return reader;
}

void verifyBounds() {
  FlashBlocklist<MemoryReader> index;
  static_assert(sizeof(index) < 6000, "Flash index must fit a small RAM budget");
  assert(index.state() == decltype(index)::State::Missing);
  assert(!index.blocked("anything.example"));
  const uint8_t crcVector[] = "123456789";
  assert((updateCrc32(0xffffffffu, crcVector, 9) ^ 0xffffffffu) == 0xcbf43926u);
  for (uint32_t count : {1u, 2u, 511u, 512u, 513u, 1025u, 100000u, kMaxFlashDomains}) {
    auto reader = synthetic(count);
    assert(index.load(reader, reader.bytes.size()) && index.count() == count);
    for (uint32_t i = 0; i < count; ++i) assert(index.contains(uint64_t(i) * 7 + 100));
    assert(!index.contains(0));
    assert(!index.contains(uint64_t(count - 1) * 7 + 101));
    for (uint32_t i = 0; i < count; i += 113) assert(!index.contains(uint64_t(i) * 7 + 102));
  }
  auto reader = synthetic(10000);
  assert(index.load(reader, reader.bytes.size()));
  assert(index.contains(107));
  auto reads = index.reads();
  assert(index.contains(107) && index.reads() == reads && index.cacheHits() > 0);
  reader.failed = true;
  assert(!index.contains(121) && index.state() == decltype(index)::State::IoError);
  assert(!index.contains(107)); // Cached results must not hide a failed backing reader.

  auto original = synthetic(100);
  for (size_t n : {size_t(0), size_t(12), size_t(31), original.bytes.size() - 1})
    assert(!index.load(original, n));
  for (size_t corrupt : {size_t(0), size_t(8), size_t(12), size_t(16), size_t(20), size_t(28), size_t(35)}) {
    auto bad = original;
    bad.bytes[corrupt] ^= 1;
    assert(!index.load(bad, bad.bytes.size()));
  }
  auto unsorted = original;
  std::swap_ranges(unsorted.bytes.begin() + 32, unsorted.bytes.begin() + 37, unsorted.bytes.begin() + 37);
  put32(unsorted.bytes.data() + 20, updateCrc32(0xffffffffu, unsorted.bytes.data() + 32, unsorted.bytes.size() - 32) ^ 0xffffffffu);
  assert(!index.load(unsorted, unsorted.bytes.size()));
  auto duplicate = original;
  memcpy(duplicate.bytes.data() + 37, duplicate.bytes.data() + 32, kHashBytes);
  put32(duplicate.bytes.data() + 20, updateCrc32(0xffffffffu, duplicate.bytes.data() + 32, duplicate.bytes.size() - 32) ^ 0xffffffffu);
  assert(!index.load(duplicate, duplicate.bytes.size()));
  auto overLimit = original;
  put32(overLimit.bytes.data() + 16, kMaxFlashDomains + 1);
  assert(!index.load(overLimit, overLimit.bytes.size()));
  auto empty = synthetic(0);
  assert(!index.load(empty, empty.bytes.size()));
  original.failed = true;
  assert(!index.load(original, original.bytes.size()) && index.state() == decltype(index)::State::IoError);
  std::cout << "PASS: full lookup coverage through 600000 entries, boundaries, cache, CRC, malformed files, I/O failures\n";
}

void verifyArtifact(const char* blob, const char* domainFile) {
  std::ifstream source(blob, std::ios::binary);
  assert(source.good());
  MemoryReader reader;
  reader.bytes.assign(std::istreambuf_iterator<char>(source), std::istreambuf_iterator<char>());
  FlashBlocklist<MemoryReader> index;
  assert(index.load(reader, reader.bytes.size()));
  std::ifstream domains(domainFile);
  assert(domains.good());
  std::string domain;
  size_t checked = 0;
  while (std::getline(domains, domain)) {
    assert(index.blocked(domain.c_str()));
    if (domain.size() < 247) assert(index.blocked(("child." + domain).c_str()));
    ++checked;
  }
  assert(checked >= index.count() && checked > 0);
  std::vector<uint64_t> reference;
  for (size_t i = kFlashHeaderBytes; i < reader.bytes.size(); i += kHashBytes)
    reference.push_back(unpackHash(reader.bytes.data() + i));
  for (size_t i = 0; i < 10000; ++i) {
    std::string name = "safe" + std::to_string(i) + ".example.test";
    bool expected = false;
    const char* suffix = name.c_str();
    do {
      expected |= std::binary_search(reference.begin(), reference.end(), domainHash(suffix));
      suffix = strchr(suffix, '.');
      if (suffix) ++suffix;
    } while (suffix);
    assert(index.blocked(name.c_str()) == expected);
  }
  std::cout << "PASS: " << checked << " downloaded domains and subdomains; 10000 reference-checked queries; index RAM=" << sizeof(index) << " bytes\n";
}
int main(int argc, char** argv) {
  verifyBounds();
  if (argc == 3) verifyArtifact(argv[1], argv[2]);
}
