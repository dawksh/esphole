#include <core.h>
#include <assert.h>
#include <stdio.h>
#include <random>
#include <string>
#include <vector>

using namespace sinkhole;
static Blocklist blocks;

std::vector<uint8_t> query(const std::string& name, uint16_t type = 1) {
  std::vector<uint8_t> p(12, 0);
  write16(p.data(), 0x1234);
  p[2] = 1;
  write16(p.data() + 4, 1);
  size_t begin = 0;
  while (begin < name.size()) {
    size_t end = name.find('.', begin);
    if (end == std::string::npos) end = name.size();
    p.push_back(end - begin);
    p.insert(p.end(), name.begin() + begin, name.begin() + end);
    begin = end + 1;
  }
  p.push_back(0);
  p.push_back(type >> 8); p.push_back(type);
  p.push_back(0); p.push_back(1);
  return p;
}

void testBlocks() {
  using R = Blocklist::Result;
  assert(blocks.add("Ads.Example.COM.") == R::Added);
  assert(blocks.add("ads.example.com") == R::Exists);
  assert(blocks.blocked("pixel.ADS.example.COM."));
  assert(!blocks.blocked("badads.example.com"));
  assert(!blocks.blocked("ads.example.com.evil.test"));
  assert(!blocks.blocked("example.com"));
  for (const char* invalid : {"", ".", "a..b", "a..", "https://a.test", "a/b", "a b", "*", "a\tb"})
    assert(blocks.add(invalid) == R::Invalid);
  assert(blocks.add(std::string(64, 'a').c_str()) == R::Invalid);
  assert(blocks.add((std::string(63, 'a') + ".test").c_str()) == R::Added);
  assert(blocks.add("z.test") == R::Added);
  assert(blocks.add("a.test") == R::Added);
  assert(blocks.remove("ADS.EXAMPLE.COM."));
  assert(!blocks.blocked("ads.example.com"));
  assert(blocks.blocked("z.test"));
  assert(blocks.blocked("a.test"));
  assert(!blocks.remove("absent.test"));
  blocks.clear();
  for (size_t i = 0; i < kMaxDomains; ++i)
    assert(blocks.add((std::to_string(i) + ".test").c_str()) == R::Added);
  assert(blocks.add("full.test") == R::Full);
  for (size_t i = 0; i < kMaxDomains; ++i)
    assert(blocks.remove((std::to_string(i) + ".test").c_str()));
  assert(blocks.count() == 0 && blocks.bytes() == 0);
  // Exercise arena exhaustion and full reclamation independently of the entry limit.
  std::string longLabel(60, 'a');
  size_t added = 0;
  for (; added < kMaxDomains; ++added) {
    std::string d = std::to_string(added) + "." + longLabel + "." + longLabel + ".test";
    if (blocks.add(d.c_str()) == R::Full) break;
  }
  assert(added > 0 && added < kMaxDomains);
  while (blocks.count()) { std::string name = blocks.at(0); assert(blocks.remove(name.c_str())); }
  assert(blocks.bytes() == 0);
}

void testDns() {
  auto p = query("Ads.Example.test", 28);
  Question q;
  assert(isQuery(p.data(), p.size()) && parseQuestion(p.data(), p.size(), q));
  assert(std::string(q.name) == "ads.example.test" && q.type == 28 && q.klass == 1 && q.end == p.size());
  uint16_t limit = 0;
  assert(queryLimit(p.data(), p.size(), q, limit) && limit == 512);
  uint8_t out[kPacketSize];
  size_t n = response(out, p.data(), p.size(), 3);
  assert(n == p.size() && read16(out) == 0x1234);
  assert(out[2] == 0x81 && out[3] == 0x83);
  assert(read16(out + 4) == 1 && read16(out + 6) == 0);
  assert(parseQuestion(out, n, q));
  assert(!isQuery(out, n));
  // One EDNS record, with a payload size larger than the firmware's packet buffer.
  write16(p.data() + 10, 1);
  const uint8_t opt[] = {0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0};
  p.insert(p.end(), opt, opt + sizeof(opt));
  assert(parseQuestion(p.data(), p.size(), q));
  assert(queryLimit(p.data(), p.size(), q, limit) && limit == kPacketSize);
  n = response(out, p.data(), p.size(), 2);
  assert(n == q.end && read16(out + 10) == 0 && (out[3] & 15) == 2);
  p.back() = 1; // OPT length exceeds the packet.
  assert(!queryLimit(p.data(), p.size(), q, limit));
  p.back() = 0;
  n = response(p.data(), p.data(), p.size(), 0, true);
  assert(n == q.end && p[2] == 0x83 && p[3] == 0x80);
  auto root = query("", 2);
  assert(parseQuestion(root.data(), root.size(), q) && !q.name[0]);
  std::string maxName = std::string(63, 'a') + "." + std::string(63, 'b') + "." +
                        std::string(63, 'c') + "." + std::string(61, 'd');
  auto maxPacket = query(maxName);
  assert(maxPacket.size() == 271 && parseQuestion(maxPacket.data(), maxPacket.size(), q));
  maxPacket = query(maxName + 'd');
  assert(!parseQuestion(maxPacket.data(), maxPacket.size(), q));
  auto base = query("example.test");
  for (size_t i = 0; i < base.size(); ++i) assert(!parseQuestion(base.data(), i, q));
  base[12] = 0xc0; // Compression is rejected, including cyclic pointers.
  assert(!parseQuestion(base.data(), base.size(), q));
  base = query("example.test"); base[13] = '.';
  assert(!parseQuestion(base.data(), base.size(), q));
  base[13] = 0;
  assert(!parseQuestion(base.data(), base.size(), q));
  base = query("example.test"); write16(base.data() + 4, 2);
  assert(!parseQuestion(base.data(), base.size(), q));
  assert(response(out, base.data(), base.size(), 1) == 12);
  assert(read16(out + 4) == 0 && (out[3] & 15) == 1);
  assert(response(out, base.data(), 4, 1) == 0);
  base = query("example.test"); base[2] = 0x29; // Unsupported opcode must be echoed in NOTIMP.
  assert(!isQuery(base.data(), base.size()));
  response(out, base.data(), base.size(), 4);
  assert(out[2] == 0xa9 && (out[3] & 15) == 4);
}

void fuzzParsers() {
  std::mt19937 rng(42);
  uint8_t p[kPacketSize], out[kPacketSize];
  for (size_t i = 0; i < 100000; ++i) {
    size_t n = rng() % sizeof(p);
    for (size_t j = 0; j < n; ++j) p[j] = rng();
    if (n >= 12 && i % 2) write16(p + 4, 1);
    Question q;
    if (parseQuestion(p, n, q)) {
      uint16_t limit;
      queryLimit(p, n, q, limit);
      assert(q.end <= n);
    }
    assert(response(out, p, n, 3) <= sizeof(out));
  }
}

int main() {
  testBlocks(); testDns(); fuzzParsers();
  puts("PASS: blocklist bounds/reclamation, DNS responses/EDNS, malformed packets, 100000 fuzz cases");
}
