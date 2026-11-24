#pragma once

// Minimal host adapters for exercising src/main.cpp; never used by PlatformIO.
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <string>
#include <vector>

using String = std::string;
inline uint32_t testMillis = 0, testRandom = 0;
inline uint32_t millis() { return testMillis; }
inline void delay(uint32_t ms) { testMillis += ms; }

struct SerialAdapter {
  std::string output;
  void begin(unsigned) {}
  void flush() {}
  int available() { return 0; }
  int read() { return -1; }
  void println(const char* text) { output += text; output += '\n'; }
  template <class... Args> void printf(const char* format, Args... args) {
    char buffer[2048];
    std::snprintf(buffer, sizeof(buffer), format, args...);
    output += buffer;
  }
};
inline SerialAdapter Serial;

class IPAddress {
 public:
  IPAddress() = default;
  IPAddress(uint8_t a, uint8_t b, uint8_t c, uint8_t d): bytes_{a,b,c,d} {}
  uint8_t operator[](size_t i) const { return bytes_[i]; }
  bool operator==(const IPAddress& other) const { return bytes_ == other.bytes_; }
  bool operator!=(const IPAddress& other) const { return !(*this == other); }
  String toString() const {
    char text[16];
    std::snprintf(text, sizeof(text), "%u.%u.%u.%u", bytes_[0], bytes_[1], bytes_[2], bytes_[3]);
    return text;
  }
  // The pinned SDKs accept empty octets. Keep that behavior here so the
  // production upstream command must validate independently of the SDK parser.
  bool fromString(const char* text) {
    uint16_t value = 0;
    size_t dots = 0;
    while (*text) {
      char c = *text++;
      if (c >= '0' && c <= '9') {
        value = value * 10 + unsigned(c - '0');
        if (value > 255) return false;
      } else if (c == '.') {
        if (dots == 3) return false;
        bytes_[dots++] = value; value = 0;
      } else return false;
    }
    if (dots != 3) return false;
    bytes_[3] = value;
    return true;
  }
 private:
  std::array<uint8_t, 4> bytes_{};
};

enum wl_status_t { WL_IDLE_STATUS, WL_DISCONNECTED, WL_CONNECTED };
constexpr int WIFI_STA = 1, WIFI_NONE_SLEEP = 0;
struct WifiAdapter {
  wl_status_t state = WL_CONNECTED;
  IPAddress localIP() const { return {192,168,1,37}; }
  IPAddress gatewayIP() const { return {192,168,1,1}; }
  IPAddress subnetMask() const { return {255,255,255,0}; }
  String macAddress() const { return "ec:fa:bc:df:93:09"; }
  wl_status_t status() const { return state; }
  void disconnect(bool, bool) { state = WL_DISCONNECTED; }
  void begin(const char*, const char*) { state = WL_CONNECTED; }
  bool config(IPAddress, IPAddress, IPAddress, IPAddress = {}) { return true; }
  void persistent(bool) {}
  void hostname(const char*) {}
  void setHostname(const char*) {}
  void mode(int) {}
  void setAutoReconnect(bool) {}
  void setSleepMode(int) {}
  void setSleep(bool) {}
};
inline WifiAdapter WiFi;
struct EspAdapter {
  unsigned getFreeHeap() { return 17000; }
  void restart() {}
};
inline EspAdapter ESP;

struct Datagram {
  IPAddress ip;
  uint16_t port = 0;
  std::vector<uint8_t> bytes;
};
class WiFiUDP {
 public:
  std::vector<Datagram> sent;
  std::deque<Datagram> incoming;
  bool begin(uint16_t) { return true; }
  bool begin(IPAddress, uint16_t) { return true; }
  void stop() { incoming.clear(); }
  bool beginPacket(IPAddress ip, uint16_t port) { outgoing_ = {ip, port, {}}; return true; }
  size_t write(const uint8_t* bytes, size_t n) {
    outgoing_.bytes.insert(outgoing_.bytes.end(), bytes, bytes + n); return n;
  }
  bool endPacket() { sent.push_back(outgoing_); return true; }
  int parsePacket() {
    if (incoming.empty()) return 0;
    current_ = incoming.front(); incoming.pop_front();
    return int(current_.bytes.size());
  }
  IPAddress remoteIP() const { return current_.ip; }
  uint16_t remotePort() const { return current_.port; }
  int read(uint8_t* out, size_t n) {
    n = std::min(n, current_.bytes.size());
    std::copy_n(current_.bytes.data(), n, out); return int(n);
  }
  void flush() { current_.bytes.clear(); }
 private:
  Datagram outgoing_, current_;
};

struct FileData { std::vector<uint8_t> bytes; bool failed = false; };
enum SeekMode { SeekSet };
class File {
 public:
  std::shared_ptr<FileData> data;
  File() = default;
  explicit File(std::shared_ptr<FileData> backing): data(std::move(backing)) {}
  explicit operator bool() const { return bool(data); }
  size_t size() const { return data ? data->bytes.size() : 0; }
  bool seek(size_t offset, SeekMode) {
    if (!data || data->failed || offset > size()) return false;
    position_ = offset; return true;
  }
  size_t read(uint8_t* out, size_t n) {
    if (!data || data->failed) return 0;
    n = std::min(n, size() - position_);
    std::copy_n(data->bytes.data() + position_, n, out); position_ += n; return n;
  }
 private:
  size_t position_ = 0;
};
struct LittleFSConfig { explicit LittleFSConfig(bool) {} };
struct FilesystemAdapter {
  File file;
  bool begin(bool = false) { return true; }
  void setConfig(LittleFSConfig) {}
  File open(const char*, const char*) { return file; }
};
inline FilesystemAdapter LittleFS;

struct NvsStorage {
  bool namespacePresent = false, hasBlob = false, opened = false;
  int openError = 0, readError = 0, opens = 0, closes = 0, lastMode = -1;
  std::vector<uint8_t> blob;
};
inline NvsStorage testNvs;

class Preferences {
 public:
  std::map<std::string, std::string> strings;
  bool begin(const char*, bool readOnly) {
    if (testNvs.openError || (readOnly && !testNvs.namespacePresent)) return false;
    if (!readOnly) testNvs.namespacePresent = true;
    return true;
  }
  void end() {}
  size_t getBytesLength(const char*) { return testNvs.blob.size(); }
  size_t getBytes(const char*, void* out, size_t n) {
    n = std::min(n, testNvs.blob.size());
    if (n) std::memcpy(out, testNvs.blob.data(), n);
    return n;
  }
  size_t putBytes(const char*, const void* p, size_t n) {
    const auto* bytes = static_cast<const uint8_t*>(p);
    testNvs.blob.assign(bytes, bytes + n); testNvs.hasBlob = true; return n;
  }
  size_t putString(const char* key, const char* value) { strings[key] = value; return std::strlen(value); }
  String getString(const char* key) { return strings[key]; }
  size_t getString(const char* key, char* out, size_t n) { return strlcpy(out, strings[key].c_str(), n); }
  bool isKey(const char* key) { return strings.count(key) != 0; }
};

struct EepromAdapter {
  std::array<uint8_t, 512> bytes;
  EepromAdapter() { bytes.fill(0xff); }
  void begin(size_t) {}
  size_t length() { return bytes.size(); }
  void end() {}
  uint8_t read(size_t i) { return bytes[i]; }
  void write(size_t i, uint8_t value) { bytes[i] = value; }
  template <class T> void put(size_t i, const T& value) { std::memcpy(bytes.data() + i, &value, sizeof(T)); }
  template <class T> void get(size_t i, T& value) { std::memcpy(&value, bytes.data() + i, sizeof(T)); }
  bool commit() { return true; }
};
inline EepromAdapter EEPROM;
