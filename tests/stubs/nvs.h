#pragma once
#include <Arduino.h>
#include <cassert>

using esp_err_t = int;
using nvs_handle_t = uint32_t;
enum nvs_open_mode_t { NVS_READONLY, NVS_READWRITE };
constexpr esp_err_t ESP_OK = 0, ESP_FAIL = -1;
constexpr esp_err_t ESP_ERR_NVS_NOT_INITIALIZED = 0x1101, ESP_ERR_NVS_NOT_FOUND = 0x1102;
constexpr esp_err_t ESP_ERR_NVS_TYPE_MISMATCH = 0x1103, ESP_ERR_NVS_INVALID_LENGTH = 0x110c;

inline esp_err_t nvs_open(const char* name, nvs_open_mode_t mode, nvs_handle_t* handle) {
  assert(std::strcmp(name, "esphole") == 0);
  ++testNvs.opens; testNvs.lastMode = mode;
  if (testNvs.openError) return testNvs.openError;
  if (!testNvs.namespacePresent && mode == NVS_READONLY) return ESP_ERR_NVS_NOT_FOUND;
  testNvs.namespacePresent = true; testNvs.opened = true; *handle = 1;
  return ESP_OK;
}
inline esp_err_t nvs_get_blob(nvs_handle_t handle, const char* key, void* out, size_t* length) {
  assert(handle == 1 && testNvs.opened && std::strcmp(key, "ipconfig") == 0);
  if (testNvs.readError) return testNvs.readError;
  if (!testNvs.hasBlob) return ESP_ERR_NVS_NOT_FOUND;
  if (*length < testNvs.blob.size()) {
    *length = testNvs.blob.size(); return ESP_ERR_NVS_INVALID_LENGTH;
  }
  *length = testNvs.blob.size();
  if (*length) std::memcpy(out, testNvs.blob.data(), *length);
  return ESP_OK;
}
inline void nvs_close(nvs_handle_t handle) {
  assert(handle == 1 && testNvs.opened);
  testNvs.opened = false; ++testNvs.closes;
}
