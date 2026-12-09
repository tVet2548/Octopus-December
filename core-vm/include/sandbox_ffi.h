#pragma once

#include <cstddef>
#include <cstdint>

extern "C" {
int32_t sandbox_init(const char* sandbox_root);
int32_t sandbox_resolve_path(const char* guest_path, char* out_buf, size_t out_cap);
int32_t sandbox_validate_macho(const uint8_t* data_ptr, size_t data_len);
int32_t sandbox_self_test(const char* sandbox_root);
int32_t sandbox_last_error(char* out_buf, size_t out_cap);
}
