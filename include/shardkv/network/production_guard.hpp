#pragma once

#include <cstdlib>
#include <stdexcept>
#include <string>

namespace shardkv::network {

inline bool production_mode_enabled() {
    const char* value = std::getenv("SHARDKV_PRODUCTION_MODE");
    if (!value || !*value || std::string(value) == "0") return false;
    if (std::string(value) == "1") return true;
    throw std::invalid_argument("SHARDKV_PRODUCTION_MODE must be 0 or 1");
}

inline bool environment_is_one(const char* name) {
    const char* value = std::getenv(name);
    return value && std::string(value) == "1";
}

inline bool storage_encryption_key_configured() {
    const char* value = std::getenv("SHARDKV_WAL_KEY_FILE");
    const char* keyring = std::getenv("SHARDKV_WAL_KEYRING_FILE");
    return (value && *value) || (keyring && *keyring);
}

} // namespace shardkv::network
