#pragma once
#include <filesystem>
namespace shardkv::backup {
// Backups are always signed with an Ed25519 private key. The matching trusted
// public key must be supplied to verify and restore.
void create(const std::filesystem::path& source,
            const std::filesystem::path& destination,
            const std::filesystem::path& signing_private_key);
void verify(const std::filesystem::path& backup_directory,
            const std::filesystem::path& trusted_public_key);
void restore(const std::filesystem::path& backup_directory,
             const std::filesystem::path& destination,
             const std::filesystem::path& trusted_public_key);
}
