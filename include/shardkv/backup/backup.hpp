#pragma once
#include <filesystem>
namespace shardkv::backup {
// Backups are always signed with an Ed25519 private key. The matching trusted
// public key must be supplied to verify and restore.
// The encryption key is exactly 32 random bytes in a regular file owned by
// the effective user, with no group/other permissions (normally mode 0600).
void create(const std::filesystem::path& source, const std::filesystem::path& destination,
            const std::filesystem::path& signing_private_key, const std::filesystem::path& encryption_key);
void verify(const std::filesystem::path& backup_directory, const std::filesystem::path& trusted_public_key,
            const std::filesystem::path& encryption_key);
void restore(const std::filesystem::path& backup_directory, const std::filesystem::path& destination,
             const std::filesystem::path& trusted_public_key, const std::filesystem::path& encryption_key);
void verify_with_keyring(const std::filesystem::path& backup_directory, const std::filesystem::path& trusted_public_key, const std::filesystem::path& keyring_directory);
void restore_with_keyring(const std::filesystem::path& backup_directory, const std::filesystem::path& destination, const std::filesystem::path& trusted_public_key, const std::filesystem::path& keyring_directory);
}
