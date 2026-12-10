#pragma once

#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <vector>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

namespace shardkv::replication::detail {

inline constexpr std::size_t kEncryptedFileSaltSize = 16;
inline constexpr std::size_t kEncryptedFileNonceSize = 12;
inline constexpr std::size_t kEncryptedFileTagSize = 16;
inline constexpr std::size_t kEncryptedFileHeaderSize =
    8 + kEncryptedFileSaltSize + kEncryptedFileNonceSize + 8;

inline bool load_storage_key(std::array<unsigned char, 32>& key) {
    const char* configured = std::getenv("SHARDKV_WAL_KEY_FILE");
    if (!configured || !*configured) return false;
    const int fd = ::open(configured, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        throw std::system_error(errno, std::generic_category(), "open ShardKV storage encryption key");
    struct Guard { int fd; ~Guard() { if (fd >= 0) ::close(fd); } } guard{fd};
    struct stat st{};
    if (::fstat(fd, &st) < 0)
        throw std::system_error(errno, std::generic_category(), "stat ShardKV storage encryption key");
    if (!S_ISREG(st.st_mode) || st.st_uid != ::geteuid() || (st.st_mode & 0077) != 0 ||
        st.st_nlink != 1 || st.st_size != 32)
        throw std::runtime_error(
            "ShardKV storage key must be a 32-byte regular file owned by this user with mode 0600 or stricter");
    std::size_t offset = 0;
    while (offset < key.size()) {
        const auto count = ::read(fd, key.data() + offset, key.size() - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) throw std::runtime_error("cannot read complete ShardKV storage encryption key");
        offset += static_cast<std::size_t>(count);
    }
    return true;
}

inline std::uint64_t encrypted_file_read_u64(const std::uint8_t* in) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) value = (value << 8U) | in[i];
    return value;
}

inline std::array<unsigned char, 32> derive_storage_file_key(
    const std::array<unsigned char, 32>& master, const std::uint8_t* salt,
    std::string_view context) {
    std::array<unsigned char, 32> derived{};
    EVP_PKEY_CTX* raw = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    if (!raw) throw std::runtime_error("storage encryption HKDF context allocation failed");
    struct Guard { EVP_PKEY_CTX* p; ~Guard() { EVP_PKEY_CTX_free(p); } } guard{raw};
    std::size_t length = derived.size();
    if (context.size() > static_cast<std::size_t>(INT_MAX) ||
        EVP_PKEY_derive_init(raw) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_md(raw, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_salt(raw, salt, static_cast<int>(kEncryptedFileSaltSize)) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_key(raw, master.data(), static_cast<int>(master.size())) <= 0 ||
        EVP_PKEY_CTX_add1_hkdf_info(raw,
            reinterpret_cast<const unsigned char*>(context.data()),
            static_cast<int>(context.size())) <= 0 ||
        EVP_PKEY_derive(raw, derived.data(), &length) <= 0 || length != derived.size())
        throw std::runtime_error("storage encryption key derivation failed");
    return derived;
}

inline std::vector<std::uint8_t> encrypt_storage_file(
    const std::array<unsigned char, 32>& master,
    const std::array<std::uint8_t, 8>& magic,
    std::string_view context,
    const std::vector<std::uint8_t>& plain) {
    if (plain.size() > static_cast<std::size_t>(INT_MAX))
        throw std::length_error("storage file exceeds encryption limit");
    std::array<std::uint8_t, kEncryptedFileHeaderSize> header{};
    std::copy(magic.begin(), magic.end(), header.begin());
    if (RAND_bytes(header.data() + 8, static_cast<int>(kEncryptedFileSaltSize)) != 1 ||
        RAND_bytes(header.data() + 8 + kEncryptedFileSaltSize,
                   static_cast<int>(kEncryptedFileNonceSize)) != 1)
        throw std::runtime_error("secure storage file salt/nonce generation failed");
    const auto length = static_cast<std::uint64_t>(plain.size());
    for (int i = 0; i < 8; ++i)
        header[8 + kEncryptedFileSaltSize + kEncryptedFileNonceSize + i] =
            static_cast<std::uint8_t>(length >> (56 - 8 * i));

    auto derived = derive_storage_file_key(master, header.data() + 8, context);
    EVP_CIPHER_CTX* raw = EVP_CIPHER_CTX_new();
    if (!raw) {
        OPENSSL_cleanse(derived.data(), derived.size());
        throw std::runtime_error("storage encryption context allocation failed");
    }
    struct Guard { EVP_CIPHER_CTX* p; ~Guard() { EVP_CIPHER_CTX_free(p); } } guard{raw};
    std::vector<std::uint8_t> cipher(plain.size() + 16);
    int produced = 0, final_bytes = 0;
    const bool ok =
        EVP_EncryptInit_ex(raw, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(raw, EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(kEncryptedFileNonceSize), nullptr) == 1 &&
        EVP_EncryptInit_ex(raw, nullptr, nullptr, derived.data(),
                           header.data() + 8 + kEncryptedFileSaltSize) == 1 &&
        EVP_EncryptUpdate(raw, nullptr, &produced, header.data(),
                          static_cast<int>(header.size())) == 1 &&
        EVP_EncryptUpdate(raw, cipher.data(), &produced, plain.data(),
                          static_cast<int>(plain.size())) == 1 &&
        EVP_EncryptFinal_ex(raw, cipher.data() + produced, &final_bytes) == 1;
    if (!ok) {
        OPENSSL_cleanse(derived.data(), derived.size());
        throw std::runtime_error("storage file encryption failed");
    }
    cipher.resize(static_cast<std::size_t>(produced + final_bytes));
    std::array<std::uint8_t, kEncryptedFileTagSize> tag{};
    if (EVP_CIPHER_CTX_ctrl(raw, EVP_CTRL_GCM_GET_TAG,
                            static_cast<int>(tag.size()), tag.data()) != 1) {
        OPENSSL_cleanse(derived.data(), derived.size());
        throw std::runtime_error("storage file authentication tag generation failed");
    }
    OPENSSL_cleanse(derived.data(), derived.size());
    std::vector<std::uint8_t> output;
    output.reserve(header.size() + cipher.size() + tag.size());
    output.insert(output.end(), header.begin(), header.end());
    output.insert(output.end(), cipher.begin(), cipher.end());
    output.insert(output.end(), tag.begin(), tag.end());
    return output;
}

inline std::vector<std::uint8_t> decrypt_storage_file(
    const std::array<unsigned char, 32>& master,
    const std::array<std::uint8_t, 8>& magic,
    std::string_view context,
    const std::vector<std::uint8_t>& encrypted,
    std::size_t max_plain_size) {
    if (encrypted.size() < kEncryptedFileHeaderSize + kEncryptedFileTagSize ||
        !std::equal(magic.begin(), magic.end(), encrypted.begin()))
        throw std::runtime_error("invalid encrypted storage file header");
    const auto length = encrypted_file_read_u64(
        encrypted.data() + 8 + kEncryptedFileSaltSize + kEncryptedFileNonceSize);
    if (length > max_plain_size || length > static_cast<std::uint64_t>(INT_MAX) ||
        encrypted.size() != kEncryptedFileHeaderSize + static_cast<std::size_t>(length) +
                            kEncryptedFileTagSize)
        throw std::runtime_error("invalid encrypted storage file length");

    auto derived = derive_storage_file_key(master, encrypted.data() + 8, context);
    EVP_CIPHER_CTX* raw = EVP_CIPHER_CTX_new();
    if (!raw) {
        OPENSSL_cleanse(derived.data(), derived.size());
        throw std::runtime_error("storage decryption context allocation failed");
    }
    struct Guard { EVP_CIPHER_CTX* p; ~Guard() { EVP_CIPHER_CTX_free(p); } } guard{raw};
    std::vector<std::uint8_t> plain(static_cast<std::size_t>(length));
    int produced = 0, final_bytes = 0;
    const auto* ciphertext = encrypted.data() + kEncryptedFileHeaderSize;
    auto* tag = const_cast<std::uint8_t*>(
        encrypted.data() + kEncryptedFileHeaderSize + static_cast<std::size_t>(length));
    const bool ok =
        EVP_DecryptInit_ex(raw, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(raw, EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(kEncryptedFileNonceSize), nullptr) == 1 &&
        EVP_DecryptInit_ex(raw, nullptr, nullptr, derived.data(),
                           encrypted.data() + 8 + kEncryptedFileSaltSize) == 1 &&
        EVP_DecryptUpdate(raw, nullptr, &produced, encrypted.data(),
                          static_cast<int>(kEncryptedFileHeaderSize)) == 1 &&
        EVP_DecryptUpdate(raw, plain.data(), &produced, ciphertext,
                          static_cast<int>(length)) == 1 &&
        EVP_CIPHER_CTX_ctrl(raw, EVP_CTRL_GCM_SET_TAG,
                            static_cast<int>(kEncryptedFileTagSize), tag) == 1 &&
        EVP_DecryptFinal_ex(raw, plain.data() + produced, &final_bytes) == 1;
    OPENSSL_cleanse(derived.data(), derived.size());
    if (!ok)
        throw std::runtime_error("encrypted storage file authentication failed; key incorrect or file corrupted");
    plain.resize(static_cast<std::size_t>(produced + final_bytes));
    return plain;
}

} // namespace shardkv::replication::detail
