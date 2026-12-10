#pragma once

#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <limits>
#include <sstream>
#include <string>
#include <filesystem>
#include <string>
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


struct StorageKeyring {
    std::map<std::string, std::array<unsigned char, 32>> keys;
    std::string active_id;
    bool enabled{false};
};

inline bool valid_storage_key_id(std::string_view id) {
    if (id.empty() || id.size() > 64) return false;
    return std::all_of(id.begin(), id.end(), [](unsigned char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
               (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
    });
}

inline std::array<unsigned char, 32> decode_storage_key_hex(std::string_view hex) {
    if (hex.size() != 64) throw std::runtime_error("storage keyring values must contain 64 hexadecimal characters");
    auto nibble = [](char c) -> unsigned char {
        if (c >= '0' && c <= '9') return static_cast<unsigned char>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<unsigned char>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<unsigned char>(c - 'A' + 10);
        throw std::runtime_error("invalid hexadecimal storage key");
    };
    std::array<unsigned char, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i)
        key[i] = static_cast<unsigned char>((nibble(hex[2*i]) << 4U) | nibble(hex[2*i+1]));
    return key;
}

inline std::string read_private_storage_keyring(const char* path) {
    const int fd = ::open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) throw std::system_error(errno, std::generic_category(), "open storage keyring");
    struct Guard { int fd; ~Guard() { if (fd >= 0) ::close(fd); } } guard{fd};
    struct stat st{};
    if (::fstat(fd, &st) < 0) throw std::system_error(errno, std::generic_category(), "stat storage keyring");
    if (!S_ISREG(st.st_mode) || st.st_uid != ::geteuid() || (st.st_mode & 0077) != 0 ||
        st.st_nlink != 1 || st.st_size <= 0 || st.st_size > 65536)
        throw std::runtime_error("storage keyring must be a private regular file owned by this user, mode 0600 or stricter, and at most 64 KiB");
    std::string data(static_cast<std::size_t>(st.st_size), '\0');
    std::size_t offset = 0;
    while (offset < data.size()) {
        const auto n = ::read(fd, data.data() + offset, data.size() - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) throw std::runtime_error("cannot read complete storage keyring");
        offset += static_cast<std::size_t>(n);
    }
    return data;
}

inline StorageKeyring load_storage_keyring() {
    StorageKeyring ring;
    const char* ring_path = std::getenv("SHARDKV_WAL_KEYRING_FILE");
    if (ring_path && *ring_path) {
        std::istringstream input(read_private_storage_keyring(ring_path));
        std::string line, declared_active;
        while (std::getline(input, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty()) continue;
            const auto eq = line.find('=');
            if (eq == std::string::npos) throw std::runtime_error("invalid storage keyring line");
            const auto name = line.substr(0, eq);
            const auto value = line.substr(eq + 1);
            if (name == "active") {
                if (!declared_active.empty() || !valid_storage_key_id(value))
                    throw std::runtime_error("invalid or duplicate active storage key ID");
                declared_active = value;
                continue;
            }
            if (!valid_storage_key_id(name)) throw std::runtime_error("invalid storage key ID");
            auto key = decode_storage_key_hex(value);
            const bool inserted = ring.keys.emplace(name, key).second;
            OPENSSL_cleanse(key.data(), key.size());
            if (!inserted) throw std::runtime_error("duplicate storage key ID");
            if (ring.keys.size() > 32) throw std::runtime_error("storage keyring supports at most 32 keys");
        }
        const char* override_id = std::getenv("SHARDKV_WAL_ACTIVE_KEY_ID");
        ring.active_id = (override_id && *override_id) ? override_id : declared_active;
        if (ring.keys.empty() || !valid_storage_key_id(ring.active_id) ||
            !ring.keys.contains(ring.active_id))
            throw std::runtime_error("active storage key ID must identify a key in SHARDKV_WAL_KEYRING_FILE");
        ring.enabled = true;
        return ring;
    }
    std::array<unsigned char, 32> legacy{};
    if (load_storage_key(legacy)) {
        ring.active_id = "legacy";
        ring.keys.emplace(ring.active_id, legacy);
        OPENSSL_cleanse(legacy.data(), legacy.size());
        ring.enabled = true;
    }
    return ring;
}

struct DecryptedStorageFile {
    std::vector<std::uint8_t> plaintext;
    std::string key_id;
    std::uint64_t generation{0};
};

inline std::vector<std::uint8_t> encrypt_storage_file_keyed(
    const std::array<unsigned char, 32>& master, std::string_view key_id,
    std::uint64_t generation, const std::array<std::uint8_t, 8>& magic,
    std::string_view context, const std::vector<std::uint8_t>& plain) {
    if (!valid_storage_key_id(key_id) || key_id.size() > UINT16_MAX)
        throw std::invalid_argument("invalid storage key ID");
    if (plain.size() > static_cast<std::size_t>(INT_MAX))
        throw std::length_error("storage file exceeds encryption limit");
    std::vector<std::uint8_t> header;
    header.reserve(8 + 2 + key_id.size() + 8 + kEncryptedFileSaltSize +
                   kEncryptedFileNonceSize + 8);
    header.insert(header.end(), magic.begin(), magic.end());
    header.push_back(static_cast<std::uint8_t>(key_id.size() >> 8U));
    header.push_back(static_cast<std::uint8_t>(key_id.size()));
    header.insert(header.end(), key_id.begin(), key_id.end());
    for (int i = 7; i >= 0; --i) header.push_back(static_cast<std::uint8_t>(generation >> (8*i)));
    const auto salt_offset = header.size();
    header.resize(salt_offset + kEncryptedFileSaltSize + kEncryptedFileNonceSize + 8);
    if (RAND_bytes(header.data() + salt_offset, static_cast<int>(kEncryptedFileSaltSize)) != 1 ||
        RAND_bytes(header.data() + salt_offset + kEncryptedFileSaltSize,
                   static_cast<int>(kEncryptedFileNonceSize)) != 1)
        throw std::runtime_error("secure storage file salt/nonce generation failed");
    const auto length = static_cast<std::uint64_t>(plain.size());
    const auto length_offset = header.size() - 8;
    for (int i = 0; i < 8; ++i)
        header[length_offset+i] = static_cast<std::uint8_t>(length >> (56-8*i));
    auto derived = derive_storage_file_key(master, header.data()+salt_offset, context);
    EVP_CIPHER_CTX* raw = EVP_CIPHER_CTX_new();
    if (!raw) { OPENSSL_cleanse(derived.data(), derived.size()); throw std::runtime_error("storage encryption context allocation failed"); }
    struct Guard { EVP_CIPHER_CTX* p; ~Guard(){ EVP_CIPHER_CTX_free(p); } } guard{raw};
    std::vector<std::uint8_t> cipher(plain.size()+16);
    int produced=0, final_bytes=0;
    const bool ok =
        EVP_EncryptInit_ex(raw,EVP_aes_256_gcm(),nullptr,nullptr,nullptr)==1 &&
        EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_IVLEN,static_cast<int>(kEncryptedFileNonceSize),nullptr)==1 &&
        EVP_EncryptInit_ex(raw,nullptr,nullptr,derived.data(),header.data()+salt_offset+kEncryptedFileSaltSize)==1 &&
        EVP_EncryptUpdate(raw,nullptr,&produced,header.data(),static_cast<int>(header.size()))==1 &&
        EVP_EncryptUpdate(raw,cipher.data(),&produced,plain.data(),static_cast<int>(plain.size()))==1 &&
        EVP_EncryptFinal_ex(raw,cipher.data()+produced,&final_bytes)==1;
    if (!ok) { OPENSSL_cleanse(derived.data(),derived.size()); throw std::runtime_error("storage file encryption failed"); }
    cipher.resize(static_cast<std::size_t>(produced+final_bytes));
    std::array<std::uint8_t,kEncryptedFileTagSize> tag{};
    if(EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_GET_TAG,static_cast<int>(tag.size()),tag.data())!=1) {
        OPENSSL_cleanse(derived.data(),derived.size()); throw std::runtime_error("storage file tag generation failed");
    }
    OPENSSL_cleanse(derived.data(),derived.size());
    std::vector<std::uint8_t> output;
    output.reserve(header.size()+cipher.size()+tag.size());
    output.insert(output.end(),header.begin(),header.end());
    output.insert(output.end(),cipher.begin(),cipher.end());
    output.insert(output.end(),tag.begin(),tag.end());
    return output;
}

inline DecryptedStorageFile decrypt_storage_file_keyring(
    const StorageKeyring& ring, const std::array<std::uint8_t,8>& magic,
    std::string_view context, const std::vector<std::uint8_t>& encrypted,
    std::size_t max_plain_size) {
    constexpr std::size_t prefix = 8+2;
    if(encrypted.size()<prefix || !std::equal(magic.begin(),magic.end(),encrypted.begin()))
        throw std::runtime_error("invalid key-ID encrypted storage file header");
    const auto id_size=(static_cast<std::size_t>(encrypted[8])<<8U)|encrypted[9];
    if(id_size==0||id_size>64) throw std::runtime_error("invalid encrypted storage key ID length");
    const auto header_size=prefix+id_size+8+kEncryptedFileSaltSize+kEncryptedFileNonceSize+8;
    if(encrypted.size()<header_size+kEncryptedFileTagSize)
        throw std::runtime_error("truncated key-ID encrypted storage file");
    const std::string key_id(reinterpret_cast<const char*>(encrypted.data()+10),id_size);
    if(!valid_storage_key_id(key_id)) throw std::runtime_error("invalid encrypted storage key ID");
    const auto it=ring.keys.find(key_id);
    if(it==ring.keys.end()) throw std::runtime_error("encrypted storage references unavailable key ID: "+key_id);
    std::uint64_t generation=0;
    for(std::size_t i=10+id_size;i<18+id_size;++i) generation=(generation<<8U)|encrypted[i];
    const auto salt_offset=18+id_size;
    const auto length_offset=header_size-8;
    const auto length=encrypted_file_read_u64(encrypted.data()+length_offset);
    if(length>max_plain_size||length>static_cast<std::uint64_t>(INT_MAX)||
       encrypted.size()!=header_size+static_cast<std::size_t>(length)+kEncryptedFileTagSize)
        throw std::runtime_error("invalid key-ID encrypted storage file length");
    auto derived=derive_storage_file_key(it->second,encrypted.data()+salt_offset,context);
    EVP_CIPHER_CTX* raw=EVP_CIPHER_CTX_new();
    if(!raw){OPENSSL_cleanse(derived.data(),derived.size());throw std::runtime_error("storage decryption context allocation failed");}
    struct Guard{EVP_CIPHER_CTX*p;~Guard(){EVP_CIPHER_CTX_free(p);}}guard{raw};
    std::vector<std::uint8_t> plain(static_cast<std::size_t>(length));
    int produced=0,final_bytes=0;
    auto* tag=const_cast<std::uint8_t*>(encrypted.data()+header_size+static_cast<std::size_t>(length));
    const bool ok=
      EVP_DecryptInit_ex(raw,EVP_aes_256_gcm(),nullptr,nullptr,nullptr)==1 &&
      EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_IVLEN,static_cast<int>(kEncryptedFileNonceSize),nullptr)==1 &&
      EVP_DecryptInit_ex(raw,nullptr,nullptr,derived.data(),encrypted.data()+salt_offset+kEncryptedFileSaltSize)==1 &&
      EVP_DecryptUpdate(raw,nullptr,&produced,encrypted.data(),static_cast<int>(header_size))==1 &&
      EVP_DecryptUpdate(raw,plain.data(),&produced,encrypted.data()+header_size,static_cast<int>(length))==1 &&
      EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_TAG,static_cast<int>(kEncryptedFileTagSize),tag)==1 &&
      EVP_DecryptFinal_ex(raw,plain.data()+produced,&final_bytes)==1;
    OPENSSL_cleanse(derived.data(),derived.size());
    if(!ok){if(!plain.empty())OPENSSL_cleanse(plain.data(),plain.size());throw std::runtime_error("encrypted storage authentication failed; key incorrect or file corrupted");}
    plain.resize(static_cast<std::size_t>(produced+final_bytes));
    return {std::move(plain),key_id,generation};
}


inline DecryptedStorageFile decrypt_storage_file_legacy_keyring(
    const StorageKeyring& ring, const std::array<std::uint8_t,8>& magic,
    std::string_view context, const std::vector<std::uint8_t>& encrypted,
    std::size_t max_plain_size) {
    std::string last_error = "no configured storage keys";
    for (const auto& [id, key] : ring.keys) {
        try {
            auto plain = decrypt_storage_file(key, magic, context, encrypted, max_plain_size);
            return {std::move(plain), id, 0};
        } catch (const std::exception& error) {
            last_error = error.what();
        }
    }
    throw std::runtime_error("legacy encrypted storage could not be opened with any configured key: " + last_error);
}

inline void atomic_replace_storage_file(const std::filesystem::path& path,
                                        const std::vector<std::uint8_t>& bytes) {
    const auto parent=path.parent_path().empty()?std::filesystem::path("."):path.parent_path();
    const auto temp=path.string()+".rotate.tmp."+std::to_string(::getpid());
    int fd=::open(temp.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0)throw std::system_error(errno,std::generic_category(),"create storage rotation generation");
    bool published=false;
    try {
        std::size_t offset=0;
        while(offset<bytes.size()) {
            const auto n=::write(fd,bytes.data()+offset,bytes.size()-offset);
            if(n<0&&errno==EINTR)continue;
            if(n<=0)throw std::system_error(n<0?errno:EIO,std::generic_category(),"write storage rotation generation");
            offset+=static_cast<std::size_t>(n);
        }
        if(::fsync(fd)<0)throw std::system_error(errno,std::generic_category(),"fsync storage rotation generation");
        const int close_result=::close(fd);const int close_error=errno;fd=-1;
        if(close_result<0)throw std::system_error(close_error,std::generic_category(),"close storage rotation generation");
        if(::rename(temp.c_str(),path.c_str())<0)throw std::system_error(errno,std::generic_category(),"publish storage rotation generation");
        published=true;
#ifdef SHARDKV_ENABLE_TEST_HOOKS
        if(const char* fail=std::getenv("SHARDKV_TEST_STORAGE_ROTATION_FAIL_AFTER_RENAME");fail&&*fail=='1')
            throw std::runtime_error("injected interruption after storage generation rename");
#endif
        const int dir=::open(parent.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if(dir<0)throw std::system_error(errno,std::generic_category(),"open storage directory after rotation");
        const int sync=::fsync(dir);const int saved=errno;const int close=::close(dir);
        if(sync<0)throw std::system_error(saved,std::generic_category(),"fsync storage directory after rotation");
        if(close<0)throw std::system_error(errno,std::generic_category(),"close storage directory after rotation");
    } catch(...) {
        if(!published){if(fd>=0)(void)::close(fd);(void)::unlink(temp.c_str());}
        throw;
    }
}


inline DecryptedStorageFile decrypt_and_rotate_storage_file(
    const std::filesystem::path& path, const StorageKeyring& ring,
    const std::array<std::uint8_t,8>& legacy_magic,
    const std::array<std::uint8_t,8>& keyed_magic,
    std::string_view context, const std::vector<std::uint8_t>& encrypted,
    std::size_t max_plain_size) {
    DecryptedStorageFile opened;
    const bool keyed = encrypted.size() >= keyed_magic.size() &&
        std::equal(keyed_magic.begin(), keyed_magic.end(), encrypted.begin());
    if (keyed) {
        opened = decrypt_storage_file_keyring(ring, keyed_magic, context, encrypted, max_plain_size);
        if (opened.key_id == ring.active_id) return opened;
    } else {
        const bool legacy = encrypted.size() >= legacy_magic.size() &&
            std::equal(legacy_magic.begin(), legacy_magic.end(), encrypted.begin());
        if (!legacy) throw std::runtime_error("unrecognized encrypted storage envelope version");
        opened = decrypt_storage_file_legacy_keyring(ring, legacy_magic, context, encrypted, max_plain_size);
    }
    if (opened.generation == std::numeric_limits<std::uint64_t>::max())
        throw std::overflow_error("storage encryption generation exhausted");
    const auto next_generation = opened.generation + 1;
    const auto& active = ring.keys.at(ring.active_id);
    const auto replacement = encrypt_storage_file_keyed(active, ring.active_id,
        next_generation, keyed_magic, context, opened.plaintext);
    atomic_replace_storage_file(path, replacement);
    opened.key_id = ring.active_id;
    opened.generation = next_generation;
    return opened;
}

} // namespace shardkv::replication::detail
