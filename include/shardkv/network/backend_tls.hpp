#pragma once

#include <openssl/ssl.h>
#include <filesystem>
#include <memory>
#include <string>

namespace shardkv::network {

struct BackendTlsConfig {
    std::filesystem::path ca_file;
    std::filesystem::path certificate_file;
    std::filesystem::path private_key_file;
    std::filesystem::path crl_file;
    [[nodiscard]] static BackendTlsConfig from_environment();
    void validate() const;
};

class BackendTlsContext {
public:
    explicit BackendTlsContext(const BackendTlsConfig& config);
    ~BackendTlsContext() = default;
    BackendTlsContext(const BackendTlsContext&) = delete;
    BackendTlsContext& operator=(const BackendTlsContext&) = delete;
    [[nodiscard]] SSL_CTX* native_handle() const noexcept { return context_.get(); }
private:
    struct Deleter { void operator()(SSL_CTX* p) const noexcept { if (p) SSL_CTX_free(p); } };
    std::unique_ptr<SSL_CTX, Deleter> context_;
};

// Requires a verified CA chain and exactly one matching backend URI SAN:
// spiffe://shardkv/backend/<node-id>.
void verify_backend_identity(SSL* session, const std::string& expected_node_id);

} // namespace shardkv::network
