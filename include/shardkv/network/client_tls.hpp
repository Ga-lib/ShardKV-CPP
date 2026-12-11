#pragma once

#include <openssl/ssl.h>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>

namespace shardkv::network {

enum class ClientRole { Reader, Writer, Admin };

struct ClientIdentity {
    ClientRole role;
    std::string subject;
};

struct ClientTlsConfig {
    std::filesystem::path ca_file;
    std::filesystem::path certificate_file;
    std::filesystem::path private_key_file;
    std::filesystem::path crl_file;
    static std::optional<ClientTlsConfig> from_environment();
    void validate() const;
};

class ClientTlsContext {
public:
    explicit ClientTlsContext(const ClientTlsConfig& config);
    ~ClientTlsContext() = default;
    ClientTlsContext(const ClientTlsContext&) = delete;
    ClientTlsContext& operator=(const ClientTlsContext&) = delete;
    SSL_CTX* native_handle() const noexcept { return context_.get(); }
private:
    struct Deleter { void operator()(SSL_CTX* p) const noexcept { if (p) SSL_CTX_free(p); } };
    std::unique_ptr<SSL_CTX, Deleter> context_;
};

[[nodiscard]] ClientIdentity verify_client_identity(SSL* session);
[[nodiscard]] bool authorize_client_command(ClientRole role, const std::string& command);

} // namespace shardkv::network
