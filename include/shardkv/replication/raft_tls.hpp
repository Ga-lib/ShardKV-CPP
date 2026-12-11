#pragma once

#include <openssl/ssl.h>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>

namespace shardkv::replication {

enum class RaftTlsRole { Client, Server };

struct RaftTlsConfig {
    std::string node_id;
    std::filesystem::path ca_file;
    std::filesystem::path certificate_file;
    std::filesystem::path private_key_file;
    std::filesystem::path crl_file;

    // Reads SHARDKV_RAFT_TLS_CA/CERT/KEY and optional SHARDKV_RAFT_TLS_CRL. Set SHARDKV_RAFT_REQUIRE_TLS=1
    // to fail startup when peer TLS is not configured. Partial sets always fail.
    [[nodiscard]] static std::optional<RaftTlsConfig> from_environment(
        const std::string& node_id);
    void validate() const;
};

class RaftTlsContext {
public:
    RaftTlsContext(const RaftTlsConfig& config, RaftTlsRole role);
    ~RaftTlsContext() = default;
    RaftTlsContext(RaftTlsContext&&) noexcept = default;
    RaftTlsContext& operator=(RaftTlsContext&&) noexcept = default;
    RaftTlsContext(const RaftTlsContext&) = delete;
    RaftTlsContext& operator=(const RaftTlsContext&) = delete;

    [[nodiscard]] SSL_CTX* native_handle() const noexcept { return context_.get(); }
    // Keeps the immutable context alive across concurrent credential replacement.
    [[nodiscard]] std::shared_ptr<SSL_CTX> snapshot() const noexcept { return context_; }

private:
    struct ContextDeleter {
        void operator()(SSL_CTX* context) const noexcept;
    };
    std::shared_ptr<SSL_CTX> context_;
};

class RaftTlsSession {
public:
    // Takes ownership of fd. The SSL object is freed before the descriptor closes.
    RaftTlsSession(SSL_CTX* context, int fd);
    ~RaftTlsSession();
    RaftTlsSession(RaftTlsSession&& other) noexcept;
    RaftTlsSession& operator=(RaftTlsSession&& other) noexcept;
    RaftTlsSession(const RaftTlsSession&) = delete;
    RaftTlsSession& operator=(const RaftTlsSession&) = delete;

    void handshake(bool server_side);
    [[nodiscard]] int read(void* buffer, int length);
    [[nodiscard]] int write(const void* buffer, int length);
    [[nodiscard]] X509* peer_certificate() const;
    [[nodiscard]] SSL* native_handle() const noexcept { return session_.get(); }

private:
    struct SessionDeleter {
        void operator()(SSL* session) const noexcept;
    };
    void reset() noexcept;
    std::unique_ptr<SSL, SessionDeleter> session_;
    int fd_{-1};
};

[[nodiscard]] X509* load_raft_certificate(const std::filesystem::path& path);
void verify_raft_certificate_chain(const X509* certificate,
                                   const std::filesystem::path& ca_file,
                                   const std::filesystem::path& crl_file = {});
void verify_raft_certificate_identity(const X509* certificate,
                                      const std::string& expected_node_id);

} // namespace shardkv::replication
