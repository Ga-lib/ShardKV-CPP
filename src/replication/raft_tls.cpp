#include "shardkv/replication/raft_tls.hpp"

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <array>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <sys/stat.h>
#include <unistd.h>

namespace shardkv::replication {
namespace {
std::string openssl_error(const char* operation) {
    const unsigned long code = ERR_get_error();
    if (code == 0) return operation;
    std::array<char, 256> buffer{};
    ERR_error_string_n(code, buffer.data(), buffer.size());
    return std::string(operation) + ": " + buffer.data();
}

void require_node_id(const std::string& id) {
    if (id.empty()) throw std::invalid_argument("Raft TLS node ID is required");
    for (const unsigned char c : id) {
        const bool allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!allowed) throw std::invalid_argument("Raft TLS node ID contains unsupported characters");
    }
}

void require_readable_regular_file(const std::filesystem::path& path, const char* label) {
    struct stat info{};
    if (path.empty() || ::stat(path.c_str(), &info) != 0 ||
        !S_ISREG(info.st_mode) || ::access(path.c_str(), R_OK) != 0) {
        throw std::invalid_argument(std::string("Raft TLS ") + label +
                                    " must be a readable regular file");
    }
}

void require_private_key_permissions(const std::filesystem::path& path) {
    struct stat info{};
    if (::lstat(path.c_str(), &info) != 0 || !S_ISREG(info.st_mode) ||
        info.st_uid != ::geteuid() || info.st_nlink != 1 ||
        (info.st_mode & (S_IRWXG | S_IRWXO)) != 0 ||
        ::access(path.c_str(), R_OK) != 0) {
        throw std::invalid_argument(
            "Raft TLS private key must be owned by this user and inaccessible to group/others");
    }
}

using StorePtr = std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)>;
using StoreContextPtr = std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;

StorePtr load_store(const std::filesystem::path& ca_file,const std::filesystem::path& crl_file = {}) {
    require_readable_regular_file(ca_file, "CA file");
    StorePtr store(X509_STORE_new(), X509_STORE_free);
    if (!store) throw std::runtime_error(openssl_error("cannot allocate certificate trust store"));
    if (X509_STORE_load_locations(store.get(), ca_file.c_str(), nullptr) != 1)
        throw std::runtime_error(openssl_error("cannot load Raft TLS CA certificates"));
    if(!crl_file.empty()) {
        require_readable_regular_file(crl_file,"certificate revocation list");
        if(X509_STORE_load_locations(store.get(),crl_file.c_str(),nullptr)!=1)
            throw std::runtime_error(openssl_error("cannot load Raft TLS certificate revocation list"));
        if(X509_STORE_set_flags(store.get(),X509_V_FLAG_CRL_CHECK|X509_V_FLAG_CRL_CHECK_ALL)!=1)
            throw std::runtime_error(openssl_error("cannot enable Raft TLS certificate revocation checks"));
    }
    X509_STORE_set_flags(store.get(), X509_V_FLAG_TRUSTED_FIRST);
    return store;
}

void verify_validity(const X509* certificate) {
    const int not_before = certificate ? X509_cmp_current_time(X509_get0_notBefore(certificate)) : 0;
    const int not_after = certificate ? X509_cmp_current_time(X509_get0_notAfter(certificate)) : 0;
    if (!certificate || not_before >= 0 || not_after <= 0) {
        throw std::runtime_error("Raft TLS certificate is not currently valid");
    }
}

void verify_purpose(const X509* certificate, int purpose) {
    if (X509_check_purpose(const_cast<X509*>(certificate), purpose, 0) != 1)
        throw std::runtime_error("Raft TLS certificate is not valid for both client and server authentication");
}
} // namespace

void RaftTlsContext::ContextDeleter::operator()(SSL_CTX* context) const noexcept {
    if (context) SSL_CTX_free(context);
}

std::optional<RaftTlsConfig> RaftTlsConfig::from_environment(const std::string& id) {
    const char* ca = std::getenv("SHARDKV_RAFT_TLS_CA");
    const char* cert = std::getenv("SHARDKV_RAFT_TLS_CERT");
    const char* key = std::getenv("SHARDKV_RAFT_TLS_KEY");
    const char* crl = std::getenv("SHARDKV_RAFT_TLS_CRL");
    const char* required = std::getenv("SHARDKV_RAFT_REQUIRE_TLS");
    const bool tls_required = required != nullptr && std::string(required) == "1";
    if (required != nullptr && *required != '\0' &&
        std::string(required) != "0" && std::string(required) != "1") {
        throw std::invalid_argument("SHARDKV_RAFT_REQUIRE_TLS must be 0 or 1");
    }
    const bool has_ca = ca != nullptr;
    const bool has_cert = cert != nullptr;
    const bool has_key = key != nullptr;
    if (!has_ca && !has_cert && !has_key) {
        if (tls_required)
            throw std::invalid_argument(
                "Raft peer TLS is required; configure SHARDKV_RAFT_TLS_CA, SHARDKV_RAFT_TLS_CERT, and SHARDKV_RAFT_TLS_KEY");
        return std::nullopt;
    }
    if (!(has_ca && has_cert && has_key && *ca && *cert && *key))
        throw std::invalid_argument(
            "Raft TLS requires SHARDKV_RAFT_TLS_CA, SHARDKV_RAFT_TLS_CERT, and SHARDKV_RAFT_TLS_KEY together");
    RaftTlsConfig config{id, ca, cert, key, crl&&*crl?crl:""};
    config.validate();
    return config;
}

X509* load_raft_certificate(const std::filesystem::path& path) {
    require_readable_regular_file(path, "certificate");
    BioPtr bio(BIO_new_file(path.c_str(), "r"), BIO_free);
    if (!bio) throw std::runtime_error(openssl_error("cannot open Raft TLS certificate"));
    X509* certificate = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
    if (!certificate) throw std::runtime_error(openssl_error("cannot parse Raft TLS certificate"));
    return certificate;
}

void verify_raft_certificate_chain(const X509* certificate,
                                   const std::filesystem::path& ca_file,
                                   const std::filesystem::path& crl_file) {
    if (!certificate) throw std::invalid_argument("Raft TLS peer certificate is missing");
    auto store = load_store(ca_file,crl_file);
    StoreContextPtr context(X509_STORE_CTX_new(), X509_STORE_CTX_free);
    if (!context) throw std::runtime_error(openssl_error("cannot allocate certificate verification context"));
    if (X509_STORE_CTX_init(context.get(), store.get(),
                            const_cast<X509*>(certificate), nullptr) != 1)
        throw std::runtime_error(openssl_error("cannot initialize certificate chain validation"));
    X509_STORE_CTX_set_purpose(context.get(), X509_PURPOSE_SSL_CLIENT);
    if (X509_verify_cert(context.get()) != 1) {
        const int code = X509_STORE_CTX_get_error(context.get());
        throw std::runtime_error(std::string("Raft TLS certificate chain rejected: ") +
                                 X509_verify_cert_error_string(code));
    }
    verify_validity(certificate);
}

void verify_raft_certificate_identity(const X509* certificate,
                                      const std::string& expected_node_id) {
    require_node_id(expected_node_id);
    if (!certificate) throw std::invalid_argument("Raft TLS peer certificate is missing");
    GENERAL_NAMES* names = static_cast<GENERAL_NAMES*>(
        X509_get_ext_d2i(const_cast<X509*>(certificate), NID_subject_alt_name, nullptr, nullptr));
    if (!names) throw std::runtime_error("Raft TLS certificate has no Subject Alternative Name");
    struct NamesDeleter { void operator()(GENERAL_NAMES* p) const noexcept { GENERAL_NAMES_free(p); } };
    std::unique_ptr<GENERAL_NAMES, NamesDeleter> guard(names);
    const std::string expected = "spiffe://shardkv/raft/node/" + expected_node_id;
    bool matched = false;
    for (int i = 0; i < sk_GENERAL_NAME_num(names); ++i) {
        const GENERAL_NAME* name = sk_GENERAL_NAME_value(names, i);
        if (name->type != GEN_URI) continue;
        const ASN1_IA5STRING* uri = name->d.uniformResourceIdentifier;
        const auto* bytes = ASN1_STRING_get0_data(uri);
        const int length = ASN1_STRING_length(uri);
        if (length < 0 || std::memchr(bytes, '\0', static_cast<std::size_t>(length)) != nullptr)
            throw std::runtime_error("Raft TLS certificate contains an invalid URI SAN");
        const std::string value(reinterpret_cast<const char*>(bytes), static_cast<std::size_t>(length));
        if (value == expected) {
            if (matched) throw std::runtime_error("Raft TLS certificate contains duplicate node identity SANs");
            matched = true;
        }
    }
    if (!matched)
        throw std::runtime_error("Raft TLS certificate identity does not match expected Raft node ID");
}

void RaftTlsConfig::validate() const {
    require_node_id(node_id);
    require_readable_regular_file(ca_file, "CA file");
    require_readable_regular_file(certificate_file, "certificate");
    if(!crl_file.empty()) require_readable_regular_file(crl_file,"certificate revocation list");
    require_private_key_permissions(private_key_file);

    BioPtr key_bio(BIO_new_file(private_key_file.c_str(), "r"), BIO_free);
    if (!key_bio) throw std::runtime_error(openssl_error("cannot open Raft TLS private key"));
    EVP_PKEY* raw_key = PEM_read_bio_PrivateKey(key_bio.get(), nullptr, nullptr, nullptr);
    if (!raw_key) throw std::runtime_error(openssl_error("cannot parse Raft TLS private key"));
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(raw_key, EVP_PKEY_free);

    std::unique_ptr<X509, decltype(&X509_free)> certificate(
        load_raft_certificate(certificate_file), X509_free);
    if (X509_check_private_key(certificate.get(), key.get()) != 1)
        throw std::runtime_error(openssl_error("Raft TLS certificate and private key do not match"));
    verify_validity(certificate.get());
    verify_raft_certificate_identity(certificate.get(), node_id);
    verify_purpose(certificate.get(), X509_PURPOSE_SSL_CLIENT);
    verify_purpose(certificate.get(), X509_PURPOSE_SSL_SERVER);
    verify_raft_certificate_chain(certificate.get(), ca_file, crl_file);
}

RaftTlsContext::RaftTlsContext(const RaftTlsConfig& config, RaftTlsRole role) {
    config.validate();
    SSL_CTX* raw_context = SSL_CTX_new(TLS_method());
    if (!raw_context) throw std::runtime_error(openssl_error("cannot allocate Raft TLS context"));
    context_ = std::shared_ptr<SSL_CTX>(raw_context, ContextDeleter{});
    if (SSL_CTX_set_min_proto_version(context_.get(), TLS1_2_VERSION) != 1)
        throw std::runtime_error(openssl_error("cannot set minimum TLS protocol version"));
    SSL_CTX_set_options(context_.get(), SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_verify_depth(context_.get(), 4);
    const int verify_mode = role == RaftTlsRole::Server
        ? SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT : SSL_VERIFY_PEER;
    SSL_CTX_set_verify(context_.get(), verify_mode, nullptr);
    if (SSL_CTX_load_verify_locations(context_.get(), config.ca_file.c_str(), nullptr) != 1)
        throw std::runtime_error(openssl_error("cannot load Raft TLS trust anchors"));
    if(!config.crl_file.empty()) {
        if(SSL_CTX_load_verify_locations(context_.get(),config.crl_file.c_str(),nullptr)!=1)
            throw std::runtime_error(openssl_error("cannot load Raft TLS certificate revocation list"));
        if(X509_STORE_set_flags(SSL_CTX_get_cert_store(context_.get()),
                X509_V_FLAG_CRL_CHECK|X509_V_FLAG_CRL_CHECK_ALL)!=1)
            throw std::runtime_error(openssl_error("cannot enable Raft TLS certificate revocation checks"));
    }
    if (SSL_CTX_use_certificate_chain_file(context_.get(), config.certificate_file.c_str()) != 1)
        throw std::runtime_error(openssl_error("cannot load Raft TLS certificate chain"));
    if (SSL_CTX_use_PrivateKey_file(context_.get(), config.private_key_file.c_str(), SSL_FILETYPE_PEM) != 1)
        throw std::runtime_error(openssl_error("cannot load Raft TLS private key"));
    if (SSL_CTX_check_private_key(context_.get()) != 1)
        throw std::runtime_error(openssl_error("Raft TLS certificate and private key do not match"));
}

void RaftTlsSession::SessionDeleter::operator()(SSL* session) const noexcept {
    if (session) SSL_free(session);
}

RaftTlsSession::RaftTlsSession(SSL_CTX* context, int fd) : fd_(fd) {
    if (fd_ < 0) throw std::invalid_argument("Raft TLS session requires a valid socket");
    if (!context) {
        reset();
        throw std::invalid_argument("Raft TLS session requires a TLS context");
    }
    session_.reset(SSL_new(context));
    if (!session_) {
        reset();
        throw std::runtime_error(openssl_error("cannot allocate Raft TLS session"));
    }
    if (SSL_set_fd(session_.get(), fd_) != 1) {
        reset();
        throw std::runtime_error(openssl_error("cannot attach socket to Raft TLS session"));
    }
}

RaftTlsSession::~RaftTlsSession() { reset(); }
RaftTlsSession::RaftTlsSession(RaftTlsSession&& other) noexcept
    : session_(std::move(other.session_)), fd_(std::exchange(other.fd_, -1)) {}
RaftTlsSession& RaftTlsSession::operator=(RaftTlsSession&& other) noexcept {
    if (this != &other) {
        reset();
        session_ = std::move(other.session_);
        fd_ = std::exchange(other.fd_, -1);
    }
    return *this;
}
void RaftTlsSession::reset() noexcept {
    session_.reset();
    if (fd_ >= 0) ::close(fd_);
    fd_ = -1;
}
void RaftTlsSession::handshake(bool server_side) {
    if (!session_) throw std::logic_error("Raft TLS session is not initialized");
    const int result = server_side ? SSL_accept(session_.get()) : SSL_connect(session_.get());
    if (result != 1) throw std::runtime_error(openssl_error("Raft TLS handshake failed"));
}
int RaftTlsSession::read(void* buffer, int length) {
    if (!session_ || !buffer || length <= 0) throw std::invalid_argument("invalid Raft TLS read");
    const int result = SSL_read(session_.get(), buffer, length);
    if (result <= 0) throw std::runtime_error(openssl_error("Raft TLS read failed"));
    return result;
}
int RaftTlsSession::write(const void* buffer, int length) {
    if (!session_ || !buffer || length <= 0) throw std::invalid_argument("invalid Raft TLS write");
    const int result = SSL_write(session_.get(), buffer, length);
    if (result <= 0) throw std::runtime_error(openssl_error("Raft TLS write failed"));
    return result;
}
X509* RaftTlsSession::peer_certificate() const {
    if (!session_) throw std::logic_error("Raft TLS session is not initialized");
    X509* certificate = SSL_get_peer_certificate(session_.get());
    if (!certificate) throw std::runtime_error("Raft TLS peer did not provide a certificate");
    return certificate;
}
} // namespace shardkv::replication
