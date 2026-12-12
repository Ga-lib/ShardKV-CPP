#include "shardkv/network/backend_tls.hpp"

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <array>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace shardkv::network {
namespace {
std::string ssl_error(const char* what) {
    const auto code=ERR_get_error();
    if(!code) return what;
    std::array<char,256> message{};
    ERR_error_string_n(code,message.data(),message.size());
    return std::string(what)+": "+message.data();
}
void readable_file(const std::filesystem::path& path,const char* label) {
    struct stat st{};
    if(path.empty()||::stat(path.c_str(),&st)!=0||!S_ISREG(st.st_mode)||::access(path.c_str(),R_OK)!=0)
        throw std::invalid_argument(std::string("gateway backend TLS ")+label+" must be a readable regular file");
}
void check_private_key_file(const std::filesystem::path& path) {
    struct stat st{};
    if(::lstat(path.c_str(),&st)!=0||!S_ISREG(st.st_mode)||st.st_uid!=::geteuid()||
       (st.st_mode&0077)!=0||st.st_nlink!=1||::access(path.c_str(),R_OK)!=0)
        throw std::invalid_argument("gateway backend TLS private key must be owned by this user, mode 0600 or stricter, and have one hard link");
}
}

BackendTlsConfig BackendTlsConfig::from_environment() {
    const char* ca=std::getenv("SHARDKV_GATEWAY_BACKEND_TLS_CA");
    const char* cert=std::getenv("SHARDKV_GATEWAY_BACKEND_TLS_CERT");
    const char* key=std::getenv("SHARDKV_GATEWAY_BACKEND_TLS_KEY");
    if(!ca||!*ca||!cert||!*cert||!key||!*key)
        throw std::invalid_argument("gateway backend mTLS is mandatory; configure SHARDKV_GATEWAY_BACKEND_TLS_CA, SHARDKV_GATEWAY_BACKEND_TLS_CERT, and SHARDKV_GATEWAY_BACKEND_TLS_KEY");
    const char* crl=std::getenv("SHARDKV_GATEWAY_BACKEND_TLS_CRL");
    BackendTlsConfig config{ca,cert,key,crl&&*crl?crl:""};
    config.validate();
    return config;
}

void BackendTlsConfig::validate() const {
    readable_file(ca_file,"CA file");
    readable_file(certificate_file,"client certificate");
    if(!crl_file.empty()) readable_file(crl_file,"certificate revocation list");
    check_private_key_file(this->private_key_file);
    std::unique_ptr<BIO,decltype(&BIO_free)> key_bio(BIO_new_file(private_key_file.c_str(),"r"),BIO_free);
    if(!key_bio) throw std::runtime_error(ssl_error("cannot open gateway backend TLS private key"));
    std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(PEM_read_bio_PrivateKey(key_bio.get(),nullptr,nullptr,nullptr),EVP_PKEY_free);
    if(!key) throw std::runtime_error(ssl_error("cannot parse gateway backend TLS private key"));
    std::unique_ptr<BIO,decltype(&BIO_free)> cert_bio(BIO_new_file(certificate_file.c_str(),"r"),BIO_free);
    if(!cert_bio) throw std::runtime_error(ssl_error("cannot open gateway backend TLS certificate"));
    std::unique_ptr<X509,decltype(&X509_free)> cert(PEM_read_bio_X509(cert_bio.get(),nullptr,nullptr,nullptr),X509_free);
    if(!cert) throw std::runtime_error(ssl_error("cannot parse gateway backend TLS certificate"));
    if(X509_check_private_key(cert.get(),key.get())!=1)
        throw std::runtime_error(ssl_error("gateway backend TLS certificate/private key mismatch"));
    if(X509_cmp_current_time(X509_get0_notBefore(cert.get()))>=0||X509_cmp_current_time(X509_get0_notAfter(cert.get()))<=0)
        throw std::runtime_error("gateway backend TLS client certificate is not currently valid");
}

BackendTlsContext::BackendTlsContext(const BackendTlsConfig& config):config_(config) {
    context_=build_context();
}

std::shared_ptr<SSL_CTX> BackendTlsContext::build_context() const {
    config_.validate();
    SSL_CTX* raw=SSL_CTX_new(TLS_client_method());
    if(!raw) throw std::runtime_error(ssl_error("cannot allocate gateway backend TLS context"));
    std::shared_ptr<SSL_CTX> context(raw,[](SSL_CTX* p){if(p)SSL_CTX_free(p);});
    if(SSL_CTX_set_min_proto_version(context.get(),TLS1_2_VERSION)!=1)
        throw std::runtime_error(ssl_error("cannot set gateway backend TLS minimum version"));
    SSL_CTX_set_options(context.get(),SSL_OP_NO_COMPRESSION|SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_verify_depth(context.get(),4);
    SSL_CTX_set_verify(context.get(),SSL_VERIFY_PEER,nullptr);
    if(SSL_CTX_load_verify_locations(context.get(),config_.ca_file.c_str(),nullptr)!=1)
        throw std::runtime_error(ssl_error("cannot load gateway backend trust CA"));
    if(!config_.crl_file.empty()) {
        if(SSL_CTX_load_verify_locations(context.get(),config_.crl_file.c_str(),nullptr)!=1)
            throw std::runtime_error(ssl_error("cannot load gateway backend certificate revocation list"));
        if(X509_STORE_set_flags(SSL_CTX_get_cert_store(context.get()),
                X509_V_FLAG_CRL_CHECK|X509_V_FLAG_CRL_CHECK_ALL)!=1)
            throw std::runtime_error(ssl_error("cannot enable gateway backend certificate revocation checks"));
    }
    if(SSL_CTX_use_certificate_chain_file(context.get(),config_.certificate_file.c_str())!=1)
        throw std::runtime_error(ssl_error("cannot load gateway backend client certificate chain"));
    if(SSL_CTX_use_PrivateKey_file(context.get(),config_.private_key_file.c_str(),SSL_FILETYPE_PEM)!=1||
       SSL_CTX_check_private_key(context.get())!=1)
        throw std::runtime_error(ssl_error("cannot load or validate gateway backend client private key"));
    return context;
}

std::shared_ptr<SSL_CTX> BackendTlsContext::snapshot() const {
    std::lock_guard lock(mutex_);
    return context_;
}

SSL_CTX* BackendTlsContext::native_handle() const noexcept {
    std::lock_guard lock(mutex_);
    return context_.get();
}

void BackendTlsContext::reload() {
    auto replacement=build_context();
    std::lock_guard lock(mutex_);
    context_.swap(replacement);
}

void verify_backend_identity(SSL* session,const std::string& expected_node_id) {
    if(!session||expected_node_id.empty()||SSL_get_verify_result(session)!=X509_V_OK)
        throw std::runtime_error("gateway backend certificate chain validation failed");
    std::unique_ptr<X509,decltype(&X509_free)> cert(SSL_get_peer_certificate(session),X509_free);
    if(!cert) throw std::runtime_error("gateway backend did not present a certificate");
    GENERAL_NAMES* raw=static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(cert.get(),NID_subject_alt_name,nullptr,nullptr));
    if(!raw) throw std::runtime_error("gateway backend certificate must contain a URI SAN");
    struct NamesDeleter { void operator()(GENERAL_NAMES* p) const noexcept { GENERAL_NAMES_free(p); } };
    std::unique_ptr<GENERAL_NAMES,NamesDeleter> names(raw);
    const std::string expected="spiffe://shardkv/backend/"+expected_node_id;
    unsigned matches=0;
    for(int i=0;i<sk_GENERAL_NAME_num(names.get());++i) {
        const auto* name=sk_GENERAL_NAME_value(names.get(),i);
        if(name->type!=GEN_URI) continue;
        const auto* uri=name->d.uniformResourceIdentifier;
        const auto* bytes=ASN1_STRING_get0_data(uri);
        const int length=ASN1_STRING_length(uri);
        if(length<=0||std::memchr(bytes,'\0',static_cast<std::size_t>(length)))
            throw std::runtime_error("gateway backend certificate contains malformed URI SAN");
        const std::string value(reinterpret_cast<const char*>(bytes),static_cast<std::size_t>(length));
        if(value.rfind("spiffe://shardkv/backend/",0)==0) {
            ++matches;
            if(value!=expected) throw std::runtime_error("gateway backend certificate identity does not match routed node");
        }
    }
    if(matches!=1) throw std::runtime_error("gateway backend certificate must contain exactly one backend URI SAN");
}
} // namespace shardkv::network
