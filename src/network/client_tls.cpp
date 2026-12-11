#include "shardkv/network/client_tls.hpp"

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <array>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace shardkv::network {
namespace {
std::string ssl_error(const char* what) {
    const auto code = ERR_get_error();
    if (!code) return what;
    std::array<char,256> text{};
    ERR_error_string_n(code,text.data(),text.size());
    return std::string(what)+": "+text.data();
}
void readable_file(const std::filesystem::path& p,const char* label) {
    struct stat st{};
    if(p.empty()||::stat(p.c_str(),&st)!=0||!S_ISREG(st.st_mode)||::access(p.c_str(),R_OK)!=0)
        throw std::invalid_argument(std::string("client TLS ")+label+" must be a readable regular file");
}
void check_private_key_file(const std::filesystem::path& p) {
    struct stat st{};
    if(::lstat(p.c_str(),&st)!=0||!S_ISREG(st.st_mode)||st.st_uid!=::geteuid()||
       (st.st_mode&0077)!=0||st.st_nlink!=1||::access(p.c_str(),R_OK)!=0)
        throw std::invalid_argument("client TLS private key must be owned by this user, mode 0600 or stricter, and have one hard link");
}
}

std::optional<ClientTlsConfig> ClientTlsConfig::from_environment() {
    const char* ca=std::getenv("SHARDKV_CLIENT_TLS_CA");
    const char* cert=std::getenv("SHARDKV_CLIENT_TLS_CERT");
    const char* key=std::getenv("SHARDKV_CLIENT_TLS_KEY");
    const char* crl=std::getenv("SHARDKV_CLIENT_TLS_CRL");
    const char* required=std::getenv("SHARDKV_CLIENT_REQUIRE_MTLS");
    if(required&&*required&&std::string(required)!="0"&&std::string(required)!="1")
        throw std::invalid_argument("SHARDKV_CLIENT_REQUIRE_MTLS must be 0 or 1");
    const bool require=required&&std::string(required)=="1";
    const bool any=ca||cert||key;
    if(!any) {
        if(require) throw std::invalid_argument("client mTLS is required; configure SHARDKV_CLIENT_TLS_CA, SHARDKV_CLIENT_TLS_CERT, and SHARDKV_CLIENT_TLS_KEY");
        return std::nullopt;
    }
    if(!ca||!*ca||!cert||!*cert||!key||!*key)
        throw std::invalid_argument("client TLS CA, certificate, and private key must be configured together");
    ClientTlsConfig config{ca,cert,key,crl&&*crl?crl:""};
    config.validate();
    return config;
}

void ClientTlsConfig::validate() const {
    readable_file(ca_file,"CA file");
    readable_file(certificate_file,"server certificate");
    if(!crl_file.empty()) readable_file(crl_file,"certificate revocation list");
    check_private_key_file(private_key_file);
    std::unique_ptr<BIO,decltype(&BIO_free)> bio(BIO_new_file(private_key_file.c_str(),"r"),BIO_free);
    if(!bio) throw std::runtime_error(ssl_error("cannot open client TLS private key"));
    std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(
        PEM_read_bio_PrivateKey(bio.get(),nullptr,nullptr,nullptr),EVP_PKEY_free);
    if(!key) throw std::runtime_error(ssl_error("cannot parse client TLS private key"));
    std::unique_ptr<X509,decltype(&X509_free)> cert(nullptr,X509_free);
    std::unique_ptr<BIO,decltype(&BIO_free)> cert_bio(BIO_new_file(certificate_file.c_str(),"r"),BIO_free);
    if(!cert_bio) throw std::runtime_error(ssl_error("cannot open client TLS certificate"));
    cert.reset(PEM_read_bio_X509(cert_bio.get(),nullptr,nullptr,nullptr));
    if(!cert) throw std::runtime_error(ssl_error("cannot parse client TLS certificate"));
    if(X509_check_private_key(cert.get(),key.get())!=1)
        throw std::runtime_error(ssl_error("client TLS certificate/private key mismatch"));
    if(X509_cmp_current_time(X509_get0_notBefore(cert.get()))>=0||
       X509_cmp_current_time(X509_get0_notAfter(cert.get()))<=0)
        throw std::runtime_error("client TLS server certificate is not currently valid");
}

ClientTlsContext::ClientTlsContext(const ClientTlsConfig& config):config_(config) {
    context_=build_context();
}

std::shared_ptr<SSL_CTX> ClientTlsContext::build_context() const {
    config_.validate();
    SSL_CTX* raw=SSL_CTX_new(TLS_server_method());
    if(!raw) throw std::runtime_error(ssl_error("cannot allocate client TLS context"));
    std::shared_ptr<SSL_CTX> context(raw,[](SSL_CTX* p){if(p)SSL_CTX_free(p);});
    if(SSL_CTX_set_min_proto_version(context.get(),TLS1_2_VERSION)!=1)
        throw std::runtime_error(ssl_error("cannot set client TLS minimum version"));
    SSL_CTX_set_options(context.get(),SSL_OP_NO_COMPRESSION|SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_verify_depth(context.get(),4);
    SSL_CTX_set_verify(context.get(),SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT,nullptr);
    X509_VERIFY_PARAM_set_purpose(SSL_CTX_get0_param(context.get()),X509_PURPOSE_SSL_CLIENT);
    if(SSL_CTX_load_verify_locations(context.get(),config_.ca_file.c_str(),nullptr)!=1)
        throw std::runtime_error(ssl_error("cannot load client trust CA"));
    if(!config_.crl_file.empty()) {
        if(SSL_CTX_load_verify_locations(context.get(),config_.crl_file.c_str(),nullptr)!=1)
            throw std::runtime_error(ssl_error("cannot load client certificate revocation list"));
        if(X509_STORE_set_flags(SSL_CTX_get_cert_store(context.get()),
                X509_V_FLAG_CRL_CHECK|X509_V_FLAG_CRL_CHECK_ALL)!=1)
            throw std::runtime_error(ssl_error("cannot enable client certificate revocation checks"));
    }
    if(SSL_CTX_use_certificate_chain_file(context.get(),config_.certificate_file.c_str())!=1)
        throw std::runtime_error(ssl_error("cannot load client TLS server certificate chain"));
    if(SSL_CTX_use_PrivateKey_file(context.get(),config_.private_key_file.c_str(),SSL_FILETYPE_PEM)!=1||
       SSL_CTX_check_private_key(context.get())!=1)
        throw std::runtime_error(ssl_error("cannot load or validate client TLS server private key"));
    return context;
}

std::shared_ptr<SSL_CTX> ClientTlsContext::snapshot() const {
    std::lock_guard lock(mutex_);
    return context_;
}

SSL_CTX* ClientTlsContext::native_handle() const noexcept {
    std::lock_guard lock(mutex_);
    return context_.get();
}

void ClientTlsContext::reload() {
    auto replacement=build_context();
    std::lock_guard lock(mutex_);
    context_.swap(replacement);
}

ClientIdentity verify_client_identity(SSL* session) {
    if(!session||SSL_get_verify_result(session)!=X509_V_OK)
        throw std::runtime_error("client certificate chain validation failed");
    std::unique_ptr<X509,decltype(&X509_free)> cert(SSL_get_peer_certificate(session),X509_free);
    if(!cert) throw std::runtime_error("client certificate is required");
    GENERAL_NAMES* raw=static_cast<GENERAL_NAMES*>(
        X509_get_ext_d2i(cert.get(),NID_subject_alt_name,nullptr,nullptr));
    if(!raw) throw std::runtime_error("client certificate must contain a URI SAN identity");
    struct NamesDeleter { void operator()(GENERAL_NAMES* p) const noexcept { GENERAL_NAMES_free(p); } };
    std::unique_ptr<GENERAL_NAMES,NamesDeleter> names(raw);
    bool found=false;
    ClientIdentity identity{ClientRole::Reader,{}};
    for(int i=0;i<sk_GENERAL_NAME_num(names.get());++i) {
        const auto* name=sk_GENERAL_NAME_value(names.get(),i);
        if(name->type!=GEN_URI) continue;
        const auto* uri=name->d.uniformResourceIdentifier;
        const auto* bytes=ASN1_STRING_get0_data(uri);
        const int len=ASN1_STRING_length(uri);
        if(len<=0||std::memchr(bytes,'\0',static_cast<std::size_t>(len)))
            throw std::runtime_error("client certificate contains malformed URI SAN");
        const std::string value(reinterpret_cast<const char*>(bytes),static_cast<std::size_t>(len));
        constexpr std::string_view prefix="spiffe://shardkv/client/";
        if(value.rfind(prefix,0)!=0) continue;
        const auto slash=value.find('/',prefix.size());
        if(slash==std::string::npos||slash==prefix.size()||slash+1>=value.size()||
           value.find('/',slash+1)!=std::string::npos)
            throw std::runtime_error("client identity SAN must be spiffe://shardkv/client/<role>/<id>");
        const auto role=value.substr(prefix.size(),slash-prefix.size());
        const auto subject=value.substr(slash+1);
        for(unsigned char c:subject) {
            if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='_'||c=='-'))
                throw std::runtime_error("client identity contains unsupported characters");
        }
        if(found) throw std::runtime_error("client certificate contains multiple client identity SANs");
        if(role=="reader") identity.role=ClientRole::Reader;
        else if(role=="writer") identity.role=ClientRole::Writer;
        else if(role=="admin") identity.role=ClientRole::Admin;
        else throw std::runtime_error("client certificate specifies an unknown role");
        identity.subject=subject;
        found=true;
    }
    if(!found) throw std::runtime_error("client certificate lacks a trusted ShardKV client URI SAN");
    return identity;
}

bool authorize_client_command(ClientRole role,const std::string& command) {
    if(command=="PING"||command=="GET"||command=="INFO") return true;
    if(role==ClientRole::Writer||role==ClientRole::Admin)
        if(command=="SET"||command=="DELETE") return true;
    return role==ClientRole::Admin&&command=="FLUSH";
}
} // namespace shardkv::network
