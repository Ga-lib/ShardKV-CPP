#include "shardkv/network/backend_tls.hpp"

#include <openssl/ssl.h>
#include <cstdlib>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <sys/socket.h>
#include <unistd.h>

namespace {
void require(bool value,const char* message){if(!value)throw std::runtime_error(message);}
void run(const std::string& command){if(std::system(command.c_str())!=0)throw std::runtime_error("OpenSSL backend test certificate generation failed");}
}
int main(){
    (void)::signal(SIGPIPE,SIG_IGN);
    const auto root=std::filesystem::temp_directory_path()/("shardkv-backend-tls-"+std::to_string(::getpid()));
    try {
        std::filesystem::create_directories(root);
        const auto ca_key=root/"ca.key",ca_cert=root/"ca.crt";
        const auto gateway_key=root/"gateway.key",gateway_csr=root/"gateway.csr",gateway_cert=root/"gateway.crt";
        const auto backend_key=root/"backend.key",backend_csr=root/"backend.csr",backend_cert=root/"backend.crt";
        const auto other_key=root/"other.key",other_csr=root/"other.csr",other_cert=root/"other.crt";
        const auto gateway_ext=root/"gateway.ext",backend_ext=root/"backend.ext",other_ext=root/"other.ext";
        run("openssl req -x509 -newkey rsa:2048 -nodes -keyout "+ca_key.string()+
            " -out "+ca_cert.string()+" -days 2 -subj /CN=ShardKV-Backend-Test-CA >/dev/null 2>&1");
        auto issue=[&](const std::filesystem::path& key,const std::filesystem::path& csr,
                       const std::filesystem::path& cert,const std::filesystem::path& ext,
                       const std::string& cn,const std::string& san,const std::string& usage) {
            run("openssl req -newkey rsa:2048 -nodes -keyout "+key.string()+" -out "+csr.string()+
                " -subj /CN="+cn+" >/dev/null 2>&1");
            {std::ofstream f(ext);f<<"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage="<<usage<<"\nsubjectAltName=URI:"<<san<<"\n";}
            run("openssl x509 -req -in "+csr.string()+" -CA "+ca_cert.string()+" -CAkey "+ca_key.string()+
                " -CAcreateserial -out "+cert.string()+" -days 2 -sha256 -extfile "+ext.string()+" >/dev/null 2>&1");
        };
        issue(gateway_key,gateway_csr,gateway_cert,gateway_ext,"gateway",
              "spiffe://shardkv/client/admin/gateway","clientAuth");
        issue(backend_key,backend_csr,backend_cert,backend_ext,"backend",
              "spiffe://shardkv/backend/node-a","serverAuth");
        issue(other_key,other_csr,other_cert,other_ext,"other",
              "spiffe://shardkv/backend/node-b","serverAuth");
        run("chmod 600 "+gateway_key.string()+" "+backend_key.string()+" "+other_key.string());

        shardkv::network::BackendTlsConfig config{ca_cert,gateway_cert,gateway_key};
        // A configured CRL must be present and readable; silently ignoring a
        // missing revocation database would turn revocation into fail-open.
        {
            shardkv::network::BackendTlsConfig crl_config{ca_cert,gateway_cert,gateway_key,root/"missing.crl"};
            bool missing_crl_rejected=false;
            try { crl_config.validate(); } catch(const std::exception&) { missing_crl_rejected=true; }
            require(missing_crl_rejected,"configured but unavailable backend CRL must be rejected");
        }
        shardkv::network::BackendTlsContext client_context(config);
        {
            const auto previous=client_context.snapshot();
            client_context.reload();
            const auto current=client_context.snapshot();
            require(previous&&current&&previous.get()!=current.get(),
                    "gateway TLS reload must publish a new context without invalidating existing sessions");
        }
        auto make_server=[&](const std::filesystem::path& cert,const std::filesystem::path& key) {
            SSL_CTX* raw=SSL_CTX_new(TLS_server_method());
            require(raw!=nullptr,"backend server TLS context must allocate");
            std::unique_ptr<SSL_CTX,decltype(&SSL_CTX_free)> ctx(raw,SSL_CTX_free);
            require(SSL_CTX_load_verify_locations(ctx.get(),ca_cert.c_str(),nullptr)==1,"backend must load client CA");
            require(SSL_CTX_use_certificate_chain_file(ctx.get(),cert.c_str())==1,"backend certificate must load");
            require(SSL_CTX_use_PrivateKey_file(ctx.get(),key.c_str(),SSL_FILETYPE_PEM)==1,"backend key must load");
            SSL_CTX_set_verify(ctx.get(),SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT,nullptr);
            return ctx;
        };
        auto server_context=make_server(backend_cert,backend_key);
        auto handshake=[&](bool mismatch) {
            int pair[2]{-1,-1};
            require(::socketpair(AF_UNIX,SOCK_STREAM,0,pair)==0,"backend TLS socketpair must create");
            bool server_ok=false;
            std::exception_ptr server_error;
            std::thread server([&] {
                try {
                    std::unique_ptr<SSL,decltype(&SSL_free)> ssl(SSL_new(server_context.get()),SSL_free);
                    require(ssl&&SSL_set_fd(ssl.get(),pair[1])==1,"backend server session must initialize");
                    require(SSL_accept(ssl.get())==1,"backend must complete mutual TLS");
                    server_ok=true;
                } catch(...) {server_error=std::current_exception();}
                ::close(pair[1]);
            });
            std::exception_ptr client_error;
            try {
                std::unique_ptr<SSL,decltype(&SSL_free)> ssl(SSL_new(client_context.native_handle()),SSL_free);
                require(ssl&&SSL_set_fd(ssl.get(),pair[0])==1,"gateway backend session must initialize");
                require(SSL_connect(ssl.get())==1,"gateway must verify backend CA and complete mTLS");
                bool rejected=false;
                try { shardkv::network::verify_backend_identity(ssl.get(),mismatch?"node-b":"node-a"); }
                catch(const std::exception&) { rejected=true; }
                require(rejected==mismatch,mismatch?"wrong backend node identity must be rejected":"exact backend node identity must be accepted");
            } catch(...) {client_error=std::current_exception();}
            ::close(pair[0]);server.join();
            if(client_error)std::rethrow_exception(client_error);
            if(server_error)std::rethrow_exception(server_error);
            require(server_ok,"backend must authenticate the gateway client certificate");
        };
        handshake(false);
        handshake(true);

        // Generate a real CA CRL that revokes the backend leaf certificate.
        // The gateway must reject it during the TLS chain-validation handshake.
        {
            const auto index=root/"ca-index.txt",serial=root/"ca-serial",crlnumber=root/"ca-crlnumber";
            const auto newcerts=root/"newcerts",ca_config=root/"ca.cnf",crl=root/"revoked.crl";
            std::filesystem::create_directories(newcerts);
            {std::ofstream(index).close();std::ofstream(serial)<<"1000\n";std::ofstream(crlnumber)<<"1000\n";}
            {
                std::ofstream cfg(ca_config);
                cfg<<"[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\n"
                   <<"dir = "<<root.string()<<"\n"
                   <<"database = "<<index.string()<<"\n"
                   <<"new_certs_dir = "<<newcerts.string()<<"\n"
                   <<"certificate = "<<ca_cert.string()<<"\n"
                   <<"private_key = "<<ca_key.string()<<"\n"
                   <<"serial = "<<serial.string()<<"\n"
                   <<"crlnumber = "<<crlnumber.string()<<"\n"
                   <<"default_md = sha256\ndefault_days = 2\ndefault_crl_days = 2\n"
                   <<"policy = policy_any\n[ policy_any ]\ncommonName = supplied\n";
            }
            run("openssl ca -batch -config "+ca_config.string()+" -revoke "+backend_cert.string()+" >/dev/null 2>&1");
            run("openssl ca -batch -config "+ca_config.string()+" -gencrl -out "+crl.string()+" >/dev/null 2>&1");
            shardkv::network::BackendTlsConfig revoked_config{ca_cert,gateway_cert,gateway_key,crl};
            shardkv::network::BackendTlsContext revoked_client(revoked_config);
            int pair[2]{-1,-1};
            require(::socketpair(AF_UNIX,SOCK_STREAM,0,pair)==0,"revocation socketpair must create");
            std::thread revoked_server([&] {
                std::unique_ptr<SSL,decltype(&SSL_free)> ssl(SSL_new(server_context.get()),SSL_free);
                if(ssl&&SSL_set_fd(ssl.get(),pair[1])==1)(void)SSL_accept(ssl.get());
                ::close(pair[1]);
            });
            std::unique_ptr<SSL,decltype(&SSL_free)> ssl(SSL_new(revoked_client.native_handle()),SSL_free);
            require(ssl&&SSL_set_fd(ssl.get(),pair[0])==1,"revocation client session must initialize");
            const int connected=SSL_connect(ssl.get());
            const bool revoked=connected!=1||SSL_get_verify_result(ssl.get())==X509_V_ERR_CERT_REVOKED;
            ::close(pair[0]);revoked_server.join();
            require(revoked,"gateway must reject a CA-signed backend certificate listed in the configured CRL");
        }

        // A raw TCP peer cannot complete the gateway's mandatory TLS handshake.
        {
            int pair[2]{-1,-1};
            require(::socketpair(AF_UNIX,SOCK_STREAM,0,pair)==0,"plaintext negative socketpair must create");
            std::thread raw([&]{char data[8]{};(void)::recv(pair[1],data,sizeof(data),0);(void)::send(pair[1],"PONG\n",5,MSG_NOSIGNAL);::close(pair[1]);});
            std::unique_ptr<SSL,decltype(&SSL_free)> ssl(SSL_new(client_context.native_handle()),SSL_free);
            require(ssl&&SSL_set_fd(ssl.get(),pair[0])==1,"plaintext negative TLS session must initialize");
            require(SSL_connect(ssl.get())!=1,"gateway backend TLS must reject a plaintext-only peer");
            ::close(pair[0]);raw.join();
        }
        const char* names[]={"SHARDKV_GATEWAY_BACKEND_TLS_CA","SHARDKV_GATEWAY_BACKEND_TLS_CERT","SHARDKV_GATEWAY_BACKEND_TLS_KEY"};
        for(const char* name:names)(void)::unsetenv(name);
        bool missing_rejected=false;
        try {(void)shardkv::network::BackendTlsConfig::from_environment();}
        catch(const std::exception&){missing_rejected=true;}
        require(missing_rejected,"gateway must fail startup when backend mTLS credentials are missing");
        std::cout<<"Gateway backend mTLS identity and downgrade tests passed\n";
        std::filesystem::remove_all(root);
        return 0;
    } catch(const std::exception& error) {
        std::cerr<<"Gateway backend TLS test failure: "<<error.what()<<'\n';
        std::filesystem::remove_all(root);
        return 1;
    }
}
