#include "shardkv/network/client_tls.hpp"

#include <openssl/ssl.h>
#include <cstdlib>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
void require(bool value,const char* message){if(!value)throw std::runtime_error(message);}
void run(const std::string& command){if(std::system(command.c_str())!=0)throw std::runtime_error("OpenSSL test certificate generation failed");}
}
int main(){
    // TLS peers may send a fatal alert after the opposite socket has closed.
    // Treat that expected test teardown condition as an OpenSSL I/O error.
    (void)::signal(SIGPIPE,SIG_IGN);
    const auto root=std::filesystem::temp_directory_path()/("shardkv-client-tls-"+std::to_string(::getpid()));
    try {
        std::filesystem::create_directories(root);
        const auto ca_key=root/"ca.key",ca_cert=root/"ca.crt";
        const auto server_key=root/"server.key",server_csr=root/"server.csr",server_cert=root/"server.crt";
        const auto client_key=root/"client.key",client_csr=root/"client.csr",client_cert=root/"client.crt";
        const auto server_ext=root/"server.ext",client_ext=root/"client.ext";
        run("openssl req -x509 -newkey rsa:2048 -nodes -keyout "+ca_key.string()+
            " -out "+ca_cert.string()+" -days 2 -subj /CN=ShardKV-Client-Test-CA >/dev/null 2>&1");
        run("openssl req -newkey rsa:2048 -nodes -keyout "+server_key.string()+
            " -out "+server_csr.string()+" -subj /CN=localhost >/dev/null 2>&1");
        {std::ofstream f(server_ext);f<<"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n";}
        run("openssl x509 -req -in "+server_csr.string()+" -CA "+ca_cert.string()+
            " -CAkey "+ca_key.string()+" -CAcreateserial -out "+server_cert.string()+
            " -days 2 -sha256 -extfile "+server_ext.string()+" >/dev/null 2>&1");
        run("openssl req -newkey rsa:2048 -nodes -keyout "+client_key.string()+
            " -out "+client_csr.string()+" -subj /CN=reader-01 >/dev/null 2>&1");
        {std::ofstream f(client_ext);f<<"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:spiffe://shardkv/client/reader/reader-01\n";}
        run("openssl x509 -req -in "+client_csr.string()+" -CA "+ca_cert.string()+
            " -CAkey "+ca_key.string()+" -CAcreateserial -out "+client_cert.string()+
            " -days 2 -sha256 -extfile "+client_ext.string()+" >/dev/null 2>&1");
        run("chmod 600 "+server_key.string()+" "+client_key.string());

        shardkv::network::ClientTlsConfig config{ca_cert,server_cert,server_key};
        shardkv::network::ClientTlsContext server(config);
        {
            const auto previous=server.snapshot();
            const auto saved_cert=root/"server.crt.saved";
            std::filesystem::rename(server_cert,saved_cert);
            {std::ofstream invalid(server_cert);invalid<<"not a certificate";}
            bool bad_reload_rejected=false;
            try { server.reload(); } catch(const std::exception&) { bad_reload_rejected=true; }
            require(bad_reload_rejected&&server.snapshot().get()==previous.get(),
                    "failed client TLS reload must retain the previous live context");
            std::filesystem::remove(server_cert);
            std::filesystem::rename(saved_cert,server_cert);
            server.reload();
            require(server.snapshot().get()!=previous.get(),
                    "successful client TLS reload must publish a replacement context");
        }
        SSL_CTX* raw_client=SSL_CTX_new(TLS_client_method());
        require(raw_client!=nullptr,"client TLS context allocation must succeed");
        std::unique_ptr<SSL_CTX,decltype(&SSL_CTX_free)> client(raw_client,SSL_CTX_free);
        require(SSL_CTX_load_verify_locations(client.get(),ca_cert.c_str(),nullptr)==1,"client must load test CA");
        require(SSL_CTX_use_certificate_chain_file(client.get(),client_cert.c_str())==1,"client certificate must load");
        require(SSL_CTX_use_PrivateKey_file(client.get(),client_key.c_str(),SSL_FILETYPE_PEM)==1,"client key must load");
        SSL_CTX_set_verify(client.get(),SSL_VERIFY_PEER,nullptr);
        int sockets[2]{-1,-1};
        require(::socketpair(AF_UNIX,SOCK_STREAM,0,sockets)==0,"socketpair must be created");
        std::exception_ptr server_error;
        std::thread peer([&]{
            try {
                std::unique_ptr<SSL,decltype(&SSL_free)> ssl(SSL_new(server.native_handle()),SSL_free);
                require(ssl&&SSL_set_fd(ssl.get(),sockets[1])==1,"server SSL session must initialize");
                require(SSL_accept(ssl.get())==1,"server must complete mTLS handshake");
                const auto identity=shardkv::network::verify_client_identity(ssl.get());
                require(identity.role==shardkv::network::ClientRole::Reader&&identity.subject=="reader-01",
                        "certificate URI SAN must resolve the authenticated reader identity");
                char request[4]{};
                require(SSL_read(ssl.get(),request,4)==4&&std::string(request,4)=="PING",
                        "server must receive encrypted client payload");
                require(SSL_write(ssl.get(),"PONG",4)==4,"server must send encrypted response");
            }catch(...){server_error=std::current_exception();}
            ::close(sockets[1]);
        });
        std::exception_ptr client_error;
        try {
            std::unique_ptr<SSL,decltype(&SSL_free)> ssl(SSL_new(client.get()),SSL_free);
            require(ssl&&SSL_set_fd(ssl.get(),sockets[0])==1,"client SSL session must initialize");
            require(SSL_set1_host(ssl.get(),"localhost")==1,"client hostname verification must configure");
            require(SSL_connect(ssl.get())==1,"client must verify server certificate");
            require(SSL_write(ssl.get(),"PING",4)==4,"client must send encrypted request");
            char response[4]{};
            require(SSL_read(ssl.get(),response,4)==4&&std::string(response,4)=="PONG",
                    "client must receive encrypted response");
        } catch(...) { client_error=std::current_exception(); }
        ::close(sockets[0]);
        peer.join();
        if(client_error)std::rethrow_exception(client_error);
        if(server_error)std::rethrow_exception(server_error);

        // The mTLS listener must reject certificate-free TLS and raw plaintext.
        {
            SSL_CTX* raw=SSL_CTX_new(TLS_client_method());
            require(raw!=nullptr,"anonymous TLS client context must allocate");
            std::unique_ptr<SSL_CTX,decltype(&SSL_CTX_free)> anonymous(raw,SSL_CTX_free);
            SSL_CTX_set_verify(anonymous.get(),SSL_VERIFY_NONE,nullptr);
            auto rejected=[&](bool plaintext) {
                int pair[2]{-1,-1};
                require(::socketpair(AF_UNIX,SOCK_STREAM,0,pair)==0,"negative TLS socketpair must create");
                timeval timeout{3,0};
                (void)::setsockopt(pair[0],SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
                (void)::setsockopt(pair[1],SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
                bool accepted=false;
                std::thread server_thread([&] {
                    std::unique_ptr<SSL,decltype(&SSL_free)> session(SSL_new(server.native_handle()),SSL_free);
                    if(session&&SSL_set_fd(session.get(),pair[1])==1) accepted=SSL_accept(session.get())==1;
                    ::close(pair[1]);
                });
                if(plaintext) {
                    (void)::send(pair[0],"PING\n",5,MSG_NOSIGNAL);
                    (void)::shutdown(pair[0],SHUT_WR);
                } else {
                    std::unique_ptr<SSL,decltype(&SSL_free)> session(SSL_new(anonymous.get()),SSL_free);
                    if(session&&SSL_set_fd(session.get(),pair[0])==1) (void)SSL_connect(session.get());
                }
                ::close(pair[0]);
                server_thread.join();
                require(!accepted,plaintext?"TLS listener must reject plaintext":"TLS listener must reject missing client certificate");
            };
            rejected(false);
            rejected(true);
        }

        using shardkv::network::ClientRole;
        require(shardkv::network::authorize_client_command(ClientRole::Reader,"GET"),"reader may GET");
        require(shardkv::network::authorize_client_command(ClientRole::Reader,"INFO"),"reader may INFO");
        require(!shardkv::network::authorize_client_command(ClientRole::Reader,"SET"),"reader may not SET");
        require(!shardkv::network::authorize_client_command(ClientRole::Reader,"FLUSH"),"reader may not FLUSH");
        require(shardkv::network::authorize_client_command(ClientRole::Writer,"SET"),"writer may SET");
        require(shardkv::network::authorize_client_command(ClientRole::Writer,"DELETE"),"writer may DELETE");
        require(!shardkv::network::authorize_client_command(ClientRole::Writer,"FLUSH"),"writer may not FLUSH");
        require(shardkv::network::authorize_client_command(ClientRole::Admin,"FLUSH"),"admin may FLUSH");
        require(!shardkv::network::authorize_client_command(ClientRole::Admin,"CONFIG"),"unknown commands are denied");

        const auto previous=std::getenv("SHARDKV_CLIENT_REQUIRE_MTLS")?
            std::optional<std::string>(std::getenv("SHARDKV_CLIENT_REQUIRE_MTLS")):std::nullopt;
        (void)::setenv("SHARDKV_CLIENT_REQUIRE_MTLS","1",1);
        bool failed_closed=false;
        try{(void)shardkv::network::ClientTlsConfig::from_environment();}
        catch(const std::exception&){failed_closed=true;}
        if(previous)(void)::setenv("SHARDKV_CLIENT_REQUIRE_MTLS",previous->c_str(),1);
        else (void)::unsetenv("SHARDKV_CLIENT_REQUIRE_MTLS");
        require(failed_closed,"required mTLS must fail closed without credentials");
        std::cout<<"Client mTLS and authorization tests passed\n";
        std::filesystem::remove_all(root);
        return 0;
    }catch(const std::exception& error){
        std::cerr<<"Client TLS test failure: "<<error.what()<<'\n';
        std::filesystem::remove_all(root);
        return 1;
    }
}
