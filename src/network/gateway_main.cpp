#include "shardkv/network/protocol.hpp"
#include "shardkv/routing/partitioner.hpp"
#include "shardkv/network/server_runtime.hpp"
#include "shardkv/network/client_tls.hpp"
#include "shardkv/network/backend_tls.hpp"
#include "shardkv/network/production_guard.hpp"
#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <netdb.h>
#include <poll.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {
using shardkv::routing::Node;
volatile std::sig_atomic_t reload_requested=0;
void handle_reload(int) { reload_requested=1; }

bool send_all(int fd,const std::string& data) {
    std::size_t sent=0;
    while(sent<data.size()) {
        const auto n=::send(fd,data.data()+sent,data.size()-sent,MSG_NOSIGNAL);
        if(n<=0) return false;
        sent+=static_cast<std::size_t>(n);
    }
    return true;
}

std::string forward(const Node& node,const std::string& command,
                    const shardkv::network::BackendTlsContext& backend_tls) {
    auto backend_context=backend_tls.snapshot();
    if(!backend_context) throw std::runtime_error("gateway backend mTLS context is unavailable");
    addrinfo hints{};hints.ai_family=AF_UNSPEC;hints.ai_socktype=SOCK_STREAM;
    addrinfo* addresses=nullptr;
    const auto service=std::to_string(node.port);
    if(::getaddrinfo(node.host.c_str(),service.c_str(),&hints,&addresses)!=0)
        throw std::runtime_error("backend name resolution failed");
    struct Guard {addrinfo* p;~Guard(){if(p)::freeaddrinfo(p);}} guard{addresses};
    for(auto* a=addresses;a;a=a->ai_next) {
        const int fd=::socket(a->ai_family,a->ai_socktype,a->ai_protocol);
        if(fd<0) continue;
        timeval timeout{3,0};
        (void)::setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
        (void)::setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
        if(::connect(fd,a->ai_addr,a->ai_addrlen)!=0) { ::close(fd); continue; }
        std::unique_ptr<SSL,decltype(&SSL_free)> tls(SSL_new(backend_context.get()),SSL_free);
        if(!tls||SSL_set_fd(tls.get(),fd)!=1||SSL_connect(tls.get())!=1) {
            ::close(fd);
            continue;
        }
        try {
            shardkv::network::verify_backend_identity(tls.get(),node.id);
            const std::string request=command+"\n";
            std::size_t sent=0;
            while(sent<request.size()) {
                const int n=SSL_write(tls.get(),request.data()+sent,static_cast<int>(request.size()-sent));
                if(n<=0) throw std::runtime_error("backend TLS request write failed");
                sent+=static_cast<std::size_t>(n);
            }
            std::string response;char buffer[1024];
            while(response.size()<1024*1024) {
                const int n=SSL_read(tls.get(),buffer,static_cast<int>(sizeof(buffer)));
                if(n<=0) break;
                response.append(buffer,static_cast<std::size_t>(n));
                const auto newline=response.find('\n');
                if(newline!=std::string::npos) { response.resize(newline); ::close(fd); return response; }
            }
        } catch(...) {
            ::close(fd);
            throw;
        }
        ::close(fd);
    }
    throw std::runtime_error("backend mTLS connection or identity validation failed");
}

void serve(int client,const shardkv::routing::Partitioner& router,
           const shardkv::network::ClientTlsContext* client_tls,
           const shardkv::network::BackendTlsContext& backend_tls) {
    auto tls_context=client_tls?client_tls->snapshot():std::shared_ptr<SSL_CTX>{};
    std::unique_ptr<SSL, decltype(&SSL_free)> tls(nullptr, SSL_free);
    shardkv::network::ClientRole role = shardkv::network::ClientRole::Admin;
    if (tls_context) {
        timeval handshake_timeout{10,0};
        (void)::setsockopt(client,SOL_SOCKET,SO_RCVTIMEO,&handshake_timeout,sizeof(handshake_timeout));
        (void)::setsockopt(client,SOL_SOCKET,SO_SNDTIMEO,&handshake_timeout,sizeof(handshake_timeout));
        tls.reset(SSL_new(tls_context.get()));
        if (!tls || SSL_set_fd(tls.get(), client) != 1 || SSL_accept(tls.get()) != 1) return;
        try { role = shardkv::network::verify_client_identity(tls.get()).role; }
        catch (...) { return; }
    }
    timeval timeout{60,0};
    (void)::setsockopt(client,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    (void)::setsockopt(client,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
    std::string pending; char buffer[4096];
    while(true) {
        const int n=tls ? SSL_read(tls.get(),buffer,static_cast<int>(sizeof(buffer)))
                        : static_cast<int>(::recv(client,buffer,sizeof(buffer),0));
        if(n<=0) break;
        pending.append(buffer,static_cast<std::size_t>(n));
        if(pending.size()>1024*1024) {
            const std::string error="ERROR request too large\n";
            if(tls) (void)SSL_write(tls.get(),error.data(),static_cast<int>(error.size()));
            else (void)send_all(client,error);
            break;
        }
        std::size_t pos;
        while((pos=pending.find('\n'))!=std::string::npos) {
            auto line=pending.substr(0,pos); pending.erase(0,pos+1);
            if(!line.empty()&&line.back()=='\r') line.pop_back();
            std::string response;
            try {
                const auto command=shardkv::parse_command(line);
                if(command.type==shardkv::Command::Type::Invalid) response="ERROR "+command.error;
                else {
                    const auto verb_end=line.find_first_of(" \t");
                    const auto verb=line.substr(0,verb_end);
                    if(tls && !shardkv::network::authorize_client_command(role,verb))
                        response="ERROR permission denied";
                    else if(command.type==shardkv::Command::Type::Ping) response="PONG";
                    else {
                        const Node* node=nullptr;
                        if(command.type==shardkv::Command::Type::Set||
                           command.type==shardkv::Command::Type::Get||
                           command.type==shardkv::Command::Type::Delete)
                            node=&router.owner(command.key);
                        else node=&router.owner("shardkv-control");
                        response=forward(*node,line,backend_tls);
                    }
                }
            } catch(const std::exception& error) {
                response=std::string("ERROR ")+error.what();
            }
            response.push_back('\n');
            if(tls) {
                std::size_t sent=0;
                while(sent<response.size()) {
                    const int written=SSL_write(tls.get(),response.data()+sent,
                                                static_cast<int>(response.size()-sent));
                    if(written<=0) return;
                    sent+=static_cast<std::size_t>(written);
                }
            } else if(!send_all(client,response)) return;
        }
    }
}

std::vector<Node> read_nodes(const std::string& path) {
    std::ifstream input(path);
    if(!input)throw std::runtime_error("cannot open node configuration");
    std::vector<Node> nodes;std::string line;
    while(std::getline(input,line)) {
        if(line.empty()||line[0]=='#')continue;
        std::istringstream row(line);std::string id,host,port,extra;
        if(!std::getline(row,id,',')||!std::getline(row,host,',')||
           !std::getline(row,port)||row>>extra)
            throw std::runtime_error("invalid node row; expected id,host,port");
        const auto parsed=std::stoi(port);
        if(parsed<1||parsed>65535)throw std::runtime_error("node port is out of range");
        nodes.push_back({id,host,static_cast<std::uint16_t>(parsed)});
    }
    return nodes;
}
}

int main(int argc,char** argv) {
    // OpenSSL's socket BIO writes do not use MSG_NOSIGNAL.
    (void)std::signal(SIGPIPE,SIG_IGN);
    if(argc!=3) {
        std::cerr<<"usage: shardkv-gateway <nodes.csv> <listen-port>\n";
        return 2;
    }
    const int port=std::atoi(argv[2]);
    if(port<1||port>65535){std::cerr<<"listen port must be between 1 and 65535\n";return 2;}
    try {
        const auto backend_tls_config=shardkv::network::BackendTlsConfig::from_environment();
        shardkv::network::BackendTlsContext backend_tls(backend_tls_config);
        std::unique_ptr<shardkv::network::ClientTlsContext> client_tls;
        if (const auto config = shardkv::network::ClientTlsConfig::from_environment())
            client_tls = std::make_unique<shardkv::network::ClientTlsContext>(*config);
        if (shardkv::network::production_mode_enabled()) {
            if (!client_tls || !shardkv::network::environment_is_one("SHARDKV_CLIENT_REQUIRE_MTLS"))
                throw std::runtime_error("production gateway mode also requires inbound client mTLS and SHARDKV_CLIENT_REQUIRE_MTLS=1");
            if (backend_tls_config.crl_file.empty() ||
                !std::getenv("SHARDKV_CLIENT_TLS_CRL") || !*std::getenv("SHARDKV_CLIENT_TLS_CRL"))
                throw std::runtime_error("production gateway mode requires CRLs for backend and inbound client certificate revocation");
        }
        const shardkv::routing::Partitioner router(read_nodes(argv[1]));
        const int listener=::socket(AF_INET,SOCK_STREAM,0);
        if(listener<0)throw std::runtime_error("gateway socket creation failed");
        int reuse=1;(void)::setsockopt(listener,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse));
        sockaddr_in address{};address.sin_family=AF_INET;
        // Plaintext development mode is loopback-only; mTLS mode may bind externally.
        address.sin_addr.s_addr=htonl(client_tls ? INADDR_ANY : INADDR_LOOPBACK);
        address.sin_port=htons(static_cast<std::uint16_t>(port));
        if(::bind(listener,reinterpret_cast<sockaddr*>(&address),sizeof(address))<0||
           ::listen(listener,128)<0){::close(listener);throw std::runtime_error("gateway bind/listen failed");}
        std::cout<<"ShardKV gateway listening on port "<<port<<std::endl;
        shardkv::network::install_shutdown_handlers();
        struct sigaction reload_action{};
        reload_action.sa_handler=handle_reload;
        sigemptyset(&reload_action.sa_mask);
        if(::sigaction(SIGHUP,&reload_action,nullptr)<0)
            throw std::runtime_error("cannot install gateway SIGHUP reload handler");
        shardkv::network::TcpWorkerPool workers(16,240,[&router,&client_tls,&backend_tls](int client) {
            serve(client,router,client_tls.get(),backend_tls);
        });
        while(!shardkv::network::shutdown_requested) {
            pollfd ready{listener,POLLIN,0};
            const int result=::poll(&ready,1,200);
            if(result<0) {
                if(errno==EINTR) continue;
                const auto failure=errno; ::close(listener);
                throw std::runtime_error(std::string("gateway poll failed: ")+std::strerror(failure));
            }
            if(reload_requested) {
                reload_requested=0;
                try {
                    backend_tls.reload();
                    if(client_tls) client_tls->reload();
                    std::cout<<"gateway backend and inbound client TLS credentials, trust roots, and CRLs reloaded"<<std::endl;
                } catch(const std::exception& error) {
                    std::cerr<<"gateway TLS reload rejected; successfully swapped contexts remain active: "<<error.what()<<std::endl;
                }
            }
            if(result==0) continue;
            if(!(ready.revents&POLLIN)) {
                if(ready.revents&(POLLERR|POLLHUP|POLLNVAL)) break;
                continue;
            }
            const int client=::accept(listener,nullptr,nullptr);
            if(client<0) {
                if(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK) continue;
                const auto failure=errno; ::close(listener);
                throw std::runtime_error(std::string("gateway accept failed: ")+std::strerror(failure));
            }
            if(!workers.submit(client)) {
                (void)send_all(client,"ERROR gateway busy\n");
                ::close(client);
            }
        }
        ::close(listener);
        workers.stop();
    } catch(const std::exception& error) {
        std::cerr<<"fatal: "<<error.what()<<'\n';return 1;
    }
}
