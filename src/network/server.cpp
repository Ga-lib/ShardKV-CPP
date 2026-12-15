#include "shardkv/network/protocol.hpp"
#include "shardkv/replication/leader_node.hpp"
#include "shardkv/network/server_runtime.hpp"
#include "shardkv/network/client_tls.hpp"
#include "shardkv/network/production_guard.hpp"
#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <netinet/in.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <sys/time.h>

namespace {
volatile std::sig_atomic_t reload_requested=0;
void handle_reload(int) { reload_requested=1; }
void serve_client(int client, shardkv::Engine* engine,
                  shardkv::replication::LeaderNode* leader,
                  const shardkv::network::ClientTlsContext* client_tls) {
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
    timeval timeout{10,0};
    (void)::setsockopt(client,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    (void)::setsockopt(client,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
    timeout.tv_sec=60;
    (void)::setsockopt(client,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    std::string pending;
    char buffer[4096];
    while (true) {
        const auto count = tls ? SSL_read(tls.get(), buffer, static_cast<int>(sizeof(buffer)))
                               : static_cast<int>(::recv(client, buffer, sizeof(buffer), 0));
        if (count <= 0) break;
        pending.append(buffer, static_cast<std::size_t>(count));
        if (pending.size() > 1024 * 1024) {
            const std::string error = "ERROR request too large\n";
            if (tls) (void)SSL_write(tls.get(), error.data(), static_cast<int>(error.size()));
            else (void)::send(client, error.data(), error.size(), MSG_NOSIGNAL);
            break;
        }
        std::size_t newline;
        while ((newline = pending.find('\n')) != std::string::npos) {
            auto line = pending.substr(0, newline);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            pending.erase(0, newline + 1);
            std::string response;
            try {
                const auto command = shardkv::parse_command(line);
                const auto verb_end = line.find_first_of(" \t");
                const auto verb = line.substr(0, verb_end);
                if (tls && !shardkv::network::authorize_client_command(role, verb))
                    response = "ERROR permission denied";
                else response = leader
                    ? shardkv::execute_command(*leader, command)
                    : shardkv::execute_command(*engine, command);
            } catch (const std::exception& ex) {
                response = std::string("ERROR ") + ex.what();
            }
            response.push_back('\n');
            std::size_t sent = 0;
            while (sent < response.size()) {
                const auto n = tls ? SSL_write(tls.get(), response.data() + sent,
                                                static_cast<int>(response.size() - sent))
                                    : static_cast<int>(::send(client, response.data() + sent,
                                                response.size() - sent, MSG_NOSIGNAL));
                if (n <= 0) {  return; }
                sent += static_cast<std::size_t>(n);
            }
        }
    }
    
}
}

int main(int argc, char** argv) {
    // OpenSSL's socket BIO writes do not use MSG_NOSIGNAL.
    (void)std::signal(SIGPIPE,SIG_IGN);
    if (argc != 1 && argc != 3 && argc != 5) {
        std::cerr << "usage: shardkv-server [data-dir [listen-port [follower-host follower-port]]]\n";
        return 2;
    }
    const std::string directory = argc > 1 ? argv[1] : "./data";
    const int port = argc > 2 ? std::atoi(argv[2]) : 7000;
    if (port < 1 || port > 65535) {
        std::cerr << "port must be between 1 and 65535\n";
        return 2;
    }
    int follower_port = 0;
    if (argc == 5) {
        follower_port = std::atoi(argv[4]);
        if (follower_port < 1 || follower_port > 65535 || std::string(argv[3]).empty()) {
            std::cerr << "invalid follower endpoint\n";
            return 2;
        }
    }

    try {
        std::unique_ptr<shardkv::network::ClientTlsContext> client_tls;
        if (const auto config = shardkv::network::ClientTlsConfig::from_environment())
            client_tls = std::make_unique<shardkv::network::ClientTlsContext>(*config);
        if (shardkv::network::production_mode_enabled()) {
            if (!client_tls || !shardkv::network::environment_is_one("SHARDKV_CLIENT_REQUIRE_MTLS"))
                throw std::runtime_error("production mode requires client mTLS and SHARDKV_CLIENT_REQUIRE_MTLS=1");
            if (!shardkv::network::storage_encryption_key_configured())
                throw std::runtime_error("production mode requires SHARDKV_WAL_KEY_FILE or SHARDKV_WAL_KEYRING_FILE for encrypted storage");
            const char* crl=std::getenv("SHARDKV_CLIENT_TLS_CRL");
            if(!crl||!*crl)
                throw std::runtime_error("production mode requires SHARDKV_CLIENT_TLS_CRL for client certificate revocation");
            if (argc == 5)
                throw std::runtime_error("production mode blocks legacy plaintext follower replication; use the Raft transport");
        }
        std::unique_ptr<shardkv::Engine> engine;
        std::unique_ptr<shardkv::replication::LeaderNode> leader;
        if (argc == 5) {
            leader = std::make_unique<shardkv::replication::LeaderNode>(
                directory, shardkv::replication::Endpoint{
                    argv[3], static_cast<std::uint16_t>(follower_port)});
        } else {
            engine = std::make_unique<shardkv::Engine>(directory);
        }
        const int listener = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listener < 0) throw std::runtime_error("socket creation failed");
        int reuse = 1;
        (void)::setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        sockaddr_in address{};
        address.sin_family = AF_INET;
        // Plaintext development mode is loopback-only; mTLS mode may bind externally.
        address.sin_addr.s_addr = htonl(client_tls ? INADDR_ANY : INADDR_LOOPBACK);
        address.sin_port = htons(static_cast<std::uint16_t>(port));
        if (::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0 ||
            ::listen(listener, 128) < 0) {
            ::close(listener);
            throw std::runtime_error("bind/listen failed");
        }
        std::cout << "ShardKV listening on port " << port;
        if (leader) std::cout << " with asynchronous follower replication";
        std::cout << std::endl;
        shardkv::network::install_shutdown_handlers();
        struct sigaction reload_action{};
        reload_action.sa_handler=handle_reload;
        sigemptyset(&reload_action.sa_mask);
        if(::sigaction(SIGHUP,&reload_action,nullptr)<0)
            throw std::runtime_error("cannot install server SIGHUP reload handler");
        shardkv::network::TcpWorkerPool workers(16,240,[&](int client) {
            serve_client(client,engine.get(),leader.get(),client_tls.get());
        });
        while(!shardkv::network::shutdown_requested) {
            pollfd ready{listener,POLLIN,0};
            const int result=::poll(&ready,1,200);
            if(result<0) {
                if(errno==EINTR) continue;
                const auto failure=errno; ::close(listener);
                throw std::runtime_error(std::string("server poll failed: ")+std::strerror(failure));
            }
            if(reload_requested) {
                reload_requested=0;
                if(client_tls) {
                    try {
                        client_tls->reload();
                        std::cout<<"client TLS credentials, trust roots, and CRL reloaded"<<std::endl;
                    } catch(const std::exception& error) {
                        std::cerr<<"client TLS reload rejected; retaining previous context: "<<error.what()<<std::endl;
                    }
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
                throw std::runtime_error(std::string("server accept failed: ")+std::strerror(failure));
            }
            if(!workers.submit(client)) {
                const std::string busy="ERROR server busy\n";
                (void)::send(client,busy.data(),busy.size(),MSG_NOSIGNAL);
                ::close(client);
            }
        }
        ::close(listener);
        workers.stop();
    } catch (const std::exception& ex) {
        std::cerr << "fatal: " << ex.what() << '\n';
        return 1;
    }
}
