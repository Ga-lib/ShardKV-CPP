#include "shardkv/network/protocol.hpp"
#include "shardkv/replication/leader_node.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <sys/time.h>

namespace {
void serve_client(int client, shardkv::Engine* engine,
                  shardkv::replication::LeaderNode* leader, std::atomic<std::size_t>& active) {
    struct Guard { std::atomic<std::size_t>& count; ~Guard(){ count.fetch_sub(1); } } guard{active};
    timeval timeout{60,0};
    (void)::setsockopt(client,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    std::string pending;
    char buffer[4096];
    while (true) {
        const auto count = ::recv(client, buffer, sizeof(buffer), 0);
        if (count <= 0) break;
        pending.append(buffer, static_cast<std::size_t>(count));
        if (pending.size() > 1024 * 1024) {
            const std::string error = "ERROR request too large\n";
            (void)::send(client, error.data(), error.size(), MSG_NOSIGNAL);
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
                response = leader
                    ? shardkv::execute_command(*leader, command)
                    : shardkv::execute_command(*engine, command);
            } catch (const std::exception& ex) {
                response = std::string("ERROR ") + ex.what();
            }
            response.push_back('\n');
            std::size_t sent = 0;
            while (sent < response.size()) {
                const auto n = ::send(client, response.data() + sent, response.size() - sent, MSG_NOSIGNAL);
                if (n <= 0) { ::close(client); return; }
                sent += static_cast<std::size_t>(n);
            }
        }
    }
    ::close(client);
}
}

int main(int argc, char** argv) {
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
        address.sin_addr.s_addr = htonl(INADDR_ANY);
        address.sin_port = htons(static_cast<std::uint16_t>(port));
        if (::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0 ||
            ::listen(listener, 128) < 0) {
            ::close(listener);
            throw std::runtime_error("bind/listen failed");
        }
        std::cout << "ShardKV listening on port " << port;
        if (leader) std::cout << " with asynchronous follower replication";
        std::cout << std::endl;
        std::atomic<std::size_t> active_clients{0};
        constexpr std::size_t max_clients=256;
        while (true) {
            const int client = ::accept(listener, nullptr, nullptr);
            if (client < 0) {
                if (errno == EINTR) continue;
                std::cerr << "accept failed\n";
                continue;
            }
            if(active_clients.fetch_add(1)>=max_clients) {
                active_clients.fetch_sub(1);
                const std::string busy="ERROR server busy\\n";
                (void)::send(client,busy.data(),busy.size(),MSG_NOSIGNAL);
                ::close(client);
                continue;
            }
            std::thread(serve_client, client, engine.get(), leader.get(),std::ref(active_clients)).detach();
        }
    } catch (const std::exception& ex) {
        std::cerr << "fatal: " << ex.what() << '\n';
        return 1;
    }
}
