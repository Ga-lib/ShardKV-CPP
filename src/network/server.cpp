#include "shardkv/network/protocol.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstdlib>
#include <iostream>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace {
void serve_client(int client, shardkv::Engine& engine) {
    std::string pending;
    char buffer[4096];
    while (true) {
        const auto count = ::recv(client, buffer, sizeof(buffer), 0);
        if (count <= 0) break;
        pending.append(buffer, static_cast<std::size_t>(count));
        if (pending.size() > 1024 * 1024) {
            const std::string error = "ERROR request too large\n";
            ::send(client, error.data(), error.size(), MSG_NOSIGNAL);
            break;
        }
        std::size_t newline;
        while ((newline = pending.find('\n')) != std::string::npos) {
            auto line = pending.substr(0, newline);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            pending.erase(0, newline + 1);
            std::string response;
            try {
                response = shardkv::execute_command(engine, shardkv::parse_command(line));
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
    const std::string directory = argc > 1 ? argv[1] : "./data";
    const int port = argc > 2 ? std::atoi(argv[2]) : 7000;
    if (port < 1 || port > 65535) {
        std::cerr << "port must be between 1 and 65535\n";
        return 2;
    }

    try {
        shardkv::Engine engine(directory);
        const int listener = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listener < 0) throw std::runtime_error("socket creation failed");
        int reuse = 1;
        ::setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_ANY);
        address.sin_port = htons(static_cast<std::uint16_t>(port));
        if (::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0 ||
            ::listen(listener, 128) < 0) {
            ::close(listener);
            throw std::runtime_error("bind/listen failed");
        }
        std::cout << "ShardKV listening on port " << port << std::endl;
        while (true) {
            const int client = ::accept(listener, nullptr, nullptr);
            if (client < 0) {
                if (errno == EINTR) continue;
                std::cerr << "accept failed\n";
                continue;
            }
            std::thread(serve_client, client, std::ref(engine)).detach();
        }
    } catch (const std::exception& ex) {
        std::cerr << "fatal: " << ex.what() << '\n';
        return 1;
    }
}
