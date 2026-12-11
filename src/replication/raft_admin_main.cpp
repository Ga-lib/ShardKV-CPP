#include <sys/socket.h>
#include <sys/un.h>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <unistd.h>

int main(int argc, char** argv) {
    if (argc < 3 || argc > 4) {
        std::cerr << "usage: shardkv-raft-admin <data-dir> <STATUS|LIVE_SNAPSHOT|ADD_LEARNER|LEARNER_STATUS|PROMOTE|REMOVE> [argument]\n";
        return 2;
    }
    try {
        const auto path = (std::filesystem::path(argv[1]) / "raft-admin.sock").string();
        if (path.size() >= sizeof(sockaddr_un{}.sun_path))
            throw std::invalid_argument("admin socket path is too long");
        std::string request = argv[2];
        if (argc == 4) request += " " + std::string(argv[3]);
        else if (request != "STATUS")
            throw std::invalid_argument("this command requires an argument");
        request.push_back('\n');

        const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) throw std::runtime_error("cannot create admin client socket");
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
            const auto error = errno;
            ::close(fd);
            throw std::runtime_error(std::string("cannot connect to local admin socket: ") +
                                     std::strerror(error));
        }
        std::size_t sent = 0;
        while (sent < request.size()) {
            const auto count = ::send(fd, request.data() + sent, request.size() - sent, MSG_NOSIGNAL);
            if (count <= 0) {
                const auto error = errno;
                ::close(fd);
                throw std::runtime_error(std::string("admin request send failed: ") + std::strerror(error));
            }
            sent += static_cast<std::size_t>(count);
        }
        std::string response;
        char buffer[1024];
        while (response.size() < 4096) {
            const auto count = ::recv(fd, buffer, sizeof(buffer), 0);
            if (count <= 0) break;
            response.append(buffer, static_cast<std::size_t>(count));
            if (response.find('\n') != std::string::npos) break;
        }
        ::close(fd);
        if (response.empty()) throw std::runtime_error("admin socket returned no response");
        std::cout << response;
        return response.rfind("OK", 0) == 0 ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }
}
