#include "shardkv/replication/raft_tls.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace {
void require(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}
void run(const std::string& command) {
    if (std::system(command.c_str()) != 0)
        throw std::runtime_error("OpenSSL test certificate generation failed");
}
void expect_rejected(const auto& fn, const char* message) {
    bool rejected = false;
    try { fn(); } catch (const std::exception&) { rejected = true; }
    require(rejected, message);
}
}

int main() {
    const auto root = std::filesystem::temp_directory_path() /
        ("shardkv-raft-tls-" + std::to_string(::getpid()));
    try {
        std::filesystem::create_directories(root);
        const auto ca_key = root / "ca.key";
        const auto ca_cert = root / "ca.crt";
        const auto key = root / "node.key";
        const auto csr = root / "node.csr";
        const auto cert = root / "node.crt";
        const auto extensions = root / "node.ext";
        const auto wrong_key = root / "wrong.key";
        const auto wrong_csr = root / "wrong.csr";
        const auto wrong_cert = root / "wrong.crt";
        const auto wrong_extensions = root / "wrong.ext";
        run("openssl req -x509 -newkey rsa:2048 -nodes -keyout " + ca_key.string() +
            " -out " + ca_cert.string() + " -days 2 -subj /CN=ShardKV-Test-CA >/dev/null 2>&1");
        run("openssl req -newkey rsa:2048 -nodes -keyout " + key.string() +
            " -out " + csr.string() + " -subj /CN=n1 >/dev/null 2>&1");
        { std::ofstream out(extensions); out <<
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=clientAuth,serverAuth\nsubjectAltName=URI:spiffe://shardkv/raft/node/n1\n"; }
        run("openssl x509 -req -in " + csr.string() + " -CA " + ca_cert.string() +
            " -CAkey " + ca_key.string() + " -CAcreateserial -out " + cert.string() +
            " -days 2 -sha256 -extfile " + extensions.string() + " >/dev/null 2>&1");
        run("chmod 600 " + key.string());

        shardkv::replication::RaftTlsConfig config{"n1", ca_cert, cert, key};
        config.validate();
        auto certificate = std::unique_ptr<X509, decltype(&X509_free)>(
            shardkv::replication::load_raft_certificate(cert), X509_free);
        shardkv::replication::verify_raft_certificate_chain(certificate.get(), ca_cert);
        shardkv::replication::verify_raft_certificate_identity(certificate.get(), "n1");
        expect_rejected([&] {
            shardkv::replication::verify_raft_certificate_identity(certificate.get(), "n2");
        }, "certificate with another node SAN must be rejected");
        shardkv::replication::RaftTlsContext client(config, shardkv::replication::RaftTlsRole::Client);
        shardkv::replication::RaftTlsContext server(config, shardkv::replication::RaftTlsRole::Server);
        require(client.native_handle() != nullptr && server.native_handle() != nullptr,
                "client and server TLS contexts should be created");

        run("openssl req -newkey rsa:2048 -nodes -keyout " + wrong_key.string() +
            " -out " + wrong_csr.string() + " -subj /CN=n2 >/dev/null 2>&1");
        { std::ofstream out(wrong_extensions); out <<
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=clientAuth,serverAuth\nsubjectAltName=URI:spiffe://shardkv/raft/node/n2\n"; }
        run("openssl x509 -req -in " + wrong_csr.string() + " -CA " + ca_cert.string() +
            " -CAkey " + ca_key.string() + " -CAcreateserial -out " + wrong_cert.string() +
            " -days 2 -sha256 -extfile " + wrong_extensions.string() + " >/dev/null 2>&1");
        run("chmod 600 " + wrong_key.string());
        auto mismatched = config;
        mismatched.certificate_file = wrong_cert;
        expect_rejected([&] { mismatched.validate(); },
                        "certificate SAN for another node must fail configuration validation");
        auto wrong_pair = config;
        wrong_pair.private_key_file = wrong_key;
        expect_rejected([&] { wrong_pair.validate(); },
                        "certificate and private key mismatch must fail configuration validation");
        auto missing_ca = config;
        missing_ca.ca_file = root / "missing-ca.pem";
        expect_rejected([&] { missing_ca.validate(); },
                        "missing CA file must fail configuration validation");
        auto insecure_key = config;
        run("chmod 644 " + key.string());
        expect_rejected([&] { insecure_key.validate(); },
                        "group/world-readable private key must be rejected");

        std::cout << "Raft TLS foundation tests passed\n";
        std::filesystem::remove_all(root);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Raft TLS test failure: " << error.what() << '\n';
        std::filesystem::remove_all(root);
        return 1;
    }
}
