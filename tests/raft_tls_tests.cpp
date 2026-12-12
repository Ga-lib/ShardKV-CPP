#include "shardkv/replication/raft_tls.hpp"
#include "shardkv/replication/raft_rpc.hpp"
#include "shardkv/replication/raft_metadata.hpp"
#include "shardkv/replication/raft_log.hpp"
#include "shardkv/replication/raft_commit_index.hpp"
#include "shardkv/replication/raft_state_machine.hpp"
#include "shardkv/replication/append_entries.hpp"
#include "shardkv/storage/engine.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <exception>
#include <sys/socket.h>
#include <vector>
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

        // A certificate present in the configured CA's CRL must be rejected.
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
            run("openssl ca -batch -config "+ca_config.string()+" -revoke "+cert.string()+" >/dev/null 2>&1");
            run("openssl ca -batch -config "+ca_config.string()+" -gencrl -out "+crl.string()+" >/dev/null 2>&1");
            expect_rejected([&] {
                shardkv::replication::RaftTlsConfig revoked{"n1",ca_cert,cert,key,crl};
                revoked.validate();
            },"Raft TLS configuration must reject a revoked node certificate");
        }

        // Verify opt-in fail-closed deployment mode and all-or-none TLS settings.
        const auto previous_ca = std::getenv("SHARDKV_RAFT_TLS_CA")
            ? std::optional<std::string>(std::getenv("SHARDKV_RAFT_TLS_CA")) : std::nullopt;
        const auto previous_cert = std::getenv("SHARDKV_RAFT_TLS_CERT")
            ? std::optional<std::string>(std::getenv("SHARDKV_RAFT_TLS_CERT")) : std::nullopt;
        const auto previous_key = std::getenv("SHARDKV_RAFT_TLS_KEY")
            ? std::optional<std::string>(std::getenv("SHARDKV_RAFT_TLS_KEY")) : std::nullopt;
        const auto previous_required = std::getenv("SHARDKV_RAFT_REQUIRE_TLS")
            ? std::optional<std::string>(std::getenv("SHARDKV_RAFT_REQUIRE_TLS")) : std::nullopt;
        const auto previous_crl = std::getenv("SHARDKV_RAFT_TLS_CRL")
            ? std::optional<std::string>(std::getenv("SHARDKV_RAFT_TLS_CRL")) : std::nullopt;
        const auto restore_env = [&] {
            const auto restore = [](const char* name, const std::optional<std::string>& value) {
                if (value) (void)::setenv(name, value->c_str(), 1);
                else (void)::unsetenv(name);
            };
            restore("SHARDKV_RAFT_TLS_CA", previous_ca);
            restore("SHARDKV_RAFT_TLS_CERT", previous_cert);
            restore("SHARDKV_RAFT_TLS_KEY", previous_key);
            restore("SHARDKV_RAFT_REQUIRE_TLS", previous_required);
            restore("SHARDKV_RAFT_TLS_CRL", previous_crl);
        };
        try {
            (void)::unsetenv("SHARDKV_RAFT_TLS_CA");
            (void)::unsetenv("SHARDKV_RAFT_TLS_CERT");
            (void)::unsetenv("SHARDKV_RAFT_TLS_KEY");
            (void)::unsetenv("SHARDKV_RAFT_REQUIRE_TLS");
            require(!shardkv::replication::RaftTlsConfig::from_environment("n1"),
                    "TLS should remain optional for local development by default");
            (void)::setenv("SHARDKV_RAFT_REQUIRE_TLS", "1", 1);
            expect_rejected([&] {
                (void)shardkv::replication::RaftTlsConfig::from_environment("n1");
            }, "required TLS mode must reject missing TLS credentials");
            (void)::unsetenv("SHARDKV_RAFT_REQUIRE_TLS");
            (void)::setenv("SHARDKV_RAFT_TLS_CA", ca_cert.c_str(), 1);
            (void)::setenv("SHARDKV_RAFT_TLS_CERT", cert.c_str(), 1);
            (void)::setenv("SHARDKV_RAFT_TLS_KEY", key.c_str(), 1);
            const auto environment_config =
                shardkv::replication::RaftTlsConfig::from_environment("n1");
            require(environment_config.has_value(),
                    "complete TLS environment must produce a TLS configuration");
            (void)::unsetenv("SHARDKV_RAFT_TLS_CERT");
            expect_rejected([&] {
                (void)shardkv::replication::RaftTlsConfig::from_environment("n1");
            }, "partial TLS environment must be rejected");
        } catch (...) {
            restore_env();
            throw;
        }
        restore_env();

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

        int sockets[2]{-1,-1};
        require(::socketpair(AF_UNIX,SOCK_STREAM,0,sockets)==0,
                "TLS integration test socketpair should be created");
        std::exception_ptr server_error;
        std::thread tls_server([&] {
            try {
                shardkv::replication::RaftTlsSession session(server.native_handle(),sockets[1]);
                session.handshake(true);
                std::unique_ptr<X509,decltype(&X509_free)> peer(session.peer_certificate(),X509_free);
                shardkv::replication::verify_raft_certificate_chain(peer.get(),ca_cert);
                shardkv::replication::verify_raft_certificate_identity(peer.get(),"n1");
                char request[4]{};
                require(session.read(request,4)==4 && std::string(request,4)=="ping",
                        "mTLS server should receive the authenticated client payload");
                require(session.write("pong",4)==4,
                        "mTLS server should return the encrypted response");
            } catch(...) { server_error=std::current_exception(); }
        });
        {
            shardkv::replication::RaftTlsSession session(client.native_handle(),sockets[0]);
            session.handshake(false);
            std::unique_ptr<X509,decltype(&X509_free)> peer(session.peer_certificate(),X509_free);
            shardkv::replication::verify_raft_certificate_chain(peer.get(),ca_cert);
            shardkv::replication::verify_raft_certificate_identity(peer.get(),"n1");
            require(session.write("ping",4)==4,
                    "mTLS client should send an encrypted request");
            char response[4]{};
            require(session.read(response,4)==4 && std::string(response,4)=="pong",
                    "mTLS client should receive the encrypted server response");
        }
        tls_server.join();
        if(server_error) std::rethrow_exception(server_error);

        run("openssl req -newkey rsa:2048 -nodes -keyout " + wrong_key.string() +
            " -out " + wrong_csr.string() + " -subj /CN=n2 >/dev/null 2>&1");
        { std::ofstream out(wrong_extensions); out <<
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=clientAuth,serverAuth\nsubjectAltName=URI:spiffe://shardkv/raft/node/n2\n"; }
        run("openssl x509 -req -in " + wrong_csr.string() + " -CA " + ca_cert.string() +
            " -CAkey " + ca_key.string() + " -CAcreateserial -out " + wrong_cert.string() +
            " -days 2 -sha256 -extfile " + wrong_extensions.string() + " >/dev/null 2>&1");
        run("chmod 600 " + wrong_key.string());
        {
            using namespace shardkv::replication;
            RaftTlsConfig peer_config{"n2",ca_cert,wrong_cert,wrong_key};
            RaftTlsContext peer_client(peer_config,RaftTlsRole::Client);
            RaftRpcTlsServerConfig server_tls{server.native_handle(),ca_cert};
            RaftRpcTlsClientConfig client_tls{peer_client.native_handle(),ca_cert,"n1"};

            const auto rpc_root=root/"rpc-mtls";
            std::filesystem::create_directories(rpc_root);
            shardkv::Engine engine(rpc_root/"engine");
            RaftMetadataStore metadata(rpc_root/"metadata.bin");
            RaftLog log(rpc_root/"raft.log");
            RaftCommitIndexStore commit(rpc_root/"commit.bin");
            RaftCommitIndexStore applied(rpc_root/"applied.bin");
            RaftSnapshotStore snapshots(rpc_root/"snapshot.bin");
            RaftSnapshotTransferStore transfers(rpc_root/"snapshot.bin");
            RaftStateMachine machine(engine,applied,snapshots);
            AppendEntriesHandler append(metadata,log,commit,machine);
            RaftNode follower("n1",{"n2"},metadata,log,append);
            RaftRpcServer rpc_server(0,follower,snapshots,&transfers,2,16,&server_tls);
            rpc_server.start();
            const RaftEndpoint endpoint{"127.0.0.1",rpc_server.port()};

            const auto vote=send_request_vote(endpoint,{1,"n2",0,0},&client_tls);
            require(vote.vote_granted&&vote.term==1,
                    "RequestVote should complete over authenticated mTLS");
            AppendEntriesRequest append_request;
            append_request.term=2;append_request.leader_id="n2";
            append_request.entries.push_back({2,"SET beta two"});
            const auto appended=send_append_entries(endpoint,append_request,
                std::chrono::milliseconds(1000),&client_tls);
            require(appended.success&&appended.term==2,
                    "AppendEntries should complete over authenticated mTLS");

            const auto encode_state=[](const std::string& key,const std::string& value) {
                std::vector<std::uint8_t> bytes;
                const auto put32=[&](std::uint32_t n) {
                    for(int shift=24;shift>=0;shift-=8)
                        bytes.push_back(static_cast<std::uint8_t>((n>>shift)&0xffU));
                };
                put32(static_cast<std::uint32_t>(key.size()));
                bytes.insert(bytes.end(),key.begin(),key.end());
                put32(static_cast<std::uint32_t>(value.size()));
                bytes.insert(bytes.end(),value.begin(),value.end());
                return bytes;
            };
            RaftSnapshot direct;
            direct.last_included_index=1;direct.last_included_term=2;
            direct.state=encode_state("alpha","one");
            const auto installed=send_install_snapshot(endpoint,{3,"n2",direct},&client_tls);
            require(installed.success&&installed.term==3&&installed.last_included_index==1,
                    "InstallSnapshot should complete over authenticated mTLS");

            const auto staged_state=encode_state("gamma","three");
            std::uint32_t checksum=0xffffffffU;
            for(const auto byte:staged_state) {
                checksum^=byte;
                for(int bit=0;bit<8;++bit)
                    checksum=(checksum>>1U)^(0xedb88320U&(0U-(checksum&1U)));
            }
            checksum=~checksum;
            SnapshotTransferStatus descriptor{"mtls-transfer",2,2,
                static_cast<std::uint64_t>(staged_state.size()),0,checksum};
            const auto begun=send_begin_snapshot(endpoint,4,"n2",descriptor,&client_tls);
            require(begun.success&&begun.durable_offset==0,
                    "BeginSnapshot should complete over authenticated mTLS");
            const auto chunk=send_snapshot_chunk(endpoint,4,"n2","mtls-transfer",0,
                std::span<const std::uint8_t>(staged_state.data(),staged_state.size()),&client_tls);
            require(chunk.success&&chunk.durable_offset==staged_state.size(),
                    "SnapshotChunk should complete over authenticated mTLS");
            const auto finished=send_finish_snapshot(endpoint,4,"n2","mtls-transfer",&client_tls);
            require(finished.success&&finished.last_included_index==2,
                    "FinishSnapshot should complete over authenticated mTLS");

            expect_rejected([&] {
                (void)send_request_vote(endpoint,{5,"spoof",0,0},&client_tls);
            },"peer certificate SAN must match the node ID claimed by RequestVote");
            rpc_server.stop();
        }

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
