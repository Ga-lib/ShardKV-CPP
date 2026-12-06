#include "shardkv/network/protocol.hpp"
#include "shardkv/replication/outbox.hpp"
#include "shardkv/replication/replica_log.hpp"
#include "shardkv/replication/transport.hpp"
#include "shardkv/routing/partitioner.hpp"
#include "shardkv/storage/engine.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <chrono>
#include <cerrno>
#include <csignal>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

namespace {
void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}
std::uint16_t unused_port() {
    const int fd=::socket(AF_INET,SOCK_STREAM,0);
    if(fd<0) throw std::runtime_error("test socket failed");
    sockaddr_in addr{}; addr.sin_family=AF_INET; addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK); addr.sin_port=0;
    if(::bind(fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))<0) {::close(fd);throw std::runtime_error("test bind failed");}
    socklen_t size=sizeof(addr);
    if(::getsockname(fd,reinterpret_cast<sockaddr*>(&addr),&size)<0){::close(fd);throw std::runtime_error("getsockname failed");}
    const auto port=ntohs(addr.sin_port); ::close(fd); return port;
}
}

int main() {
    const auto root = std::filesystem::temp_directory_path() / "shardkv-test-data";
    const auto dir = root / "storage";
    const auto replica_dir = root / "replica";
    std::filesystem::remove_all(root);
    pid_t replica_pid=-1;
    try {
        {
            shardkv::Engine engine(dir);
            engine.put("alpha", "one");
            engine.put("space", "two words");
            require(engine.get("alpha") == "one", "GET should return written value");
            engine.flush();
            engine.put("after-flush", "wal-replay");
        }
        {
            shardkv::Engine recovered(dir);
            require(recovered.get("alpha") == "one", "snapshot value should recover");
            require(recovered.get("space") == "two words", "values with spaces should recover");
            require(recovered.get("after-flush") == "wal-replay", "WAL tail should recover");
            recovered.erase("alpha");
        }
        {
            const auto tail_dir=root/"torn-wal";
            {
                shardkv::Engine engine(tail_dir);
                engine.put("before-tail","preserved");
            }
            {
                std::ofstream tail(tail_dir/"wal.log",std::ios::binary|std::ios::app);
                tail.put(static_cast<char>(1));
            }
            {
                shardkv::Engine recovered(tail_dir);
                require(recovered.get("before-tail")=="preserved","valid WAL prefix should recover after a torn tail");
                recovered.put("after-tail","new-record");
            }
            {
                shardkv::Engine recovered(tail_dir);
                require(recovered.get("after-tail")=="new-record","new writes after a torn tail must remain recoverable");
            }
        }
        {
            shardkv::Engine recovered(dir);
            require(!recovered.get("alpha"), "delete should recover");
            const auto parsed = shardkv::parse_command("SET greeting hello world");
            require(parsed.type == shardkv::Command::Type::Set, "SET parser should accept values with spaces");
            require(parsed.value == "hello world", "SET parser should preserve value");
            require(shardkv::execute_command(recovered, shardkv::parse_command("PING")) == "PONG",
                    "PING should return PONG");
        }

        const auto replica_path = replica_dir / "replica.wal";
        {
            shardkv::Engine follower(root / "follower-data");
            shardkv::replication::ReplicaLog replica(replica_path, follower);
            using shardkv::replication::ApplyResult;
            using shardkv::replication::Operation;
            require(replica.apply(1, Operation::Put, "replicated", "first") == ApplyResult::Applied,
                    "first replication record should apply");
            require(replica.apply(1, Operation::Put, "replicated", "ignored") == ApplyResult::Duplicate,
                    "duplicate sequence should be ignored");
            require(replica.apply(3, Operation::Put, "gap", "rejected") == ApplyResult::Gap,
                    "out-of-order sequence should be rejected");
            require(replica.apply(2, Operation::Put, "replicated", "second") == ApplyResult::Applied,
                    "next contiguous record should apply");
            require(follower.get("replicated") == "second", "latest replicated value should be visible");
            require(replica.last_sequence() == 2, "replica sequence should advance contiguously");
        }
        {
            std::ofstream tail(replica_path, std::ios::binary | std::ios::app);
            tail.write("SK", 2);
        }
        {
            shardkv::Engine follower(root / "follower-data");
            shardkv::replication::ReplicaLog replica(replica_path, follower);
            require(replica.last_sequence() == 2, "replica sequence should recover from its log");
            require(follower.get("replicated") == "second", "replica data should recover after restart");
            require(replica.apply(3, shardkv::replication::Operation::Delete, "replicated") ==
                        shardkv::replication::ApplyResult::Applied,
                    "next sequence should apply after restart");
        }
        {
            shardkv::Engine follower(root / "follower-data");
            shardkv::replication::ReplicaLog replica(replica_path, follower);
            require(!follower.get("replicated"), "replicated delete should survive restart");
            require(replica.last_sequence() == 3, "delete sequence should survive restart");
        }

        {
            using shardkv::routing::Node;
            shardkv::routing::Partitioner old_ring({
                Node{"node-a","127.0.0.1",7101}, Node{"node-b","127.0.0.1",7102},
                Node{"node-c","127.0.0.1",7103}
            });
            shardkv::routing::Partitioner expanded_ring({
                Node{"node-a","127.0.0.1",7101}, Node{"node-b","127.0.0.1",7102},
                Node{"node-c","127.0.0.1",7103}, Node{"node-d","127.0.0.1",7104}
            });
            require(old_ring.size()==3 && expanded_ring.size()==4,"ring should retain configured nodes");
            std::size_t unchanged=0;
            for(int i=0;i<1000;++i) {
                const auto key="customer-"+std::to_string(i);
                if(old_ring.owner(key).id==expanded_ring.owner(key).id) ++unchanged;
            }
            require(unchanged>650,"adding one node should preserve most existing key owners");
            shardkv::routing::Partitioner same_ring({
                Node{"node-a","127.0.0.1",7101}, Node{"node-b","127.0.0.1",7102},
                Node{"node-c","127.0.0.1",7103}
            });
            require(old_ring.owner("customer-42").id==same_ring.owner("customer-42").id,
                    "consistent hashing must be deterministic across instances");
            bool rejected=false;
            try { shardkv::routing::Partitioner invalid({}); } catch(const std::invalid_argument&) { rejected=true; }
            require(rejected,"empty node list must be rejected");
            rejected=false;
            try { shardkv::routing::Partitioner invalid({Node{"same","127.0.0.1",7101},Node{"same","127.0.0.1",7102}}); }
            catch(const std::invalid_argument&) { rejected=true; }
            require(rejected,"duplicate node ids must be rejected");
        }

        const auto port=unused_port();
        replica_pid=::fork();
        if(replica_pid<0) throw std::runtime_error("fork failed for replica integration test");
        if(replica_pid==0){
            try { shardkv::replication::run_replica_server(port,(root/"tcp-node").string()); }
            catch(...) {}
            _exit(0);
        }
        bool connected=false;
        shardkv::replication::TransportReply network_reply{};
        for(int attempt=0;attempt<15&&!connected;++attempt){
            try {
                network_reply=shardkv::replication::send_record({"127.0.0.1",port},1,
                    shardkv::replication::Operation::Put,"over-tcp","network-value",1);
                connected=true;
            } catch(...) { std::this_thread::sleep_for(std::chrono::milliseconds(100)); }
        }
        require(connected,"replica TCP node should accept a framed request");
        require(network_reply.result==shardkv::replication::ApplyResult::Applied,
                "TCP request should be applied on follower");
        const auto duplicate=shardkv::replication::send_record({"127.0.0.1",port},1,
            shardkv::replication::Operation::Put,"over-tcp","network-value",1);
        require(duplicate.result==shardkv::replication::ApplyResult::Duplicate,
                "retry after reconnect should be idempotent");
        const auto gap=shardkv::replication::send_record({"127.0.0.1",port},3,
            shardkv::replication::Operation::Put,"gap","value",1);
        require(gap.result==shardkv::replication::ApplyResult::Gap,
                "TCP follower should reject sequence gaps");

        const auto outbox_path=root/"leader-outbox.wal";
        {
            shardkv::replication::LeaderOutbox outbox(outbox_path);
            require(outbox.append(shardkv::replication::Operation::Put,"over-tcp","network-value")==1,
                    "outbox should assign the first sequence");
            require(outbox.append(shardkv::replication::Operation::Put,"backfilled","second-record")==2,
                    "outbox should assign contiguous sequences");
            require(outbox.pending_count()==2,"new outbox records should be pending");
            require(outbox.replicate_pending({"127.0.0.1",port},1)==2,
                    "outbox should retry the duplicate and backfill the missing record");
            require(outbox.pending_count()==0 && outbox.acknowledged_sequence()==2,
                    "outbox should persist its acknowledgement checkpoint");
        }
        {
            shardkv::replication::LeaderOutbox recovered(outbox_path);
            require(recovered.last_sequence()==2 && recovered.acknowledged_sequence()==2,
                    "outbox sequence and acknowledgement should survive restart");
            require(recovered.pending_count()==0,"recovered outbox should have no pending records");
        }

        ::kill(replica_pid,SIGTERM);
        int status=0; (void)::waitpid(replica_pid,&status,0); replica_pid=-1;
        {
            shardkv::Engine follower(root/"tcp-node"/"data");
            require(follower.get("over-tcp")=="network-value","TCP replicated value must persist on disk");
            require(follower.get("backfilled")=="second-record","outbox backfill must reach follower");
        }
        bool unavailable=false;
        try {
            (void)shardkv::replication::send_record({"127.0.0.1",port},3,
                shardkv::replication::Operation::Put,"offline","value",1);
        } catch(const std::runtime_error&) { unavailable=true; }
        require(unavailable,"sender should report unavailable node after retries");

        std::filesystem::remove_all(root);
        std::cout << "All ShardKV tests passed\n";
        return 0;
    } catch (const std::exception& ex) {
        if(replica_pid>0){::kill(replica_pid,SIGTERM);int status=0;(void)::waitpid(replica_pid,&status,0);}
        std::cerr << "Test failure: " << ex.what() << '\n';
        std::filesystem::remove_all(root);
        return 1;
    }
}
