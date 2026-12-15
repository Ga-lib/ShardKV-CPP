#include "shardkv/network/protocol.hpp"
#include "shardkv/replication/raft_runtime.hpp"

#include <sstream>
#include <vector>

namespace shardkv {
Command parse_command(std::string_view line) {
    std::istringstream input{std::string(line)};
    std::string verb;
    input >> verb;
    Command command;
    if (verb == "PING") {
        command.type = Command::Type::Ping;
    } else if (verb == "SET") {
        command.type = Command::Type::Set;
        if (!(input >> command.key)) command.error = "SET requires key and value";
        else {
            std::getline(input >> std::ws, command.value);
            if (command.value.empty()) command.error = "SET requires key and value";
        }
    } else if (verb == "GET") {
        command.type = Command::Type::Get;
        if (!(input >> command.key)) command.error = "GET requires key";
    } else if (verb == "DELETE") {
        command.type = Command::Type::Delete;
        if (!(input >> command.key)) command.error = "DELETE requires key";
    } else if (verb == "FLUSH") {
        command.type = Command::Type::Flush;
    } else if (verb == "INFO") {
        command.type = Command::Type::Info;
    } else {
        command.error = "unknown command";
    }
    if (command.error.empty() && input >> std::ws && !input.eof()) {
        if (command.type == Command::Type::Get || command.type == Command::Type::Delete ||
            command.type == Command::Type::Ping || command.type == Command::Type::Flush ||
            command.type == Command::Type::Info) {
            command.type = Command::Type::Invalid;
            command.error = "too many arguments";
        }
    }
    if (!command.error.empty()) command.type = Command::Type::Invalid;
    return command;
}

std::string execute_command(Engine& engine, const Command& command) {
    switch (command.type) {
    case Command::Type::Ping: return "PONG";
    case Command::Type::Set: engine.put(command.key, command.value); return "OK";
    case Command::Type::Get: {
        const auto value = engine.get(command.key);
        return value ? "VALUE " + *value : "NOT_FOUND";
    }
    case Command::Type::Delete: engine.erase(command.key); return "OK";
    case Command::Type::Flush: engine.flush(); return "OK";
    case Command::Type::Info: {
        const auto stats=engine.stats();
        return std::string("INFO replication=disabled")+
               " keys="+std::to_string(stats.key_count)+
               " wal_bytes="+std::to_string(stats.wal_bytes)+
               " snapshot_wal_boundary="+std::to_string(stats.snapshot_wal_boundary)+
               " storage_encryption="+(stats.encryption_enabled?"enabled":"disabled");
    }
    case Command::Type::Invalid: return "ERROR " + command.error;
    }
    return "ERROR invalid command";
}

std::string execute_command(replication::LeaderNode& leader, const Command& command) {
    switch (command.type) {
    case Command::Type::Ping: return "PONG";
    case Command::Type::Set: leader.put(command.key, command.value); return "OK";
    case Command::Type::Get: {
        const auto value = leader.get(command.key);
        return value ? "VALUE " + *value : "NOT_FOUND";
    }
    case Command::Type::Delete: leader.erase(command.key); return "OK";
    case Command::Type::Flush: leader.flush(); return "OK";
    case Command::Type::Info:
        return "INFO last_sequence=" + std::to_string(leader.last_sequence()) +
               " acknowledged_sequence=" + std::to_string(leader.acknowledged_sequence()) +
               " pending=" + std::to_string(leader.pending_replication());
    case Command::Type::Invalid: return "ERROR " + command.error;
    }
    return "ERROR invalid command";
}

std::string execute_command(replication::RaftClusterRuntime& runtime, Engine& engine,
                            const Command& command) {
    (void)engine;
    switch (command.type) {
    case Command::Type::Ping: return "PONG";
    case Command::Type::Set:
        if(!runtime.is_leader()) return "NOT_LEADER leader_id=" + runtime.leader_id().value_or("unknown");
        (void)runtime.propose("SET " + command.key + " " + command.value);
        return "OK";
    case Command::Type::Get: {
        if(!runtime.is_leader()) return "NOT_LEADER leader_id=" + runtime.leader_id().value_or("unknown");
        const auto value = runtime.linearizable_get(command.key);
        return value ? "VALUE " + *value : "NOT_FOUND";
    }
    case Command::Type::Delete:
        if(!runtime.is_leader()) return "NOT_LEADER leader_id=" + runtime.leader_id().value_or("unknown");
        (void)runtime.propose("DELETE " + command.key);
        return "OK";
    case Command::Type::Flush: engine.flush(); return "OK";
    case Command::Type::Info: {
        const auto role = runtime.role();
        const auto role_name = role == replication::RaftRole::Leader ? "leader" :
                               role == replication::RaftRole::Candidate ? "candidate" : "follower";
        return std::string("INFO role=") + role_name +
               " leader_id=" + runtime.leader_id().value_or("unknown") +
               " term=" + std::to_string(runtime.current_term()) +
               " commit_index=" + std::to_string(runtime.commit_index()) +
               " last_applied=" + std::to_string(runtime.last_applied())+
               " keys="+std::to_string(engine.stats().key_count)+
               " wal_bytes="+std::to_string(engine.stats().wal_bytes)+
               " storage_encryption="+(engine.stats().encryption_enabled?"enabled":"disabled");
    }
    case Command::Type::Invalid: return "ERROR " + command.error;
    }
    return "ERROR invalid command";
}

} // namespace shardkv
