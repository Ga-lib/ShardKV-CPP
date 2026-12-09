#include "shardkv/replication/raft_state_machine.hpp"
#include "shardkv/replication/raft_configuration_entry.hpp"
#include <algorithm>
#include <array>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>
namespace shardkv::replication {
namespace {
constexpr std::uint32_t kMaxSnapshotField = 16U * 1024U * 1024U;
constexpr std::uint64_t kMaxSnapshotState = 256ULL * 1024ULL * 1024ULL;
void append_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    for (int shift=24; shift>=0; shift-=8) out.push_back(static_cast<std::uint8_t>((value>>shift)&0xffU));
}
std::uint32_t read_u32(const std::vector<std::uint8_t>& bytes,std::size_t& offset) {
    if(bytes.size()-offset<4) throw std::runtime_error("truncated Raft state snapshot field length");
    std::uint32_t value=0; for(int i=0;i<4;++i)value=(value<<8U)|bytes[offset++]; return value;
}
void append_field(std::vector<std::uint8_t>& out,const std::string& value) {
    if(value.size()>kMaxSnapshotField)throw std::length_error("Raft snapshot field exceeds 16 MiB");
    append_u32(out,static_cast<std::uint32_t>(value.size()));
    out.insert(out.end(),value.begin(),value.end());
}
struct DecodedSnapshotState {
    std::vector<std::pair<std::string,std::string>> values;
    std::optional<RaftConfiguration> configuration;
};
DecodedSnapshotState decode_state(const std::vector<std::uint8_t>& bytes) {
    if(bytes.size()>kMaxSnapshotState)throw std::length_error("Raft snapshot state exceeds 256 MiB");
    constexpr std::array<std::uint8_t,5> magic{'S','K','S','M','1'};
    std::size_t offset=0;
    DecodedSnapshotState decoded;
    if(bytes.size()>=magic.size()&&std::equal(magic.begin(),magic.end(),bytes.begin())) {
        offset=magic.size();
        const auto config_size=read_u32(bytes,offset);
        if(config_size>bytes.size()-offset)throw std::runtime_error("invalid snapshot configuration length");
        if(config_size!=0) {
            const std::string_view encoded(reinterpret_cast<const char*>(bytes.data()+offset),config_size);
            auto configuration=RaftConfigurationLogEntry::decode(encoded);
            if(!configuration)throw std::runtime_error("invalid configuration in Raft snapshot");
            decoded.configuration=std::move(*configuration);
        }
        offset+=config_size;
    }
    while(offset<bytes.size()) {
        const auto key_size=read_u32(bytes,offset);
        if(key_size>kMaxSnapshotField||key_size>bytes.size()-offset)throw std::runtime_error("invalid Raft snapshot key length");
        std::string key(reinterpret_cast<const char*>(bytes.data()+offset),key_size); offset+=key_size;
        const auto value_size=read_u32(bytes,offset);
        if(value_size>kMaxSnapshotField||value_size>bytes.size()-offset)throw std::runtime_error("invalid Raft snapshot value length");
        std::string value(reinterpret_cast<const char*>(bytes.data()+offset),value_size); offset+=value_size;
        decoded.values.emplace_back(std::move(key),std::move(value));
    }
    return decoded;
}
}
RaftStateMachine::RaftStateMachine(Engine& engine,RaftCommitIndexStore& applied_index,RaftConfigurationStore& configurations)
    :engine_(engine),applied_index_(applied_index),configurations_(&configurations) {}
RaftStateMachine::RaftStateMachine(Engine& engine,RaftCommitIndexStore& applied_index,RaftSnapshotStore& snapshots)
    :engine_(engine),applied_index_(applied_index) {
    const auto snapshot=snapshots.load();
    if(snapshot&&snapshot->last_included_index>=applied_index_.value())restore_snapshot(*snapshot,snapshots);
}
RaftStateMachine::RaftStateMachine(Engine& engine,RaftCommitIndexStore& applied_index,
                                   RaftSnapshotStore& snapshots,RaftConfigurationStore& configurations)
    :engine_(engine),applied_index_(applied_index),configurations_(&configurations) {
    const auto snapshot=snapshots.load();
    if(snapshot&&snapshot->last_included_index>=applied_index_.value())restore_snapshot(*snapshot,snapshots);
}
void RaftStateMachine::validate_command(std::string_view command) {
    if(command=="NOOP")return;
    constexpr std::string_view set_prefix="SET ",delete_prefix="DELETE ";
    if(command.starts_with(set_prefix)) {
        const auto separator=command.find(' ',set_prefix.size());
        if(separator==std::string_view::npos||separator==set_prefix.size()||separator+1==command.size())
            throw std::invalid_argument("SET command must contain a key and non-empty value");
        return;
    }
    if(command.starts_with(delete_prefix)) {
        const auto key=command.substr(delete_prefix.size());
        if(key.empty()||key.find(' ')!=std::string_view::npos)
            throw std::invalid_argument("DELETE command must contain exactly one key");
        return;
    }
    throw std::invalid_argument("unsupported Raft state-machine command");
}
void RaftStateMachine::apply_command(const std::string& command) {
    validate_command(command);
    if(command=="NOOP")return;
    constexpr std::string_view set_prefix="SET ",delete_prefix="DELETE ";
    if(command.starts_with(set_prefix)) {
        const auto separator=command.find(' ',set_prefix.size());
        engine_.put(command.substr(set_prefix.size(),separator-set_prefix.size()),command.substr(separator+1));
        return;
    }
    (void)engine_.erase(command.substr(delete_prefix.size()));
}
std::uint64_t RaftStateMachine::apply_committed(const RaftLog& log,std::uint64_t commit_index) {
    std::lock_guard lock(mutex_);
    const auto applied=applied_index_.value();
    if(applied>commit_index)throw std::invalid_argument("last-applied index exceeds the committed index");
    if(commit_index>log.last_index())throw std::out_of_range("commit index exceeds the recovered Raft log");
    std::uint64_t count=0;
    for(std::uint64_t index=applied+1;index<=commit_index;++index) {
        const auto entry=log.entries_from(index).front();
        if(RaftConfigurationLogEntry::is_entry(entry.command)) {
            if(!configurations_)throw std::runtime_error("committed Raft configuration entry requires a configuration store");
            const auto configuration=RaftConfigurationLogEntry::decode(entry.command);
            if(!configuration)throw std::runtime_error("invalid committed Raft configuration entry");
            if (configurations_->initialized()) {
                const auto current = configurations_->configuration();
                const bool same = current.phase()==configuration->phase() &&
                    current.old_members()==configuration->old_members() &&
                    current.new_members()==configuration->new_members() &&
                    current.learners()==configuration->learners();
                bool valid_transition = same;
                if (current.phase()==RaftConfiguration::Phase::Stable) {
                    if (configuration->phase()==RaftConfiguration::Phase::Joint)
                        valid_transition = valid_transition ||
                            current.old_members()==configuration->old_members();
                    if (configuration->phase()==RaftConfiguration::Phase::Stable &&
                        current.old_members()==configuration->old_members()) {
                        std::size_t changed=0;
                        for(const auto& [id,endpoint]:current.learners()) {
                            const auto next=configuration->learners().find(id);
                            if(next==configuration->learners().end()||next->second!=endpoint) ++changed;
                        }
                        for(const auto& [id,endpoint]:configuration->learners()) {
                            const auto previous=current.learners().find(id);
                            if(previous==current.learners().end()||previous->second!=endpoint) ++changed;
                        }
                        valid_transition = valid_transition || changed==1;
                    }
                } else if (configuration->phase()==RaftConfiguration::Phase::Stable) {
                    valid_transition = valid_transition ||
                        current.new_members()==configuration->old_members();
                }
                if (!valid_transition)
                    throw std::runtime_error("committed Raft configuration violates joint-consensus transition order");
            }
            configurations_->persist(*configuration);
        } else {
            apply_command(entry.command);
        }
        applied_index_.persist(index); ++count;
    }
    return count;
}
RaftSnapshot RaftStateMachine::create_snapshot(const RaftLog& log,RaftSnapshotStore& snapshots) {
    std::lock_guard lock(mutex_);
    const auto index=applied_index_.value();
    if(index>log.last_index())throw std::runtime_error("last-applied index exceeds the Raft log");
    const auto term=index==0?0:log.term_at(index);
    if(index!=0&&(term==0||term==std::numeric_limits<std::uint64_t>::max()))
        throw std::runtime_error("cannot determine term for the applied snapshot boundary");
    RaftSnapshot snapshot; snapshot.last_included_index=index; snapshot.last_included_term=term;
    std::vector<std::uint8_t> values;
    for(const auto& [key,value]:engine_.scan()) {
        append_field(values,key); append_field(values,value);
        if(values.size()>kMaxSnapshotState)throw std::length_error("Raft snapshot state exceeds 256 MiB");
    }
    constexpr std::array<std::uint8_t,5> magic{'S','K','S','M','1'};
    snapshot.state.insert(snapshot.state.end(),magic.begin(),magic.end());
    std::string encoded_configuration;
    if(configurations_)
        encoded_configuration=RaftConfigurationLogEntry::encode(configurations_->configuration());
    append_u32(snapshot.state,static_cast<std::uint32_t>(encoded_configuration.size()));
    snapshot.state.insert(snapshot.state.end(),encoded_configuration.begin(),encoded_configuration.end());
    snapshot.state.insert(snapshot.state.end(),values.begin(),values.end());
    if(snapshot.state.size()>kMaxSnapshotState)throw std::length_error("Raft snapshot state exceeds 256 MiB");
    snapshots.persist(snapshot); return snapshot;
}
void RaftStateMachine::restore_snapshot(const RaftSnapshot& snapshot,RaftSnapshotStore& snapshots) {
    std::lock_guard lock(mutex_);
    if((snapshot.last_included_index==0)!=(snapshot.last_included_term==0))
        throw std::invalid_argument("invalid Raft snapshot boundary");
    if(snapshot.last_included_index<applied_index_.value())
        throw std::invalid_argument("Raft snapshot would roll back the applied state");
    auto decoded=decode_state(snapshot.state);
    if(decoded.configuration&&!configurations_)
        throw std::runtime_error("Raft snapshot contains membership but no configuration store is configured");
    snapshots.persist(snapshot);
    if(decoded.configuration)configurations_->persist(*decoded.configuration);
    engine_.replace_all(decoded.values);
    applied_index_.persist(snapshot.last_included_index);
    recovered_snapshot_ = snapshot;
}
std::optional<RaftSnapshot> RaftStateMachine::recovered_snapshot() const {
    std::lock_guard lock(mutex_);
    return recovered_snapshot_;
}
} // namespace shardkv::replication
