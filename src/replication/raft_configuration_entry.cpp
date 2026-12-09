#include "shardkv/replication/raft_configuration_entry.hpp"
#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>
namespace shardkv::replication {
namespace {
constexpr std::array<std::uint8_t,8> magic{0x1f,'S','K','C','F','G','2','\n'};
constexpr std::array<std::uint8_t,8> legacy_magic{0x1f,'S','K','C','F','G','1','\n'};
constexpr std::size_t max_bytes=1024U*1024U;
void put32(std::vector<std::uint8_t>& out,std::uint32_t value) {
    for(int shift=24;shift>=0;shift-=8)out.push_back(static_cast<std::uint8_t>((value>>shift)&0xffU));
}
std::uint32_t get32(std::string_view bytes,std::size_t& offset) {
    if(bytes.size()-offset<4)throw std::runtime_error("truncated Raft configuration log entry");
    std::uint32_t value=0;for(int i=0;i<4;++i)value=(value<<8U)|static_cast<std::uint8_t>(bytes[offset++]);
    return value;
}
std::uint32_t crc32(const std::uint8_t* data,std::size_t size) {
    std::uint32_t crc=0xffffffffU;
    for(std::size_t i=0;i<size;++i){crc^=data[i];for(int bit=0;bit<8;++bit)crc=(crc>>1U)^(0xedb88320U&(0U-(crc&1U)));}
    return ~crc;
}
}
bool RaftConfigurationLogEntry::is_entry(std::string_view command) noexcept {
    const auto matches=[&](const auto& prefix){return command.size()>=prefix.size()&&
        std::equal(prefix.begin(),prefix.end(),command.begin(),
            [](std::uint8_t a,char b){return a==static_cast<std::uint8_t>(b);});};
    return matches(magic)||matches(legacy_magic);
}
std::string RaftConfigurationLogEntry::encode(const RaftConfiguration& config) {
    std::vector<std::uint8_t> bytes(magic.begin(),magic.end());
    bytes.push_back(config.phase()==RaftConfiguration::Phase::Joint?1:0);
    put32(bytes,static_cast<std::uint32_t>(config.old_members().size()));
    put32(bytes,static_cast<std::uint32_t>(config.new_members().size()));
    const auto append=[&](const std::set<std::string>& members){
        for(const auto& id:members){put32(bytes,static_cast<std::uint32_t>(id.size()));bytes.insert(bytes.end(),id.begin(),id.end());}
    };
    append(config.old_members());append(config.new_members());
    put32(bytes,static_cast<std::uint32_t>(config.learners().size()));
    for(const auto& [id,endpoint]:config.learners()) {
        put32(bytes,static_cast<std::uint32_t>(id.size()));bytes.insert(bytes.end(),id.begin(),id.end());
        put32(bytes,static_cast<std::uint32_t>(endpoint.first.size()));bytes.insert(bytes.end(),endpoint.first.begin(),endpoint.first.end());
        bytes.push_back(static_cast<std::uint8_t>(endpoint.second>>8U));
        bytes.push_back(static_cast<std::uint8_t>(endpoint.second&0xffU));
    }
    put32(bytes,crc32(bytes.data(),bytes.size()));
    if(bytes.size()>max_bytes)throw std::length_error("Raft configuration log entry exceeds 1 MiB");
    return {reinterpret_cast<const char*>(bytes.data()),bytes.size()};
}
std::optional<RaftConfiguration> RaftConfigurationLogEntry::decode(std::string_view command) {
    if(!is_entry(command))return std::nullopt;
    const bool legacy=command.size()>=legacy_magic.size()&&
        std::equal(legacy_magic.begin(),legacy_magic.end(),command.begin(),
            [](std::uint8_t a,char b){return a==static_cast<std::uint8_t>(b);});
    const auto prefix_size=legacy?legacy_magic.size():magic.size();
    if(command.size()<prefix_size+13||command.size()>max_bytes)
        throw std::runtime_error("invalid Raft configuration log entry size");
    const auto payload=command.substr(0,command.size()-4);
    std::size_t checksum_offset=command.size()-4;
    const auto stored=get32(command,checksum_offset);
    if(crc32(reinterpret_cast<const std::uint8_t*>(payload.data()),payload.size())!=stored)
        throw std::runtime_error("Raft configuration log entry checksum mismatch");
    std::size_t offset=prefix_size;
    const auto phase=static_cast<std::uint8_t>(command[offset++]);
    const auto old_count=get32(payload,offset),new_count=get32(payload,offset);
    if(phase>1||old_count==0||old_count>1024||new_count>1024||
       (phase==0&&new_count!=0)||(phase==1&&new_count==0))
        throw std::runtime_error("invalid Raft configuration log entry metadata");
    const auto read_members=[&](std::uint32_t count){
        std::vector<std::string> members;members.reserve(count);
        for(std::uint32_t i=0;i<count;++i){
            const auto length=get32(payload,offset);
            if(length==0||length>1024||length>payload.size()-offset)
                throw std::runtime_error("invalid Raft configuration log member length");
            members.emplace_back(payload.substr(offset,length));offset+=length;
        }
        return members;
    };
    RaftConfiguration recovered(read_members(old_count));
    if(phase==1)recovered.begin_joint(read_members(new_count));
    if(!legacy) {
        const auto learner_count=get32(payload,offset);
        if(learner_count>1024)throw std::runtime_error("too many learners in Raft configuration log entry");
        for(std::uint32_t i=0;i<learner_count;++i) {
            auto id=read_members(1).front();
            const auto host_length=get32(payload,offset);
            if(host_length==0||host_length>1024||host_length>payload.size()-offset)
                throw std::runtime_error("invalid learner endpoint host length");
            std::string host(payload.substr(offset,host_length));offset+=host_length;
            if(payload.size()-offset<2)throw std::runtime_error("truncated learner endpoint port");
            const auto port=static_cast<std::uint16_t>(
                (static_cast<std::uint8_t>(payload[offset])<<8U)|
                static_cast<std::uint8_t>(payload[offset+1]));offset+=2;
            recovered.add_learner(std::move(id),std::move(host),port);
        }
    }
    if(offset!=payload.size())throw std::runtime_error("trailing bytes in Raft configuration log entry");
    return recovered;
}
} // namespace shardkv::replication
