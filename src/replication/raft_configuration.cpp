#include "shardkv/replication/raft_configuration.hpp"
#include "shardkv/replication/detail/encrypted_file.hpp"

#include <stdexcept>
#include <utility>

namespace shardkv::replication {

std::set<std::string> RaftConfiguration::validate(std::vector<std::string> members) {
    if (members.empty() || members.size() > 1024)
        throw std::invalid_argument("Raft configuration must contain 1 to 1024 voters");
    std::set<std::string> result;
    for (auto& id : members) {
        if (id.empty() || id.size() > 1024)
            throw std::invalid_argument("Raft member ID must contain 1 to 1024 bytes");
        if (!result.insert(std::move(id)).second)
            throw std::invalid_argument("duplicate Raft configuration member");
    }
    return result;
}

RaftConfiguration::RaftConfiguration(std::vector<std::string> members)
    : old_(validate(std::move(members))) {}

std::set<std::string> RaftConfiguration::members() const {
    if (phase_ == Phase::Stable) return old_;
    auto result = old_;
    result.insert(next_.begin(), next_.end());
    return result;
}

bool RaftConfiguration::contains(const std::string& id) const {
    return phase_ == Phase::Stable ? old_.contains(id)
                                   : old_.contains(id) || next_.contains(id);
}

std::size_t RaftConfiguration::quorum_size() const noexcept {
    const auto majority_size = [](std::size_t n) { return n / 2 + 1; };
    return phase_ == Phase::Stable
        ? majority_size(old_.size())
        : majority_size(old_.size()) + majority_size(next_.size());
}

bool RaftConfiguration::majority(
    const std::set<std::string>& voters,
    const std::set<std::string>& acknowledgements) noexcept {
    std::size_t count = 0;
    for (const auto& voter : voters)
        if (acknowledgements.contains(voter)) ++count;
    return count >= voters.size() / 2 + 1;
}

bool RaftConfiguration::has_quorum(
    const std::set<std::string>& acknowledgements) const {
    return phase_ == Phase::Stable
        ? majority(old_, acknowledgements)
        : majority(old_, acknowledgements) && majority(next_, acknowledgements);
}

void RaftConfiguration::begin_joint(std::vector<std::string> new_members) {
    if (phase_ != Phase::Stable)
        throw std::logic_error("Raft configuration is already joint");
    auto candidate = validate(std::move(new_members));
    if (candidate == old_)
        throw std::invalid_argument("new Raft configuration is unchanged");
    next_ = std::move(candidate);
    phase_ = Phase::Joint;
}

void RaftConfiguration::add_learner(std::string id,std::string host,std::uint16_t port) {
    if(id.empty()||id.size()>1024||host.empty()||host.size()>1024||port==0)
        throw std::invalid_argument("invalid Raft learner identity or endpoint");
    if(contains(id))throw std::invalid_argument("a voter cannot also be a learner");
    if(learners_.size()>=1024)throw std::length_error("Raft learner registry exceeds 1024 entries");
    if(!learners_.emplace(std::move(id),std::make_pair(std::move(host),port)).second)
        throw std::invalid_argument("Raft learner is already registered");
}
void RaftConfiguration::remove_learner(const std::string& id) {
    if(learners_.erase(id)==0)throw std::invalid_argument("unknown Raft learner");
}
void RaftConfiguration::finalize() {
    if (phase_ != Phase::Joint)
        throw std::logic_error("Raft configuration is not joint");
    old_ = std::move(next_);
    next_.clear();
    phase_ = Phase::Stable;
    for(const auto& voter:old_) learners_.erase(voter);
}

} // namespace shardkv::replication

#include <array>
#include <cerrno>
#include <fstream>
#include <iterator>
#include <limits>
#include <system_error>
#include <vector>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <openssl/crypto.h>

namespace shardkv::replication {
namespace {
constexpr std::array<std::uint8_t,4> kConfigMagic{'S','K','C','2'};
constexpr std::array<std::uint8_t,8> kEncryptedConfigMagic{'S','K','V','R','C','F','G','1'};
constexpr std::array<std::uint8_t,8> kEncryptedConfigMagicV2{'S','K','V','R','C','F','G','2'};
constexpr std::array<std::uint8_t,4> kLegacyConfigMagic{'S','K','C','1'};
constexpr std::size_t kMaxConfigBytes=2U*1024U*1024U;

void config_put32(std::vector<std::uint8_t>& out,std::uint32_t v) {
    for(int shift=24;shift>=0;shift-=8)out.push_back(static_cast<std::uint8_t>((v>>shift)&0xffU));
}
std::uint32_t config_get32(const std::vector<std::uint8_t>& b,std::size_t p) {
    return (std::uint32_t(b[p])<<24U)|(std::uint32_t(b[p+1])<<16U)|
           (std::uint32_t(b[p+2])<<8U)|b[p+3];
}
std::uint32_t config_crc32(const std::uint8_t* data,std::size_t size) {
    std::uint32_t crc=0xffffffffU;
    for(std::size_t i=0;i<size;++i){crc^=data[i];for(int bit=0;bit<8;++bit)
        crc=(crc>>1U)^(0xedb88320U&(0U-(crc&1U)));}
    return ~crc;
}
void config_sync(const std::filesystem::path& path,bool directory=false) {
    const int fd=::open(path.c_str(),directory?(O_RDONLY|O_DIRECTORY):O_RDONLY);
    if(fd<0)throw std::system_error(errno,std::generic_category(),"open Raft configuration for fsync");
    const int rc=::fsync(fd),saved=errno;::close(fd);
    if(rc<0)throw std::system_error(saved,std::generic_category(),"fsync Raft configuration");
}
std::vector<std::uint8_t> encode_configuration(const RaftConfiguration& config) {
    std::vector<std::uint8_t> bytes(kConfigMagic.begin(),kConfigMagic.end());
    bytes.push_back(config.phase()==RaftConfiguration::Phase::Joint?1:0);
    config_put32(bytes,static_cast<std::uint32_t>(config.old_members().size()));
    config_put32(bytes,static_cast<std::uint32_t>(config.new_members().size()));
    const auto append=[&](const std::set<std::string>& members) {
        for(const auto& id:members) {
            config_put32(bytes,static_cast<std::uint32_t>(id.size()));
            bytes.insert(bytes.end(),id.begin(),id.end());
        }
    };
    append(config.old_members());append(config.new_members());
    config_put32(bytes,static_cast<std::uint32_t>(config.learners().size()));
    for(const auto& [id,endpoint]:config.learners()) {
        config_put32(bytes,static_cast<std::uint32_t>(id.size()));
        bytes.insert(bytes.end(),id.begin(),id.end());
        config_put32(bytes,static_cast<std::uint32_t>(endpoint.first.size()));
        bytes.insert(bytes.end(),endpoint.first.begin(),endpoint.first.end());
        bytes.push_back(static_cast<std::uint8_t>(endpoint.second>>8U));
        bytes.push_back(static_cast<std::uint8_t>(endpoint.second&0xffU));
    }
    config_put32(bytes,config_crc32(bytes.data(),bytes.size()));
    if(bytes.size()>kMaxConfigBytes)throw std::length_error("Raft configuration exceeds storage limit");
    return bytes;
}
}
RaftConfigurationStore::RaftConfigurationStore(std::filesystem::path path)
    :path_(std::move(path)) {
    auto keyring=detail::load_storage_keyring();
    encryption_enabled_=keyring.enabled;
    active_key_id_=std::move(keyring.active_id);
    storage_keys_=std::move(keyring.keys);
    if(!path_.parent_path().empty())std::filesystem::create_directories(path_.parent_path());
    recover();
}
RaftConfigurationStore::~RaftConfigurationStore() {
    for(auto& entry:storage_keys_) OPENSSL_cleanse(entry.second.data(),entry.second.size());
}
RaftConfiguration RaftConfigurationStore::configuration() const {
    std::lock_guard lock(mutex_);
    if(!configuration_)throw std::runtime_error("Raft configuration has not been initialized");
    return *configuration_;
}
bool RaftConfigurationStore::initialized() const {
    std::lock_guard lock(mutex_);
    return configuration_.has_value();
}
void RaftConfigurationStore::persist(const RaftConfiguration& config) {
    const auto plain=encode_configuration(config);
    const auto bytes = encryption_enabled_
        ? detail::encrypt_storage_file_keyed(storage_keys_.at(active_key_id_),active_key_id_,
            storage_generation_+1,kEncryptedConfigMagicV2,"ShardKV Raft configuration file encryption v1",plain)
        : plain;
    std::lock_guard lock(mutex_);
    const auto temp=path_.string()+".tmp."+std::to_string(::getpid());
    {
        std::ofstream out(temp,std::ios::binary|std::ios::trunc);
        if(!out)throw std::runtime_error("cannot create temporary Raft configuration file");
        out.write(reinterpret_cast<const char*>(bytes.data()),static_cast<std::streamsize>(bytes.size()));
        out.flush();if(!out)throw std::runtime_error("cannot write Raft configuration file");
        out.close();if(!out)throw std::runtime_error("cannot close Raft configuration file");
    }
    if(::chmod(temp.c_str(),S_IRUSR|S_IWUSR)<0)
        throw std::system_error(errno,std::generic_category(),"restrict Raft configuration file permissions");
    config_sync(temp);
    std::error_code ec;std::filesystem::rename(temp,path_,ec);
    if(ec)throw std::filesystem::filesystem_error("publish Raft configuration failed",temp,path_,ec);
    if(encryption_enabled_) ++storage_generation_;
    const auto parent=path_.parent_path().empty()?std::filesystem::path("."):path_.parent_path();
    config_sync(parent,true);
    configuration_=config;
}
void RaftConfigurationStore::recover() {
    if(!std::filesystem::exists(path_))return;
    std::ifstream in(path_,std::ios::binary);
    if(!in)throw std::runtime_error("cannot read Raft configuration file");
    std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(in)),{});
    const bool encrypted_v1=bytes.size()>=kEncryptedConfigMagic.size()&&
        std::equal(kEncryptedConfigMagic.begin(),kEncryptedConfigMagic.end(),bytes.begin());
    const bool encrypted_v2=bytes.size()>=kEncryptedConfigMagicV2.size()&&
        std::equal(kEncryptedConfigMagicV2.begin(),kEncryptedConfigMagicV2.end(),bytes.begin());
    if(encrypted_v1||encrypted_v2) {
        if(!encryption_enabled_)
            throw std::runtime_error("encrypted Raft storage requires SHARDKV_WAL_KEY_FILE or SHARDKV_WAL_KEYRING_FILE");
        auto opened=detail::decrypt_and_rotate_storage_file(path_,detail::StorageKeyring{storage_keys_,active_key_id_,encryption_enabled_},
            kEncryptedConfigMagic,kEncryptedConfigMagicV2,"ShardKV Raft configuration file encryption v1",bytes,kMaxConfigBytes);
        bytes=std::move(opened.plaintext);
        storage_generation_=opened.generation;
    } else if(encryption_enabled_) {
        throw std::runtime_error("plaintext Raft storage detected while encryption is enabled; perform an explicit offline migration");
    }
    const bool legacy=bytes.size()>=4&&std::equal(kLegacyConfigMagic.begin(),kLegacyConfigMagic.end(),bytes.begin());
    if(bytes.size()<17||bytes.size()>kMaxConfigBytes||
       (!legacy&&!std::equal(kConfigMagic.begin(),kConfigMagic.end(),bytes.begin())))
        throw std::runtime_error("invalid or truncated Raft configuration header");
    const auto stored=config_get32(bytes,bytes.size()-4);
    if(config_crc32(bytes.data(),bytes.size()-4)!=stored)
        throw std::runtime_error("Raft configuration checksum mismatch");
    const auto phase=bytes[4];
    if(phase>1)throw std::runtime_error("invalid Raft configuration phase");
    const auto old_count=config_get32(bytes,5),new_count=config_get32(bytes,9);
    if(old_count==0||old_count>1024||new_count>1024||
       (phase==0&&new_count!=0)||(phase==1&&new_count==0))
        throw std::runtime_error("invalid Raft configuration member counts");
    std::size_t offset=13;
    const auto read_members=[&](std::uint32_t count) {
        std::vector<std::string> members;members.reserve(count);
        for(std::uint32_t i=0;i<count;++i) {
            if(offset+4>bytes.size()-4)throw std::runtime_error("truncated Raft configuration member");
            const auto length=config_get32(bytes,offset);offset+=4;
            if(length==0||length>1024||length>bytes.size()-4-offset)
                throw std::runtime_error("invalid Raft configuration member length");
            members.emplace_back(reinterpret_cast<const char*>(bytes.data()+offset),length);
            offset+=length;
        }
        return members;
    };
    auto old_members=read_members(old_count);
    RaftConfiguration recovered(std::move(old_members));
    if(phase==1)recovered.begin_joint(read_members(new_count));
    if(!legacy) {
        if(offset+4>bytes.size()-4)throw std::runtime_error("truncated Raft learner count");
        const auto learner_count=config_get32(bytes,offset);offset+=4;
        if(learner_count>1024)throw std::runtime_error("too many persisted Raft learners");
        for(std::uint32_t i=0;i<learner_count;++i) {
            if(offset+4>bytes.size()-4)throw std::runtime_error("truncated Raft learner ID length");
            const auto id_length=config_get32(bytes,offset);offset+=4;
            if(id_length==0||id_length>1024||id_length>bytes.size()-4-offset)
                throw std::runtime_error("invalid Raft learner ID length");
            std::string id(reinterpret_cast<const char*>(bytes.data()+offset),id_length);offset+=id_length;
            if(offset+4>bytes.size()-4)throw std::runtime_error("truncated Raft learner host length");
            const auto host_length=config_get32(bytes,offset);offset+=4;
            if(host_length==0||host_length>1024||host_length>bytes.size()-4-offset)
                throw std::runtime_error("invalid Raft learner host length");
            std::string host(reinterpret_cast<const char*>(bytes.data()+offset),host_length);offset+=host_length;
            if(offset+2>bytes.size()-4)throw std::runtime_error("truncated Raft learner port");
            const auto port=static_cast<std::uint16_t>((bytes[offset]<<8U)|bytes[offset+1]);offset+=2;
            recovered.add_learner(std::move(id),std::move(host),port);
        }
    }
    if(offset!=bytes.size()-4)throw std::runtime_error("trailing bytes in Raft configuration");
    configuration_=std::move(recovered);
}

} // namespace shardkv::replication
