#include "shardkv/replication/raft_log.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <fstream>
#include <iterator>
#include <limits>
#include <stdexcept>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace shardkv::replication {
namespace {
constexpr std::array<std::uint8_t, 4> kMagic{'S','K','L','1'};
constexpr std::uint32_t kMaxCommand = 1024U * 1024U;

void put32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    for (int s=24;s>=0;s-=8) out.push_back(static_cast<std::uint8_t>((v>>s)&0xffU));
}
void put64(std::vector<std::uint8_t>& out, std::uint64_t v) {
    for (int s=56;s>=0;s-=8) out.push_back(static_cast<std::uint8_t>((v>>s)&0xffU));
}
std::uint32_t get32(const std::uint8_t* p) {
    return (std::uint32_t(p[0])<<24U)|(std::uint32_t(p[1])<<16U)|
           (std::uint32_t(p[2])<<8U)|p[3];
}
std::uint64_t get64(const std::uint8_t* p) {
    std::uint64_t v=0; for(int i=0;i<8;++i)v=(v<<8U)|p[i]; return v;
}
std::uint32_t crc32(const std::uint8_t* p,std::size_t n) {
    std::uint32_t c=0xffffffffU;
    for(std::size_t i=0;i<n;++i){c^=p[i];for(int j=0;j<8;++j)c=(c>>1U)^(0xedb88320U&(0U-(c&1U)));}
    return ~c;
}
void sync_path(const std::filesystem::path& path, bool directory=false) {
    const int fd=::open(path.c_str(),directory?(O_RDONLY|O_DIRECTORY):O_RDONLY);
    if(fd<0)throw std::system_error(errno,std::generic_category(),"open Raft log for fsync");
    const int result=::fsync(fd);const int saved=errno;::close(fd);
    if(result<0)throw std::system_error(saved,std::generic_category(),"fsync Raft log");
}
std::vector<std::uint8_t> encode(const std::vector<RaftLogEntry>& entries) {
    std::vector<std::uint8_t> bytes(kMagic.begin(),kMagic.end());
    std::uint64_t previous_term=0;
    for(const auto& entry:entries){
        if(entry.term==0||entry.term<previous_term)
            throw std::invalid_argument("Raft log entry terms must be positive and non-decreasing");
        previous_term=entry.term;
        if(entry.command.size()>kMaxCommand)throw std::length_error("Raft command exceeds 1 MiB");
        std::vector<std::uint8_t> body;body.reserve(12+entry.command.size());
        put64(body,entry.term);put32(body,static_cast<std::uint32_t>(entry.command.size()));
        body.insert(body.end(),entry.command.begin(),entry.command.end());
        put32(bytes,static_cast<std::uint32_t>(body.size()));
        bytes.insert(bytes.end(),body.begin(),body.end());
        put32(bytes,crc32(body.data(),body.size()));
    }
    return bytes;
}
}
RaftLog::RaftLog(std::filesystem::path path):path_(std::move(path)){
    if(!path_.parent_path().empty())std::filesystem::create_directories(path_.parent_path());
    recover();
}
std::uint64_t RaftLog::last_index() const {std::lock_guard lock(mutex_);return entries_.size();}
std::uint64_t RaftLog::last_term() const {std::lock_guard lock(mutex_);return entries_.empty()?0:entries_.back().term;}
std::uint64_t RaftLog::term_at(std::uint64_t index) const {
    std::lock_guard lock(mutex_);
    if(index==0)return 0;
    if(index>entries_.size())return std::numeric_limits<std::uint64_t>::max();
    return entries_[static_cast<std::size_t>(index-1)].term;
}
std::vector<RaftLogEntry> RaftLog::entries_from(std::uint64_t index) const {
    return entries_from(index, std::numeric_limits<std::size_t>::max());
}
std::vector<RaftLogEntry> RaftLog::entries_from(std::uint64_t index,std::size_t limit) const {
    std::lock_guard lock(mutex_);
    if(index==0)throw std::invalid_argument("Raft log indices start at one");
    if(index>entries_.size()+1)throw std::out_of_range("Raft log start index is beyond the end");
    const auto begin=static_cast<std::size_t>(index-1);
    const auto count=std::min(limit,entries_.size()-begin);
    return {entries_.begin()+static_cast<std::ptrdiff_t>(begin),
            entries_.begin()+static_cast<std::ptrdiff_t>(begin+count)};
}
std::vector<RaftLogEntry> RaftLog::entries() const {std::lock_guard lock(mutex_);return entries_;}
void RaftLog::replace_suffix(std::uint64_t first_index,const std::vector<RaftLogEntry>& replacement){
    std::lock_guard lock(mutex_);
    if(first_index==0||first_index>entries_.size()+1)throw std::out_of_range("invalid Raft suffix index");
    std::vector<RaftLogEntry> next(entries_.begin(),entries_.begin()+static_cast<std::ptrdiff_t>(first_index-1));
    next.insert(next.end(),replacement.begin(),replacement.end());
    (void)encode(next); // Validate all terms and bounds before touching disk.
    publish(next);
    entries_=std::move(next);
}
void RaftLog::publish(const std::vector<RaftLogEntry>& entries){
    const auto bytes=encode(entries);
    const auto temp=path_.string()+".tmp."+std::to_string(::getpid());
    {
        std::ofstream out(temp,std::ios::binary|std::ios::trunc);
        if(!out)throw std::runtime_error("cannot create temporary Raft log");
        out.write(reinterpret_cast<const char*>(bytes.data()),static_cast<std::streamsize>(bytes.size()));
        out.flush();if(!out)throw std::runtime_error("cannot write temporary Raft log");
        out.close();if(!out)throw std::runtime_error("cannot close temporary Raft log");
    }
    sync_path(temp);
    std::error_code ec;std::filesystem::rename(temp,path_,ec);
    if(ec)throw std::filesystem::filesystem_error("publish Raft log failed",temp,path_,ec);
    const auto parent=path_.parent_path().empty()?std::filesystem::path("."):path_.parent_path();
    sync_path(parent,true);
}
void RaftLog::recover(){
    if(!std::filesystem::exists(path_))return;
    std::ifstream in(path_,std::ios::binary);
    if(!in)throw std::runtime_error("cannot read Raft log");
    std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(in)),{});
    if(bytes.size()<4||!std::equal(kMagic.begin(),kMagic.end(),bytes.begin()))
        throw std::runtime_error("invalid Raft log header");
    std::size_t offset=4;
    std::uint64_t previous_term=0;
    while(offset<bytes.size()){
        if(bytes.size()-offset<4)throw std::runtime_error("truncated Raft log record length");
        const auto length=get32(bytes.data()+offset);offset+=4;
        if(length<12||length>12+kMaxCommand||bytes.size()-offset<static_cast<std::size_t>(length)+4)
            throw std::runtime_error("invalid or truncated Raft log record");
        const auto* body=bytes.data()+offset;
        if(crc32(body,length)!=get32(body+length))throw std::runtime_error("Raft log checksum mismatch");
        const auto term=get64(body);const auto command_size=get32(body+8);
        if(term==0||term<previous_term||command_size>kMaxCommand||command_size+12U!=length)
            throw std::runtime_error("invalid or non-monotonic Raft log entry");
        previous_term=term;
        entries_.push_back({term,std::string(reinterpret_cast<const char*>(body+12),command_size)});
        offset+=length+4;
    }
}
} // namespace shardkv::replication
