#include "shardkv/storage/engine.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <sys/file.h>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace shardkv {
namespace {
constexpr std::uint32_t kMaxField = 16U * 1024U * 1024U;
constexpr std::array<char,4> kSnapshotMagic{'S','K','S','1'};

void append_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    for (int shift=24; shift>=0; shift-=8)
        out.push_back(static_cast<std::uint8_t>((value>>shift)&0xffU));
}
void append_u64(std::vector<std::uint8_t>& out, std::uint64_t value) {
    for (int shift=56; shift>=0; shift-=8)
        out.push_back(static_cast<std::uint8_t>((value>>shift)&0xffU));
}
std::uint32_t crc32(const std::uint8_t* data,std::size_t size) {
    std::uint32_t crc=0xffffffffU;
    for(std::size_t i=0;i<size;++i) {
        crc^=data[i];
        for(int bit=0;bit<8;++bit)
            crc=(crc>>1U)^(0xedb88320U&(0U-(crc&1U)));
    }
    return ~crc;
}
void append_field(std::vector<std::uint8_t>& out,std::string_view value) {
    if(value.size()>kMaxField) throw std::length_error("field too large");
    append_u32(out,static_cast<std::uint32_t>(value.size()));
    out.insert(out.end(),value.begin(),value.end());
}
bool read_u32(const std::vector<std::uint8_t>& bytes,std::size_t& offset,std::uint32_t& value) {
    if(offset+4>bytes.size()) return false;
    value=0;
    for(int i=0;i<4;++i)value=(value<<8U)|bytes[offset++];
    return true;
}
bool read_field(const std::vector<std::uint8_t>& bytes,std::size_t& offset,std::size_t limit,std::string& value) {
    std::uint32_t size=0;
    if(!read_u32(bytes,offset,size)||size>kMaxField||offset+size>limit)return false;
    value.assign(reinterpret_cast<const char*>(bytes.data()+offset),size);
    offset+=size;
    return true;
}
bool read_legacy_field(std::istream& in,std::string& value) {
    std::uint32_t size=0;
    for(int i=0;i<4;++i) {
        const int ch=in.get();
        if(ch==EOF)return false;
        size=(size<<8U)|static_cast<unsigned char>(ch);
    }
    if(size>kMaxField)return false;
    value.resize(size);
    in.read(value.data(),static_cast<std::streamsize>(size));
    return static_cast<std::uint32_t>(in.gcount())==size;
}
bool write_all(int fd,const std::uint8_t* data,std::size_t size) {
    std::size_t done=0;
    while(done<size) {
        const auto n=::write(fd,data+done,size-done);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)return false;
        done+=static_cast<std::size_t>(n);
    }
    return true;
}
void sync_directory(const std::filesystem::path& directory) {
    const int fd=::open(directory.c_str(),O_RDONLY|O_DIRECTORY);
    if(fd<0) throw std::system_error(errno,std::generic_category(),"open directory for fsync");
    const int result=::fsync(fd);
    const int saved=errno;
    ::close(fd);
    if(result<0) throw std::system_error(saved,std::generic_category(),"fsync directory");
}
void atomic_write(const std::filesystem::path& path,const std::vector<std::uint8_t>& bytes) {
    const auto temp=path.string()+".tmp";
    const int fd=::open(temp.c_str(),O_WRONLY|O_CREAT|O_TRUNC,0644);
    if(fd<0) throw std::system_error(errno,std::generic_category(),"open temporary file");
    const bool written=write_all(fd,bytes.data(),bytes.size());
    const int sync_result=written?::fsync(fd):-1;
    const int saved=errno;
    ::close(fd);
    if(!written||sync_result<0) {
        std::filesystem::remove(temp);
        throw std::system_error(saved,std::generic_category(),"write/fsync temporary file");
    }
    if(::rename(temp.c_str(),path.c_str())<0) {
        const int rename_error=errno;
        std::filesystem::remove(temp);
        throw std::system_error(rename_error,std::generic_category(),"atomic rename");
    }
    sync_directory(path.parent_path());
}
void truncate_file(const std::filesystem::path& path) {
    const int fd=::open(path.c_str(),O_WRONLY|O_CREAT|O_TRUNC,0644);
    if(fd<0) throw std::system_error(errno,std::generic_category(),"open WAL for truncation");
    const int result=::fsync(fd);
    const int saved=errno;
    ::close(fd);
    if(result<0) throw std::system_error(saved,std::generic_category(),"fsync truncated WAL");
}
} // namespace

Engine::Engine(std::filesystem::path directory)
    : directory_(std::move(directory)),
      wal_path_(directory_/"wal.log"),
      snapshot_path_(directory_/"snapshot.sst") {
    std::filesystem::create_directories(directory_);
    const auto lock_path = directory_ / ".shardkv.lock";
    directory_lock_fd_ = ::open(lock_path.c_str(), O_RDWR | O_CREAT, 0644);
    if (directory_lock_fd_ < 0)
        throw std::system_error(errno, std::generic_category(), "open storage directory lock");
    if (::flock(directory_lock_fd_, LOCK_EX | LOCK_NB) < 0) {
        const int saved = errno;
        ::close(directory_lock_fd_);
        directory_lock_fd_ = -1;
        if (saved == EWOULDBLOCK || saved == EAGAIN)
            throw std::runtime_error("storage directory is already open by another process");
        throw std::system_error(saved, std::generic_category(), "lock storage directory");
    }
    try {
        load_snapshot();
        recover();
    } catch (...) {
        ::flock(directory_lock_fd_, LOCK_UN);
        ::close(directory_lock_fd_);
        directory_lock_fd_ = -1;
        throw;
    }
}

Engine::~Engine() {
    if (directory_lock_fd_ >= 0) {
        (void)::flock(directory_lock_fd_, LOCK_UN);
        (void)::close(directory_lock_fd_);
    }
}

void Engine::append_wal(Op op,std::string_view key,std::string_view value) {
    if(recovery_required_)
        throw std::runtime_error("engine requires restart to complete snapshot recovery");
    std::vector<std::uint8_t> record;
    record.reserve(1+8+key.size()+value.size());
    record.push_back(static_cast<std::uint8_t>(op));
    append_field(record,key);
    if(op==Op::Put) append_field(record,value);
    const int fd=::open(wal_path_.c_str(),O_WRONLY|O_CREAT|O_APPEND,0644);
    if(fd<0) throw std::system_error(errno,std::generic_category(),"open WAL");
    const bool written=write_all(fd,record.data(),record.size());
    const int sync_result=written?::fsync(fd):-1;
    const int saved=errno;
    ::close(fd);
    if(!written||sync_result<0) {
        recovery_required_=true;
        throw std::system_error(saved,std::generic_category(),"append/fsync WAL; restart required");
    }
}

void Engine::put(std::string key,std::string value) {
    std::lock_guard lock(mutex_);
    append_wal(Op::Put,key,value);
    values_[std::move(key)]=std::move(value);
}

std::optional<std::string> Engine::get(std::string_view key) const {
    std::lock_guard lock(mutex_);
    const auto it=values_.find(key);
    if(it==values_.end())return std::nullopt;
    return it->second;
}

bool Engine::erase(std::string key) {
    std::lock_guard lock(mutex_);
    const bool existed=values_.contains(key);
    append_wal(Op::Delete,key,{});
    values_.erase(key);
    return existed;
}

void Engine::load_snapshot() {
    std::ifstream in(snapshot_path_,std::ios::binary);
    if(!in)return;
    std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(in)),{});
    if(bytes.size()>=4&&std::equal(kSnapshotMagic.begin(),kSnapshotMagic.end(),bytes.begin())) {
        if(bytes.size()<16) throw std::runtime_error("truncated snapshot header");
        const std::size_t payload_end=bytes.size()-4;
        std::size_t crc_offset=payload_end;
        std::uint32_t expected=0;
        if(!read_u32(bytes,crc_offset,expected)||crc32(bytes.data(),payload_end)!=expected)
            throw std::runtime_error("snapshot checksum mismatch");
        std::size_t offset=4;
        snapshot_wal_boundary_=0;
        for(int i=0;i<8;++i)snapshot_wal_boundary_=(snapshot_wal_boundary_<<8U)|bytes[offset++];
        while(offset<payload_end) {
            std::string key,value;
            if(!read_field(bytes,offset,payload_end,key)||!read_field(bytes,offset,payload_end,value))
                throw std::runtime_error("corrupt snapshot record");
            values_[std::move(key)]=std::move(value);
        }
        if(offset!=payload_end) throw std::runtime_error("snapshot has trailing bytes");
        return;
    }

    // Backward-compatible reader for the original length-prefixed snapshot.
    std::size_t offset=0;
    while(offset<bytes.size()) {
        std::string key,value;
        if(!read_field(bytes,offset,bytes.size(),key)||
           !read_field(bytes,offset,bytes.size(),value))
            throw std::runtime_error("corrupt legacy snapshot file");
        values_[std::move(key)]=std::move(value);
    }
    snapshot_wal_boundary_=0;
}

void Engine::write_snapshot(std::uint64_t wal_boundary) {
    std::vector<std::uint8_t> bytes(kSnapshotMagic.begin(),kSnapshotMagic.end());
    append_u64(bytes,wal_boundary);
    for(const auto& [key,value]:values_) {
        append_field(bytes,key);
        append_field(bytes,value);
    }
    append_u32(bytes,crc32(bytes.data(),bytes.size()));
    atomic_write(snapshot_path_,bytes);
    snapshot_wal_boundary_=wal_boundary;
}

void Engine::recover() {
    if(!std::filesystem::exists(wal_path_)) {
        if(snapshot_wal_boundary_>0) write_snapshot(0);
        return;
    }
    const auto wal_size=std::filesystem::file_size(wal_path_);
    if(snapshot_wal_boundary_>wal_size) {
        // A previous flush may have truncated the WAL and crashed before
        // publishing the reset boundary. No new writes can precede this recovery.
        write_snapshot(0);
    }
    std::ifstream in(wal_path_,std::ios::binary);
    if(!in)return;
    if(snapshot_wal_boundary_>0) in.seekg(static_cast<std::streamoff>(snapshot_wal_boundary_));
    while(in.peek()!=EOF) {
        const auto record_start=in.tellg();
        const int raw_op=in.get();
        if(raw_op==EOF)break;
        std::string key,value;
        if(!read_legacy_field(in,key)) {
            in.close();
            const int fd=::open(wal_path_.c_str(),O_WRONLY);
            if(fd<0) throw std::system_error(errno,std::generic_category(),"open WAL for torn-tail repair");
            if(::ftruncate(fd,static_cast<off_t>(record_start))<0) {
                const int saved=errno;::close(fd);
                throw std::system_error(saved,std::generic_category(),"truncate torn WAL tail");
            }
            const int sync_result=::fsync(fd);const int saved=errno;::close(fd);
            if(sync_result<0) throw std::system_error(saved,std::generic_category(),"fsync repaired WAL");
            break;
        }
        const auto op=static_cast<Op>(static_cast<unsigned char>(raw_op));
        if(op==Op::Put) {
            if(!read_legacy_field(in,value)) {
                in.close();
                const int fd=::open(wal_path_.c_str(),O_WRONLY);
                if(fd<0) throw std::system_error(errno,std::generic_category(),"open WAL for torn-tail repair");
                if(::ftruncate(fd,static_cast<off_t>(record_start))<0) {
                    const int saved=errno;::close(fd);
                    throw std::system_error(saved,std::generic_category(),"truncate torn WAL tail");
                }
                const int sync_result=::fsync(fd);const int saved=errno;::close(fd);
                if(sync_result<0) throw std::system_error(saved,std::generic_category(),"fsync repaired WAL");
                break;
            }
            values_[std::move(key)]=std::move(value);
        } else if(op==Op::Delete) values_.erase(key);
        else throw std::runtime_error("unknown WAL operation");
    }
}

std::vector<std::pair<std::string,std::string>> Engine::scan() const {
    std::lock_guard lock(mutex_);
    return {values_.begin(),values_.end()};
}

void Engine::flush() {
    std::lock_guard lock(mutex_);
    const auto boundary=std::filesystem::exists(wal_path_)?std::filesystem::file_size(wal_path_):0;
    write_snapshot(boundary);
    try {
        truncate_file(wal_path_);
        sync_directory(directory_);
        write_snapshot(0);
        recovery_required_=false;
    } catch(...) {
        recovery_required_=true;
        throw;
    }
}


void Engine::replace_all(std::vector<std::pair<std::string,std::string>> values) {
    std::lock_guard lock(mutex_);
    if (recovery_required_)
        throw std::runtime_error("engine requires restart before installing a snapshot");
    std::map<std::string,std::string,std::less<>> replacement;
    for (auto& [key,value] : values) {
        if (key.size() > kMaxField || value.size() > kMaxField)
            throw std::length_error("snapshot key or value exceeds the storage field limit");
        if (!replacement.emplace(std::move(key),std::move(value)).second)
            throw std::invalid_argument("snapshot contains a duplicate key");
    }
    const auto boundary = std::filesystem::exists(wal_path_)
        ? std::filesystem::file_size(wal_path_) : 0;
    values_ = std::move(replacement);
    try {
        write_snapshot(boundary);
        truncate_file(wal_path_);
        sync_directory(directory_);
        write_snapshot(0);
        recovery_required_ = false;
    } catch (...) {
        recovery_required_ = true;
        throw;
    }
}

} // namespace shardkv
