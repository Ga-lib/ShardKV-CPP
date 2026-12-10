#include "shardkv/backup/backup.hpp"
#include <openssl/evp.h>
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <vector>
namespace shardkv::backup {
namespace fs=std::filesystem;
namespace {
struct Lock {
 int fd{-1};
 explicit Lock(const fs::path& p){fd=::open(p.c_str(),O_RDWR|O_CREAT,0600);if(fd<0)throw std::system_error(errno,std::generic_category(),"open node lock");if(::flock(fd,LOCK_EX|LOCK_NB)<0){int e=errno;::close(fd);fd=-1;throw std::runtime_error(e==EWOULDBLOCK||e==EAGAIN?"node is running; stop it before backup":"cannot acquire node lock");}}
 ~Lock(){if(fd>=0){(void)::flock(fd,LOCK_UN);(void)::close(fd);}}
};
void sync_dir(const fs::path&p){int fd=::open(p.c_str(),O_RDONLY|O_DIRECTORY);if(fd<0)throw std::system_error(errno,std::generic_category(),"open directory");int r=::fsync(fd),e=errno;::close(fd);if(r<0)throw std::system_error(e,std::generic_category(),"fsync directory");}
bool excluded(const fs::path&r){auto n=r.filename().string();return n==".shardkv.lock"||n=="raft-admin.sock"||n=="MANIFEST.sha256"||n.ends_with(".tmp")||n.find(".tmp.")!=std::string::npos;}
std::string sha256(const fs::path&p){std::ifstream in(p,std::ios::binary);if(!in)throw std::runtime_error("cannot read backup file");EVP_MD_CTX*c=EVP_MD_CTX_new();if(!c)throw std::runtime_error("SHA-256 allocation failed");struct G{EVP_MD_CTX*p;~G(){EVP_MD_CTX_free(p);}}g{c};if(EVP_DigestInit_ex(c,EVP_sha256(),nullptr)!=1)throw std::runtime_error("SHA-256 init failed");std::array<char,65536>b{};while(in){in.read(b.data(),b.size());auto n=in.gcount();if(n>0&&EVP_DigestUpdate(c,b.data(),static_cast<size_t>(n))!=1)throw std::runtime_error("SHA-256 update failed");}if(!in.eof())throw std::runtime_error("backup read failed");std::array<unsigned char,EVP_MAX_MD_SIZE>h{};unsigned n=0;if(EVP_DigestFinal_ex(c,h.data(),&n)!=1||n!=32)throw std::runtime_error("SHA-256 final failed");std::ostringstream o;o<<std::hex<<std::setfill('0');for(unsigned i=0;i<n;++i)o<<std::setw(2)<<static_cast<unsigned>(h[i]);return o.str();}
using Entry=std::pair<std::string,std::uintmax_t>;
std::vector<Entry> inventory(const fs::path&root){std::vector<Entry>v;for(fs::recursive_directory_iterator i(root),e;i!=e;++i){auto s=i->symlink_status();if(fs::is_symlink(s))throw std::runtime_error("symlinks forbidden in backup");if(fs::is_directory(s))continue;if(!fs::is_regular_file(s))throw std::runtime_error("unsupported backup file type");auto r=i->path().lexically_relative(root);if(!excluded(r))v.emplace_back(r.generic_string(),fs::file_size(i->path()));}std::sort(v.begin(),v.end());return v;}
void manifest(const fs::path&root){auto v=inventory(root);auto p=root/"MANIFEST.sha256.tmp";std::ofstream o(p,std::ios::binary|std::ios::trunc);if(!o)throw std::runtime_error("cannot create manifest");o<<"SHARDKV-BACKUP-1\n";for(auto&[n,z]:v)o<<sha256(root/n)<<" "<<z<<" "<<std::quoted(n)<<"\n";o.flush();if(!o)throw std::runtime_error("manifest write failed");o.close();int fd=::open(p.c_str(),O_RDONLY);if(fd<0)throw std::system_error(errno,std::generic_category(),"open manifest");int r=::fsync(fd),e=errno;::close(fd);if(r<0)throw std::system_error(e,std::generic_category(),"fsync manifest");fs::rename(p,root/"MANIFEST.sha256");sync_dir(root);}
std::vector<Entry> read_manifest(const fs::path&root){std::ifstream in(root/"MANIFEST.sha256");std::string line;if(!std::getline(in,line)||line!="SHARDKV-BACKUP-1")throw std::runtime_error("invalid backup manifest");std::vector<Entry>v;while(std::getline(in,line)){std::istringstream row(line);std::string h,n;std::uintmax_t z;if(!(row>>h>>z>>std::quoted(n))||h.size()!=64||n.empty())throw std::runtime_error("malformed manifest entry");fs::path p(n);if(p.is_absolute())throw std::runtime_error("absolute manifest path");for(auto&part:p)if(part==".."||part==".")throw std::runtime_error("unsafe manifest path");v.emplace_back(p.generic_string(),z);}if(!in.eof())throw std::runtime_error("manifest read failed");std::sort(v.begin(),v.end());return v;}
void verify_impl(const fs::path&root){if(!fs::is_directory(root))throw std::runtime_error("backup directory missing");auto v=read_manifest(root);if(v!=inventory(root))throw std::runtime_error("backup inventory mismatch");for(auto&[n,z]:v){auto p=root/n;if(fs::file_size(p)!=z)throw std::runtime_error("backup size mismatch: "+n);}}
void copy_tree(const fs::path&from,const fs::path&to){for(fs::recursive_directory_iterator i(from),e;i!=e;++i){auto rel=i->path().lexically_relative(from);if(excluded(rel)){if(i->is_directory())i.disable_recursion_pending();continue;}auto s=i->symlink_status();if(fs::is_symlink(s))throw std::runtime_error("symlinks forbidden in backup");auto dst=to/rel;if(fs::is_directory(s))fs::create_directories(dst);else if(fs::is_regular_file(s)){fs::create_directories(dst.parent_path());fs::copy_file(i->path(),dst);}else throw std::runtime_error("unsupported source file type");}}
}
void create(const fs::path&src,const fs::path&dst){if(!fs::is_directory(src)||!fs::is_directory(src/"engine"))throw std::runtime_error("node data directory or engine directory missing");if(fs::exists(dst))throw std::runtime_error("backup destination already exists");Lock lock(src/"engine"/".shardkv.lock");auto parent=dst.parent_path().empty()?fs::path("."):dst.parent_path();fs::create_directories(parent);auto stage=parent/(dst.filename().string()+".staging."+std::to_string(::getpid()));if(fs::exists(stage))fs::remove_all(stage);try{fs::create_directories(stage);copy_tree(src,stage);manifest(stage);verify_impl(stage);fs::rename(stage,dst);sync_dir(parent);}catch(...){std::error_code e;fs::remove_all(stage,e);throw;}}
void verify(const fs::path&p){verify_impl(p);for(auto&[n,z]:read_manifest(p)){(void)z;if(sha256(p/n).empty())throw std::runtime_error("empty digest");std::ifstream in(p/"MANIFEST.sha256");std::string line;std::getline(in,line);bool ok=false;while(std::getline(in,line)){std::istringstream row(line);std::string h,name;std::uintmax_t size;if(row>>h>>size>>std::quoted(name)&&name==n&&h==sha256(p/n)&&size==fs::file_size(p/n)){ok=true;break;}}if(!ok)throw std::runtime_error("SHA-256 mismatch: "+n);}}
void restore(const fs::path&src,const fs::path&dst){verify(src);if(fs::exists(dst))throw std::runtime_error("restore destination must not exist");auto parent=dst.parent_path().empty()?fs::path("."):dst.parent_path();fs::create_directories(parent);auto stage=parent/(dst.filename().string()+".restore."+std::to_string(::getpid()));if(fs::exists(stage))fs::remove_all(stage);try{fs::create_directories(stage);for(auto&[n,z]:read_manifest(src)){(void)z;auto p=fs::path(n);auto to=stage/p;fs::create_directories(to.parent_path());fs::copy_file(src/p,to);}manifest(stage);verify(stage);fs::rename(stage,dst);sync_dir(parent);}catch(...){std::error_code e;fs::remove_all(stage,e);throw;}}
}
