#include "shardkv/backup/backup.hpp"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <cstdint>
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <fstream>
#include <iomanip>
#include <map>
#include <cstdlib>
#include <iterator>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <vector>
namespace shardkv::backup {
namespace fs=std::filesystem;
namespace {
struct Lock {
 int fd{-1};
 explicit Lock(const fs::path& p){fd=::open(p.c_str(),O_RDWR|O_CREAT|O_NOFOLLOW,0600);if(fd<0)throw std::system_error(errno,std::generic_category(),"open node lock");struct stat st{};if(::fstat(fd,&st)<0||!S_ISREG(st.st_mode)){int e=errno?errno:EINVAL;::close(fd);fd=-1;throw std::system_error(e,std::generic_category(),"node lock is not a regular file");}if(::flock(fd,LOCK_EX|LOCK_NB)<0){int e=errno;::close(fd);fd=-1;throw std::runtime_error(e==EWOULDBLOCK||e==EAGAIN?"node is running; stop it before backup":"cannot acquire node lock");}}
 ~Lock(){if(fd>=0){(void)::flock(fd,LOCK_UN);(void)::close(fd);}}
};
void sync_dir(const fs::path&p){int fd=::open(p.c_str(),O_RDONLY|O_DIRECTORY);if(fd<0)throw std::system_error(errno,std::generic_category(),"open directory");int r=::fsync(fd),e=errno;::close(fd);if(r<0)throw std::system_error(e,std::generic_category(),"fsync directory");}
void sync_file(const fs::path&p){int fd=::open(p.c_str(),O_RDONLY);if(fd<0)throw std::system_error(errno,std::generic_category(),"open backup file");int r=::fsync(fd),e=errno;::close(fd);if(r<0)throw std::system_error(e,std::generic_category(),"fsync backup file");}
void sync_tree_dirs(const fs::path&root){std::vector<fs::path> dirs{root};for(fs::recursive_directory_iterator i(root),e;i!=e;++i)if(i->is_directory())dirs.push_back(i->path());std::sort(dirs.begin(),dirs.end(),[](const auto&a,const auto&b){return std::distance(a.begin(),a.end())>std::distance(b.begin(),b.end());});for(const auto&d:dirs)sync_dir(d);}
bool excluded(const fs::path&r){auto n=r.filename().string();return n==".shardkv.lock"||n=="raft-admin.sock"||n=="MANIFEST.sha256"||n=="MANIFEST.sig"||n.ends_with(".tmp")||n.find(".tmp.")!=std::string::npos;}
std::string sha256(const fs::path&p){std::ifstream in(p,std::ios::binary);if(!in)throw std::runtime_error("cannot read backup file");EVP_MD_CTX*c=EVP_MD_CTX_new();if(!c)throw std::runtime_error("SHA-256 allocation failed");struct G{EVP_MD_CTX*p;~G(){EVP_MD_CTX_free(p);}}g{c};if(EVP_DigestInit_ex(c,EVP_sha256(),nullptr)!=1)throw std::runtime_error("SHA-256 init failed");std::array<char,65536>b{};while(in){in.read(b.data(),b.size());auto n=in.gcount();if(n>0&&EVP_DigestUpdate(c,b.data(),static_cast<size_t>(n))!=1)throw std::runtime_error("SHA-256 update failed");}if(!in.eof())throw std::runtime_error("backup read failed");std::array<unsigned char,EVP_MAX_MD_SIZE>h{};unsigned n=0;if(EVP_DigestFinal_ex(c,h.data(),&n)!=1||n!=32)throw std::runtime_error("SHA-256 final failed");std::ostringstream o;o<<std::hex<<std::setfill('0');for(unsigned i=0;i<n;++i)o<<std::setw(2)<<static_cast<unsigned>(h[i]);return o.str();}
using Entry=std::pair<std::string,std::uintmax_t>;
std::vector<Entry> inventory(const fs::path&root){std::vector<Entry>v;for(fs::recursive_directory_iterator i(root),e;i!=e;++i){auto s=i->symlink_status();if(fs::is_symlink(s))throw std::runtime_error("symlinks forbidden in backup");if(fs::is_directory(s))continue;if(!fs::is_regular_file(s))throw std::runtime_error("unsupported backup file type");auto r=i->path().lexically_relative(root);if(!excluded(r))v.emplace_back(r.generic_string(),fs::file_size(i->path()));}std::sort(v.begin(),v.end());return v;}
void manifest(const fs::path&root){auto v=inventory(root);auto p=root/"MANIFEST.sha256.tmp";std::ofstream o(p,std::ios::binary|std::ios::trunc);if(!o)throw std::runtime_error("cannot create manifest");o<<"SHARDKV-BACKUP-3\n";for(auto&[n,z]:v)o<<sha256(root/n)<<" "<<z<<" "<<std::quoted(n)<<"\n";o.flush();if(!o)throw std::runtime_error("manifest write failed");o.close();int fd=::open(p.c_str(),O_RDONLY);if(fd<0)throw std::system_error(errno,std::generic_category(),"open manifest");int r=::fsync(fd),e=errno;::close(fd);if(r<0)throw std::system_error(e,std::generic_category(),"fsync manifest");fs::rename(p,root/"MANIFEST.sha256");sync_dir(root);}

std::vector<unsigned char> read_bytes(const fs::path&p){
 std::ifstream in(p,std::ios::binary);if(!in)throw std::runtime_error("cannot read "+p.string());
 std::vector<unsigned char> bytes((std::istreambuf_iterator<char>(in)),{});
 if(in.bad())throw std::runtime_error("read failed: "+p.string());return bytes;
}
struct Pkey {
 EVP_PKEY* value{};
 Pkey()=default;Pkey(const Pkey&)=delete;Pkey&operator=(const Pkey&)=delete;
 Pkey(Pkey&&other)noexcept:value(other.value){other.value=nullptr;}
 Pkey&operator=(Pkey&&other)noexcept{if(this!=&other){EVP_PKEY_free(value);value=other.value;other.value=nullptr;}return *this;}
 ~Pkey(){EVP_PKEY_free(value);}
};
Pkey load_key(const fs::path&p,bool private_key){
 BIO* bio=BIO_new_file(p.c_str(),"rb");if(!bio)throw std::runtime_error("cannot open key file: "+p.string());
 Pkey key;key.value=private_key?PEM_read_bio_PrivateKey(bio,nullptr,nullptr,nullptr):PEM_read_bio_PUBKEY(bio,nullptr,nullptr,nullptr);BIO_free(bio);
 if(!key.value||EVP_PKEY_base_id(key.value)!=EVP_PKEY_ED25519)throw std::runtime_error("backup keys must be valid Ed25519 PEM keys");
 return key;
}
void write_bytes_synced(const fs::path&p,const std::vector<unsigned char>&bytes){
 std::ofstream out(p,std::ios::binary|std::ios::trunc);if(!out)throw std::runtime_error("cannot create "+p.string());
 out.write(reinterpret_cast<const char*>(bytes.data()),static_cast<std::streamsize>(bytes.size()));out.flush();
 if(!out)throw std::runtime_error("write failed: "+p.string());out.close();sync_file(p);
}
void sign_manifest(const fs::path&root,const fs::path&private_key){
 const auto message=read_bytes(root/"MANIFEST.sha256");auto key=load_key(private_key,true);
 EVP_MD_CTX*ctx=EVP_MD_CTX_new();if(!ctx)throw std::runtime_error("signature context allocation failed");
 struct Ctx{EVP_MD_CTX*p;~Ctx(){EVP_MD_CTX_free(p);}}guard{ctx};
 if(EVP_DigestSignInit(ctx,nullptr,nullptr,nullptr,key.value)!=1)throw std::runtime_error("Ed25519 signing initialization failed");
 std::size_t size=0;if(EVP_DigestSign(ctx,nullptr,&size,message.data(),message.size())!=1)throw std::runtime_error("Ed25519 signature sizing failed");
 std::vector<unsigned char> signature(size);
 if(EVP_DigestSign(ctx,signature.data(),&size,message.data(),message.size())!=1)throw std::runtime_error("Ed25519 manifest signing failed");
 signature.resize(size);const auto tmp=root/"MANIFEST.sig.tmp";write_bytes_synced(tmp,signature);
 fs::rename(tmp,root/"MANIFEST.sig");sync_dir(root);
}
void verify_signature(const fs::path&root,const fs::path&public_key){
 const auto status=fs::symlink_status(root/"MANIFEST.sig");
 if(fs::is_symlink(status)||!fs::is_regular_file(status))throw std::runtime_error("backup signature is missing or not a regular file");
 const auto message=read_bytes(root/"MANIFEST.sha256"),signature=read_bytes(root/"MANIFEST.sig");
 auto key=load_key(public_key,false);if(signature.size()!=64)throw std::runtime_error("invalid Ed25519 signature length");
 EVP_MD_CTX*ctx=EVP_MD_CTX_new();if(!ctx)throw std::runtime_error("signature context allocation failed");
 struct Ctx{EVP_MD_CTX*p;~Ctx(){EVP_MD_CTX_free(p);}}guard{ctx};
 if(EVP_DigestVerifyInit(ctx,nullptr,nullptr,nullptr,key.value)!=1)throw std::runtime_error("Ed25519 verification initialization failed");
 if(EVP_DigestVerify(ctx,signature.data(),signature.size(),message.data(),message.size())!=1)
  throw std::runtime_error("backup manifest signature verification failed");
}

struct SecretKey {
 std::array<unsigned char,32> bytes{};
 SecretKey()=default;SecretKey(const SecretKey&)=delete;SecretKey&operator=(const SecretKey&)=delete;
 SecretKey(SecretKey&&o)noexcept{std::copy(o.bytes.begin(),o.bytes.end(),bytes.begin());OPENSSL_cleanse(o.bytes.data(),o.bytes.size());}
 ~SecretKey(){OPENSSL_cleanse(bytes.data(),bytes.size());}
};
SecretKey load_encryption_key(const fs::path&p){
 int fd=::open(p.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
 if(fd<0)throw std::system_error(errno,std::generic_category(),"open backup encryption key");
 struct G{int fd;~G(){if(fd>=0)::close(fd);}}g{fd};struct stat st{};
 if(::fstat(fd,&st)<0)throw std::system_error(errno,std::generic_category(),"stat backup encryption key");
 if(!S_ISREG(st.st_mode)||st.st_uid!=::geteuid()||(st.st_mode&0077)!=0||st.st_nlink!=1||st.st_size!=32)
  throw std::runtime_error("encryption key must be a 32-byte regular file owned by this user with mode 0600 or stricter");
 SecretKey key;std::size_t off=0;while(off<32){auto n=::read(fd,key.bytes.data()+off,32-off);if(n<0&&errno==EINTR)continue;if(n<=0)throw std::runtime_error("cannot read complete backup encryption key");off+=static_cast<std::size_t>(n);}return key;
}
constexpr std::array<unsigned char,8> kAeadMagic{{'S','K','V','A','E','S','G','1'}};
constexpr std::size_t kNonceSize=12,kTagSize=16,kAeadHeaderSize=20;
void encrypt_file(const fs::path&path,const fs::path&tmp,const SecretKey&key,const std::string&aad){
 std::ifstream in(path,std::ios::binary);if(!in)throw std::runtime_error("cannot read payload for encryption");
 std::ofstream out(tmp,std::ios::binary|std::ios::trunc);if(!out)throw std::runtime_error("cannot create encrypted payload");
 std::array<unsigned char,kNonceSize>nonce{};if(RAND_bytes(nonce.data(),nonce.size())!=1)throw std::runtime_error("secure nonce generation failed");
 out.write(reinterpret_cast<const char*>(kAeadMagic.data()),kAeadMagic.size());out.write(reinterpret_cast<const char*>(nonce.data()),nonce.size());
 EVP_CIPHER_CTX*c=EVP_CIPHER_CTX_new();if(!c)throw std::runtime_error("AES-GCM context allocation failed");struct G{EVP_CIPHER_CTX*p;~G(){EVP_CIPHER_CTX_free(p);}}g{c};int n=0;
 if(EVP_EncryptInit_ex(c,EVP_aes_256_gcm(),nullptr,nullptr,nullptr)!=1||EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_IVLEN,nonce.size(),nullptr)!=1||EVP_EncryptInit_ex(c,nullptr,nullptr,key.bytes.data(),nonce.data())!=1||EVP_EncryptUpdate(c,nullptr,&n,reinterpret_cast<const unsigned char*>(aad.data()),aad.size())!=1)throw std::runtime_error("AES-GCM initialization failed");
 std::array<unsigned char,65536>inbuf{};std::array<unsigned char,65552>outbuf{};
 while(in){in.read(reinterpret_cast<char*>(inbuf.data()),inbuf.size());auto got=in.gcount();if(got>0){if(EVP_EncryptUpdate(c,outbuf.data(),&n,inbuf.data(),got)!=1)throw std::runtime_error("AES-GCM encryption failed");out.write(reinterpret_cast<const char*>(outbuf.data()),n);}}
 if(!in.eof()||EVP_EncryptFinal_ex(c,outbuf.data(),&n)!=1)throw std::runtime_error("AES-GCM finalization failed");if(n)out.write(reinterpret_cast<const char*>(outbuf.data()),n);
 std::array<unsigned char,kTagSize>tag{};if(EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,tag.size(),tag.data())!=1)throw std::runtime_error("AES-GCM tag extraction failed");
 out.write(reinterpret_cast<const char*>(tag.data()),tag.size());out.flush();if(!out)throw std::runtime_error("encrypted payload write failed");out.close();sync_file(tmp);
}
void decrypt_file(const fs::path&path,const fs::path*dest,const SecretKey&key,const std::string&aad){
 std::ifstream in(path,std::ios::binary);if(!in)throw std::runtime_error("cannot read encrypted payload");in.seekg(0,std::ios::end);auto end=in.tellg();
 if(end<static_cast<std::streamoff>(kAeadHeaderSize+kTagSize))throw std::runtime_error("truncated encrypted payload");
 const auto total=static_cast<std::uint64_t>(end);in.seekg(0);std::array<unsigned char,8>magic{};std::array<unsigned char,kNonceSize>nonce{};
 in.read(reinterpret_cast<char*>(magic.data()),magic.size());in.read(reinterpret_cast<char*>(nonce.data()),nonce.size());if(!in||magic!=kAeadMagic)throw std::runtime_error("unsupported encrypted payload format");
 const auto cipher_size=total-kAeadHeaderSize-kTagSize;std::ofstream out;if(dest){out.open(*dest,std::ios::binary|std::ios::trunc);if(!out)throw std::runtime_error("cannot create restored payload");}
 EVP_CIPHER_CTX*c=EVP_CIPHER_CTX_new();if(!c)throw std::runtime_error("AES-GCM context allocation failed");struct G{EVP_CIPHER_CTX*p;~G(){EVP_CIPHER_CTX_free(p);}}g{c};int n=0;
 if(EVP_DecryptInit_ex(c,EVP_aes_256_gcm(),nullptr,nullptr,nullptr)!=1||EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_IVLEN,nonce.size(),nullptr)!=1||EVP_DecryptInit_ex(c,nullptr,nullptr,key.bytes.data(),nonce.data())!=1||EVP_DecryptUpdate(c,nullptr,&n,reinterpret_cast<const unsigned char*>(aad.data()),aad.size())!=1)throw std::runtime_error("AES-GCM initialization failed");
 std::array<unsigned char,65536>inbuf{};std::array<unsigned char,65552>outbuf{};std::uint64_t left=cipher_size;
 while(left){auto want=static_cast<std::streamsize>(std::min<std::uint64_t>(left,inbuf.size()));in.read(reinterpret_cast<char*>(inbuf.data()),want);if(in.gcount()!=want)throw std::runtime_error("truncated encrypted payload");if(EVP_DecryptUpdate(c,outbuf.data(),&n,inbuf.data(),want)!=1)throw std::runtime_error("AES-GCM decryption failed");if(dest&&n)out.write(reinterpret_cast<const char*>(outbuf.data()),n);left-=want;}
 std::array<unsigned char,kTagSize>tag{};in.read(reinterpret_cast<char*>(tag.data()),tag.size());if(!in||EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_TAG,tag.size(),tag.data())!=1)throw std::runtime_error("missing AES-GCM tag");
 if(EVP_DecryptFinal_ex(c,outbuf.data(),&n)!=1){if(dest){out.close();std::error_code ec;fs::remove(*dest,ec);}throw std::runtime_error("AES-GCM authentication failed: encrypted backup tampered or key incorrect");}
 if(dest&&n)out.write(reinterpret_cast<const char*>(outbuf.data()),n);if(dest){out.flush();if(!out)throw std::runtime_error("restored payload write failed");out.close();sync_file(*dest);}
}
void encrypt_payloads(const fs::path&root,const SecretKey&key){
 for(const auto&[name,size]:inventory(root)){(void)size;auto path=root/name;auto tmp=fs::path(path.string()+".aead.tmp");try{encrypt_file(path,tmp,key,name);fs::rename(tmp,path);}catch(...){std::error_code ec;fs::remove(tmp,ec);throw;}}
 sync_tree_dirs(root);
}

std::vector<Entry> read_manifest(const fs::path&root){
 std::ifstream in(root/"MANIFEST.sha256");std::string line;
 if(!std::getline(in,line)||line!="SHARDKV-BACKUP-3")throw std::runtime_error("invalid backup manifest");
 std::vector<Entry>v;std::map<std::string,bool>seen;
 while(std::getline(in,line)){
  std::istringstream row(line);std::string h,n;std::uintmax_t z;
  if(!(row>>h>>z>>std::quoted(n))||h.size()!=64||n.empty())throw std::runtime_error("malformed manifest entry");
  if(!std::all_of(h.begin(),h.end(),[](unsigned char ch){return (ch>='0'&&ch<='9')||(ch>='a'&&ch<='f');}))throw std::runtime_error("invalid SHA-256 encoding");
  fs::path p(n);if(p.empty()||p.is_absolute()||p.has_root_name())throw std::runtime_error("absolute manifest path");
  for(auto&part:p)if(part==".."||part=="."||part.empty())throw std::runtime_error("unsafe manifest path");
  if(p.generic_string()!=n||n=="MANIFEST.sha256"||n=="MANIFEST.sha256.tmp"||!seen.emplace(n,true).second)throw std::runtime_error("duplicate or reserved manifest path");
  v.emplace_back(n,z);
 }
 if(!in.eof())throw std::runtime_error("manifest read failed");
 std::sort(v.begin(),v.end());return v;
}
std::map<std::string,std::string> read_hashes(const fs::path&root){
 std::ifstream in(root/"MANIFEST.sha256");std::string line;
 if(!std::getline(in,line)||line!="SHARDKV-BACKUP-3")throw std::runtime_error("invalid backup manifest");
 std::map<std::string,std::string> hashes;
 while(std::getline(in,line)){std::istringstream row(line);std::string h,n;std::uintmax_t z;
  if(!(row>>h>>z>>std::quoted(n))||!hashes.emplace(n,h).second)throw std::runtime_error("malformed manifest entry");
 }
 if(!in.eof())throw std::runtime_error("manifest read failed");return hashes;
}
void verify_impl(const fs::path&root,const fs::path&trusted_public_key,const SecretKey&encryption_key){
 if(!fs::is_directory(root)||fs::is_symlink(fs::symlink_status(root)))throw std::runtime_error("backup directory missing or is a symlink");
 auto actual=inventory(root);verify_signature(root,trusted_public_key);auto v=read_manifest(root);if(v!=actual)throw std::runtime_error("backup inventory mismatch");
 const auto hashes=read_hashes(root);
 for(auto&[n,z]:v){auto p=root/n;if(fs::file_size(p)!=z)throw std::runtime_error("backup size mismatch: "+n);
  const auto expected=hashes.find(n);if(expected==hashes.end()||sha256(p)!=expected->second)throw std::runtime_error("SHA-256 mismatch: "+n);
  decrypt_file(p,nullptr,encryption_key,n);
 }
}
bool within(const fs::path&parent,const fs::path&child){
 auto a=parent.begin(),b=child.begin();for(;a!=parent.end()&&b!=child.end()&&*a==*b;++a,++b){}
 return a==parent.end();
}
void reject_overlap(const fs::path&a,const fs::path&b){
 const auto ca=fs::weakly_canonical(a),cb=fs::weakly_canonical(b);
 if(within(ca,cb)||within(cb,ca))throw std::runtime_error("source and destination directories must not overlap");
}
fs::path make_stage(const fs::path&parent,const std::string&prefix){
 auto pattern=(parent/(prefix+".XXXXXX")).string();std::vector<char> name(pattern.begin(),pattern.end());name.push_back('\0');
 char* made=::mkdtemp(name.data());if(!made)throw std::system_error(errno,std::generic_category(),"create private staging directory");
 return fs::path(made);
}
void publish_noreplace(const fs::path&stage,const fs::path&destination){
#ifdef __linux__
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif
 if(::syscall(SYS_renameat2,AT_FDCWD,stage.c_str(),AT_FDCWD,destination.c_str(),RENAME_NOREPLACE)<0)
  throw std::system_error(errno,std::generic_category(),"publish directory without replacing destination");
#else
 if(fs::exists(destination)||fs::is_symlink(fs::symlink_status(destination)))throw std::runtime_error("destination already exists");
 if(::rename(stage.c_str(),destination.c_str())<0)throw std::system_error(errno,std::generic_category(),"publish directory");
#endif
}
void copy_tree(const fs::path&from,const fs::path&to){for(fs::recursive_directory_iterator i(from),e;i!=e;++i){auto rel=i->path().lexically_relative(from);if(excluded(rel)){if(i->is_directory())i.disable_recursion_pending();continue;}auto s=i->symlink_status();if(fs::is_symlink(s))throw std::runtime_error("symlinks forbidden in backup");auto dst=to/rel;if(fs::is_directory(s))fs::create_directories(dst);else if(fs::is_regular_file(s)){fs::create_directories(dst.parent_path());fs::copy_file(i->path(),dst);sync_file(dst);}else throw std::runtime_error("unsupported source file type");}}
}
void create(const fs::path&src,const fs::path&dst,const fs::path&signing_private_key,const fs::path&encryption_key_path){
 if(!fs::is_directory(src)||!fs::is_directory(src/"engine"))throw std::runtime_error("node data directory or engine directory missing");
 const auto key=load_encryption_key(encryption_key_path);const auto source=fs::canonical(src);const auto destination=fs::weakly_canonical(dst);reject_overlap(source,destination);
 if(fs::exists(dst)||fs::is_symlink(fs::symlink_status(dst)))throw std::runtime_error("backup destination already exists");
 auto parent=dst.parent_path().empty()?fs::path("."):dst.parent_path();fs::create_directories(parent);Lock lock(source/"engine"/".shardkv.lock");
 auto stage=make_stage(parent,dst.filename().string()+".staging");
 try{copy_tree(source,stage);encrypt_payloads(stage,key);manifest(stage);sign_manifest(stage,signing_private_key);publish_noreplace(stage,dst);sync_dir(parent);}
 catch(...){std::error_code e;fs::remove_all(stage,e);throw;}
}
void verify(const fs::path&p,const fs::path&pub,const fs::path&key_path){const auto key=load_encryption_key(key_path);verify_impl(p,pub,key);}
void restore(const fs::path&src,const fs::path&dst,const fs::path&pub,const fs::path&key_path){
 const auto key=load_encryption_key(key_path);verify_impl(src,pub,key);const auto entries=read_manifest(src);const auto hashes=read_hashes(src);
 reject_overlap(fs::canonical(src),fs::weakly_canonical(dst));if(fs::exists(dst)||fs::is_symlink(fs::symlink_status(dst)))throw std::runtime_error("restore destination must not exist");
 auto parent=dst.parent_path().empty()?fs::path("."):dst.parent_path();fs::create_directories(parent);auto stage=make_stage(parent,dst.filename().string()+".restore");
 try{for(const auto&[name,size]:entries){(void)size;auto from=src/name;auto to=stage/name;fs::create_directories(to.parent_path());decrypt_file(from,&to,key,name);auto expected=hashes.find(name);if(expected==hashes.end()||sha256(from)!=expected->second)throw std::runtime_error("encrypted payload changed during restore: "+name);}
  sync_tree_dirs(stage);publish_noreplace(stage,dst);sync_dir(parent);
 }catch(...){std::error_code e;fs::remove_all(stage,e);throw;}
}
}
}
