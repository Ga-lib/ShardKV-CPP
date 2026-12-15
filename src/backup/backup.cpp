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
#include <cctype>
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
void manifest(const fs::path&root,const std::string&key_id){auto v=inventory(root);auto p=root/"MANIFEST.sha256.tmp";std::ofstream o(p,std::ios::binary|std::ios::trunc);if(!o)throw std::runtime_error("cannot create manifest");o<<"SHARDKV-BACKUP-4 "<<key_id<<"\n";for(auto&[n,z]:v)o<<sha256(root/n)<<" "<<z<<" "<<std::quoted(n)<<"\n";o.flush();if(!o)throw std::runtime_error("manifest write failed");o.close();int fd=::open(p.c_str(),O_RDONLY);if(fd<0)throw std::system_error(errno,std::generic_category(),"open manifest");int r=::fsync(fd),e=errno;::close(fd);if(r<0)throw std::system_error(e,std::generic_category(),"fsync manifest");fs::rename(p,root/"MANIFEST.sha256");sync_dir(root);}

std::vector<unsigned char> read_bytes(const fs::path&p){
 std::ifstream in(p,std::ios::binary);if(!in)throw std::runtime_error("cannot read "+p.string());
 std::vector<unsigned char> bytes((std::istreambuf_iterator<char>(in)),{});
 if(in.bad()) throw std::runtime_error("read failed: "+p.string());
 return bytes;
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
 if(!out) throw std::runtime_error("write failed: "+p.string());
 out.close();
 if(!out) throw std::runtime_error("close failed: "+p.string());
 sync_file(p);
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
std::vector<unsigned char> read_regular_file(const fs::path&p,std::size_t limit){
 int fd=::open(p.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)throw std::system_error(errno,std::generic_category(),"open backup metadata without following symlinks");
 struct Guard{int fd;~Guard(){if(fd>=0)::close(fd);}}guard{fd};struct stat st{};
 if(::fstat(fd,&st)<0)throw std::system_error(errno,std::generic_category(),"stat backup metadata");
 if(!S_ISREG(st.st_mode)||st.st_size<0||static_cast<std::uintmax_t>(st.st_size)>limit)throw std::runtime_error("backup metadata is not a regular file or exceeds size limit");
 std::vector<unsigned char>bytes(static_cast<std::size_t>(st.st_size));std::size_t off=0;
 while(off<bytes.size()){auto n=::read(fd,bytes.data()+off,bytes.size()-off);if(n<0&&errno==EINTR)continue;if(n<=0)throw std::runtime_error("backup metadata changed or was truncated while reading");off+=static_cast<std::size_t>(n);}
 unsigned char extra{};ssize_t n;do{n=::read(fd,&extra,1);}while(n<0&&errno==EINTR);if(n!=0)throw std::runtime_error("backup metadata changed while reading");return bytes;
}
void verify_signature(const fs::path&public_key,const std::vector<unsigned char>&message,const std::vector<unsigned char>&signature){
 auto key=load_key(public_key,false);if(signature.size()!=64)throw std::runtime_error("invalid Ed25519 signature length");
 EVP_MD_CTX*ctx=EVP_MD_CTX_new();if(!ctx)throw std::runtime_error("signature context allocation failed");
 struct Ctx{EVP_MD_CTX*p;~Ctx(){EVP_MD_CTX_free(p);}}guard{ctx};
 if(EVP_DigestVerifyInit(ctx,nullptr,nullptr,nullptr,key.value)!=1)throw std::runtime_error("Ed25519 verification initialization failed");
 if(EVP_DigestVerify(ctx,signature.data(),signature.size(),message.data(),message.size())!=1)throw std::runtime_error("backup manifest signature verification failed");
}

struct SecretKey {
 std::array<unsigned char,32> bytes{};
 SecretKey()=default;SecretKey(const SecretKey&)=delete;SecretKey&operator=(const SecretKey&)=delete;
 SecretKey(SecretKey&&o)noexcept{std::copy(o.bytes.begin(),o.bytes.end(),bytes.begin());OPENSSL_cleanse(o.bytes.data(),o.bytes.size());}
 ~SecretKey(){OPENSSL_cleanse(bytes.data(),bytes.size());}
};
SecretKey read_encryption_key_fd(int fd){
 struct stat st{};
 if(::fstat(fd,&st)<0)throw std::system_error(errno,std::generic_category(),"stat backup encryption key");
 if(!S_ISREG(st.st_mode)||st.st_uid!=::geteuid()||(st.st_mode&0077)!=0||st.st_nlink!=1||st.st_size!=32)
  throw std::runtime_error("encryption key must be a 32-byte regular file owned by this user with mode 0600 or stricter");
 SecretKey key;std::size_t off=0;while(off<32){auto n=::read(fd,key.bytes.data()+off,32-off);if(n<0&&errno==EINTR)continue;if(n<=0)throw std::runtime_error("cannot read complete backup encryption key");off+=static_cast<std::size_t>(n);}return key;
}
SecretKey load_encryption_key(const fs::path&p){
 int fd=::open(p.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
 if(fd<0)throw std::system_error(errno,std::generic_category(),"open backup encryption key");
 struct G{int fd;~G(){if(fd>=0)::close(fd);}}g{fd};
 return read_encryption_key_fd(fd);
}
std::string encryption_key_id(const SecretKey&key){std::array<unsigned char,32>d{};unsigned int n=0;if(EVP_Digest(key.bytes.data(),key.bytes.size(),d.data(),&n,EVP_sha256(),nullptr)!=1||n!=32)throw std::runtime_error("key ID calculation failed");std::ostringstream o;o<<std::hex<<std::setfill('0');for(auto b:d)o<<std::setw(2)<<static_cast<unsigned>(b);return o.str();}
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
 if(!in.eof()||EVP_EncryptFinal_ex(c,outbuf.data(),&n)!=1)
  throw std::runtime_error("AES-GCM finalization failed");
 if(n) out.write(reinterpret_cast<const char*>(outbuf.data()),n);
 std::array<unsigned char,kTagSize>tag{};if(EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,tag.size(),tag.data())!=1)throw std::runtime_error("AES-GCM tag extraction failed");
 out.write(reinterpret_cast<const char*>(tag.data()),tag.size());out.flush();if(!out)throw std::runtime_error("encrypted payload write failed");out.close();sync_file(tmp);
}
struct PayloadDigest { std::string sha256; std::uintmax_t size{}; };
std::string digest_hex(EVP_MD_CTX*ctx){std::array<unsigned char,EVP_MAX_MD_SIZE>h{};unsigned int n=0;if(EVP_DigestFinal_ex(ctx,h.data(),&n)!=1||n!=32)throw std::runtime_error("SHA-256 finalization failed");std::ostringstream o;o<<std::hex<<std::setfill('0');for(unsigned i=0;i<n;++i)o<<std::setw(2)<<static_cast<unsigned>(h[i]);return o.str();}
void write_all(int fd,const unsigned char*p,std::size_t z){std::size_t off=0;while(off<z){auto n=::write(fd,p+off,z-off);if(n<0&&errno==EINTR)continue;if(n<=0)throw std::system_error(errno?errno:EIO,std::generic_category(),"write restored backup payload");off+=static_cast<std::size_t>(n);}}
PayloadDigest decrypt_file(const fs::path&path,const fs::path*dest,const SecretKey&key,const std::string&aad){
 int input=::open(path.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC);if(input<0)throw std::system_error(errno,std::generic_category(),"open encrypted payload without following symlinks");
 struct IG{int fd;~IG(){if(fd>=0)::close(fd);}}ig{input};struct stat st{};
 if(::fstat(input,&st)<0||!S_ISREG(st.st_mode)||st.st_size<static_cast<off_t>(kAeadHeaderSize+kTagSize))throw std::runtime_error("encrypted payload is not a regular file or is truncated");
 const auto total=static_cast<std::uint64_t>(st.st_size);std::uint64_t remaining=total;int output=-1;
 if(dest){output=::open(dest->c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);if(output<0)throw std::system_error(errno,std::generic_category(),"create private restored payload");}
 struct OG{int fd;const fs::path*path;bool keep{false};~OG(){if(fd>=0)::close(fd);if(fd>=0&&!keep&&path)::unlink(path->c_str());}}og{output,dest};
 EVP_MD_CTX*md=EVP_MD_CTX_new();if(!md)throw std::runtime_error("payload digest context allocation failed");struct MG{EVP_MD_CTX*p;~MG(){EVP_MD_CTX_free(p);}}mg{md};
 if(EVP_DigestInit_ex(md,EVP_sha256(),nullptr)!=1)throw std::runtime_error("payload digest initialization failed");
 auto read_exact=[&](unsigned char*p,std::size_t z){std::size_t off=0;while(off<z){auto n=::read(input,p+off,z-off);if(n<0&&errno==EINTR)continue;if(n<=0)throw std::runtime_error("encrypted payload changed or was truncated while reading");off+=static_cast<std::size_t>(n);}if(EVP_DigestUpdate(md,p,z)!=1)throw std::runtime_error("payload digest update failed");remaining-=z;};
 std::array<unsigned char,8>magic{};std::array<unsigned char,kNonceSize>nonce{};read_exact(magic.data(),magic.size());read_exact(nonce.data(),nonce.size());
 if(magic!=kAeadMagic)throw std::runtime_error("unsupported encrypted payload format");
 EVP_CIPHER_CTX*ctx=EVP_CIPHER_CTX_new();if(!ctx)throw std::runtime_error("AES-GCM context allocation failed");struct CG{EVP_CIPHER_CTX*p;~CG(){EVP_CIPHER_CTX_free(p);}}cg{ctx};int n=0;
 if(EVP_DecryptInit_ex(ctx,EVP_aes_256_gcm(),nullptr,nullptr,nullptr)!=1||EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_SET_IVLEN,nonce.size(),nullptr)!=1||EVP_DecryptInit_ex(ctx,nullptr,nullptr,key.bytes.data(),nonce.data())!=1||EVP_DecryptUpdate(ctx,nullptr,&n,reinterpret_cast<const unsigned char*>(aad.data()),static_cast<int>(aad.size()))!=1)throw std::runtime_error("AES-GCM initialization failed");
 const auto cipher_size=total-kAeadHeaderSize-kTagSize;std::array<unsigned char,65536>ib{};std::array<unsigned char,65552>ob{};std::uint64_t left=cipher_size;
 while(left){auto want=static_cast<std::size_t>(std::min<std::uint64_t>(left,ib.size()));read_exact(ib.data(),want);if(EVP_DecryptUpdate(ctx,ob.data(),&n,ib.data(),static_cast<int>(want))!=1)throw std::runtime_error("AES-GCM decryption failed");if(output>=0&&n)write_all(output,ob.data(),static_cast<std::size_t>(n));left-=want;}
 std::array<unsigned char,kTagSize>tag{};read_exact(tag.data(),tag.size());unsigned char extra{};ssize_t trailing;do{trailing=::read(input,&extra,1);}while(trailing<0&&errno==EINTR);
 if(trailing!=0||remaining!=0)throw std::runtime_error("encrypted payload changed while reading");
 if(EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_SET_TAG,tag.size(),tag.data())!=1||EVP_DecryptFinal_ex(ctx,ob.data(),&n)!=1)throw std::runtime_error("AES-GCM authentication failed: encrypted backup tampered with or key incorrect");
 if(output>=0&&n) write_all(output,ob.data(),static_cast<std::size_t>(n));
 if(output>=0&&::fsync(output)<0)
  throw std::system_error(errno,std::generic_category(),"fsync restored payload");
 const auto hash=digest_hex(md);if(output>=0){if(::close(output)<0){og.fd=-1;throw std::system_error(errno,std::generic_category(),"close restored payload");}og.fd=-1;og.keep=true;}return{hash,total};
}
void encrypt_payloads(const fs::path&root,const SecretKey&key){
 for(const auto&[name,size]:inventory(root)){(void)size;auto path=root/name;auto tmp=fs::path(path.string()+".aead.tmp");try{encrypt_file(path,tmp,key,name);fs::rename(tmp,path);}catch(...){std::error_code ec;fs::remove(tmp,ec);throw;}}
 sync_tree_dirs(root);
}

struct VerifiedManifest{std::vector<Entry>entries;std::map<std::string,std::string>hashes;std::string key_id;};
VerifiedManifest parse_manifest(const std::vector<unsigned char>&bytes){std::istringstream in(std::string(bytes.begin(),bytes.end()));std::string line;if(!std::getline(in,line))throw std::runtime_error("invalid backup manifest");VerifiedManifest r;if(line=="SHARDKV-BACKUP-3")r.key_id.clear();else if(line.rfind("SHARDKV-BACKUP-4 ",0)==0){r.key_id=line.substr(17);if(r.key_id.size()!=64||!std::all_of(r.key_id.begin(),r.key_id.end(),[](unsigned char x){return std::isxdigit(x);}))throw std::runtime_error("invalid backup key ID");}else throw std::runtime_error("unsupported backup manifest version");std::map<std::string,bool>seen;while(std::getline(in,line)){std::istringstream row(line);std::string h,n;std::uintmax_t z{};if(!(row>>h>>z>>std::quoted(n))||h.size()!=64||n.empty())throw std::runtime_error("malformed manifest entry");row>>std::ws;if(!row.eof())throw std::runtime_error("unexpected trailing manifest fields");if(!std::all_of(h.begin(),h.end(),[](unsigned char x){return std::isxdigit(x);}))throw std::runtime_error("invalid SHA-256");fs::path p(n);if(p.empty()||p.is_absolute()||p.has_root_name())throw std::runtime_error("absolute manifest path");for(auto&part:p)if(part==".."||part=="."||part.empty())throw std::runtime_error("unsafe manifest path");if(p.generic_string()!=n||n=="MANIFEST.sha256"||n=="MANIFEST.sha256.tmp"||n=="MANIFEST.sig"||n=="MANIFEST.sig.tmp"||!seen.emplace(n,true).second)throw std::runtime_error("duplicate or reserved manifest path");r.entries.emplace_back(n,z);r.hashes.emplace(n,h);}if(!in.eof())throw std::runtime_error("manifest read failed");std::sort(r.entries.begin(),r.entries.end());return r;}
VerifiedManifest verify_impl(const fs::path&root,const fs::path&pub,const SecretKey&key){if(!fs::is_directory(root)||fs::is_symlink(fs::symlink_status(root)))throw std::runtime_error("backup directory missing or is a symlink");const auto mb=read_regular_file(root/"MANIFEST.sha256",16*1024*1024);const auto sig=read_regular_file(root/"MANIFEST.sig",64);verify_signature(pub,mb,sig);const auto v=parse_manifest(mb);if(!v.key_id.empty()&&v.key_id!=encryption_key_id(key))throw std::runtime_error("backup encryption key ID mismatch");const auto actual=inventory(root);if(v.entries!=actual)throw std::runtime_error("backup inventory mismatch");for(const auto&[name,size]:v.entries){const auto p=decrypt_file(root/name,nullptr,key,name);if(p.size!=size||p.sha256!=v.hashes.at(name))throw std::runtime_error("encrypted payload inventory mismatch: "+name);}return v;}
SecretKey load_keyring_key(const fs::path&root,const fs::path&pub,const fs::path&ring){if(!fs::is_directory(root)||fs::is_symlink(fs::symlink_status(root)))throw std::runtime_error("backup directory missing or is a symlink");const auto mb=read_regular_file(root/"MANIFEST.sha256",16*1024*1024);const auto sig=read_regular_file(root/"MANIFEST.sig",64);verify_signature(pub,mb,sig);const auto m=parse_manifest(mb);if(m.key_id.empty())throw std::runtime_error("legacy v3 backup requires explicit --encryption-key");int fd=::open(ring.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)throw std::system_error(errno,std::generic_category(),"open keyring");struct G{int fd;~G(){if(fd>=0)::close(fd);}}g{fd};struct stat st{};if(::fstat(fd,&st)<0||!S_ISDIR(st.st_mode)||st.st_uid!=::geteuid()||(st.st_mode&0077)!=0)throw std::runtime_error("keyring must be owned by this user and mode 0700 or stricter");const auto filename=m.key_id+".key";int keyfd=::openat(fd,filename.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC);if(keyfd<0)throw std::system_error(errno,std::generic_category(),"open keyring key without following symlinks");struct KG{int fd;~KG(){if(fd>=0)::close(fd);}}kg{keyfd};auto key=read_encryption_key_fd(keyfd);if(encryption_key_id(key)!=m.key_id)throw std::runtime_error("keyring key ID mismatch");return key;}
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
 try{copy_tree(source,stage);encrypt_payloads(stage,key);manifest(stage,encryption_key_id(key));sign_manifest(stage,signing_private_key);publish_noreplace(stage,dst);sync_dir(parent);}
 catch(...){std::error_code e;fs::remove_all(stage,e);throw;}
}
void verify(const fs::path&p,const fs::path&pub,const fs::path&key_path){const auto key=load_encryption_key(key_path);verify_impl(p,pub,key);}
void verify_with_keyring(const fs::path&p,const fs::path&pub,const fs::path&ring){const auto key=load_keyring_key(p,pub,ring);verify_impl(p,pub,key);}
void restore_impl(const fs::path&src,const fs::path&dst,const fs::path&pub,const SecretKey&key){const auto v=verify_impl(src,pub,key);reject_overlap(fs::canonical(src),fs::weakly_canonical(dst));if(fs::exists(dst)||fs::is_symlink(fs::symlink_status(dst)))throw std::runtime_error("restore destination must not exist");auto parent=dst.parent_path().empty()?fs::path("."):dst.parent_path();fs::create_directories(parent);auto stage=make_stage(parent,dst.filename().string()+".restore");try{for(const auto&[name,size]:v.entries){auto to=stage/name;fs::create_directories(to.parent_path());const auto p=decrypt_file(src/name,&to,key,name);if(p.size!=size||p.sha256!=v.hashes.at(name))throw std::runtime_error("encrypted payload changed during restore: "+name);}sync_tree_dirs(stage);publish_noreplace(stage,dst);sync_dir(parent);}catch(...){std::error_code e;fs::remove_all(stage,e);throw;}}
void restore(const fs::path&a,const fs::path&b,const fs::path&c,const fs::path&d){const auto key=load_encryption_key(d);restore_impl(a,b,c,key);}
void restore_with_keyring(const fs::path&a,const fs::path&b,const fs::path&c,const fs::path&d){const auto key=load_keyring_key(a,c,d);restore_impl(a,b,c,key);}
}
