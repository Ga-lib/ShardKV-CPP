#include "shardkv/backup/backup.hpp"
#include <iostream>
#include <string>
int main(int argc,char**argv){try{
 if(argc==7&&std::string(argv[1])=="verify"&&std::string(argv[3])=="--trusted-key"&&std::string(argv[5])=="--encryption-key"){shardkv::backup::verify(argv[2],argv[4],argv[6]);std::cout<<"backup signature, encryption, and integrity: OK\n";return 0;}
 if(argc==8&&std::string(argv[1])=="create"&&std::string(argv[4])=="--signing-key"&&std::string(argv[6])=="--encryption-key"){shardkv::backup::create(argv[2],argv[3],argv[5],argv[7]);std::cout<<"encrypted and signed offline backup: OK\n";return 0;}
 if(argc==8&&std::string(argv[1])=="restore"&&std::string(argv[4])=="--trusted-key"&&std::string(argv[6])=="--encryption-key"){shardkv::backup::restore(argv[2],argv[3],argv[5],argv[7]);std::cout<<"authenticated backup restore: OK\n";return 0;}
 std::cerr<<"usage: shardkv-backup create <stopped-node-data-dir> <new-backup-dir> --signing-key <private-ed25519.pem> --encryption-key <32-byte-key-file> | verify <backup-dir> --trusted-key <public-ed25519.pem> --encryption-key <32-byte-key-file> | restore <backup-dir> <new-node-data-dir> --trusted-key <public-ed25519.pem> --encryption-key <32-byte-key-file>\n";return 2;
 }catch(const std::exception&e){std::cerr<<"backup error: "<<e.what()<<"\n";return 1;}}
