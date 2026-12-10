#include "shardkv/backup/backup.hpp"
#include <iostream>
#include <string>
int main(int argc,char**argv){try{
 if(argc==7&&std::string(argv[1])=="verify"&&std::string(argv[3])=="--trusted-key"&&std::string(argv[5])=="--encryption-key"){shardkv::backup::verify(argv[2],argv[4],argv[6]);std::cout<<"backup signature, encryption, and integrity: OK\n";return 0;}
 if(argc==7&&std::string(argv[1])=="verify"&&std::string(argv[3])=="--trusted-key"&&std::string(argv[5])=="--keyring"){shardkv::backup::verify_with_keyring(argv[2],argv[4],argv[6]);std::cout<<"backup key selection and integrity: OK\n";return 0;}
 if(argc==8&&std::string(argv[1])=="create"&&std::string(argv[4])=="--signing-key"&&std::string(argv[6])=="--encryption-key"){shardkv::backup::create(argv[2],argv[3],argv[5],argv[7]);std::cout<<"encrypted and signed offline backup: OK\n";return 0;}
 if(argc==8&&std::string(argv[1])=="restore"&&std::string(argv[4])=="--trusted-key"&&std::string(argv[6])=="--encryption-key"){shardkv::backup::restore(argv[2],argv[3],argv[5],argv[7]);std::cout<<"authenticated backup restore: OK\n";return 0;}
 if(argc==8&&std::string(argv[1])=="restore"&&std::string(argv[4])=="--trusted-key"&&std::string(argv[6])=="--keyring"){shardkv::backup::restore_with_keyring(argv[2],argv[3],argv[5],argv[7]);std::cout<<"authenticated backup restore: OK\n";return 0;}
 std::cerr<<"usage: shardkv-backup create <source> <backup> --signing-key <private.pem> --encryption-key <key> | verify <backup> --trusted-key <public.pem> --encryption-key <key> | verify <backup> --trusted-key <public.pem> --keyring <0700-dir> | restore <backup> <destination> --trusted-key <public.pem> --encryption-key <key> | restore <backup> <destination> --trusted-key <public.pem> --keyring <0700-dir>\n";return 2;
 }catch(const std::exception&e){std::cerr<<"backup error: "<<e.what()<<"\n";return 1;}}
