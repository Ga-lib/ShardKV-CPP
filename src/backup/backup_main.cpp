#include "shardkv/backup/backup.hpp"
#include <iostream>
#include <string>
int main(int argc,char**argv){
 try{
  if(argc==5&&std::string(argv[1])=="verify"&&std::string(argv[3])=="--trusted-key"){
   shardkv::backup::verify(argv[2],argv[4]);std::cout<<"backup signature and integrity: OK\n";return 0;
  }
  if(argc==6&&std::string(argv[1])=="create"&&std::string(argv[4])=="--signing-key"){
   shardkv::backup::create(argv[2],argv[3],argv[5]);std::cout<<"signed offline backup: OK\n";return 0;
  }
  if(argc==6&&std::string(argv[1])=="restore"&&std::string(argv[4])=="--trusted-key"){
   shardkv::backup::restore(argv[2],argv[3],argv[5]);std::cout<<"verified offline restore: OK\n";return 0;
  }
  std::cerr<<"usage: shardkv-backup create <stopped-node-data-dir> <new-backup-dir> --signing-key <private-ed25519.pem> | verify <backup-dir> --trusted-key <public-ed25519.pem> | restore <backup-dir> <new-node-data-dir> --trusted-key <public-ed25519.pem>\n";
  return 2;
 }catch(const std::exception&e){std::cerr<<"backup error: "<<e.what()<<"\n";return 1;}
}
