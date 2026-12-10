#pragma once
#include <filesystem>
namespace shardkv::backup {
void create(const std::filesystem::path& source,const std::filesystem::path& destination);
void verify(const std::filesystem::path& backup_directory);
void restore(const std::filesystem::path& backup_directory,const std::filesystem::path& destination);
}
