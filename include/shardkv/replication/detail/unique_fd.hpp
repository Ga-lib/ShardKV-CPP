#pragma once
#include <unistd.h>
namespace shardkv::replication::detail {
// Owns one POSIX descriptor. Ownership is relinquished before close(): on Linux,
// a failed close may still have released the descriptor.
class UniqueFd {
public:
 explicit UniqueFd(int fd=-1) noexcept : fd_(fd) {}
 ~UniqueFd(){ if(fd_>=0) (void)::close(fd_); }
 UniqueFd(const UniqueFd&)=delete;
 UniqueFd& operator=(const UniqueFd&)=delete;
 UniqueFd(UniqueFd&& other) noexcept : fd_(other.release()) {}
 UniqueFd& operator=(UniqueFd&& other) noexcept {
  if(this!=&other){ (void)close(); fd_=other.release(); }
  return *this;
 }
 [[nodiscard]] int get() const noexcept { return fd_; }
 int close() noexcept { const int owned=fd_; fd_=-1; return owned>=0?::close(owned):0; }
private:
 int release() noexcept { const int owned=fd_; fd_=-1; return owned; }
 int fd_;
};
} // namespace shardkv::replication::detail
