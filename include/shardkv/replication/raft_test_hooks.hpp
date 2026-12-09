#pragma once
#ifdef SHARDKV_ENABLE_TEST_HOOKS
#include <atomic>
#include <cerrno>
#include <system_error>
namespace shardkv::replication::test_hooks {
enum class FailurePoint : int { None = 0, Fsync = 1, Rename = 2, DirectoryFsync = 3, ShortWrite = 4, Close = 5, SyncClose = 6, AfterSnapshotRestore = 7, AfterSnapshotLogUpdate = 8 };
inline std::atomic<int>& pending_failure() {
 static std::atomic<int> point{static_cast<int>(FailurePoint::None)}; return point;
}
inline void fail_next(FailurePoint point) { pending_failure().store(static_cast<int>(point),std::memory_order_release); }
inline void maybe_fail(FailurePoint point,const char* operation) {
 int expected=static_cast<int>(point);
 if(pending_failure().compare_exchange_strong(expected,static_cast<int>(FailurePoint::None),std::memory_order_acq_rel))
  throw std::system_error(EIO,std::generic_category(),operation);
}
}
#endif
