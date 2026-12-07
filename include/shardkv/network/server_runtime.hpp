#pragma once
#include <condition_variable>
#include <csignal>
#include <cstddef>
#include <functional>
#include <mutex>
#include <poll.h>
#include <queue>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>
#include <sys/socket.h>
#include <unistd.h>
namespace shardkv::network {
inline volatile std::sig_atomic_t shutdown_requested = 0;
inline void request_shutdown(int) { shutdown_requested = 1; }
inline void install_shutdown_handlers() {
    shutdown_requested = 0;
    struct sigaction action{};
    action.sa_handler = request_shutdown;
    sigemptyset(&action.sa_mask);
    if (::sigaction(SIGINT,&action,nullptr)!=0 || ::sigaction(SIGTERM,&action,nullptr)!=0)
        throw std::runtime_error("failed to install shutdown signal handlers");
}
class TcpWorkerPool {
public:
    using Handler=std::function<void(int)>;
    TcpWorkerPool(std::size_t count,std::size_t limit,Handler handler)
        : limit_(limit),handler_(std::move(handler)) {
        if(!count||!limit) throw std::invalid_argument("worker pool limits must be positive");
        for(std::size_t i=0;i<count;++i) threads_.emplace_back([this]{worker();});
    }
    ~TcpWorkerPool(){stop();}
    bool submit(int fd) {
        std::lock_guard lock(mutex_);
        if(stopping_||queue_.size()>=limit_) return false;
        queue_.push(fd); ready_.notify_one(); return true;
    }
    void stop() noexcept {
        { std::lock_guard lock(mutex_); if(stopping_) return; stopping_=true;
          while(!queue_.empty()){::close(queue_.front());queue_.pop();} }
        ready_.notify_all();
        for(auto& t:threads_) if(t.joinable()) t.join();
        threads_.clear();
    }
private:
    void worker() noexcept {
        for(;;){ int fd=-1;
            {std::unique_lock lock(mutex_);ready_.wait(lock,[this]{return stopping_||!queue_.empty();});
             if(stopping_ && queue_.empty()) return;
             fd=queue_.front();
             queue_.pop();
            }
            try{handler_(fd);}catch(...){::close(fd);}
        }
    }
    const std::size_t limit_; Handler handler_; std::mutex mutex_;
    std::condition_variable ready_; std::queue<int> queue_; bool stopping_{false};
    std::vector<std::thread> threads_;
};
} // namespace shardkv::network
