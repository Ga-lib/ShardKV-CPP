#include "shardkv/storage/engine.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
double percentile(const std::vector<double>& sorted,double p) {
    if(sorted.empty())return 0.0;
    const auto index=static_cast<std::size_t>(p*static_cast<double>(sorted.size()-1));
    return sorted[index];
}
}

int main(int argc,char** argv) {
    try {
        const std::size_t operations=argc>1?static_cast<std::size_t>(std::stoull(argv[1])):20000;
        const std::size_t thread_count=argc>2?static_cast<std::size_t>(std::stoull(argv[2])):4;
        if(operations==0||thread_count==0||thread_count>64)
            throw std::invalid_argument("operations must be positive and threads must be between 1 and 64");
        const auto directory=std::filesystem::temp_directory_path()/"shardkv-benchmark-data";
        std::filesystem::remove_all(directory);
        {
            shardkv::Engine engine(directory);
            for(std::size_t i=0;i<512;++i)
                engine.put("key-"+std::to_string(i),"seed-"+std::to_string(i));
            std::vector<std::vector<double>> samples(thread_count);
            std::vector<std::thread> workers;
            const auto start=std::chrono::steady_clock::now();
            for(std::size_t thread=0;thread<thread_count;++thread) {
                const auto begin=operations*thread/thread_count;
                const auto end=operations*(thread+1)/thread_count;
                workers.emplace_back([&,thread,begin,end] {
                    auto& local=samples[thread];
                    local.reserve(end-begin);
                    for(std::size_t i=begin;i<end;++i) {
                        const auto key_index=(i*17+thread*31)%512;
                        const auto key="key-"+std::to_string(key_index);
                        const auto op_start=std::chrono::steady_clock::now();
                        if(i%5==0)
                            engine.put(key,"value-"+std::to_string(i));
                        else
                            (void)engine.get(key);
                        const auto elapsed=std::chrono::duration<double,std::micro>(
                            std::chrono::steady_clock::now()-op_start).count();
                        local.push_back(elapsed);
                    }
                });
            }
            for(auto& worker:workers)worker.join();
            engine.flush();
            const auto elapsed=std::chrono::duration<double>(
                std::chrono::steady_clock::now()-start).count();
            std::vector<double> all;
            all.reserve(operations);
            for(auto& local:samples)all.insert(all.end(),local.begin(),local.end());
            std::sort(all.begin(),all.end());
            std::cout<<"operations="<<operations
                     <<" threads="<<thread_count
                     <<" writes="<<(operations/5+(operations%5!=0?1:0))
                     <<" workload=80_read_20_write"
                     <<" elapsed_seconds="<<elapsed
                     <<" operations_per_second="<<(elapsed>0?operations/elapsed:0)
                     <<" latency_us_p50="<<percentile(all,0.50)
                     <<" latency_us_p95="<<percentile(all,0.95)
                     <<" latency_us_p99="<<percentile(all,0.99)
                     <<" benchmark_scope=single_process_in_memory_index_with_fsynced_wal_and_snapshot\n";
        }
        std::filesystem::remove_all(directory);
        return 0;
    } catch(const std::exception& error) {
        std::cerr<<"benchmark failed: "<<error.what()<<'\n';
        return 1;
    }
}
