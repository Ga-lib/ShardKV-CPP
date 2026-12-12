# Demo and evidence guide

This guide produces real terminal output from the checked-out source. Capture screenshots only after the commands complete on your machine; do not present the example commands as test results.

## 1. Build and run the test suite

From the repository root on Linux or macOS:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

For a clean evidence capture, show the final CTest summary and the command prompt in the same terminal window.

## 2. Run the local key/value server

In terminal A:

```bash
./build/shardkv-server ./demo-data 7000
```

In terminal B:

```bash
nc 127.0.0.1 7000
```

Enter these commands one at a time:

```text
PING
SET customer:42 "Ada Lovelace"
GET customer:42
INFO
DELETE customer:42
GET customer:42
```

Capture the actual responses from your running build. The exact response formatting depends on the server protocol implementation.

## 3. Run the three-node Raft benchmark with failover

The benchmark starts three independent Raft processes, creates short-lived test mTLS certificates, measures client-operation latency, stops the elected leader, and verifies that a replacement leader can commit and read data.

```bash
python3 benchmarks/raft_cluster_benchmark.py \
  --binary ./build/shardkv-raft-node \
  --operations 100 \
  --failover
```

Save the unedited terminal output with the screenshot. Report the machine, OS, compiler, build type, operation count, and whether failover verification passed. Loopback timings are a smoke-test measurement, not a production capacity claim.

## 4. Suggested GitHub screenshots

- **Build and tests:** the real CMake build and CTest summary.
- **Client demo:** PING, SET, GET, INFO, and DELETE responses.
- **Raft benchmark:** the actual latency summary and `failover=passed` line, if the run succeeds.

Keep screenshots in `docs/images/` and link them from the README only after capturing them. Do not edit output values, synthesize terminal windows, or label unrun benchmarks as results.

## Scope notes

- The gateway / single-writer outbox path and the Raft consensus path are separate modes.
- Raft GET reads local state and does not provide a linearizable read barrier.
- The benchmark is a three-node loopback smoke test.
- Offline backup tooling should not be described as a coordinated cluster-wide atomic snapshot.
