#pragma once

#include <array>
#include <cstddef>
#include <filesystem>
#include <mutex>
#include <map>
#include <cstdint>
#include <set>
#include <optional>
#include <string>
#include <vector>

namespace shardkv::replication {

// Raft's voter set. During a joint transition, a decision must satisfy a
// majority of both the old and the new configurations.
class RaftConfiguration {
public:
    enum class Phase { Stable, Joint };

    explicit RaftConfiguration(std::vector<std::string> members);

    [[nodiscard]] Phase phase() const noexcept { return phase_; }
    [[nodiscard]] const std::set<std::string>& old_members() const noexcept { return old_; }
    [[nodiscard]] const std::set<std::string>& new_members() const noexcept { return next_; }
    [[nodiscard]] std::set<std::string> members() const;
    [[nodiscard]] bool contains(const std::string& id) const;
    [[nodiscard]] std::size_t quorum_size() const noexcept;
    [[nodiscard]] bool has_quorum(const std::set<std::string>& acknowledgements) const;
    using LearnerEndpoints = std::map<std::string, std::pair<std::string, std::uint16_t>>;
    [[nodiscard]] const LearnerEndpoints& learners() const noexcept { return learners_; }
    void add_learner(std::string id, std::string host, std::uint16_t port);
    void remove_learner(const std::string& id);

    // Enter joint consensus. The transition itself must be committed using
    // the current stable configuration before callers activate this phase.
    void begin_joint(std::vector<std::string> new_members);
    // Leave joint consensus only after the joint configuration is committed.
    void finalize();

private:
    static std::set<std::string> validate(std::vector<std::string> members);
    static bool majority(const std::set<std::string>& voters,
                         const std::set<std::string>& acknowledgements) noexcept;

    Phase phase_{Phase::Stable};
    std::set<std::string> old_;
    std::set<std::string> next_;
    LearnerEndpoints learners_;
};

class RaftConfigurationStore {
public:
    explicit RaftConfigurationStore(std::filesystem::path path);
    ~RaftConfigurationStore();
    RaftConfigurationStore(const RaftConfigurationStore&) = delete;
    RaftConfigurationStore& operator=(const RaftConfigurationStore&) = delete;

    [[nodiscard]] RaftConfiguration configuration() const;
    [[nodiscard]] bool initialized() const;
    void persist(const RaftConfiguration& configuration);

private:
    void recover();
    std::filesystem::path path_;
    mutable std::mutex mutex_;
    std::optional<RaftConfiguration> configuration_;
    std::map<std::string, std::array<unsigned char, 32>> storage_keys_;
    std::string active_key_id_;
    std::uint64_t storage_generation_{0};
    bool encryption_enabled_{false};
};

} // namespace shardkv::replication
