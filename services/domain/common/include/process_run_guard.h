/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef ANS_DOMAIN_COMMON_PROCESS_RUN_GUARD_H
#define ANS_DOMAIN_COMMON_PROCESS_RUN_GUARD_H

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "domain_ports.h"
#include "lease_manager.h"
#include "process_query_adapter.h"
#include "retrier.h"
#include "run_assurance_lease.h"

namespace OHOS::Notification::Domain {
/**
 * @brief The only process this uid owns in the list; its pid is -1 when the uid owns none or several
 *        (OPEN-023). One application may run several processes, all with the same uid.
 */
inline Infra::ProcessInfo FindUniqueProcess(const std::vector<Infra::ProcessInfo>& processes, int32_t uid,
    int32_t appIndex = -1)
{
    const Infra::ProcessInfo* match = nullptr;
    for (const Infra::ProcessInfo& process : processes) {
        if (process.uid != uid || process.pid <= 0) {
            continue;
        }
        if (appIndex >= 0 && process.appIndex >= 0 && process.appIndex != appIndex) {
            continue;
        }
        if (match != nullptr) {
            return Infra::ProcessInfo {uid, -1, ""};
        }
        match = &process;
    }
    return match != nullptr ? *match : Infra::ProcessInfo {uid, -1, ""};
}

/** @brief The uid owning the pid; -1 when the pid is not in the list. */
inline int32_t FindProcessUid(const std::vector<Infra::ProcessInfo>& processes, int32_t pid)
{
    for (const Infra::ProcessInfo& process : processes) {
        if (process.pid == pid) {
            return process.uid;
        }
    }
    return -1;
}

/**
 * @brief "I am about to talk to this process in the background: keep it running."
 *
 * Strategy of ARCH-DEC-036/040 and OPEN-015/023:
 * - Once connected: Hold() looks the process up when it is not known yet and takes a lease on the mark.
 * - The process is found by what the operation knows for certain, cheapest first: the only process of
 *   the uid, else the process the ability manager reports for the ability, else the one for an
 *   extension of that name. No process name is derived from the bundle's configuration: a stage-model
 *   ability usually declares none, and a declared one is only a suffix of the runtime name.
 *
 * Nothing in here fails an operation: every measure degrades to "no keep-running".
 *
 * Threading: all methods on the owner queue.
 */
class ProcessRunGuard : public std::enable_shared_from_this<ProcessRunGuard> {
public:
    struct Config {
        int32_t queryMaxRetries {3};
        int64_t queryRetryIntervalMs {100};
    };

    /** The ability about to be talked to; the process running it is what gets kept running. */
    struct Process {
        int32_t uid {-1};
        int32_t userId {-1};
        std::string bundleName;
        std::string moduleName;
        std::string abilityName;
        int32_t appIndex {-1};
    };

    struct Deps {
        std::shared_ptr<Infra::IProcessQueryAdapter> processQuery;
        std::shared_ptr<RunAssuranceLease> runAssurance;
        std::shared_ptr<LeaseManager> leases;
        std::shared_ptr<Retrier> retrier;
        std::shared_ptr<ISerialQueue> ioQueue;
    };

    /** Soft cap of the pid cache; idle entries are evicted beyond it (see known_). */
    static constexpr size_t MAX_KNOWN_ENTRIES = 64;

    ProcessRunGuard(Deps deps, Config config);

    /** @brief Whether a lease on the process's mark is held right now. */
    bool HasLiveLease(const Process& process) const;

    /** @brief Whether this specific reference is still counted on a held lease. */
    bool IsHeld(const LeaseHandle& handle) const;

    /** Invoked once per Hold, on the owner queue, with the handle to Release and held=false when the
     *  mark could not be taken (handle then null): the caller proceeds without keep-running. */
    using Held = std::function<void(LeaseHandle handle, bool held)>;

    /**
     * @brief Keeps the process running until the handle delivered to done is released; done may run
     *        later than this call when the process still has to be looked up.
     */
    void Hold(const Process& process, int64_t idleTtlMs, Held done);

    void Release(const LeaseHandle& handle);

    /**
     * @brief The process's connection died: drop this operation's mark reference and forget the pid.
     */
    void Invalidate(const Process& process, const LeaseHandle& handle);

    /** @brief Forwards to the run-assurance startup reconciliation. */
    void Reconcile();

    /** @brief Forwards to the run-assurance shutdown: give back persisted marks, keep the records. */
    void Shutdown();

    /** @name Test/diagnostic accessors. */
    ///@{
    size_t QueryCount() const
    {
        return queryCount_;
    }
    size_t KnownCount() const
    {
        return known_.size();
    }
    ///@}

private:
    /** @brief The process an ability was last found in, as found by QueryProcess. */
    struct Known {
        int32_t uid {-1};
        int32_t userId {-1};
        int32_t pid {-1};
        std::string bundleName;
        /** @brief Runtime name of the process: the lease key, shared by every ability running in it. */
        std::string processName;
        int32_t processType {0};
    };

    /** @brief One entry per ability: the process is unknown until it has been looked up at least once. */
    static std::string MakeCacheKey(const Process& process);
    /** @brief One entry per process: abilities sharing a process share their mark. */
    static std::string MakeLeaseKey(int32_t uid, const std::string& processName);

    /** @brief Looks the ability's process up; done gets pid -1 when it does not run. */
    void QueryProcess(const Process& process,
        std::function<void(int32_t pid, const std::string& processName, int32_t processType)> done);
    void AcquireLease(const Known& known, int64_t idleTtlMs, Held done);
    /** @brief Remembers the process and evicts idle entries once the cache reaches its soft cap. */
    void RememberProcess(const std::string& cacheKey, const Known& known);
    /** @brief Forgets every ability of the process, whose pid is no longer known to be alive. */
    void ForgetProcess(int32_t uid, const std::string& processName);
    /** @brief Drops the recorded pid of a mark once no ability of that process is cached and it is not held. */
    void ForgetLeasePidIfUnused(const std::string& leaseKey);

    Deps deps_;
    Config config_;
    /**
     * Last process seen per ability, valid only while a connection to that process is alive; entries
     * without a live lease are evicted once the map holds MAX_KNOWN_ENTRIES keys, so the cache stays
     * bounded.
     */
    std::map<std::string, Known> known_;
    /** The pid each mark was reported for, by lease key: another pid means the process restarted. */
    std::map<std::string, int32_t> leasePids_;
    size_t queryCount_ {0};
};
} // namespace OHOS::Notification::Domain
#endif  // ANS_DOMAIN_COMMON_PROCESS_RUN_GUARD_H
