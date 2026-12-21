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

#ifndef ANS_DOMAIN_COMMON_RUN_ASSURANCE_LEASE_H
#define ANS_DOMAIN_COMMON_RUN_ASSURANCE_LEASE_H

#include <cstdint>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "domain_ports.h"
#include "lease_manager.h"
#include "process_query_adapter.h"
#include "retrier.h"
#include "schedule_report_adapter.h"

namespace OHOS::Notification::Domain {
/**
 * @brief "The service is using this process" marks handed to the resource schedule service, with the
 * crash-safe protocol of ARCH-DEC-040 / OPEN-024 / OPEN-030: at any moment, every process that may
 * carry our mark is in the persisted record set, which rests on "record before borrow", "submit the
 * give-back before dropping the record", and a startup reconciliation that undoes a crash's leftovers.
 *
 * Each mark is a lease resource (ARCH-DEC-039) reporting START on acquire and STOP on release, both as
 * best-effort asynchronous submissions the protocol never relies on.
 *
 * Threading: all methods on the owner queue; reports and the store run on the IO queue.
 */
class RunAssuranceLease : public std::enable_shared_from_this<RunAssuranceLease> {
public:
    struct Config {
        int32_t reconcileMaxRetries {3};
        int64_t reconcileRetryIntervalMs {5000};
        /**
         * Rounds after the first one, when the stored set could not be read or the process query
         * failed (appmgr or the store not ready yet); each round retries what is still stored.
         */
        int32_t reconcileRounds {3};
        int64_t reconcileRetryRoundMs {30000};
    };

    /** The process a mark is for. */
    struct Target {
        int32_t uid {-1};
        int32_t pid {-1};
        int32_t userId {-1};
        std::string bundleName;
        std::string processName;
        /** AppExecFwk::ProcessType value, used by resource schedule config filtering. */
        int32_t processType {0};
    };

    struct Deps {
        std::shared_ptr<Infra::IScheduleReportAdapter> report;
        std::shared_ptr<Infra::IProcessQueryAdapter> processQuery;
        std::shared_ptr<ILeaseStore> store;
        std::shared_ptr<Retrier> retrier;
        std::shared_ptr<DeadlineTable> deadlines;
        std::shared_ptr<ISerialQueue> ioQueue;
    };

    /** One process's mark: Acquire reports START, Release reports STOP. */
    class Resource;

    RunAssuranceLease(Deps deps, Config config);

    /** Lease key of a process: marks are per (uid, process name), the pid is an attribute. */
    static std::string MakeKey(int32_t uid, const std::string& processName);

    /** @brief A fresh resource for the process; hand it to LeaseManager::Acquire for MakeKey(). */
    std::shared_ptr<ILeaseResource> Open(const Target& target);

    /**
     * @brief Startup reconciliation (9.5): gives back the marks a crash left behind.
     */
    void Reconcile();

    /** @brief Gives back every persisted mark now; the records are kept for the next startup. */
    void Shutdown();

    /** @brief True once Shutdown() ran: no mark is acquired, reported or saved any more. */
    bool IsStopping() const
    {
        return stopping_;
    }

    /** @brief Reconciliation rounds scheduled after the first one. */
    int32_t ReconcileRetryRounds() const
    {
        return reconcileAttempts_;
    }

    /** @name Test/diagnostic accessors. */
    ///@{
    size_t PersistedCount() const
    {
        return persistedRecords_.size();
    }
    const std::vector<LeaseRecord>& PersistedRecords() const
    {
        return persistedRecords_;
    }
    ///@}

private:
    void AddPersistedRecord(const LeaseRecord& record);
    void RemovePersistedRecord(int32_t uid, int32_t pid);
    void SavePersistedRecordsAsync();
    void OnRecordPersisted(const Target& target, std::function<void(bool held)> done, bool ok);
    void OnRecordsLoaded(bool ok, const std::vector<LeaseRecord>& records);
    void OnReconcileQueried(const LeaseRecord& record, int32_t err, int32_t uid);
    /** @brief Schedules another reconciliation round while the round budget lasts. */
    void ScheduleReconcileRetry();
    /** @brief One record of the current round finished; an idle round with failed queries retries. */
    void FinishReconcileRecord(bool failed);
    bool IsLive(int32_t uid, int32_t pid) const;
    std::vector<int64_t> RetryIntervals(int32_t count, int64_t intervalMs) const;
    std::function<bool(int32_t)> IsNotOk() const;

    Deps deps_;
    Config config_;
    std::vector<LeaseRecord> persistedRecords_;
    /** Processes whose mark is being acquired or held: reconciliation leaves their records alone. */
    std::set<std::pair<int32_t, int32_t>> live_;
    /**
     * Set by Shutdown() before the give-back: an acquire still persisting its record must then neither
     * report "start" (nobody would give it back) nor save (it would overwrite the kept set).
     */
    bool stopping_ {false};
    bool reconciled_ {false};
    /** Reconciliation rounds scheduled after the first one; bounded by Config::reconcileRounds. */
    int32_t reconcileAttempts_ {0};
    /** Records of the current round whose process query has not completed yet. */
    int32_t reconcileInFlight_ {0};
    /**
     * Starts true for tests/composition without a startup reconcile; Reconcile() clears it before the
     * read, so a failure there keeps new marks from overwriting the stored set.
     */
    bool recordsLoaded_ {true};
};
} // namespace OHOS::Notification::Domain
#endif  // ANS_DOMAIN_COMMON_RUN_ASSURANCE_LEASE_H
