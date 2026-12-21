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

#include "run_assurance_lease.h"

#include <algorithm>
#include <cinttypes>
#include <utility>

#include "ans_log_wrapper.h"
#include "process_run_guard.h"

namespace OHOS::Notification::Domain {
/** One process's mark. Keeps its owner alive: the record set is shared by every mark. */
class RunAssuranceLease::Resource : public ILeaseResource {
public:
    Resource(std::shared_ptr<RunAssuranceLease> owner, const Target& target) : owner_(std::move(owner)),
        target_(target)
    {
    }

    void Acquire(std::function<void(bool held)> done) override
    {
        if (owner_->stopping_) {
            // The service is stopping: a mark acquired now could neither be reported nor given back.
            ANS_LOGW("service is stopping, skip keep-running for pid %{public}d", target_.pid);
            done(false);
            return;
        }
        if (!owner_->recordsLoaded_) {
            // Records not read: a save now would overwrite the rows the crash left behind. Degrade.
            ANS_LOGW("lease records not loaded, continue without keep-running for pid %{public}d", target_.pid);
            done(false);
            return;
        }
        // Rule one, "record before borrow": the mark is persisted before it is reported.
        owner_->live_.insert({target_.uid, target_.pid});
        owner_->AddPersistedRecord(
            LeaseRecord {target_.uid, target_.pid, target_.bundleName, target_.userId, target_.processType});
        std::shared_ptr<ILeaseStore> store = owner_->deps_.store;
        std::shared_ptr<DeadlineTable> deadlines = owner_->deps_.deadlines;
        std::vector<LeaseRecord> snapshot = owner_->persistedRecords_;
        std::weak_ptr<RunAssuranceLease> weak = owner_;
        Target target = target_;
        owner_->deps_.ioQueue->Post([store, deadlines, snapshot, weak, target, done]() {
            bool ok = store->Save(snapshot);
            deadlines->Post([weak, target, done, ok]() {
                if (auto self = weak.lock()) {
                    self->OnRecordPersisted(target, done, ok);
                }
            });
        });
    }

    void Release(std::function<void(bool released)> done) override
    {
        owner_->live_.erase({target_.uid, target_.pid});
        // Best effort: submit "stop using", then drop the record. A submission lost while the
        // service stayed up leaves a stale mark reported again by the next startup reconciliation.
        std::shared_ptr<Infra::IScheduleReportAdapter> reporter = owner_->deps_.report;
        Infra::SaControlAppInfo info {target_.uid, target_.pid, -1, target_.processType};
        std::weak_ptr<RunAssuranceLease> weak = owner_;
        Target target = target_;
        owner_->deps_.ioQueue->Post([reporter, info, weak, target, done]() {
            reporter->ReportSaControlApp(Infra::SaControlAppStatus::STOP, info);
            if (auto self = weak.lock()) {
                self->deps_.deadlines->Post([weak, target, done]() {
                    if (auto self = weak.lock()) {
                        self->RemovePersistedRecord(target.uid, target.pid);
                        self->SavePersistedRecordsAsync();
                        ANS_LOGI("stop-using submitted for pid %{public}d, record removed", target.pid);
                        done(true);
                    }
                });
            }
        });
    }

private:
    std::shared_ptr<RunAssuranceLease> owner_;
    Target target_;
};
} // namespace OHOS::Notification::Domain

namespace OHOS::Notification::Domain {
RunAssuranceLease::RunAssuranceLease(Deps deps, Config config) : deps_(std::move(deps)), config_(std::move(config))
{
}

std::string RunAssuranceLease::MakeKey(int32_t uid, const std::string& processName)
{
    return "run|" + std::to_string(uid) + "|" + processName;
}

std::shared_ptr<ILeaseResource> RunAssuranceLease::Open(const Target& target)
{
    return std::make_shared<Resource>(shared_from_this(), target);
}

void RunAssuranceLease::Reconcile()
{
    if (reconciled_ || stopping_) {
        return;
    }
    reconciled_ = true;
    reconcileInFlight_ = 0;
    // No new save before the stored set is read: a read failure must keep the old rows.
    recordsLoaded_ = false;
    std::shared_ptr<ILeaseStore> store = deps_.store;
    std::shared_ptr<DeadlineTable> deadlines = deps_.deadlines;
    auto out = std::make_shared<std::vector<LeaseRecord>>();
    std::weak_ptr<RunAssuranceLease> weak = shared_from_this();
    deps_.ioQueue->Post([store, deadlines, out, weak]() {
        bool ok = store->Load(*out);
        deadlines->Post([weak, ok, out]() {
            if (auto self = weak.lock()) {
                self->OnRecordsLoaded(ok, *out);
            }
        });
    });
}

void RunAssuranceLease::Shutdown()
{
    // Set before anything is queued: an acquire still being persisted completes afterwards and must
    // neither report "start" (nobody would give it back) nor save (it would overwrite the set).
    stopping_ = true;
    if (!recordsLoaded_) {
        // The stored set was never read successfully; leave it untouched for the next startup.
        ANS_LOGW("shutdown: lease records were not loaded, keep the stored set");
        return;
    }
    // Every persisted mark is given back in one IO task. The submission is not confirmed, so every
    // valid record is kept and the next startup reconciliation reports "stop using" for it again.
    std::shared_ptr<Infra::IScheduleReportAdapter> reporter = deps_.report;
    std::shared_ptr<ILeaseStore> store = deps_.store;
    deps_.ioQueue->Post([reporter, store, records = persistedRecords_]() {
        std::vector<LeaseRecord> kept;
        for (const LeaseRecord& record : records) {
            if (record.uid < 0 || record.pid <= 0) {
                // Not a mark this service made (the store rejects such rows): let the save drop it.
                ANS_LOGW("shutdown: lease record with invalid identity (uid %{public}d pid %{public}d) dropped",
                    record.uid, record.pid);
                continue;
            }
            Infra::SaControlAppInfo info {record.uid, record.pid, -1, record.processType};
            reporter->ReportSaControlApp(Infra::SaControlAppStatus::STOP, info);
            kept.push_back(record);
        }
        store->Save(kept);
    });
    persistedRecords_.clear();
    live_.clear();
}

void RunAssuranceLease::AddPersistedRecord(const LeaseRecord& record)
{
    if (std::any_of(persistedRecords_.begin(), persistedRecords_.end(), [&record](const LeaseRecord& r) {
            return r.uid == record.uid && r.pid == record.pid;
        })) {
        return;
    }
    persistedRecords_.push_back(record);
}

void RunAssuranceLease::RemovePersistedRecord(int32_t uid, int32_t pid)
{
    persistedRecords_.erase(std::remove_if(persistedRecords_.begin(), persistedRecords_.end(),
        [uid, pid](const LeaseRecord& r) { return r.uid == uid && r.pid == pid; }), persistedRecords_.end());
}

void RunAssuranceLease::SavePersistedRecordsAsync()
{
    if (stopping_) {
        // After Shutdown() the give-back task is the only writer of the stored set.
        return;
    }
    if (!recordsLoaded_) {
        ANS_LOGW("lease records not loaded, skip saving the current set");
        return;
    }
    std::shared_ptr<ILeaseStore> store = deps_.store;
    std::vector<LeaseRecord> snapshot = persistedRecords_;
    deps_.ioQueue->Post([store, snapshot]() { store->Save(snapshot); });
}

void RunAssuranceLease::OnRecordPersisted(const Target& target, std::function<void(bool held)> done, bool ok)
{
    if (stopping_) {
        // Persisted after Shutdown() snapshotted the set: the give-back task reports "stop".
        ANS_LOGW("service stopped while acquiring the mark for pid %{public}d, skip start report", target.pid);
        live_.erase({target.uid, target.pid});
        done(false);
        return;
    }
    if (!ok) {
        ANS_LOGE("lease record could not be persisted, skip run lease for pid %{public}d", target.pid);
        RemovePersistedRecord(target.uid, target.pid);
        live_.erase({target.uid, target.pid});
        done(false);
        return;
    }
    // Best effort: submit "start using" and take the mark; the record stays until Release().
    std::shared_ptr<Infra::IScheduleReportAdapter> reporter = deps_.report;
    Infra::SaControlAppInfo info {target.uid, target.pid, -1, target.processType};
    deps_.ioQueue->Post([reporter, info]() {
        reporter->ReportSaControlApp(Infra::SaControlAppStatus::START, info);
    });
    ANS_LOGI("run lease acquired for uid %{public}d pid %{public}d", target.uid, target.pid);
    done(true);
}

void RunAssuranceLease::OnRecordsLoaded(bool ok, const std::vector<LeaseRecord>& records)
{
    recordsLoaded_ = ok;
    if (!ok) {
        ANS_LOGW("lease records could not be loaded, skip reconciliation and keep the stored set");
        // The store may just not be ready yet: retry the whole round instead of staying degraded.
        ScheduleReconcileRetry();
        return;
    }
    if (stopping_) {
        return;
    }
    for (const LeaseRecord& record : records) {
        // Merge: a mark acquired meanwhile keeps its own record and is skipped below.
        AddPersistedRecord(record);
    }
    SavePersistedRecordsAsync();
    int32_t skipped = 0;
    int32_t processed = 0;
    for (const LeaseRecord& record : records) {
        if (IsLive(record.uid, record.pid)) {
            skipped++;
            continue;
        }
        processed++;
        reconcileInFlight_++;
        std::shared_ptr<Infra::IProcessQueryAdapter> query = deps_.processQuery;
        auto uidOut = std::make_shared<int32_t>(-1);
        std::weak_ptr<RunAssuranceLease> weak = shared_from_this();
        deps_.retrier->Start("reconcileQuery", [query, record, uidOut]() -> int32_t {
            std::vector<Infra::ProcessInfo> processes;
            ErrCode err = query->QueryRunningProcesses(record.bundleName, record.userId, processes);
            if (err == ERR_OK) {
                *uidOut = FindProcessUid(processes, record.pid);
            }
            return err;
        }, [weak, record, uidOut](int32_t err) {
            if (auto self = weak.lock()) {
                self->OnReconcileQueried(record, err, *uidOut);
            }
        }, RetryIntervals(config_.reconcileMaxRetries, config_.reconcileRetryIntervalMs), IsNotOk());
    }
    ANS_LOGI("reconciliation: %{public}zu records, %{public}d skipped (live lease), %{public}d processed",
        records.size(), skipped, processed);
}

void RunAssuranceLease::OnReconcileQueried(const LeaseRecord& record, int32_t err, int32_t uid)
{
    if (stopping_) {
        // Shutdown() owns the stored set now; whatever it kept is reconciled at the next startup.
        return;
    }
    if (err != Retrier::OK) {
        ANS_LOGW("reconcile: process query failed (%{public}d) for pid %{public}d, keep record", err, record.pid);
        FinishReconcileRecord(true);
        return;
    }
    if (uid != record.uid) {
        // Process gone or pid reused by another uid: never report "stop" for it, just drop the record.
        ANS_LOGI("reconcile: pid %{public}d gone or reused (uid %{public}d), dropping record", record.pid, uid);
        RemovePersistedRecord(record.uid, record.pid);
        SavePersistedRecordsAsync();
        FinishReconcileRecord(false);
        return;
    }
    std::shared_ptr<Infra::IScheduleReportAdapter> reporter = deps_.report;
    Infra::SaControlAppInfo info {record.uid, record.pid, -1, record.processType};
    deps_.ioQueue->Post([reporter, info]() {
        reporter->ReportSaControlApp(Infra::SaControlAppStatus::STOP, info);
    });
    RemovePersistedRecord(record.uid, record.pid);
    SavePersistedRecordsAsync();
    ANS_LOGI("reconcile: stop-using submitted for pid %{public}d, record removed", record.pid);
    FinishReconcileRecord(false);
}

void RunAssuranceLease::FinishReconcileRecord(bool failed)
{
    if (reconcileInFlight_ > 0) {
        reconcileInFlight_--;
    }
    if (failed && reconcileInFlight_ == 0) {
        // Everything of this round that could be given back was given back; what is left could not be
        // queried, so another round has to pick it up.
        ScheduleReconcileRetry();
    }
}

void RunAssuranceLease::ScheduleReconcileRetry()
{
    if (stopping_ || reconcileAttempts_ >= config_.reconcileRounds) {
        ANS_LOGW("reconcile retry budget exhausted (%{public}d rounds), stored set kept for the next startup",
            reconcileAttempts_);
        return;
    }
    reconcileAttempts_++;
    reconciled_ = false;
    std::weak_ptr<RunAssuranceLease> weak = shared_from_this();
    bool alarmArmed = true;
    int64_t id = deps_.deadlines->Schedule(config_.reconcileRetryRoundMs, [weak]() {
        if (auto self = weak.lock()) {
            self->Reconcile();
        }
    }, alarmArmed);
    if (id == DeadlineTable::INVALID_ID) {
        ANS_LOGW("reconcile retry could not be scheduled");
    }
}

bool RunAssuranceLease::IsLive(int32_t uid, int32_t pid) const
{
    return live_.count({uid, pid}) > 0;
}

std::vector<int64_t> RunAssuranceLease::RetryIntervals(int32_t count, int64_t intervalMs) const
{
    return std::vector<int64_t>(static_cast<size_t>(std::max(0, count)), intervalMs);
}

std::function<bool(int32_t)> RunAssuranceLease::IsNotOk() const
{
    return [](int32_t r) { return r != Retrier::OK; };
}
} // namespace OHOS::Notification::Domain
