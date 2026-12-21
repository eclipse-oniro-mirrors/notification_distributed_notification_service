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

#include "process_run_guard.h"

#include <algorithm>
#include <utility>

#include "ans_log_wrapper.h"

namespace OHOS::Notification::Domain {
ProcessRunGuard::ProcessRunGuard(Deps deps, Config config) : deps_(std::move(deps)), config_(std::move(config))
{
}

std::string ProcessRunGuard::MakeCacheKey(const Process& process)
{
    return "ability|" + std::to_string(process.uid) + "|" + process.bundleName + "|" + process.moduleName + "|" +
        process.abilityName + "|" + std::to_string(process.appIndex);
}

std::string ProcessRunGuard::MakeLeaseKey(int32_t uid, const std::string& processName)
{
    return RunAssuranceLease::MakeKey(uid, processName);
}

bool ProcessRunGuard::HasLiveLease(const Process& process) const
{
    auto it = known_.find(MakeCacheKey(process));
    return it != known_.end() && it->second.pid > 0 &&
        deps_.leases->IsHeld(MakeLeaseKey(process.uid, it->second.processName));
}

bool ProcessRunGuard::IsHeld(const LeaseHandle& handle) const
{
    return deps_.leases->IsHeldBy(handle);
}

void ProcessRunGuard::Hold(const Process& process, int64_t idleTtlMs, Held done)
{
    // Always resolve the current pid for this Call: the process may have been replaced since the
    // last operation, and a stale pid would mark the wrong process in resource schedule.
    std::string cacheKey = MakeCacheKey(process);
    std::weak_ptr<ProcessRunGuard> weak = shared_from_this();
    QueryProcess(process, [weak, process, cacheKey, idleTtlMs, done = std::move(done)](int32_t pid,
        const std::string& processName, int32_t processType) {
        std::shared_ptr<ProcessRunGuard> self = weak.lock();
        if (!self) {
            return;
        }
        if (pid <= 0) {
            ANS_LOGW("pid unavailable for ability %{public}s/%{public}s of uid %{public}d, "
                "continue without keep-running", process.bundleName.c_str(), process.abilityName.c_str(),
                process.uid);
            done(nullptr, false);
            return;
        }
        Known known {process.uid, process.userId, pid, process.bundleName, processName, processType};
        self->RememberProcess(cacheKey, known);
        self->AcquireLease(known, idleTtlMs, done);
    });
}

void ProcessRunGuard::RememberProcess(const std::string& cacheKey, const Known& known)
{
    known_[cacheKey] = known;
    if (known_.size() < MAX_KNOWN_ENTRIES) {
        return;
    }
    // Soft cap: drop idle entries first; in-use entries stay, so the cap may be exceeded.
    for (auto it = known_.begin(); it != known_.end() && known_.size() >= MAX_KNOWN_ENTRIES;) {
        std::string leaseKey = MakeLeaseKey(it->second.uid, it->second.processName);
        if (it->first != cacheKey && !deps_.leases->IsHeld(leaseKey)) {
            it = known_.erase(it);
            ForgetLeasePidIfUnused(leaseKey);
        } else {
            ++it;
        }
    }
}

void ProcessRunGuard::ForgetLeasePidIfUnused(const std::string& leaseKey)
{
    if (deps_.leases->IsHeld(leaseKey)) {
        return;
    }
    for (const auto& entry : known_) {
        if (MakeLeaseKey(entry.second.uid, entry.second.processName) == leaseKey) {
            return;
        }
    }
    leasePids_.erase(leaseKey);
}

void ProcessRunGuard::AcquireLease(const Known& known, int64_t idleTtlMs, Held done)
{
    std::string leaseKey = MakeLeaseKey(known.uid, known.processName);
    bool live = deps_.leases->IsHeld(leaseKey);
    int32_t leasePid = -1;
    auto recorded = leasePids_.find(leaseKey);
    if (recorded != leasePids_.end()) {
        leasePid = recorded->second;
    }
    // Every ability of the process opens the same mark: one "start using" for the process, however
    // many abilities of it are being talked to.
    auto open = [runAssurance = deps_.runAssurance, known]() {
        return runAssurance->Open(RunAssuranceLease::Target {known.uid, known.pid, known.userId,
            known.bundleName, known.processName, known.processType});
    };
    if (live && leasePid == known.pid) {
        // Still held for this very pid: only a reference, nothing is reported.
        deps_.leases->Acquire(leaseKey, open, idleTtlMs, std::move(done));
        return;
    }
    if (live && leasePid != known.pid) {
        // Same process, different pid: restarted. Return the stale mark and acquire afresh.
        ANS_LOGW("process %{public}s restarted (pid %{public}d -> %{public}d), releasing stale mark",
            known.processName.c_str(), leasePid, known.pid);
        deps_.leases->ForceRelease(leaseKey);
    }
    leasePids_[leaseKey] = known.pid;
    deps_.leases->Acquire(leaseKey, open, idleTtlMs, std::move(done));
}

void ProcessRunGuard::Release(const LeaseHandle& handle)
{
    deps_.leases->Release(handle);
}

void ProcessRunGuard::ForgetProcess(int32_t uid, const std::string& processName)
{
    for (auto it = known_.begin(); it != known_.end();) {
        if (it->second.uid == uid && it->second.processName == processName) {
            it = known_.erase(it);
        } else {
            ++it;
        }
    }
    leasePids_.erase(MakeLeaseKey(uid, processName));
}

void ProcessRunGuard::Invalidate(const Process& process, const LeaseHandle& handle)
{
    std::string cacheKey = MakeCacheKey(process);
    // Only this operation's reference goes back; other operations on the same process keep theirs.
    // When it is the last one, the mark is given back immediately (ARCH-DEC-040).
    if (handle) {
        deps_.leases->ReleaseNow(handle);
    }
    auto it = known_.find(cacheKey);
    if (it == known_.end()) {
        return;
    }
    // A copy: forgetting the process below may erase this very entry.
    Known known = it->second;
    // The connection that produced the pid is gone. The pid stays known only while another operation
    // still holds a live lease on the process (its connection proves the process is alive); otherwise
    // every ability of the process is forgotten, so a later Hold() queries again instead of reusing a
    // pid that may be gone.
    if (!deps_.leases->IsHeld(MakeLeaseKey(known.uid, known.processName))) {
        ForgetProcess(known.uid, known.processName);
    }
}

void ProcessRunGuard::Reconcile()
{
    deps_.runAssurance->Reconcile();
}

void ProcessRunGuard::Shutdown()
{
    deps_.runAssurance->Shutdown();
}

void ProcessRunGuard::QueryProcess(const Process& process,
    std::function<void(int32_t pid, const std::string& processName, int32_t processType)> done)
{
    std::shared_ptr<Infra::IProcessQueryAdapter> query = deps_.processQuery;
    auto found = std::make_shared<Infra::ProcessInfo>();
    queryCount_++;
    std::vector<int64_t> intervals(static_cast<size_t>(std::max(0, config_.queryMaxRetries)),
        config_.queryRetryIntervalMs);
    std::weak_ptr<ProcessRunGuard> weak = shared_from_this();
    deps_.retrier->Start("queryProcess", [query, process, found]() -> int32_t {
        // The ability being called is the authoritative identity: ask ability manager first, so a
        // multi-process application is resolved to the ability's own process rather than a process
        // that merely shares its uid.
        Infra::ElementTarget target {process.bundleName, process.moduleName, process.abilityName, process.uid,
            process.appIndex};
        ErrCode abilityErr = query->QueryAbilityProcess(target, *found);
        if (abilityErr == ERR_OK && found->pid > 0 && found->uid == process.uid) {
            ANS_LOGI("resolved pid %{public}d of uid %{public}d for %{public}s/%{public}s by ability",
                found->pid, found->uid, process.bundleName.c_str(), process.abilityName.c_str());
            return ERR_OK;
        }
        if (abilityErr != ERR_OK) {
            ANS_LOGW("ability process query failed %{public}d for %{public}s/%{public}s, trying appmgr",
                abilityErr, process.bundleName.c_str(), process.abilityName.c_str());
        } else {
            ANS_LOGW("ability %{public}s/%{public}s of uid %{public}d not found by ability manager, trying appmgr",
                process.bundleName.c_str(), process.abilityName.c_str(), process.uid);
        }

        ErrCode runningErr = ERR_OK;
        std::vector<Infra::ProcessInfo> processes;
        runningErr = query->QueryRunningProcesses(process.bundleName, process.userId, processes);
        if (runningErr == ERR_OK) {
            // Cheapest fallback: an application that runs a single process is identified by its uid alone,
            // a clone included (a clone owns a uid of its own).
            *found = FindUniqueProcess(processes, process.uid, process.appIndex);
            if (found->pid > 0) {
                ANS_LOGI("resolved pid %{public}d of uid %{public}d for %{public}s/%{public}s by unique process",
                    found->pid, found->uid, process.bundleName.c_str(), process.abilityName.c_str());
                return ERR_OK;
            }
            if (processes.size() > 1) {
                ANS_LOGW("ability %{public}s/%{public}s of uid %{public}d has %{public}zu processes, "
                    "cannot select by uid alone", process.bundleName.c_str(), process.abilityName.c_str(),
                    process.uid, processes.size());
            }
        } else {
            ANS_LOGW("running process query failed %{public}d for %{public}s, trying extension query",
                runningErr, process.bundleName.c_str());
        }

        ErrCode extensionErr = query->QueryExtensionProcess(target, *found);
        if (extensionErr == ERR_OK && found->pid > 0 && found->uid == process.uid) {
            ANS_LOGI("resolved pid %{public}d of uid %{public}d for %{public}s/%{public}s by extension",
                found->pid, found->uid, process.bundleName.c_str(), process.abilityName.c_str());
            return ERR_OK;
        }
        if (extensionErr != ERR_OK) {
            ANS_LOGW("extension process query failed %{public}d for %{public}s/%{public}s",
                extensionErr, process.bundleName.c_str(), process.abilityName.c_str());
        }
        if (found->uid != process.uid) {
            // The answer belongs to another application instance: not this target.
            *found = Infra::ProcessInfo {process.uid, -1, ""};
        }
        if (found->pid <= 0 && abilityErr != ERR_OK) {
            return abilityErr;
        }
        if (found->pid <= 0 && runningErr != ERR_OK) {
            return runningErr;
        }
        if (found->pid <= 0 && extensionErr != ERR_OK) {
            return extensionErr;
        }
        return ERR_OK;
    }, [weak, done, found](int32_t err) {
        if (auto self = weak.lock()) {
            if (err != Retrier::OK) {
                ANS_LOGW("process query failed %{public}d, continue without pid", err);
            }
            bool foundRunning = err == Retrier::OK && found->pid > 0;
            done(foundRunning ? found->pid : -1, foundRunning ? found->processName : "",
                foundRunning ? found->processType : -1);
        }
    }, std::move(intervals), [](int32_t r) { return r != Retrier::OK; });
}
} // namespace OHOS::Notification::Domain
