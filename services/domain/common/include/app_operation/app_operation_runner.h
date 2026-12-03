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

#ifndef ANS_DOMAIN_APP_OPERATION_RUNNER_H
#define ANS_DOMAIN_APP_OPERATION_RUNNER_H

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>

#include "iremote_object.h"

#include "call_adapter.h"
#include "call_connection_pool.h"
#include "deadline_table.h"
#include "domain_ports.h"
#include "lease_manager.h"
#include "process_query_adapter.h"
#include "process_run_guard.h"
#include "retrier.h"
#include "run_assurance_lease.h"
#include "schedule_report_adapter.h"
#include "wake_lock_adapter.h"
#include "wake_lock_lease.h"

#include "app_operation/app_operation_result_proxy.h"
#include "app_operation/app_operation_types.h"

namespace OHOS::Notification::Domain {
/**
 * @brief Runs one "background application operation" to a terminal state.
 *
 * The runner sequences the business-agnostic blocks of domain/common:
 * - resources: suspend prevention -> call connection -> run assurance;
 * - message: method name + the caller's Parcelable body + the per-operation result channel;
 * - timeouts: total and process deadlines on the shared DeadlineTable;
 * - retry: reconnect only while the request provably never entered the application;
 * - release: connection and leases when the operation reaches a terminal state.
 *
 * Threading: state transitions run on the runner serial queue, other threads only Post events.
 */
class AppOperationRunner : public std::enable_shared_from_this<AppOperationRunner> {
public:
    struct Deps {
        std::shared_ptr<Infra::ICallAdapter> callAdapter;
        std::shared_ptr<Infra::IProcessQueryAdapter> processQuery;
        std::shared_ptr<Infra::IScheduleReportAdapter> scheduleReport;
        std::shared_ptr<Infra::IWakeLockAdapter> wakeLock;
        std::shared_ptr<IClock> clock;
        std::shared_ptr<IAlarm> alarm;
        std::shared_ptr<ISerialQueue> runnerQueue;
        std::shared_ptr<ISerialQueue> ioQueue;
        std::shared_ptr<ISerialQueue> callbackQueue;
        std::shared_ptr<ILeaseStore> leaseStore;
        AppOperationTuning tuning;
    };

    /**
     * @brief Creates the runner and the domain/common blocks it sequences.
     * @return nullptr when any dependency is missing.
     */
    static std::shared_ptr<AppOperationRunner> Create(Deps deps);

    ~AppOperationRunner();

    /**
     * @brief Submits one operation from any thread; serialized with the runner queue and Shutdown.
     * @return AppOperationSubmitStatus::OK only means "accepted".
     */
    AppOperationSubmitStatus Submit(const AppOperationRequest& request, AppOperationCallback callback);

    /**
     * @brief Allocates an id unique across every business sharing this runner, before the body.
     */
    int64_t AllocateRequestId();

    /** @name Event entry points for binder threads. Each only posts onto the runner queue. */
    ///@{
    void PostAppResult(int64_t requestId, int32_t resultCode);
    ///@}

    /** @brief Kicks off the one-shot startup reconciliation of persisted lease records. */
    void PostReconcile();

    /** @brief Synchronous clean-up for service stop. Serialized with Submit; safe from any thread. */
    void Shutdown();

    /** @name Test/diagnostic accessors. Only meaningful on the runner queue. */
    ///@{
    size_t GetOperationCount() const
    {
        return operations_.size();
    }
    size_t GetConnectionCount() const
    {
        return pool_->Size();
    }
    size_t GetLeaseCount() const
    {
        return leases_->Size();
    }
    size_t GetDeadlineCount() const
    {
        return deadlines_->Size();
    }
    bool IsStopped() const
    {
        return stopped_;
    }
    ///@}

private:
    enum class OperationState {
        CONNECTING,
        WAIT_RESULT,
        DONE,
    };

    struct RunningOperation {
        AppOperationRequest request;
        AppOperationCallback callback;
        OperationState state {OperationState::CONNECTING};
        int64_t createTimeMs {0};
        int64_t totalDeadlineId {DeadlineTable::INVALID_ID};
        int64_t processDeadlineId {DeadlineTable::INVALID_ID};
        int64_t connectionEntryId {0};
        bool holdsConnection {false};
        LeaseHandle wakeLockLease;
        LeaseHandle runAssuranceLease;
        int32_t remainingRetries {0};
        sptr<AppOperationResultStub> resultChannel;
    };

    AppOperationRunner(Deps deps, std::shared_ptr<DeadlineTable> deadlines, std::shared_ptr<Retrier> retrier,
        std::shared_ptr<LeaseManager> leases, std::shared_ptr<WakeLockLease> wakeLock,
        std::shared_ptr<ProcessRunGuard> runGuard, std::shared_ptr<CallConnectionPool> pool);

    // --- queue helpers (callable from any thread) ---
    bool PostRunner(std::function<void()> task);
    void PostCallback(std::function<void()> task);
    std::function<void()> BindRunner(void (AppOperationRunner::*method)(int64_t), int64_t arg);

    // --- phase one: acceptance ---
    AppOperationSubmitStatus RegisterOperation(
        const AppOperationRequest& request, AppOperationCallback callback);
    void PrepareOperation(int64_t requestId);

    // --- phase two: resources ---
    void AcquireWakeLock(int64_t requestId);
    void OnWakeLeaseReady(int64_t requestId, const LeaseHandle& handle, bool held);
    void AcquireConnection(const std::shared_ptr<RunningOperation>& operation);
    void OnConnectionReady(int64_t requestId, int64_t connectionEntryId);
    void OnConnectionFailed(int64_t requestId, int64_t connectionEntryId, PoolFailure failure);
    void OnConnectionDead(int64_t requestId, int64_t connectionEntryId, PoolFailure failure);
    void OnRunLeaseHeld(int64_t requestId, int64_t connectionEntryId, LeaseHandle handle, bool held);

    // --- phase three: dispatch and result ---
    void DispatchMessage(const std::shared_ptr<RunningOperation>& operation);
    void OnMessageSent(int64_t requestId, int64_t connectionEntryId, Infra::CallSendStatus status);
    void OnProcessTimeout(int64_t requestId);
    void OnTotalTimeout(int64_t requestId);
    void OnAppResult(int64_t requestId, int32_t resultCode);

    // --- phase four: terminal state ---
    void FinishOperation(const std::shared_ptr<RunningOperation>& operation, AppOperationResult result);
    void ReconnectOperation(const std::shared_ptr<RunningOperation>& operation);
    void ShutdownOnRunnerQueue();

    // --- helpers ---
    static std::string MakeConnectionKey(const AppOperationTarget& target);
    static ProcessRunGuard::Process MakeProcess(const AppOperationTarget& target);
    int64_t NowMs() const;
    std::shared_ptr<RunningOperation> GetOperation(int64_t requestId) const;

    Deps deps_;
    std::shared_ptr<DeadlineTable> deadlines_;
    std::shared_ptr<Retrier> retrier_;
    std::shared_ptr<LeaseManager> leases_;
    std::shared_ptr<WakeLockLease> wakeLock_;
    std::shared_ptr<ProcessRunGuard> runGuard_;
    std::shared_ptr<CallConnectionPool> pool_;
    bool stopped_ {false};
    std::mutex submitMutex_;
    bool stopping_ {false};
    std::atomic<int64_t> nextRequestId_ {1};
    std::map<int64_t, std::shared_ptr<RunningOperation>> operations_;
};
} // namespace OHOS::Notification::Domain
#endif  // ANS_DOMAIN_APP_OPERATION_RUNNER_H
