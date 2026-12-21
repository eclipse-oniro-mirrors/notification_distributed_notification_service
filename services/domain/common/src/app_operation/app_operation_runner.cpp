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

#include "app_operation/app_operation_runner.h"

#include <cinttypes>
#include <utility>

#include "ans_log_wrapper.h"
#include "errors.h"
#include "message_parcel.h"
#include "string_ex.h"

namespace OHOS::Notification::Domain {
std::shared_ptr<AppOperationRunner> AppOperationRunner::Create(Deps deps)
{
    if (!deps.callAdapter || !deps.processQuery || !deps.scheduleReport || !deps.wakeLock || !deps.clock ||
        !deps.alarm || !deps.runnerQueue || !deps.ioQueue || !deps.callbackQueue || !deps.leaseStore) {
        ANS_LOGE("runner deps incomplete");
        return nullptr;
    }
    // The building blocks, bottom up. One deadline table (one alarm) is shared by all of them.
    std::shared_ptr<DeadlineTable> deadlines = DeadlineTable::Create({deps.clock, deps.alarm, deps.runnerQueue});
    if (!deadlines) {
        return nullptr;
    }
    auto retrier = std::make_shared<Retrier>(Retrier::Deps {deadlines, deps.ioQueue});
    auto leases = std::make_shared<LeaseManager>(deadlines);
    WakeLockLease::Config wakeConfig {deps.tuning.measureMaxRetries, deps.tuning.measureRetryIntervalMs};
    auto wakeLock = std::make_shared<WakeLockLease>(
        WakeLockLease::Deps {deps.wakeLock, retrier, deadlines, deps.ioQueue}, wakeConfig);
    RunAssuranceLease::Config runConfig {deps.tuning.reconcileMaxRetries, deps.tuning.reconcileRetryIntervalMs};
    auto runAssurance = std::make_shared<RunAssuranceLease>(
        RunAssuranceLease::Deps {deps.scheduleReport, deps.processQuery, deps.leaseStore, retrier, deadlines,
            deps.ioQueue},
        runConfig);
    ProcessRunGuard::Config guardConfig {deps.tuning.measureMaxRetries, deps.tuning.measureRetryIntervalMs};
    auto runGuard = std::make_shared<ProcessRunGuard>(
        ProcessRunGuard::Deps {deps.processQuery, runAssurance, leases, retrier, deps.ioQueue},
        guardConfig);
    CallConnectionPool::Config poolConfig {deps.tuning.startMaxRetries, deps.tuning.startRetryIntervalMs,
        deps.tuning.resendIntervalMs, deps.tuning.releaseMaxRetries, deps.tuning.releaseRetryIntervalMs,
        deps.tuning.maxPoolEntries};
    auto pool = std::make_shared<CallConnectionPool>(
        CallConnectionPool::Deps {deps.callAdapter, deadlines, retrier, deps.ioQueue}, poolConfig);
    return std::shared_ptr<AppOperationRunner>(new AppOperationRunner(std::move(deps), deadlines, retrier, leases,
        wakeLock, runGuard, pool));
}

AppOperationRunner::AppOperationRunner(Deps deps, std::shared_ptr<DeadlineTable> deadlines,
    std::shared_ptr<Retrier> retrier, std::shared_ptr<LeaseManager> leases, std::shared_ptr<WakeLockLease> wakeLock,
    std::shared_ptr<ProcessRunGuard> runGuard, std::shared_ptr<CallConnectionPool> pool)
    : deps_(std::move(deps)), deadlines_(std::move(deadlines)), retrier_(std::move(retrier)),
      leases_(std::move(leases)), wakeLock_(std::move(wakeLock)), runGuard_(std::move(runGuard)),
      pool_(std::move(pool))
{
}

AppOperationRunner::~AppOperationRunner() = default;

bool AppOperationRunner::PostRunner(std::function<void()> task)
{
    std::weak_ptr<AppOperationRunner> weak = shared_from_this();
    return deadlines_->Post([weak, task]() {
        if (auto self = weak.lock()) {
            task();
        }
    });
}

void AppOperationRunner::PostCallback(std::function<void()> task)
{
    // Kept apart from the IO queue so a slow report, save or lock never delays the result handed
    // back to the trigger side (OPEN-028 accepted a single serial IO queue for the measures only).
    deps_.callbackQueue->Post(std::move(task));
}

std::function<void()> AppOperationRunner::BindRunner(void (AppOperationRunner::*method)(int64_t), int64_t arg)
{
    std::weak_ptr<AppOperationRunner> weak = shared_from_this();
    return [weak, method, arg]() {
        if (auto self = weak.lock()) {
            ((*self).*method)(arg);
        }
    };
}

int64_t AppOperationRunner::NowMs() const
{
    return deadlines_->NowMs();
}

std::shared_ptr<AppOperationRunner::RunningOperation> AppOperationRunner::GetOperation(int64_t requestId) const
{
    auto it = operations_.find(requestId);
    return it == operations_.end() ? nullptr : it->second;
}

int64_t AppOperationRunner::AllocateRequestId()
{
    return nextRequestId_.fetch_add(1);
}

AppOperationSubmitStatus AppOperationRunner::Submit(
    const AppOperationRequest& request, AppOperationCallback callback)
{
    // Serialized with Shutdown and with every other caller: registration touches the operation map.
    std::lock_guard<std::mutex> lock(submitMutex_);
    if (stopping_) {
        return AppOperationSubmitStatus::STOPPED;
    }
    AppOperationSubmitStatus result = AppOperationSubmitStatus::STOPPED;
    int32_t submitResult = deps_.runnerQueue->SyncSubmit([&]() {
        result = RegisterOperation(request, callback);
    });
    if (submitResult != ERR_OK) {
        ANS_LOGE("runner queue submit failed %{public}d for request %{public}" PRId64, submitResult,
            request.requestId);
        return AppOperationSubmitStatus::STOPPED;
    }
    return result;
}

AppOperationSubmitStatus AppOperationRunner::RegisterOperation(
    const AppOperationRequest& request, AppOperationCallback callback)
{
    if (stopped_) {
        ANS_LOGW("runner is stopped, reject request %{public}" PRId64, request.requestId);
        return AppOperationSubmitStatus::STOPPED;
    }
    if (request.requestId == 0 || request.method.empty() || !callback || !request.body) {
        ANS_LOGE("invalid request id, method name, callback or message body");
        return AppOperationSubmitStatus::INVALID_REQUEST;
    }
    if (operations_.find(request.requestId) != operations_.end()) {
        ANS_LOGE("duplicate request id %{public}" PRId64, request.requestId);
        return AppOperationSubmitStatus::DUPLICATE_REQUEST;
    }
    auto op = std::make_shared<RunningOperation>();
    op->request = request;
    op->callback = std::move(callback);
    op->remainingRetries = request.retryIfNotDispatched;
    op->createTimeMs = NowMs();
    AppOperationTimeoutPolicy defaults;
    if (op->request.timeout.totalMs <= 0) {
        op->request.timeout.totalMs = defaults.totalMs;
    }
    if (op->request.timeout.connectNewMs <= 0) {
        op->request.timeout.connectNewMs = defaults.connectNewMs;
    }
    if (op->request.timeout.processMs <= 0) {
        op->request.timeout.processMs = defaults.processMs;
    }
    int64_t requestId = request.requestId;
    bool alarmArmed = true;
    op->totalDeadlineId = deadlines_->Schedule(op->request.timeout.totalMs,
        BindRunner(&AppOperationRunner::OnTotalTimeout, requestId), alarmArmed);
    if (op->totalDeadlineId == DeadlineTable::INVALID_ID) {
        // The row is only rejected when the alarm could not be started (the queue is not involved).
        ANS_LOGE("total deadline could not be armed for request %{public}" PRId64, requestId);
        return AppOperationSubmitStatus::DEADLINE_UNAVAILABLE;
    }
    operations_[requestId] = op;
    ANS_LOGI("request %{public}" PRId64 " submitted, target %{public}s/%{public}s uid %{public}d", requestId,
        request.target.bundleName.c_str(), request.target.abilityName.c_str(), request.target.uid);
    if (!PostRunner(BindRunner(&AppOperationRunner::PrepareOperation, requestId))) {
        ANS_LOGE("failed to schedule request %{public}" PRId64, requestId);
        deadlines_->Clear(op->totalDeadlineId);
        operations_.erase(requestId);
        return AppOperationSubmitStatus::STOPPED;
    }
    return AppOperationSubmitStatus::OK;
}

void AppOperationRunner::PostAppResult(int64_t requestId, int32_t resultCode)
{
    std::weak_ptr<AppOperationRunner> weak = shared_from_this();
    PostRunner([weak, requestId, resultCode]() {
        if (auto self = weak.lock()) {
            self->OnAppResult(requestId, resultCode);
        }
    });
}

void AppOperationRunner::PostReconcile()
{
    std::weak_ptr<AppOperationRunner> weak = shared_from_this();
    PostRunner([weak]() {
        if (auto self = weak.lock()) {
            self->runGuard_->Reconcile();
        }
    });
}

void AppOperationRunner::PrepareOperation(int64_t requestId)
{
    std::shared_ptr<RunningOperation> op = GetOperation(requestId);
    if (!op || op->state == OperationState::DONE) {
        return;
    }
    // The lease order is fixed (5.5): suspend prevention, then the connection, then run assurance.
    if (op->request.keepAlive.preventSuspend) {
        AcquireWakeLock(requestId);
        return;
    }
    AcquireConnection(op);
}

void AppOperationRunner::AcquireWakeLock(int64_t requestId)
{
    std::shared_ptr<RunningOperation> op = GetOperation(requestId);
    if (!op) {
        return;
    }
    wakeLock_->SetLockTimeoutMs(op->request.keepAlive.wakeLockTimeoutMs);
    std::weak_ptr<AppOperationRunner> weak = shared_from_this();
    op->wakeLockLease = leases_->Acquire(WakeLockLease::KEY, [wakeLock = wakeLock_]() { return wakeLock; },
        op->request.keepAlive.wakeLockIdleTtlMs,
        [weak, requestId](const LeaseHandle& handle, bool held) {
            if (auto self = weak.lock()) {
                self->OnWakeLeaseReady(requestId, handle, held);
            }
        });
}

void AppOperationRunner::OnWakeLeaseReady(int64_t requestId, const LeaseHandle& handle, bool held)
{
    std::shared_ptr<RunningOperation> op = GetOperation(requestId);
    if (!op || op->state == OperationState::DONE) {
        return;
    }
    op->wakeLockLease = handle;
    if (!held) {
        ANS_LOGW("request %{public}" PRId64 " continues without suspend protection", requestId);
    }
    AcquireConnection(op);
}

void AppOperationRunner::AcquireConnection(const std::shared_ptr<RunningOperation>& op)
{
    const AppOperationTarget& target = op->request.target;
    PoolRequest request;
    request.key = MakeConnectionKey(target);
    request.holderId = op->request.requestId;
    request.target = Infra::CallTarget {target.bundleName, target.moduleName, target.abilityName, target.appIndex,
        target.userId};
    request.options = op->request.call;
    request.connectTimeoutMs = op->request.timeout.connectNewMs;
    request.idleTtlMs = op->request.keepAlive.connectionIdleTtlMs;
    request.holdWhenIdle = op->request.keepAlive.holdConnection;
    std::weak_ptr<AppOperationRunner> weak = shared_from_this();
    int64_t requestId = op->request.requestId;
    PoolListener listener;
    listener.onReady = [weak, requestId](int64_t connectionEntryId, const sptr<IRemoteObject>&) {
        if (auto self = weak.lock()) {
            self->OnConnectionReady(requestId, connectionEntryId);
        }
    };
    listener.onFailed = [weak, requestId](int64_t connectionEntryId, PoolFailure failure) {
        if (auto self = weak.lock()) {
            self->OnConnectionFailed(requestId, connectionEntryId, failure);
        }
    };
    listener.onDead = [weak, requestId](int64_t connectionEntryId, PoolFailure failure) {
        if (auto self = weak.lock()) {
            self->OnConnectionDead(requestId, connectionEntryId, failure);
        }
    };
    op->connectionEntryId = pool_->Acquire(request, listener);
    op->holdsConnection = op->connectionEntryId != CallConnectionPool::INVALID_ENTRY;
    if (!op->holdsConnection) {
        ANS_LOGE("connection pool unavailable for request %{public}" PRId64, requestId);
        FinishOperation(op, AppOperationResult::FAILED);
    }
}

void AppOperationRunner::OnConnectionReady(int64_t requestId, int64_t connectionEntryId)
{
    std::shared_ptr<RunningOperation> op = GetOperation(requestId);
    if (!op || op->state == OperationState::DONE || !op->holdsConnection ||
        op->connectionEntryId != connectionEntryId) {
        return;
    }
    ANS_LOGI("request %{public}" PRId64 " has connection %{public}" PRId64, requestId, connectionEntryId);
    if (!op->request.keepAlive.keepRunning) {
        DispatchMessage(op);
        return;
    }
    ProcessRunGuard::Process process = MakeProcess(op->request.target);
    if (op->runAssuranceLease != nullptr && runGuard_->IsHeld(op->runAssuranceLease)) {
        // A reconnect reuses the reference held here; a second one would overwrite (and leak) the
        // first handle. The handle check proves this operation still owns a counted reference.
        DispatchMessage(op);
        return;
    }
    std::weak_ptr<AppOperationRunner> weak = shared_from_this();
    // Bound to the connection that raised it: a connection dying meanwhile gives the result back.
    runGuard_->Hold(process, op->request.keepAlive.leaseIdleTtlMs,
        [weak, requestId, connectionEntryId](LeaseHandle handle, bool held) {
            if (auto self = weak.lock()) {
                self->OnRunLeaseHeld(requestId, connectionEntryId, handle, held);
            }
        });
}

void AppOperationRunner::OnRunLeaseHeld(int64_t requestId, int64_t connectionEntryId, LeaseHandle handle, bool held)
{
    std::shared_ptr<RunningOperation> op = GetOperation(requestId);
    if (!op || op->state == OperationState::DONE || !op->holdsConnection ||
        op->connectionEntryId != connectionEntryId) {
        // Completed or reconnected meanwhile: the reference must still be given back.
        if (handle) {
            runGuard_->Release(handle);
        }
        return;
    }
    op->runAssuranceLease = handle;
    if (!held) {
        ANS_LOGW("request %{public}" PRId64 " continues without keep-running", requestId);
    }
    DispatchMessage(op);
}

void AppOperationRunner::OnConnectionFailed(int64_t requestId, int64_t connectionEntryId, PoolFailure failure)
{
    std::shared_ptr<RunningOperation> op = GetOperation(requestId);
    if (!op || op->state == OperationState::DONE || !op->holdsConnection ||
        op->connectionEntryId != connectionEntryId) {
        return;
    }
    FinishOperation(op, failure == PoolFailure::TIMEOUT ? AppOperationResult::TIMEOUT : AppOperationResult::FAILED);
}

void AppOperationRunner::OnConnectionDead(int64_t requestId, int64_t connectionEntryId, PoolFailure failure)
{
    std::shared_ptr<RunningOperation> op = GetOperation(requestId);
    if (!op || op->state == OperationState::DONE || !op->holdsConnection ||
        op->connectionEntryId != connectionEntryId) {
        return;
    }
    // The process is gone: give this operation's "start using" reference back (ARCH-DEC-040).
    runGuard_->Invalidate(MakeProcess(op->request.target), op->runAssuranceLease);
    op->runAssuranceLease = nullptr;
    if (op->state == OperationState::WAIT_RESULT) {
        // Dispatched and confirmed by SendRequest: the request is in the application and its report
        // will never come.
        FinishOperation(op, failure == PoolFailure::TIMEOUT ? AppOperationResult::TIMEOUT : AppOperationResult::FAILED);
        return;
    }
    // Still CONNECTING: DispatchMessage may have built a result channel, but SendRequest has not
    // reported SENT yet. Nothing provably entered the application, so the request may retry.
    if (op->resultChannel != nullptr) {
        op->resultChannel->Invalidate();
        op->resultChannel = nullptr;
    }
    if (op->remainingRetries > 0) {
        // Never dispatched: a request that provably did not enter the application may try again.
        op->remainingRetries--;
        ReconnectOperation(op);
        return;
    }
    FinishOperation(op, AppOperationResult::FAILED);
}

void AppOperationRunner::DispatchMessage(const std::shared_ptr<RunningOperation>& op)
{
    if (op->state != OperationState::CONNECTING || !op->holdsConnection) {
        return;
    }
    int64_t requestId = op->request.requestId;
    std::weak_ptr<AppOperationRunner> weak = shared_from_this();
    op->resultChannel = new AppOperationResultStub(op->request.target.uid, [weak, requestId](int32_t code) {
        if (auto self = weak.lock()) {
            self->PostAppResult(requestId, code);
        }
    });
    // Wire layout: method name (what the callee dispatches on), the body as given, then the
    // result channel. Both were checked at registration, so WriteParcelable writes no null flag.
    auto data = std::make_shared<MessageParcel>();
    data->WriteString16(Str8ToStr16(op->request.method));
    data->WriteParcelable(op->request.body.get());
    data->WriteRemoteObject(op->resultChannel->AsObject());
    int64_t connectionEntryId = op->connectionEntryId;
    pool_->Send(connectionEntryId, data, true, [weak, requestId](int64_t sentEntry, Infra::CallSendStatus status) {
        if (auto self = weak.lock()) {
            self->OnMessageSent(requestId, sentEntry, status);
        }
    });
}

void AppOperationRunner::OnMessageSent(int64_t requestId, int64_t connectionEntryId, Infra::CallSendStatus status)
{
    std::shared_ptr<RunningOperation> op = GetOperation(requestId);
    if (!op || op->state == OperationState::DONE || !op->holdsConnection ||
        op->connectionEntryId != connectionEntryId) {
        // The entry died and the operation already moved on (onDead ran after this result).
        return;
    }
    if (status == Infra::CallSendStatus::SENT) {
        op->state = OperationState::WAIT_RESULT;
        // From here on nothing is retried: the application may already be processing.
        bool alarmArmed = true;
        op->processDeadlineId = deadlines_->Schedule(op->request.timeout.processMs,
            BindRunner(&AppOperationRunner::OnProcessTimeout, requestId), alarmArmed);
        ANS_LOGI("request %{public}" PRId64 " dispatched, waiting up to %{public}" PRId64 "ms", requestId,
            op->request.timeout.processMs);
        return;
    }
    if (status == Infra::CallSendStatus::REMOTE_DEAD) {
        // The send failed, so the request never entered the process: retry once through a fresh
        // connection (6.2), bounded by the total deadline. The dead binder may mean a restart, so
        // the reference goes back and the retry looks the pid up again.
        if (op->resultChannel != nullptr) {
            op->resultChannel->Invalidate();
            op->resultChannel = nullptr;
        }
        runGuard_->Invalidate(MakeProcess(op->request.target), op->runAssuranceLease);
        op->runAssuranceLease = nullptr;
        if (op->remainingRetries > 0) {
            op->remainingRetries--;
            ReconnectOperation(op);
            return;
        }
    }
    ANS_LOGE("dispatch failed with %{public}d for request %{public}" PRId64, static_cast<int32_t>(status),
        requestId);
    FinishOperation(op, AppOperationResult::FAILED);
}

void AppOperationRunner::OnProcessTimeout(int64_t requestId)
{
    std::shared_ptr<RunningOperation> op = GetOperation(requestId);
    if (!op) {
        return;
    }
    op->processDeadlineId = DeadlineTable::INVALID_ID;
    if (op->state != OperationState::WAIT_RESULT) {
        return;
    }
    ANS_LOGW("process timeout for request %{public}" PRId64, requestId);
    FinishOperation(op, AppOperationResult::TIMEOUT);
}

void AppOperationRunner::OnTotalTimeout(int64_t requestId)
{
    std::shared_ptr<RunningOperation> op = GetOperation(requestId);
    if (!op) {
        return;
    }
    op->totalDeadlineId = DeadlineTable::INVALID_ID;
    ANS_LOGW("total timeout for request %{public}" PRId64 " in state %{public}d", requestId,
        static_cast<int32_t>(op->state));
    FinishOperation(op, AppOperationResult::TIMEOUT);
}

void AppOperationRunner::OnAppResult(int64_t requestId, int32_t resultCode)
{
    std::shared_ptr<RunningOperation> op = GetOperation(requestId);
    if (!op) {
        return;
    }
    ANS_LOGI("application reported %{public}d for request %{public}" PRId64, resultCode, requestId);
    FinishOperation(op, resultCode == 0 ? AppOperationResult::OK : AppOperationResult::FAILED);
}

void AppOperationRunner::FinishOperation(const std::shared_ptr<RunningOperation>& op, AppOperationResult result)
{
    if (op->state == OperationState::DONE) {
        return;
    }
    int64_t requestId = op->request.requestId;
    op->state = OperationState::DONE;
    deadlines_->Clear(op->totalDeadlineId);
    deadlines_->Clear(op->processDeadlineId);
    if (op->resultChannel != nullptr) {
        op->resultChannel->Invalidate();
        op->resultChannel = nullptr;
    }
    int64_t elapsed = NowMs() - op->createTimeMs;
    ANS_LOGI("request %{public}" PRId64 " finished with %{public}d after %{public}" PRId64 "ms", requestId,
        static_cast<int32_t>(result), elapsed);
    // Release what this operation actually holds; every lease is refcounted and expires on idle.
    if (op->holdsConnection) {
        op->holdsConnection = false;
        pool_->Release(op->connectionEntryId, requestId);
        op->connectionEntryId = 0;
    }
    if (op->runAssuranceLease) {
        LeaseHandle handle = op->runAssuranceLease;
        op->runAssuranceLease = nullptr;
        runGuard_->Release(handle);
    }
    if (op->wakeLockLease) {
        LeaseHandle handle = op->wakeLockLease;
        op->wakeLockLease = nullptr;
        leases_->Release(handle);
    }
    operations_.erase(requestId);
    // The completion callback is cross-process: hand it to the callback queue (ARCH-DEC-034).
    AppOperationCallback callback = op->callback;
    PostCallback([callback, requestId, result]() { callback(requestId, result); });
}

void AppOperationRunner::ReconnectOperation(const std::shared_ptr<RunningOperation>& op)
{
    op->state = OperationState::CONNECTING;
    if (op->holdsConnection) {
        op->holdsConnection = false;
        pool_->Release(op->connectionEntryId, op->request.requestId);
        op->connectionEntryId = 0;
    }
    int64_t requestId = op->request.requestId;
    ANS_LOGI("request %{public}" PRId64 " reconnecting once after a dead connection", requestId);
    AcquireConnection(op);
}

std::string AppOperationRunner::MakeConnectionKey(const AppOperationTarget& target)
{
    return target.bundleName + "|" + target.moduleName + "|" + target.abilityName + "|" +
        std::to_string(target.appIndex) + "|" + std::to_string(target.userId);
}

ProcessRunGuard::Process AppOperationRunner::MakeProcess(const AppOperationTarget& target)
{
    return ProcessRunGuard::Process {target.uid, target.userId, target.bundleName, target.moduleName,
        target.abilityName, target.appIndex};
}

void AppOperationRunner::Shutdown()
{
    std::lock_guard<std::mutex> lock(submitMutex_);
    if (stopping_) {
        return;
    }
    stopping_ = true;
    if (deps_.runnerQueue->SyncSubmit([this]() { ShutdownOnRunnerQueue(); }) != ERR_OK) {
        ANS_LOGE("runner queue unavailable during shutdown");
    }
}

void AppOperationRunner::ShutdownOnRunnerQueue()
{
    if (stopped_) {
        return;
    }
    stopped_ = true;
    ANS_LOGI("runner shutting down");
    // Fail in-flight operations first so their callbacks are queued before the IO queue is drained.
    std::vector<int64_t> ids;
    for (auto& kv : operations_) {
        ids.push_back(kv.first);
    }
    for (int64_t id : ids) {
        std::shared_ptr<RunningOperation> op = GetOperation(id);
        if (op) {
            FinishOperation(op, AppOperationResult::FAILED);
        }
    }
    // Order follows 9.6: give back run leases, unlock, release connections, stop the alarm.
    runGuard_->Shutdown();
    wakeLock_->Unlock();
    pool_->Shutdown();
    leases_->Shutdown();
    retrier_->CancelAll();
    deadlines_->Shutdown();
    operations_.clear();
}
} // namespace OHOS::Notification::Domain
