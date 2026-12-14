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

#include "wake_lock_lease.h"

#include <algorithm>
#include <utility>
#include <vector>

#include "ans_log_wrapper.h"

namespace OHOS::Notification::Domain {
WakeLockLease::WakeLockLease(Deps deps, Config config)
    : deps_(std::move(deps)), config_(config), lockTimeoutMs_(30000)
{
}

void WakeLockLease::SetLockTimeoutMs(int64_t timeoutMs)
{
    lockTimeoutMs_ = timeoutMs;
}

void WakeLockLease::Acquire(std::function<void(bool held)> done)
{
    LockWithRetries(std::move(done));
}

void WakeLockLease::OnRefAdded(std::function<void(bool held)> done)
{
    // Re-lock only to re-arm the timeout: the new holder does not wait for it (5.7 of the lease rules).
    std::shared_ptr<Infra::IWakeLockAdapter> wakeLock = deps_.wakeLock;
    std::shared_ptr<DeadlineTable> deadlines = deps_.deadlines;
    std::weak_ptr<WakeLockLease> weak = shared_from_this();
    int32_t timeoutMs = static_cast<int32_t>(lockTimeoutMs_);
    deps_.ioQueue->Post([wakeLock, deadlines, weak, timeoutMs, done]() {
        bool ok = wakeLock->Lock(timeoutMs);
        deadlines->Post([weak, done, ok]() {
            if (auto self = weak.lock()) {
                self->held_ = ok;
                if (!ok) {
                    ANS_LOGW("wake lock re-lock failed, keep-alive degraded");
                }
            }
            done(ok);
        });
    });
}

void WakeLockLease::Release(std::function<void(bool released)> done)
{
    // Errors are ignored: the lock may already have been released by its own timeout.
    held_ = false;
    std::shared_ptr<Infra::IWakeLockAdapter> wakeLock = deps_.wakeLock;
    deps_.ioQueue->Post([wakeLock]() { wakeLock->Unlock(); });
    done(true);
}

void WakeLockLease::Unlock()
{
    if (!held_) {
        return;
    }
    held_ = false;
    std::shared_ptr<Infra::IWakeLockAdapter> wakeLock = deps_.wakeLock;
    deps_.ioQueue->Post([wakeLock]() { wakeLock->Unlock(); });
}

void WakeLockLease::LockWithRetries(std::function<void(bool held)> done)
{
    std::shared_ptr<Infra::IWakeLockAdapter> wakeLock = deps_.wakeLock;
    int32_t timeoutMs = static_cast<int32_t>(lockTimeoutMs_);
    std::vector<int64_t> intervals(static_cast<size_t>(std::max(0, config_.maxRetries)), config_.retryIntervalMs);
    std::weak_ptr<WakeLockLease> weak = shared_from_this();
    deps_.retrier->Start("wakeLock", [wakeLock, timeoutMs]() -> int32_t {
        return wakeLock->Lock(timeoutMs) ? Retrier::OK : 1;
    }, [weak, done](int32_t result) {
        if (auto self = weak.lock()) {
            self->OnLocked(done, result);
        }
    }, std::move(intervals), [](int32_t r) { return r != Retrier::OK; });
}

void WakeLockLease::OnLocked(std::function<void(bool held)> done, int32_t result)
{
    held_ = (result == Retrier::OK);
    if (!held_) {
        ANS_LOGW("wake lock acquisition failed after retries, continue without suspend protection");
    }
    done(held_);
}
} // namespace OHOS::Notification::Domain
