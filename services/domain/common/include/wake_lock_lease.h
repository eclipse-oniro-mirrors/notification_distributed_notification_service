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

#ifndef ANS_DOMAIN_COMMON_WAKE_LOCK_LEASE_H
#define ANS_DOMAIN_COMMON_WAKE_LOCK_LEASE_H

#include <cstdint>
#include <functional>
#include <memory>

#include "lease_manager.h"
#include "retrier.h"
#include "wake_lock_adapter.h"

namespace OHOS::Notification::Domain {
/**
 * @brief The process-wide background running lock as a lease resource (ARCH-DEC-029, OPEN-019): every
 * operation takes a reference through a LeaseManager under a fixed key, so the system stays awake from
 * the first operation until the last has been done for the idle time. Locking is retried and confirmed
 * (the power service may have restarted); when it cannot be held the lease is degraded and operations
 * continue without suspend protection.
 *
 * Threading: all methods on the owner queue; the lock calls run on the IO queue.
 */
class WakeLockLease : public ILeaseResource, public std::enable_shared_from_this<WakeLockLease> {
public:
    struct Config {
        int32_t maxRetries {3};
        int64_t retryIntervalMs {100};
    };

    struct Deps {
        std::shared_ptr<Infra::IWakeLockAdapter> wakeLock;
        std::shared_ptr<Retrier> retrier;
        std::shared_ptr<DeadlineTable> deadlines;
        std::shared_ptr<ISerialQueue> ioQueue;
    };

    WakeLockLease(Deps deps, Config config);

    /** @brief Timeout handed to every Lock, re-armed on each acquisition (OPEN-019). */
    void SetLockTimeoutMs(int64_t timeoutMs);

    bool IsHeld() const
    {
        return held_;
    }

    /** @brief Gives the lock back regardless of references; for shutdown. Errors are ignored. */
    void Unlock();

    // ILeaseResource
    void Acquire(std::function<void(bool held)> done) override;
    void Release(std::function<void(bool released)> done) override;
    void OnRefAdded(std::function<void(bool held)> done) override;

    /** @brief The key every operation shares: one lock per process. */
    static constexpr const char* KEY = "wake";

private:
    void LockWithRetries(std::function<void(bool held)> done);
    void OnLocked(std::function<void(bool held)> done, int32_t result);

    Deps deps_;
    Config config_;
    int64_t lockTimeoutMs_;
    bool held_ {false};
};
} // namespace OHOS::Notification::Domain
#endif  // ANS_DOMAIN_COMMON_WAKE_LOCK_LEASE_H
