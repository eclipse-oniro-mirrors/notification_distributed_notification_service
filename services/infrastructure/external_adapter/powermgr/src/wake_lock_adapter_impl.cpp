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

#include "wake_lock_adapter.h"

#include <memory>
#include <mutex>

#include "ans_log_wrapper.h"
#include "power_mgr_client.h"
#include "running_lock.h"

namespace OHOS::Notification::Infra {
namespace {
constexpr const char* WAKE_LOCK_NAME = "ans.background_work";
}

/**
 * The lock has no internal serialization across lock/unlock/IsUsed, so every operation is under a
 * mutex (ARCH-DEC-037). WorkSource is never updated: a lock attributed to the target application
 * could be proxied in deep standby and silently dropped.
 */
class WakeLockAdapterImpl : public IWakeLockAdapter {
public:
    WakeLockAdapterImpl() = default;
    ~WakeLockAdapterImpl() override = default;

    bool Lock(int32_t timeoutMs) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (runningLock_ == nullptr && !CreateLocked()) {
            return false;
        }
        ErrCode result = runningLock_->Lock(timeoutMs);
        if (result != ERR_OK) {
            ANS_LOGW("lock running lock failed %{public}d", result);
            return false;
        }
        // A restart recreates only the record, and locking may not take effect: check IsUsed().
        bool used = runningLock_->IsUsed();
        if (!used) {
            ANS_LOGW("running lock is not used after Lock");
        }
        return used;
    }

    void Unlock() override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (runningLock_ == nullptr) {
            return;
        }
        // Errors are ignored: the lock may already have been released by its own timeout.
        runningLock_->UnLock();
        // IsUsed() is the only proof the give-back landed; a lock lost by a restart reports false.
        bool used = runningLock_->IsUsed();
        if (used) {
            ANS_LOGW("running lock is still used after UnLock");
        }
    }

private:
    bool CreateLocked()
    {
        runningLock_ = PowerMgr::PowerMgrClient::GetInstance().CreateRunningLock(WAKE_LOCK_NAME,
            PowerMgr::RunningLockType::RUNNINGLOCK_BACKGROUND);
        if (runningLock_ == nullptr) {
            ANS_LOGE("create running lock failed");
            return false;
        }
        return true;
    }

    std::mutex mutex_;
    std::shared_ptr<PowerMgr::RunningLock> runningLock_;
};
} // namespace OHOS::Notification::Infra

extern "C" OHOS::Notification::Infra::IWakeLockAdapter* CreateAnsWakeLockAdapter()
{
    return new (std::nothrow) OHOS::Notification::Infra::WakeLockAdapterImpl();
}
