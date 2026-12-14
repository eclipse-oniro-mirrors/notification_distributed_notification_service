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

#ifndef ANS_INFRA_USER_OPERATION_WAKE_LOCK_ADAPTER_H
#define ANS_INFRA_USER_OPERATION_WAKE_LOCK_ADAPTER_H

#include <cstdint>

namespace OHOS::Notification::Infra {
/**
 * @brief Holds the process-wide background running lock that keeps the system awake while a user
 * operation is in flight (ARCH-DEC-029).
 *
 * Operations on it are serialized by the implementation (ARCH-DEC-037); methods are blocking IPC,
 * call on IO thread.
 */
class IWakeLockAdapter {
public:
    virtual ~IWakeLockAdapter() = default;

    /**
     * @brief Creates the lock on first use, locks it with the timeout and confirms with IsUsed.
     *
     * Locking again re-arms the timeout; a lock lost after a power service restart is re-locked.
     *
     * @return true when the lock is confirmed held; false when it could not be acquired.
     */
    virtual bool Lock(int32_t timeoutMs) = 0;

    /** @brief Unlocks the lock. Errors are ignored because it may already have timed out. */
    virtual void Unlock() = 0;
};

extern "C" IWakeLockAdapter* CreateAnsWakeLockAdapter();
} // namespace OHOS::Notification::Infra
#endif  // ANS_INFRA_USER_OPERATION_WAKE_LOCK_ADAPTER_H
