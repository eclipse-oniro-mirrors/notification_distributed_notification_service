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

#ifndef NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_FRAMEWORKS_ETS_ANI_INCLUDE_STS_TIMEOUT_SCHEDULER_H
#define NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_FRAMEWORKS_ETS_ANI_INCLUDE_STS_TIMEOUT_SCHEDULER_H

#include <cstdint>
#include <functional>
#include <memory>

namespace OHOS::NotificationSts {
/**
 * @brief Process-wide one-shot timers for the ANI (static binding) side.
 *
 * ANI has no event loop (NAPI uses the JS thread's uv loop): a pending timeout is a delayed task
 * on one shared ffrt serial queue, off the JS thread, and handlers must be short.
 *
 * Typical use: keep the handle next to the pending promise and Cancel it on settle; a handler that
 * fires after settlement does nothing, so a missed cancel is harmless.
 */
class StsTimeoutScheduler {
public:
    /** @brief Opaque, copyable reference to a pending timer. A null handle means "no timer". */
    using Handle = std::shared_ptr<void>;

    /**
     * @brief Schedules handler once, delayMs milliseconds from now.
     * @return Handle for Cancel; null when the task could not be submitted.
     */
    static Handle Schedule(std::function<void()> handler, int64_t delayMs, const char* name);

    /** @brief Cancels the pending timer and resets handle. Null and already-fired handles are fine. */
    static void Cancel(Handle& handle);
};
} // namespace OHOS::NotificationSts
#endif  // NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_FRAMEWORKS_ETS_ANI_INCLUDE_STS_TIMEOUT_SCHEDULER_H
