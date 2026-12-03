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

#include "sts_timeout_scheduler.h"

#include <utility>

#include "ans_log_wrapper.h"
#include "ffrt.h"

namespace OHOS::NotificationSts {
namespace {
constexpr uint64_t US_PER_MS = 1000;
constexpr const char* QUEUE_NAME = "ans_sts_timeout";
constexpr const char* DEFAULT_TASK_NAME = "sts_timeout";

ffrt::queue& TimerQueue()
{
    static ffrt::queue queue(QUEUE_NAME);
    return queue;
}
} // namespace

StsTimeoutScheduler::Handle StsTimeoutScheduler::Schedule(std::function<void()> handler, int64_t delayMs,
    const char* name)
{
    ffrt::task_attr attr;
    attr.name(name != nullptr ? name : DEFAULT_TASK_NAME);
    attr.delay(static_cast<uint64_t>(delayMs) * US_PER_MS);
    ffrt::task_handle task = TimerQueue().submit_h(std::move(handler), attr);
    if (task.get_id() == 0) {
        ANS_LOGW("failed to submit timeout task %{public}s", name != nullptr ? name : DEFAULT_TASK_NAME);
        return nullptr;
    }
    return Handle(new ffrt::task_handle(std::move(task)));
}

void StsTimeoutScheduler::Cancel(Handle& handle)
{
    if (!handle) {
        return;
    }
    auto* task = static_cast<ffrt::task_handle*>(handle.get());
    TimerQueue().cancel(*task);
    handle.reset();
}
} // namespace OHOS::NotificationSts
