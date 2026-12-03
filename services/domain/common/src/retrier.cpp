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

#include "retrier.h"

#include <cinttypes>
#include <utility>

#include "ans_log_wrapper.h"

namespace OHOS::Notification::Domain {
Retrier::Retrier(Deps deps) : deps_(std::move(deps))
{
}

int64_t Retrier::Start(const std::string& name, std::function<int32_t()> ioAction,
    std::function<void(int32_t)> onDone, std::vector<int64_t> intervalsMs, std::function<bool(int32_t)> isRetryable)
{
    auto retry = std::make_shared<RetryState>();
    retry->name = name;
    retry->ioAction = std::move(ioAction);
    retry->onDone = std::move(onDone);
    retry->intervalsMs = std::move(intervalsMs);
    retry->isRetryable = std::move(isRetryable);
    int64_t id = nextId_++;
    retries_[id] = retry;
    Dispatch(id);
    return id;
}

void Retrier::Dispatch(int64_t retryId)
{
    auto it = retries_.find(retryId);
    if (it == retries_.end()) {
        return;
    }
    std::shared_ptr<RetryState> retry = it->second;
    std::shared_ptr<ISerialQueue> ioQueue = deps_.ioQueue;
    std::shared_ptr<DeadlineTable> deadlines = deps_.deadlines;
    std::weak_ptr<Retrier> weak = shared_from_this();
    ioQueue->Post([weak, deadlines, retry, retryId]() {
        int32_t result = retry->ioAction();
        deadlines->Post([weak, retryId, result]() {
            if (auto self = weak.lock()) {
                self->OnIoDone(retryId, result);
            }
        });
    });
}

void Retrier::OnIoDone(int64_t retryId, int32_t result)
{
    auto it = retries_.find(retryId);
    if (it == retries_.end()) {
        return;
    }
    std::shared_ptr<RetryState> retry = it->second;
    bool exhausted = retry->nextInterval >= retry->intervalsMs.size();
    if (result == OK || exhausted || !retry->isRetryable(result)) {
        retries_.erase(it);
        if (result != OK) {
            ANS_LOGW("retry '%{public}s' finished with %{public}d (%{public}s)", retry->name.c_str(), result,
                exhausted ? "exhausted" : "not retryable");
        }
        retry->onDone(result);
        return;
    }
    int64_t delay = retry->intervalsMs[retry->nextInterval++];
    ANS_LOGI("retry '%{public}s' failed with %{public}d, attempt %{public}zu in %{public}" PRId64 "ms",
        retry->name.c_str(), result, retry->nextInterval, delay);
    std::weak_ptr<Retrier> weak = shared_from_this();
    bool alarmArmed = true;
    retry->deadlineId = deps_.deadlines->Schedule(delay, [weak, retryId]() {
        if (auto self = weak.lock()) {
            self->Dispatch(retryId);
        }
    }, alarmArmed);
    if (retry->deadlineId == DeadlineTable::INVALID_ID) {
        // The wait cannot be timed: report the failure now rather than leave the caller hanging.
        ANS_LOGW("retry '%{public}s' could not schedule its next attempt, giving up", retry->name.c_str());
        retries_.erase(retryId);
        retry->onDone(result);
    }
}

void Retrier::Cancel(int64_t id)
{
    auto it = retries_.find(id);
    if (it == retries_.end()) {
        return;
    }
    deps_.deadlines->Clear(it->second->deadlineId);
    // An in-flight IO result finds no state and is dropped; onDone is not called.
    retries_.erase(it);
}

void Retrier::CancelAll()
{
    for (auto& kv : retries_) {
        deps_.deadlines->Clear(kv.second->deadlineId);
    }
    retries_.clear();
}
} // namespace OHOS::Notification::Domain
