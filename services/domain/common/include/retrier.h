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

#ifndef ANS_DOMAIN_COMMON_RETRIER_H
#define ANS_DOMAIN_COMMON_RETRIER_H

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "deadline_table.h"
#include "domain_ports.h"

namespace OHOS::Notification::Domain {
/**
 * @brief Bounded retry of a blocking measure (ARCH-DEC-027, OPEN-017/028).
 *
 * The measure runs on the IO queue; the wait is a deadline-table row, so nothing sleeps. Only the
 * final outcome is reported: onDone runs once on the owner queue with the measure's own result.
 *
 * Threading: Start/Cancel on the owner queue.
 */
class Retrier : public std::enable_shared_from_this<Retrier> {
public:
    static constexpr int64_t INVALID_ID = 0;
    /** The result every measure reports on success. */
    static constexpr int32_t OK = 0;

    struct Deps {
        std::shared_ptr<DeadlineTable> deadlines;
        std::shared_ptr<ISerialQueue> ioQueue;
    };

    explicit Retrier(Deps deps);

    /**
     * @brief Runs ioAction now and while it fails retryably, again after each interval.
     *
     * @param intervalsMs One entry per allowed retry; empty means a single attempt.
     * @param isRetryable Decides whether a non-zero result is worth another attempt.
     * @return The retry id, for Cancel.
     */
    int64_t Start(const std::string& name, std::function<int32_t()> ioAction, std::function<void(int32_t)> onDone,
        std::vector<int64_t> intervalsMs, std::function<bool(int32_t)> isRetryable);

    /** @brief Cancels a retry: no further attempt and no onDone. Unknown ids are fine. */
    void Cancel(int64_t id);

    /** @brief Cancels every retry. */
    void CancelAll();

    size_t Size() const
    {
        return retries_.size();
    }

private:
    struct RetryState {
        std::string name;
        std::function<int32_t()> ioAction;
        std::function<void(int32_t)> onDone;
        std::function<bool(int32_t)> isRetryable;
        std::vector<int64_t> intervalsMs;
        size_t nextInterval {0};
        int64_t deadlineId {DeadlineTable::INVALID_ID};
    };

    void Dispatch(int64_t retryId);
    void OnIoDone(int64_t retryId, int32_t result);

    Deps deps_;
    int64_t nextId_ {1};
    std::map<int64_t, std::shared_ptr<RetryState>> retries_;
};
} // namespace OHOS::Notification::Domain
#endif  // ANS_DOMAIN_COMMON_RETRIER_H
