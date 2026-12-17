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

#ifndef ANS_DOMAIN_COMMON_PORTS_H
#define ANS_DOMAIN_COMMON_PORTS_H

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace OHOS::Notification::Domain {
/**
 * @brief Monotonic wall clock in milliseconds. Injectable so tests can "dial" time.
 */
class IClock {
public:
    virtual ~IClock() = default;
    virtual int64_t NowMs() const = 0;
};

/**
 * @brief A serial executor. Post runs the task later on the queue; SyncSubmit runs it inline from the
 * caller thread and waits. Posting from inside the queue is allowed; SyncSubmit from inside deadlocks.
 */
class ISerialQueue {
public:
    virtual ~ISerialQueue() = default;
    virtual int32_t Post(std::function<void()> task) = 0;
    virtual int32_t PostDelayed(std::function<void()> task, int64_t delayMs, const std::string& name) = 0;
    virtual int32_t SyncSubmit(std::function<void()> task) = 0;
    /** @brief Drains pending tasks and tears the queue down. Blocking. */
    virtual void Reset() = 0;
};

/**
 * @brief The engine's single alarm (OPEN-020). Start re-arms the wake-up; stale wakes are harmless.
 */
class IAlarm {
public:
    using Handler = std::function<void()>;
    virtual ~IAlarm() = default;
    virtual void SetHandler(Handler handler) = 0;
    /** @return false when the wake-up could not be scheduled. */
    virtual bool Start(int64_t delayMs) = 0;
    virtual void Cancel() = 0;
};

/** @brief One persisted "start using" mark, used for crash reconciliation (9.3/9.4). */
struct LeaseRecord {
    int32_t uid {-1};
    int32_t pid {-1};
    std::string bundleName;
    int32_t userId {-1};
    int32_t processType {0};
};

/**
 * @brief Durable store of lease records. All methods are blocking and run on the IO thread.
 */
class ILeaseStore {
public:
    virtual ~ILeaseStore() = default;
    /** @brief Replaces the whole record set. @return true only when durably written. */
    virtual bool Save(const std::vector<LeaseRecord>& records) = 0;
    virtual bool Load(std::vector<LeaseRecord>& records) = 0;
};
} // namespace OHOS::Notification::Domain
#endif  // ANS_DOMAIN_COMMON_PORTS_H
