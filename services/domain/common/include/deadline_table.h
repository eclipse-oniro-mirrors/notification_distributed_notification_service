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

#ifndef ANS_DOMAIN_COMMON_DEADLINE_TABLE_H
#define ANS_DOMAIN_COMMON_DEADLINE_TABLE_H

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <utility>

#include "domain_ports.h"

namespace OHOS::Notification::Domain {
/**
 * @brief Many deadlines, one alarm and one table (OPEN-020).
 *
 * The alarm is the signal to look at the table; the table is the truth, where every time-driven thing
 * is a row, and the alarm is always armed for the earliest row, so a stale wake re-arms.
 * - A wake handles every due row, re-querying the table after each action, in registration order.
 * - Only "no rows -> some rows" can fail; that failure goes to Schedule, later ones retry on Post.
 * - Time comes from the injected clock; deadlines are monotonic.
 *
 * Threading: all methods except Post run on the owner's serial queue; Post is callable from any
 * thread and re-arms a failed alarm first.
 */
class DeadlineTable : public std::enable_shared_from_this<DeadlineTable> {
public:
    struct Deps {
        std::shared_ptr<IClock> clock;
        std::shared_ptr<IAlarm> alarm;
        /** The serial queue the table is driven on; alarm wakes and Post() land on it. */
        std::shared_ptr<ISerialQueue> queue;
    };

    static constexpr int64_t INVALID_ID = 0;

    /**
     * @brief Creates the table and wires the alarm handler. Must be called off the owner queue.
     * @return nullptr when a dependency is missing.
     */
    static std::shared_ptr<DeadlineTable> Create(Deps deps);

    ~DeadlineTable();

    int64_t NowMs() const;

    /**
     * @brief Registers an action to run when the delay has elapsed.
     *
     * @param alarmArmed Set to false when the alarm could not be started for this row.
     * @return The row id, or INVALID_ID.
     */
    int64_t Schedule(int64_t delayMs, std::function<void()> action, bool& alarmArmed);

    /** @brief Cancels a row; an unknown or already fired id is fine. */
    void Cancel(int64_t id);

    /** @brief Cancels the row and resets the variable holding the id. */
    void Clear(int64_t& id)
    {
        if (id != INVALID_ID) {
            Cancel(id);
            id = INVALID_ID;
        }
    }

    /** @brief Milliseconds left until the row is due; 0 for an unknown row. */
    int64_t RemainingMs(int64_t id) const;

    /** @brief Retries a failed re-arm. Called by the owner on every event it processes. */
    void EnsureAlarm();

    /**
     * @brief Hands a task to the owner queue, re-arming a failed alarm first. Any thread.
     * @return false when the queue refused the task twice; it is then dropped.
     */
    bool Post(std::function<void()> task);

    /** @brief Drops every row and stops the alarm; the table never arms again. */
    void Shutdown();

    size_t Size() const
    {
        return deadlines_.size();
    }

private:
    struct Deadline {
        int64_t atMs {0};
        std::function<void()> action;
    };

    explicit DeadlineTable(Deps deps);

    void OnAlarm();
    bool RearmAlarm();

    Deps deps_;
    bool stopped_ {false};
    bool armed_ {false};
    bool alarmDirty_ {false};
    int64_t armedAtMs_ {0};
    int64_t nextId_ {1};
    std::set<std::pair<int64_t, int64_t>> ordered_;  // (atMs, id); ids are monotonic => registration order
    std::map<int64_t, Deadline> deadlines_;
};
} // namespace OHOS::Notification::Domain
#endif  // ANS_DOMAIN_COMMON_DEADLINE_TABLE_H
