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

#include "deadline_table.h"

#include <algorithm>

#include "ans_log_wrapper.h"
#include "errors.h"

namespace OHOS::Notification::Domain {
namespace {
constexpr size_t ALARM_LOOP_GUARD = 10000;
} // namespace

std::shared_ptr<DeadlineTable> DeadlineTable::Create(Deps deps)
{
    if (!deps.clock || !deps.alarm || !deps.queue) {
        ANS_LOGE("deadline table deps incomplete");
        return nullptr;
    }
    std::shared_ptr<DeadlineTable> table(new DeadlineTable(std::move(deps)));
    std::weak_ptr<DeadlineTable> weak = table;
    // A weak queue reference: the alarm handler must not keep the owner queue alive by itself.
    std::weak_ptr<ISerialQueue> weakQueue = table->deps_.queue;
    table->deps_.alarm->SetHandler([weak, weakQueue]() {
        std::shared_ptr<ISerialQueue> queue = weakQueue.lock();
        if (!queue) {
            return;
        }
        queue->Post([weak]() {
            if (auto self = weak.lock()) {
                self->EnsureAlarm();
                self->OnAlarm();
            }
        });
    });
    return table;
}

DeadlineTable::DeadlineTable(Deps deps) : deps_(std::move(deps))
{
}

DeadlineTable::~DeadlineTable()
{
    deadlines_.clear();
    ordered_.clear();
    deps_.alarm->Cancel();
}

int64_t DeadlineTable::NowMs() const
{
    return deps_.clock->NowMs();
}

int64_t DeadlineTable::Schedule(int64_t delayMs, std::function<void()> action, bool& alarmArmed)
{
    alarmArmed = true;
    if (stopped_) {
        // The table never arms again after Shutdown; accepting a row would silently never fire it.
        alarmArmed = false;
        return INVALID_ID;
    }
    bool wasEmpty = deadlines_.empty();
    int64_t id = nextId_++;
    int64_t at = NowMs() + std::max<int64_t>(0, delayMs);
    ordered_.emplace(at, id);
    deadlines_[id] = Deadline {at, std::move(action)};
    if (wasEmpty) {
        // Idle -> has a row: the only alarm start whose failure is reported to the caller.
        if (!RearmAlarm()) {
            Cancel(id);
            alarmArmed = false;
            return INVALID_ID;
        }
        return id;
    }
    RearmAlarm();
    return id;
}

void DeadlineTable::Cancel(int64_t id)
{
    auto it = deadlines_.find(id);
    if (it == deadlines_.end()) {
        return;
    }
    ordered_.erase({it->second.atMs, id});
    deadlines_.erase(it);
}

int64_t DeadlineTable::RemainingMs(int64_t id) const
{
    auto it = deadlines_.find(id);
    if (it == deadlines_.end()) {
        return 0;
    }
    return std::max<int64_t>(0, it->second.atMs - NowMs());
}

void DeadlineTable::OnAlarm()
{
    armed_ = false;
    size_t guard = 0;
    // Re-query the table after each action: an action may cancel or add rows.
    while (!ordered_.empty() && guard++ < ALARM_LOOP_GUARD) {
        auto it = ordered_.begin();
        int64_t at = it->first;
        int64_t id = it->second;
        if (at > NowMs()) {
            break;
        }
        ordered_.erase(it);
        auto dit = deadlines_.find(id);
        if (dit == deadlines_.end()) {
            continue;
        }
        std::function<void()> action = std::move(dit->second.action);
        deadlines_.erase(dit);
        action();
    }
    RearmAlarm();
}

bool DeadlineTable::RearmAlarm()
{
    if (stopped_) {
        return true;
    }
    if (deadlines_.empty()) {
        if (armed_) {
            deps_.alarm->Cancel();
            armed_ = false;
        }
        alarmDirty_ = false;
        return true;
    }
    int64_t earliest = ordered_.begin()->first;
    if (armed_ && earliest >= armedAtMs_) {
        // The pending wake is early enough (or is a stale one): let it fire and re-arm from there.
        return true;
    }
    int64_t delay = std::max<int64_t>(0, earliest - NowMs());
    if (deps_.alarm->Start(delay)) {
        armed_ = true;
        armedAtMs_ = earliest;
        alarmDirty_ = false;
        return true;
    }
    ANS_LOGE("alarm start failed, will retry on the next event");
    armed_ = false;
    alarmDirty_ = true;
    return false;
}

void DeadlineTable::EnsureAlarm()
{
    if (alarmDirty_) {
        RearmAlarm();
    }
}

bool DeadlineTable::Post(std::function<void()> task)
{
    std::weak_ptr<DeadlineTable> weak = shared_from_this();
    std::function<void()> wrapped = [weak, task]() {
        if (auto self = weak.lock()) {
            self->EnsureAlarm();
            task();
        }
    };
    // One immediate retry: a failed submit here is the "queue submit failed" source of a fatal error.
    int32_t ret = deps_.queue->Post(wrapped);
    if (ret != ERR_OK) {
        ANS_LOGW("owner queue submit failed %{public}d, retrying once", ret);
        ret = deps_.queue->Post(wrapped);
    }
    return ret == ERR_OK;
}

void DeadlineTable::Shutdown()
{
    if (stopped_) {
        return;
    }
    stopped_ = true;
    deadlines_.clear();
    ordered_.clear();
    armed_ = false;
    alarmDirty_ = false;
    deps_.alarm->Cancel();
}
} // namespace OHOS::Notification::Domain
