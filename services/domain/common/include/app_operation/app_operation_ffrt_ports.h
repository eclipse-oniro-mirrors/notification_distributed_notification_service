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

#ifndef ANS_DOMAIN_APP_OPERATION_FFRT_PORTS_H
#define ANS_DOMAIN_APP_OPERATION_FFRT_PORTS_H

#include <atomic>
#include <chrono>
#include <memory>
#include <string>

#include "domain_ports.h"
#include "errors.h"
#include "ffrt_queue_impl.h"

namespace OHOS::Notification::Domain {
/** @brief Monotonic clock on top of std::chrono::steady_clock. */
class SteadyClock : public IClock {
public:
    int64_t NowMs() const override
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    }
};

/**
 * @brief ISerialQueue over Infra::FfrtQueueImpl; delayed tasks are converted from ms to us.
 */
class FfrtSerialQueue : public ISerialQueue {
public:
    explicit FfrtSerialQueue(const std::string& name) : queue_(std::make_shared<Infra::FfrtQueueImpl>(name)) {}

    int32_t Post(std::function<void()> task) override
    {
        return queue_->Submit(std::move(task));
    }

    int32_t PostDelayed(std::function<void()> task, int64_t delayMs, const std::string& name) override
    {
        return queue_->Submit(std::move(task), delayMs * US_PER_MS, name);
    }

    int32_t SyncSubmit(std::function<void()> task) override
    {
        return queue_->SyncSubmit(task);
    }

    void Reset() override
    {
        queue_->Reset();
    }

private:
    static constexpr int64_t US_PER_MS = 1000;
    std::shared_ptr<Infra::FfrtQueueImpl> queue_;
};

/**
 * @brief IAlarm as a delayed task; each Start bumps a generation, so stale wakes do nothing (OPEN-020).
 */
class DelayedTaskAlarm : public IAlarm {
public:
    explicit DelayedTaskAlarm(std::shared_ptr<ISerialQueue> queue) : queue_(std::move(queue))
    {
        generation_ = std::make_shared<std::atomic<uint64_t>>(0);
    }

    void SetHandler(Handler handler) override
    {
        handler_ = std::move(handler);
    }

    bool Start(int64_t delayMs) override
    {
        if (!handler_) {
            return false;
        }
        Handler handler = handler_;
        // Every Start/Cancel advances the generation; a wake only fires if it is still the latest one.
        uint64_t expected = generation_->fetch_add(1) + 1;
        std::shared_ptr<std::atomic<uint64_t>> generation = generation_;
        int32_t ret = queue_->PostDelayed([handler, generation, expected]() {
            if (generation->load() == expected) {
                handler();
            }
        }, delayMs, "ans_app_operation_alarm");
        return ret == ERR_OK;
    }

    void Cancel() override
    {
        generation_->fetch_add(1);
    }

private:
    std::shared_ptr<ISerialQueue> queue_;
    Handler handler_;
    std::shared_ptr<std::atomic<uint64_t>> generation_;
};
} // namespace OHOS::Notification::Domain
#endif  // ANS_DOMAIN_APP_OPERATION_FFRT_PORTS_H
