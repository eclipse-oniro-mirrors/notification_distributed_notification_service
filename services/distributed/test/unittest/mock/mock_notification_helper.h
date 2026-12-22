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

#ifndef BASE_MOCK_NOTIFICATION_HELPER_H
#define BASE_MOCK_NOTIFICATION_HELPER_H

#include <atomic>
#include <cstdint>

namespace OHOS {
namespace Notification {
class MockNotificationHelperRecord {
public:
    static MockNotificationHelperRecord& GetInstance()
    {
        static MockNotificationHelperRecord record;
        return record;
    }

    void Reset()
    {
        subscribed_ = false;
        subscribeBeforePublish_ = false;
        subscribeCount_ = 0;
        publishCount_ = 0;
        subscribeResult_ = 0;
    }

    void OnSubscribe()
    {
        subscribed_ = true;
        subscribeCount_++;
    }

    void OnPublish()
    {
        if (subscribed_) {
            subscribeBeforePublish_ = true;
        }
        publishCount_++;
    }

    bool SubscribeBeforePublish() const
    {
        return subscribeBeforePublish_;
    }

    int32_t SubscribeCount() const
    {
        return subscribeCount_;
    }

    int32_t PublishCount() const
    {
        return publishCount_;
    }

    void SetSubscribeResult(int32_t result)
    {
        subscribeResult_ = result;
    }

    int32_t GetSubscribeResult() const
    {
        return subscribeResult_;
    }

private:
    std::atomic<bool> subscribed_ = false;
    std::atomic<bool> subscribeBeforePublish_ = false;
    std::atomic<int32_t> subscribeCount_ = 0;
    std::atomic<int32_t> publishCount_ = 0;
    int32_t subscribeResult_ = 0;
};
}
}
#endif // BASE_MOCK_NOTIFICATION_HELPER_H
