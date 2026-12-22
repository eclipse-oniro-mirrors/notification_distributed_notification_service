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

#ifndef BASE_MOCK_SEND_RECORDING_H
#define BASE_MOCK_SEND_RECORDING_H

#include <memory>
#include <mutex>
#include <vector>

#include "distributed_send_adapter.h"

namespace OHOS {
namespace Notification {
class MockSendRecording {
public:
    static MockSendRecording& GetInstance()
    {
        static MockSendRecording mockSendRecording;
        return mockSendRecording;
    }

    void Record(const std::shared_ptr<PackageInfo>& packageInfo)
    {
        std::lock_guard<std::mutex> lock(lock_);
        records_.push_back(packageInfo);
    }

    std::vector<std::shared_ptr<PackageInfo>> GetRecords()
    {
        std::lock_guard<std::mutex> lock(lock_);
        return records_;
    }

    void SetSendResult(int32_t result)
    {
        std::lock_guard<std::mutex> lock(lock_);
        sendResult_ = result;
    }

    int32_t GetSendResult()
    {
        std::lock_guard<std::mutex> lock(lock_);
        return sendResult_;
    }

    void Reset()
    {
        std::lock_guard<std::mutex> lock(lock_);
        records_.clear();
        sendResult_ = 0;
    }

private:
    std::mutex lock_;
    std::vector<std::shared_ptr<PackageInfo>> records_;
    int32_t sendResult_ = 0;
};
}
}
#endif // BASE_MOCK_SEND_RECORDING_H
