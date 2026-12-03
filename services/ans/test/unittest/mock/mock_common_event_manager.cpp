/*
 * Copyright (c) 2021-2024 Huawei Device Co., Ltd.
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

#include "mock_common_event_manager.h"

#include <atomic>
#include <mutex>

#include "common_event_data.h"
#include "common_event_manager.h"
#include "common_event_publish_info.h"

namespace OHOS {
namespace Notification {
namespace {
bool g_publishCommonEventResult = true;
bool g_subscribeCommonEventResult = true;
std::atomic<int32_t> g_publishCommonEventCount = 0;
std::mutex g_lastPublishedMutex;
EventFwk::Want g_lastPublishedWant;
int32_t g_lastPublishedCode = 0;
}

void MockPublishCommonEventResult(bool result)
{
    g_publishCommonEventResult = result;
}

void MockSubscribeCommonEventResult(bool result)
{
    g_subscribeCommonEventResult = result;
}

int32_t GetPublishCommonEventCount()
{
    return g_publishCommonEventCount.load();
}

void ResetPublishCommonEventCount()
{
    g_publishCommonEventCount.store(0);
}

EventFwk::Want GetLastPublishedWant()
{
    std::lock_guard<std::mutex> lock(g_lastPublishedMutex);
    return g_lastPublishedWant;
}

int32_t GetLastPublishedCode()
{
    std::lock_guard<std::mutex> lock(g_lastPublishedMutex);
    return g_lastPublishedCode;
}
} // Notification

namespace EventFwk {
bool CommonEventManager::PublishCommonEvent(const CommonEventData &data, const CommonEventPublishInfo &publishInfo)
{
    ++Notification::g_publishCommonEventCount;
    std::lock_guard<std::mutex> lock(Notification::g_lastPublishedMutex);
    Notification::g_lastPublishedWant = data.GetWant();
    Notification::g_lastPublishedCode = data.GetCode();
    return Notification::g_publishCommonEventResult;
}

bool CommonEventManager::SubscribeCommonEvent(const std::shared_ptr<CommonEventSubscriber> &subscriber)
{
    return Notification::g_subscribeCommonEventResult;
}

bool CommonEventManager::UnSubscribeCommonEvent(const std::shared_ptr<CommonEventSubscriber> &subscriber)
{
    return true;
}
} // EventFwk
} // OHOS