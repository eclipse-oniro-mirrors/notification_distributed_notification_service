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
#include "service_distributedops_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>
#include "advanced_notification_service.h"
#include "ans_permission_def.h"
#include "mock_notification_request.h"

#include <map>
#include <vector>
#include <string>

namespace {
    constexpr int32_t LOOP_INDEX_START = 0;
    constexpr int32_t MAX_HASHCODES_PRIMARY = 5;
    constexpr int32_t MAX_HASHCODES_SECONDARY = 3;
    constexpr int32_t SLOT_TYPE_MIN = 0;
    constexpr int32_t SLOT_TYPE_MAX = 6;
    constexpr int FUZZER_SLEEP_MS = 1000;
    constexpr int FUZZER_RETURN_SUCCESS = 0;
}

namespace OHOS {
namespace Notification {
    bool DoSomethingInterestingWithMyAPI(FuzzedDataProvider *fuzzData)
    {
        auto service = AdvancedNotificationService::GetInstance();

        // Build common fuzzed bundle option
        sptr<NotificationBundleOption> bundleOption = ObjectBuilder<NotificationBundleOption>::Build(fuzzData);
        int32_t userId = fuzzData->ConsumeIntegral<int32_t>();

        // IsDistributedEnabled: query whether distributed notification is globally enabled
        bool distributedEnabled = false;
        service->IsDistributedEnabled(distributedEnabled);

        // EnableDistributed: toggle global distributed notification on/off
        bool enableFlag = fuzzData->ConsumeBool();
        service->EnableDistributed(enableFlag);

        // RemoveDistributedNotifications: remove distributed notifications with fuzzed hash codes,
        // slot type, delete type, reason and optional device id
        std::vector<std::string> hashcodes;
        int32_t hashCount = fuzzData->ConsumeIntegralInRange<int32_t>(LOOP_INDEX_START, MAX_HASHCODES_PRIMARY);
        for (int32_t i = LOOP_INDEX_START; i < hashCount; ++i) {
            hashcodes.emplace_back(fuzzData->ConsumeRandomLengthString());
        }
        int32_t slotTypeInt = fuzzData->ConsumeIntegralInRange<int32_t>(SLOT_TYPE_MIN, SLOT_TYPE_MAX);
        int32_t deleteTypeInt = fuzzData->ConsumeIntegral<int32_t>();
        int32_t removeReason = fuzzData->ConsumeIntegral<int32_t>();
        std::string deviceId = fuzzData->ConsumeRandomLengthString();
        service->RemoveDistributedNotifications(hashcodes, slotTypeInt, deleteTypeInt, removeReason, deviceId);

        // RemoveDistributedNotifications: also test with empty deviceId (default parameter path)
        std::vector<std::string> hashcodes2;
        int32_t hashCount2 = fuzzData->ConsumeIntegralInRange<int32_t>(LOOP_INDEX_START, MAX_HASHCODES_SECONDARY);
        for (int32_t i = LOOP_INDEX_START; i < hashCount2; ++i) {
            hashcodes2.emplace_back(fuzzData->ConsumeRandomLengthString());
        }
        service->RemoveDistributedNotifications(hashcodes2, fuzzData->ConsumeIntegral<int32_t>(),
            fuzzData->ConsumeIntegral<int32_t>(), fuzzData->ConsumeIntegral<int32_t>());

        // SetShowBadgeEnabledForBundles: bulk set badge enabled for multiple bundles
        sptr<NotificationBundleOption> bundleOption2 = ObjectBuilder<NotificationBundleOption>::Build(fuzzData);
        std::map<sptr<NotificationBundleOption>, bool> badgeEnableMap;
        badgeEnableMap.emplace(bundleOption, fuzzData->ConsumeBool());
        badgeEnableMap.emplace(bundleOption2, fuzzData->ConsumeBool());
        service->SetShowBadgeEnabledForBundles(badgeEnableMap);

        // GetShowBadgeEnabledForBundles: bulk get badge enabled status for multiple bundles
        std::vector<sptr<NotificationBundleOption>> bundleOptionList;
        bundleOptionList.emplace_back(bundleOption);
        bundleOptionList.emplace_back(bundleOption2);
        std::map<sptr<NotificationBundleOption>, bool> badgeEnabledResult;
        service->GetShowBadgeEnabledForBundles(bundleOptionList, badgeEnabledResult);

        // IsDoNotDisturbEnabled: query whether DND mode is currently active for the given userId
        bool dndEnabled = false;
        service->IsDoNotDisturbEnabled(userId, dndEnabled);

        // IsNotifyAllowedInDoNotDisturb: check if notification is allowed within current DND mode
        bool dndAllowed = false;
        service->IsNotifyAllowedInDoNotDisturb(userId, dndAllowed);

        // DoesSupportDoNotDisturbMode: whether the device supports DND mode at all
        bool dndSupported = false;
        service->DoesSupportDoNotDisturbMode(dndSupported);

        // CancelGroup: cancel all notifications belonging to a fuzzed group name
        std::string groupName = fuzzData->ConsumeRandomLengthString();
        std::string instanceKey = fuzzData->ConsumeRandomLengthString();
        service->CancelGroup(groupName, instanceKey);

        // Second round: test same APIs with fresh fuzzed userId and group to increase path coverage
        int32_t userId2 = fuzzData->ConsumeIntegral<int32_t>();
        service->IsDoNotDisturbEnabled(userId2, dndEnabled);
        service->IsNotifyAllowedInDoNotDisturb(userId2, dndAllowed);

        std::string groupName2 = fuzzData->ConsumeRandomLengthString();
        std::string instanceKey2 = fuzzData->ConsumeRandomLengthString();
        service->CancelGroup(groupName2, instanceKey2);

        // EnableDistributed: test toggle with the opposite flag
        service->EnableDistributed(!enableFlag);
        service->IsDistributedEnabled(distributedEnabled);

        return true;
    }
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    FuzzedDataProvider fdp(data, size);
    std::vector<std::string> requestPermission = {
        OHOS::Notification::OHOS_PERMISSION_NOTIFICATION_CONTROLLER,
        OHOS::Notification::OHOS_PERMISSION_NOTIFICATION_AGENT_CONTROLLER,
        OHOS::Notification::OHOS_PERMISSION_SET_UNREMOVABLE_NOTIFICATION
    };
    MockRandomToken(&fdp, requestPermission);
    OHOS::Notification::DoSomethingInterestingWithMyAPI(&fdp);
    std::this_thread::sleep_for(std::chrono::milliseconds(FUZZER_SLEEP_MS));
    return FUZZER_RETURN_SUCCESS;
}
