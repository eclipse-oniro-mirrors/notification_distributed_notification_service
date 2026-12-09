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

#include <map>
#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>
#include "advanced_notification_service.h"
#include "ans_permission_def.h"
#include "mock_notification_request.h"

namespace {
    constexpr int32_t LOOP_INDEX_START = 0;
    constexpr int32_t MAX_HASHCODES_PRIMARY = 5;
    constexpr int32_t MAX_HASHCODES_SECONDARY = 3;
    constexpr int32_t SLOT_TYPE_MIN = 0;
    constexpr int32_t SLOT_TYPE_MAX = 6;
    constexpr int32_t FUZZER_RETURN_SUCCESS = 0;
}

namespace OHOS {
namespace Notification {
    void FuzzDistributedAndBadgeOps(sptr<AdvancedNotificationService> service,
        FuzzedDataProvider *fuzzData, sptr<NotificationBundleOption> bundleOption)
    {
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
        std::vector<std::string> hashcodes2;
        int32_t hashCount2 = fuzzData->ConsumeIntegralInRange<int32_t>(LOOP_INDEX_START, MAX_HASHCODES_SECONDARY);
        for (int32_t i = LOOP_INDEX_START; i < hashCount2; ++i) {
            hashcodes2.emplace_back(fuzzData->ConsumeRandomLengthString());
        }
        int32_t slotType2 = fuzzData->ConsumeIntegral<int32_t>();
        int32_t deleteType2 = fuzzData->ConsumeIntegral<int32_t>();
        int32_t removeReason2 = fuzzData->ConsumeIntegral<int32_t>();
        service->RemoveDistributedNotifications(hashcodes2, slotType2, deleteType2, removeReason2);
        sptr<NotificationBundleOption> bundleOption2 = ObjectBuilder<NotificationBundleOption>::Build(fuzzData);
        if (bundleOption2 == nullptr) {
            return;
        }
        std::map<sptr<NotificationBundleOption>, bool> badgeEnableMap;
        badgeEnableMap.emplace(bundleOption, fuzzData->ConsumeBool());
        badgeEnableMap.emplace(bundleOption2, fuzzData->ConsumeBool());
        service->SetShowBadgeEnabledForBundles(badgeEnableMap);
        std::vector<sptr<NotificationBundleOption>> bundleOptionList;
        bundleOptionList.emplace_back(bundleOption);
        bundleOptionList.emplace_back(bundleOption2);
        std::map<sptr<NotificationBundleOption>, bool> badgeEnabledResult;
        service->GetShowBadgeEnabledForBundles(bundleOptionList, badgeEnabledResult);
    }

    bool DoSomethingInterestingWithMyAPI(FuzzedDataProvider *fuzzData)
    {
        auto service = AdvancedNotificationService::GetInstance();
        if (service == nullptr) {
            return false;
        }
        sptr<NotificationBundleOption> bundleOption = ObjectBuilder<NotificationBundleOption>::Build(fuzzData);
        if (bundleOption == nullptr) {
            return false;
        }
        int32_t userId = fuzzData->ConsumeIntegral<int32_t>();
        bool distributedEnabled = false;
        service->IsDistributedEnabled(distributedEnabled);
        bool enableFlag = fuzzData->ConsumeBool();
        service->EnableDistributed(enableFlag);
        FuzzDistributedAndBadgeOps(service, fuzzData, bundleOption);
        bool dndEnabled = false;
        service->IsDoNotDisturbEnabled(userId, dndEnabled);
        bool dndAllowed = false;
        service->IsNotifyAllowedInDoNotDisturb(userId, dndAllowed);
        bool dndSupported = false;
        service->DoesSupportDoNotDisturbMode(dndSupported);
        std::string groupName = fuzzData->ConsumeRandomLengthString();
        std::string instanceKey = fuzzData->ConsumeRandomLengthString();
        service->CancelGroup(groupName, instanceKey);
        int32_t userId2 = fuzzData->ConsumeIntegral<int32_t>();
        service->IsDoNotDisturbEnabled(userId2, dndEnabled);
        service->IsNotifyAllowedInDoNotDisturb(userId2, dndAllowed);
        std::string groupName2 = fuzzData->ConsumeRandomLengthString();
        std::string instanceKey2 = fuzzData->ConsumeRandomLengthString();
        service->CancelGroup(groupName2, instanceKey2);
        // Restore the initial distributed switch state to keep fuzz cases isolated.
        service->EnableDistributed(distributedEnabled);
        return true;
    }
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    FuzzedDataProvider fdp(data, size);
    static const std::vector<std::string> requestPermission = {
        OHOS::Notification::OHOS_PERMISSION_NOTIFICATION_CONTROLLER,
        OHOS::Notification::OHOS_PERMISSION_NOTIFICATION_AGENT_CONTROLLER,
        OHOS::Notification::OHOS_PERMISSION_SET_UNREMOVABLE_NOTIFICATION
    };
    MockRandomToken(&fdp, requestPermission);
    OHOS::Notification::DoSomethingInterestingWithMyAPI(&fdp);
    // No fixed sleep: maximize fuzzer throughput
    return FUZZER_RETURN_SUCCESS;
}
