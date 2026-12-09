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
#include "service_notificationquery_fuzzer.h"

#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>
#include "advanced_notification_service.h"
#include "ans_permission_def.h"
#include "mock_notification_request.h"

namespace {
    constexpr int32_t LOOP_INDEX_START = 0;
    constexpr int32_t MAX_EXTRA_INFO_KEYS_PRIMARY = 5;
    constexpr int32_t MAX_EXTRA_INFO_KEYS_SECONDARY = 3;
    constexpr int32_t FUZZER_RETURN_SUCCESS = 0;
}

namespace OHOS {
namespace Notification {
    void FuzzPrimaryNotificationQueries(const sptr<AdvancedNotificationService> &service,
        const sptr<NotificationBundleOption> &bundleOption, FuzzedDataProvider *fuzzData)
    {
        int32_t notificationId = fuzzData->ConsumeIntegral<int32_t>();
        int32_t userId = fuzzData->ConsumeIntegral<int32_t>();

        // GetActiveNotificationByFilter: query active notifications with rich multi-field filter
        // Covers: bundle option, notification id, label, userId, and arbitrary extra info keys
        std::vector<std::string> extraInfoKeys;
        int32_t keyCount = fuzzData->ConsumeIntegralInRange<int32_t>(LOOP_INDEX_START, MAX_EXTRA_INFO_KEYS_PRIMARY);
        std::string label = fuzzData->ConsumeRandomLengthString();
        for (int32_t i = LOOP_INDEX_START; i < keyCount; ++i) {
            extraInfoKeys.emplace_back(fuzzData->ConsumeRandomLengthString());
        }
        sptr<NotificationRequest> filteredRequest;
        service->GetActiveNotificationByFilter(bundleOption, notificationId, label, userId,
            extraInfoKeys, filteredRequest);

        // GetNotificationParameters: retrieve notification parameters by notification id and label
        sptr<NotificationParameters> parameters;
        service->GetNotificationParameters(notificationId, label, parameters);

        // GetActiveNotificationNums: count active notifications for current application
        uint64_t activeNums = 0;
        service->GetActiveNotificationNums(activeNums);

        // GetAllActiveNotifications: retrieve all active notifications in the system
        std::vector<sptr<Notification>> allNotifications;
        service->GetAllActiveNotifications(allNotifications);

        // IsAllowedNotify / IsAllowedNotifySelf: device and application notification switch status
        bool allowed = false;
        service->IsAllowedNotify(allowed);
        service->IsAllowedNotifySelf(allowed);

        // HasNotificationPolicyAccessPermission: whether caller has permission to modify DND policy
        bool granted = false;
        service->HasNotificationPolicyAccessPermission(granted);

        // IsSpecialBundleAllowedNotify: per-bundle notification permission query with fuzzed bundle option
        service->IsSpecialBundleAllowedNotify(bundleOption, allowed);

        // GetBundleImportance: retrieve the importance level for the current application
        int32_t importance = 0;
        service->GetBundleImportance(importance);

        // IsSpecialUserAllowedNotify: per-user notification permission check with fuzzed userId
        service->IsSpecialUserAllowedNotify(userId, allowed);

        // GetSlotNumAsBundle: count notification slots for a specific bundle
        uint64_t slotNum = 0;
        service->GetSlotNumAsBundle(bundleOption, slotNum);
    }

    void FuzzSecondaryNotificationQueries(const sptr<AdvancedNotificationService> &service,
        FuzzedDataProvider *fuzzData)
    {
        // Second round with fresh fuzzed inputs to exercise different code paths
        sptr<NotificationBundleOption> bundleOption2 = ObjectBuilder<NotificationBundleOption>::Build(fuzzData);
        if (bundleOption2 == nullptr) {
            return;
        }
        int32_t notificationId2 = fuzzData->ConsumeIntegral<int32_t>();
        int32_t userId2 = fuzzData->ConsumeIntegral<int32_t>();

        std::vector<std::string> extraInfoKeys2;
        int32_t keyCount2 = fuzzData->ConsumeIntegralInRange<int32_t>(LOOP_INDEX_START, MAX_EXTRA_INFO_KEYS_SECONDARY);
        std::string label2 = fuzzData->ConsumeRandomLengthString();
        for (int32_t i = LOOP_INDEX_START; i < keyCount2; ++i) {
            extraInfoKeys2.emplace_back(fuzzData->ConsumeRandomLengthString());
        }
        sptr<NotificationRequest> filteredRequest2;
        service->GetActiveNotificationByFilter(bundleOption2, notificationId2, label2, userId2,
            extraInfoKeys2, filteredRequest2);

        sptr<NotificationParameters> parameters2;
        service->GetNotificationParameters(notificationId2, label2, parameters2);

        bool allowed = false;
        service->IsSpecialBundleAllowedNotify(bundleOption2, allowed);
        service->IsSpecialUserAllowedNotify(userId2, allowed);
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
        FuzzPrimaryNotificationQueries(service, bundleOption, fuzzData);
        FuzzSecondaryNotificationQueries(service, fuzzData);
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
