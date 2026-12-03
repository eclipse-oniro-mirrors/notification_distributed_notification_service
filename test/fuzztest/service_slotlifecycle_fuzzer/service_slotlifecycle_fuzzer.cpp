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
#include "service_slotlifecycle_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>
#include "advanced_notification_service.h"
#include "ans_permission_def.h"
#include "mock_notification_request.h"

#include <vector>
#include <string>

namespace {
    constexpr int32_t LOOP_INDEX_START = 0;
    constexpr int32_t SLOT_TYPE_MIN = 0;
    constexpr int32_t SLOT_TYPE_MAX = 6;
    constexpr int32_t MIN_SLOTS_COUNT = 1;
    constexpr int32_t MAX_SLOTS_TO_ADD = 3;
    constexpr int32_t MAX_SLOTS_TO_UPDATE = 2;
    constexpr int32_t FUZZER_RETURN_SUCCESS = 0;
    constexpr uint64_t INIT_COUNT_VALUE = 0;
}

namespace OHOS {
namespace Notification {
    bool DoSomethingInterestingWithMyAPI(FuzzedDataProvider *fuzzData)
    {
        auto service = AdvancedNotificationService::GetInstance();
        if (service == nullptr) {
            return false;
        }

        // AddSlotByType: create a slot using a fuzzed slot type integer
        // Valid slot types: 0=SOCIAL_COMMUNICATION, 1=SERVICE_REMINDER, 2=CONTENT_INFORMATION,
        //                   3=OTHER, 4=CUSTOM, 5=LIVE_VIEW, 6=CUSTOMER_SERVICE
        int32_t slotTypeInt = fuzzData->ConsumeIntegralInRange<int32_t>(SLOT_TYPE_MIN, SLOT_TYPE_MAX);
        service->AddSlotByType(slotTypeInt);

        // AddSlots: create multiple slots at once using fuzzed slot objects
        std::vector<sptr<NotificationSlot>> slots;
        int32_t slotCount = fuzzData->ConsumeIntegralInRange<int32_t>(MIN_SLOTS_COUNT, MAX_SLOTS_TO_ADD);
        for (int32_t i = LOOP_INDEX_START; i < slotCount; ++i) {
            sptr<NotificationSlot> slot = ObjectBuilder<NotificationSlot>::Build(fuzzData);
            if (slot != nullptr) {
                slots.emplace_back(slot);
            }
        }
        service->AddSlots(slots);

        // GetSlotByType: retrieve a specific slot by type for the calling app
        sptr<NotificationSlot> queriedSlot;
        int32_t querySlotType = fuzzData->ConsumeIntegralInRange<int32_t>(SLOT_TYPE_MIN, SLOT_TYPE_MAX);
        service->GetSlotByType(querySlotType, queriedSlot);

        // GetSlots: retrieve all slots for the calling application
        std::vector<sptr<NotificationSlot>> selfSlots;
        service->GetSlots(selfSlots);

        // Build bundle option for bundle-scoped slot operations
        sptr<NotificationBundleOption> bundleOption = ObjectBuilder<NotificationBundleOption>::Build(fuzzData);
        if (bundleOption == nullptr) {
            return false;
        }

        // GetSlotsByBundle: retrieve all slots for a specific bundle (requires system permission)
        std::vector<sptr<NotificationSlot>> bundleSlots;
        service->GetSlotsByBundle(bundleOption, bundleSlots);

        // GetSlotByBundle: retrieve a specific slot for a bundle by slot type
        sptr<NotificationSlot> bundleSlot;
        int32_t bundleSlotType = fuzzData->ConsumeIntegralInRange<int32_t>(SLOT_TYPE_MIN, SLOT_TYPE_MAX);
        service->GetSlotByBundle(bundleOption, bundleSlotType, bundleSlot);

        // GetSlotNumAsBundle: count slots for a specific bundle
        uint64_t slotNum = INIT_COUNT_VALUE;
        service->GetSlotNumAsBundle(bundleOption, slotNum);

        // RemoveSlotByType: delete a slot using fuzzed slot type
        int32_t removeSlotType = fuzzData->ConsumeIntegralInRange<int32_t>(SLOT_TYPE_MIN, SLOT_TYPE_MAX);
        service->RemoveSlotByType(removeSlotType);

        // Second round: AddSlotByType with different type, then GetSlotByType and RemoveSlotByType
        // This exercises create-read-delete lifecycle paths
        int32_t slotTypeInt2 = fuzzData->ConsumeIntegralInRange<int32_t>(SLOT_TYPE_MIN, SLOT_TYPE_MAX);
        service->AddSlotByType(slotTypeInt2);

        sptr<NotificationSlot> queriedSlot2;
        service->GetSlotByType(slotTypeInt2, queriedSlot2);

        service->RemoveSlotByType(slotTypeInt2);

        // UpdateSlots: update slots for a bundle (exercises slot mutation path)
        std::vector<sptr<NotificationSlot>> updateSlots;
        int32_t updateSlotCount = fuzzData->ConsumeIntegralInRange<int32_t>(MIN_SLOTS_COUNT, MAX_SLOTS_TO_UPDATE);
        for (int32_t i = LOOP_INDEX_START; i < updateSlotCount; ++i) {
            sptr<NotificationSlot> uSlot = ObjectBuilder<NotificationSlot>::Build(fuzzData);
            if (uSlot != nullptr) {
                updateSlots.emplace_back(uSlot);
            }
        }
        service->UpdateSlots(bundleOption, updateSlots);

        // RemoveAllSlots: clear all slots for the calling application
        service->RemoveAllSlots();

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
