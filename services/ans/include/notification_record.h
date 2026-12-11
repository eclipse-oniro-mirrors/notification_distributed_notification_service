/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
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

#ifndef BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_ANS_INCLUDE_NOTIFICATION_RECORD_H
#define BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_ANS_INCLUDE_NOTIFICATION_RECORD_H

#include "refbase.h"

#include <string>

#include "notification.h"
#include "notification_bundle_option.h"
#include "notification_request.h"
#include "notification_slot.h"

namespace OHOS {
namespace Notification {
struct NotificationRecord {
    sptr<NotificationBundleOption> bundleOption;
    sptr<NotificationRequest> request;
    sptr<Notification> notification;
    sptr<NotificationSlot> slot;
    int32_t finish_status = -1;
    bool isThirdparty {true};
    bool isNeedFlowCtrl {true};
    bool isAtomicService {false};
    bool isUpdateByOwner {false};
    uint32_t tokenCaller = 0;
    int32_t uid = -1;
    bool isSystemApp {false};
    // Set only for db-recovered records; cleared when an app publishes/updates (AssignToNotificationList).
    bool isRecovered {false};
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    std::string deviceId;
    std::string bundleName;
#endif  // ANS_FEATURE_ORIGINAL_DISTRIBUTED
};
}  // namespace Notification
}  // namespace OHOS

#endif  // BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_ANS_INCLUDE_NOTIFICATION_RECORD_H