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

#ifndef BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_ANS_INCLUDE_LIVE_VIEW_USER_REPLY_UTILS_H
#define BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_ANS_INCLUDE_LIVE_VIEW_USER_REPLY_UTILS_H

#include <cstddef>

#include "notification_request.h"

namespace OHOS {
namespace Notification {
namespace LiveViewUserReply {
/** @brief Number of reply buttons carried by the live view content of the request (0 when none). */
size_t GetReplyButtonCount(const sptr<NotificationRequest>& request);
}  // namespace LiveViewUserReply
}  // namespace Notification
}  // namespace OHOS
#endif  // BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_ANS_INCLUDE_LIVE_VIEW_USER_REPLY_UTILS_H
