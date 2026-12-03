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

#include "live_view_user_reply/live_view_user_reply_utils.h"

#include "notification_content.h"
#include "notification_live_view_content.h"

namespace OHOS {
namespace Notification {
namespace LiveViewUserReply {
size_t GetReplyButtonCount(const sptr<NotificationRequest>& request)
{
    if (request == nullptr || !request->IsCommonLiveView()) {
        return 0;
    }
    auto content = request->GetContent();
    if (content == nullptr || content->GetNotificationContent() == nullptr) {
        return 0;
    }
    auto liveView = std::static_pointer_cast<NotificationLiveViewContent>(content->GetNotificationContent());
    if (liveView == nullptr) {
        return 0;
    }
    return liveView->GetReplyButtonCount();
}
}  // namespace LiveViewUserReply
}  // namespace Notification
}  // namespace OHOS
