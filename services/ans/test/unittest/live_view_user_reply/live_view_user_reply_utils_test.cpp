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

#include <gtest/gtest.h>

#include <memory>

#include "live_view_user_reply/live_view_user_reply_utils.h"
#include "notification_action_button.h"
#include "notification_content.h"
#include "notification_live_view_content.h"
#include "notification_request.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {
namespace {
/** @brief A request whose content is a common live view carrying the given number of reply buttons. */
sptr<NotificationRequest> MakeLiveViewRequest(size_t buttonCount)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    if (request == nullptr) {
        return nullptr;
    }
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveView = std::make_shared<NotificationLiveViewContent>();
    for (size_t i = 0; i < buttonCount; i++) {
        liveView->AddReplyButton(NotificationActionButton::Create(nullptr, "reply", nullptr));
    }
    request->SetContent(std::make_shared<NotificationContent>(liveView));
    return request;
}
} // namespace

/**
 * @tc.name: GetReplyButtonCount_NullRequest_001
 * @tc.desc: Without a request there is nothing to count.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST(LiveViewUserReplyUtilsTest, GetReplyButtonCount_NullRequest_001, Function | SmallTest | Level1)
{
    EXPECT_EQ(LiveViewUserReply::GetReplyButtonCount(nullptr), 0u);
}

/**
 * @tc.name: GetReplyButtonCount_NotCommonLiveView_001
 * @tc.desc: A notification that is not a common live view reports no reply buttons even when its
 *           content object carries some.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST(LiveViewUserReplyUtilsTest, GetReplyButtonCount_NotCommonLiveView_001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    auto liveView = std::make_shared<NotificationLiveViewContent>();
    liveView->AddReplyButton(NotificationActionButton::Create(nullptr, "reply", nullptr));
    request->SetContent(std::make_shared<NotificationContent>(liveView));
    EXPECT_EQ(liveView->GetReplyButtonCount(), 1u);
    EXPECT_EQ(LiveViewUserReply::GetReplyButtonCount(request), 0u);
}

/**
 * @tc.name: GetReplyButtonCount_LiveViewWithoutButtons_001
 * @tc.desc: A common live view without reply buttons reports zero.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST(LiveViewUserReplyUtilsTest, GetReplyButtonCount_LiveViewWithoutButtons_001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = MakeLiveViewRequest(0);
    ASSERT_NE(request, nullptr);
    ASSERT_TRUE(request->IsCommonLiveView());
    EXPECT_EQ(LiveViewUserReply::GetReplyButtonCount(request), 0u);
}

/**
 * @tc.name: GetReplyButtonCount_LiveViewWithButtons_001
 * @tc.desc: The count is the number of reply buttons the live view content carries.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST(LiveViewUserReplyUtilsTest, GetReplyButtonCount_LiveViewWithButtons_001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = MakeLiveViewRequest(2);
    ASSERT_NE(request, nullptr);
    EXPECT_EQ(LiveViewUserReply::GetReplyButtonCount(request), 2u);
}

/**
 * @tc.name: GetReplyButtonCount_LiveViewNeverExceedsTheLimit_001
 * @tc.desc: The content keeps at most MAX_REPLY_BUTTONS buttons, so the count reported to the
 *           publish-side check never exceeds the limit on its own.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST(LiveViewUserReplyUtilsTest, GetReplyButtonCount_LiveViewNeverExceedsTheLimit_001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = MakeLiveViewRequest(NotificationLiveViewContent::MAX_REPLY_BUTTONS + 2);
    ASSERT_NE(request, nullptr);
    EXPECT_EQ(LiveViewUserReply::GetReplyButtonCount(request),
        static_cast<size_t>(NotificationLiveViewContent::MAX_REPLY_BUTTONS));
}
} // namespace Notification
} // namespace OHOS
