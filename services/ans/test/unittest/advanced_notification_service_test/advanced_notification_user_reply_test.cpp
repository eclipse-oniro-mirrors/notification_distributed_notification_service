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

#define private public
#include "advanced_notification_service.h"
#undef private

#include "ans_const_define.h"
#include "ans_service_errors.h"
#include "mock_accesstoken_kit.h"
#include "mock_distributed_operation_callback.h"
#include "notification_action_button.h"
#include "notification_content.h"
#include "notification_live_view_content.h"
#include "notification_operation_info.h"
#include "notification_request.h"
#include "app_operation/app_operation_runner.h"
#include "user_reply_service.h"
#include "want.h"

using namespace testing::ext;
using namespace OHOS::Security::AccessToken;

namespace OHOS {
namespace Notification {
// The synchronous half of TriggerUserReply: parameter validation and permission checks. The
// async record/runner flow is covered by the domain tests; the 401/202/201 contract is kept here.
class AdvancedNotificationUserReplyTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override
    {
        MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
        MockIsSystemApp(false);
        MockIsVerfyPermisson(true);
        service_ = new (std::nothrow) AdvancedNotificationService();
    }
    void TearDown() override
    {
        service_ = nullptr;
        MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
        MockIsSystemApp(false);
        MockIsVerfyPermisson(true);
    }

protected:
    static sptr<NotificationOperationInfo> MakeInfo(const std::string& hashcode = "hash")
    {
        sptr<NotificationOperationInfo> info = new (std::nothrow) NotificationOperationInfo();
        if (info != nullptr) {
            info->SetHashCode(hashcode);
        }
        return info;
    }

    /** @brief A want resolver that is never expected to run in these synchronous-failure cases. */
    static Domain::UserReplyService::WantResolver NoWantResolver()
    {
        return [](const std::shared_ptr<AbilityRuntime::WantAgent::WantAgent>&, std::shared_ptr<AAFwk::Want>&) {
            ADD_FAILURE() << "want resolver must not run for a record that fails validation";
            return static_cast<ErrCode>(ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED);
        };
    }

    /** @brief No runner is needed: every case here stops before submission. */
    static Domain::UserReplyService::RunnerSource NoRunner()
    {
        return []() -> std::shared_ptr<Domain::AppOperationRunner> { return nullptr; };
    }

    /** @brief The request's stored appIndex is valid in these cases; this resolver must not run. */
    static Domain::UserReplyService::AppIndexResolver NoAppIndexResolver()
    {
        return [](int32_t) -> int32_t { return 0; };
    }

    /** @brief A target resolver that reports failure: the cases here never need an implicit target. */
    static Domain::UserReplyService::TargetResolver NoTargetResolver()
    {
        return [](const std::shared_ptr<AAFwk::Want>&, const Domain::UserReplyRecord&,
            Domain::ResolvedTarget&) -> ErrCode {
            return static_cast<ErrCode>(ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED);
        };
    }

    sptr<AdvancedNotificationService> service_;
};

HWTEST_F(AdvancedNotificationUserReplyTest, TriggerUserReply_401EmptyOperationName, Function | SmallTest | Level1)
{
    ASSERT_NE(service_, nullptr);
    sptr<MockOperationCallback> callback = new (std::nothrow) MockOperationCallback();
    EXPECT_EQ(service_->TriggerUserReply("", MakeInfo(), callback), ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: TriggerUserReply_401UnsupportedOperationName
 * @tc.desc: The service owns the scenario set: an empty, unknown or over-long operation name is a
 *           parameter error, because the SDK and the bindings only validate its shape.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationUserReplyTest, TriggerUserReply_401UnsupportedOperationName,
    Function | SmallTest | Level1)
{
    ASSERT_NE(service_, nullptr);
    sptr<MockOperationCallback> callback = new (std::nothrow) MockOperationCallback();
    EXPECT_EQ(service_->TriggerUserReply("", MakeInfo(), callback), ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ(service_->TriggerUserReply("reply", MakeInfo(), callback), ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ(service_->TriggerUserReply(std::string(204, 'a'), MakeInfo(), callback),
        ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: TriggerUserReply_401TooLongHashCode
 * @tc.desc: A hashcode longer than 203 bytes is rejected before the record lookup.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationUserReplyTest, TriggerUserReply_401TooLongHashCode, Function | SmallTest | Level1)
{
    ASSERT_NE(service_, nullptr);
    sptr<MockOperationCallback> callback = new (std::nothrow) MockOperationCallback();
    EXPECT_EQ(service_->TriggerUserReply(USER_REPLY_OPERATION_NAME, MakeInfo(std::string(204, 'h')), callback),
        ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_NE(service_->TriggerUserReply(USER_REPLY_OPERATION_NAME, MakeInfo(std::string(203, 'h')), callback),
        ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: TriggerUserReply_401TooLongActionName
 * @tc.desc: An action name longer than 203 bytes is rejected by the service.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationUserReplyTest, TriggerUserReply_401TooLongActionName, Function | SmallTest | Level1)
{
    ASSERT_NE(service_, nullptr);
    sptr<MockOperationCallback> callback = new (std::nothrow) MockOperationCallback();
    sptr<NotificationOperationInfo> info = MakeInfo();
    ASSERT_NE(info, nullptr);
    info->SetActionName(std::string(204, 'a'));
    EXPECT_EQ(service_->TriggerUserReply(USER_REPLY_OPERATION_NAME, info, callback), ERR_ANS_INNER_INVALID_PARAM);
    info->SetActionName(std::string(203, 'a'));
    EXPECT_NE(service_->TriggerUserReply(USER_REPLY_OPERATION_NAME, info, callback), ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: TriggerUserReply_401TooLongUserInput
 * @tc.desc: User input longer than 1027 bytes is rejected by the service.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationUserReplyTest, TriggerUserReply_401TooLongUserInput, Function | SmallTest | Level1)
{
    ASSERT_NE(service_, nullptr);
    sptr<MockOperationCallback> callback = new (std::nothrow) MockOperationCallback();
    sptr<NotificationOperationInfo> info = MakeInfo();
    ASSERT_NE(info, nullptr);
    info->SetUserInput(std::string(1028, 'u'));
    EXPECT_EQ(service_->TriggerUserReply(USER_REPLY_OPERATION_NAME, info, callback), ERR_ANS_INNER_INVALID_PARAM);
    info->SetUserInput(std::string(1027, 'u'));
    EXPECT_NE(service_->TriggerUserReply(USER_REPLY_OPERATION_NAME, info, callback), ERR_ANS_INNER_INVALID_PARAM);
}

HWTEST_F(AdvancedNotificationUserReplyTest, TriggerUserReply_401NullInfo, Function | SmallTest | Level1)
{
    ASSERT_NE(service_, nullptr);
    sptr<MockOperationCallback> callback = new (std::nothrow) MockOperationCallback();
    EXPECT_EQ(service_->TriggerUserReply(USER_REPLY_OPERATION_NAME, nullptr, callback), ERR_ANS_INNER_INVALID_PARAM);
}

HWTEST_F(AdvancedNotificationUserReplyTest, TriggerUserReply_401EmptyHashCode, Function | SmallTest | Level1)
{
    ASSERT_NE(service_, nullptr);
    sptr<MockOperationCallback> callback = new (std::nothrow) MockOperationCallback();
    EXPECT_EQ(service_->TriggerUserReply(USER_REPLY_OPERATION_NAME, MakeInfo(""), callback), ERR_ANS_INNER_INVALID_PARAM);
}

HWTEST_F(AdvancedNotificationUserReplyTest, TriggerUserReply_401NullCallback, Function | SmallTest | Level1)
{
    ASSERT_NE(service_, nullptr);
    EXPECT_EQ(service_->TriggerUserReply(USER_REPLY_OPERATION_NAME, MakeInfo(), nullptr), ERR_ANS_INNER_INVALID_PARAM);
}

HWTEST_F(AdvancedNotificationUserReplyTest, TriggerUserReply_202NotSystemApp, Function | SmallTest | Level1)
{
    ASSERT_NE(service_, nullptr);
    sptr<MockOperationCallback> callback = new (std::nothrow) MockOperationCallback();
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    EXPECT_EQ(service_->TriggerUserReply(USER_REPLY_OPERATION_NAME, MakeInfo(), callback), ERR_ANS_INNER_NON_SYSTEM_APP);
}

HWTEST_F(AdvancedNotificationUserReplyTest, TriggerUserReply_201NoPermission, Function | SmallTest | Level1)
{
    ASSERT_NE(service_, nullptr);
    sptr<MockOperationCallback> callback = new (std::nothrow) MockOperationCallback();
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    EXPECT_EQ(service_->TriggerUserReply(USER_REPLY_OPERATION_NAME, MakeInfo(), callback), ERR_ANS_INNER_PERMISSION_DENIED);
}

HWTEST_F(AdvancedNotificationUserReplyTest, TriggerUserReply_1600007RecordMissing, Function | SmallTest | Level1)
{
    sptr<NotificationOperationInfo> info = MakeInfo();
    auto recordSource = [](const std::string&, Domain::UserReplyRecord&) -> ErrCode {
        return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
    };
    auto queue = [](std::function<void()> task) {
        task();
        return static_cast<int32_t>(ERR_OK);
    };
    bool callbackCalled = false;
    auto callback = [&callbackCalled](ErrCode) { callbackCalled = true; };

    EXPECT_EQ(Domain::UserReplyService::Trigger(info, recordSource, NoWantResolver(), queue,
        NoAppIndexResolver(), NoTargetResolver(), NoRunner(), callback),
        ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
    EXPECT_FALSE(callbackCalled);
}

HWTEST_F(AdvancedNotificationUserReplyTest, TriggerUserReply_1600010RecordNotReplyable, Function | SmallTest | Level1)
{
    sptr<NotificationOperationInfo> info = MakeInfo();
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    auto recordSource = [request, info](const std::string&, Domain::UserReplyRecord& record) -> ErrCode {
        record.ownerBundleName = "com.example.app";
        record.ownerUid = 20020123;
        return Domain::UserReplyService::PrepareRecord(info, *request, record);
    };
    auto queue = [](std::function<void()> task) {
        task();
        return static_cast<int32_t>(ERR_OK);
    };
    bool callbackCalled = false;
    auto callback = [&callbackCalled](ErrCode) { callbackCalled = true; };

    EXPECT_EQ(Domain::UserReplyService::Trigger(info, recordSource, NoWantResolver(), queue,
        NoAppIndexResolver(), NoTargetResolver(), NoRunner(), callback),
        ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED);
    EXPECT_FALSE(callbackCalled);
}

/**
 * @tc.name: TriggerUserReply_WantResolvedOffRecordQueue
 * @tc.desc: A replyable record selects the button on the record queue; the want is resolved only
 *           after the queue task returned, and a want without ability name is reported as 1600010.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationUserReplyTest, TriggerUserReply_WantResolvedOffRecordQueue, Function | SmallTest | Level1)
{
    sptr<NotificationOperationInfo> info = MakeInfo();
    ASSERT_NE(info, nullptr);
    info->SetBtnIndex(0);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveView = std::make_shared<NotificationLiveViewContent>();
    ASSERT_NE(liveView, nullptr);
    std::shared_ptr<NotificationActionButton> button = NotificationActionButton::Create(nullptr, "reply", nullptr);
    ASSERT_NE(button, nullptr);
    ASSERT_TRUE(liveView->AddReplyButton(button));
    request->SetContent(std::make_shared<NotificationContent>(liveView));
    auto recordSource = [request, info](const std::string&, Domain::UserReplyRecord& record) -> ErrCode {
        record.ownerBundleName = "com.example.app";
        record.ownerUid = 20020123;
        return Domain::UserReplyService::PrepareRecord(info, *request, record);
    };
    bool onQueue = false;
    bool wantResolvedOnQueue = false;
    auto queue = [&onQueue](std::function<void()> task) {
        onQueue = true;
        task();
        onQueue = false;
        return static_cast<int32_t>(ERR_OK);
    };
    int32_t wantResolverCalls = 0;
    auto wantResolver = [&onQueue, &wantResolvedOnQueue, &wantResolverCalls](
        const std::shared_ptr<AbilityRuntime::WantAgent::WantAgent>&, std::shared_ptr<AAFwk::Want>& want) {
        wantResolverCalls++;
        wantResolvedOnQueue = onQueue;
        want = std::make_shared<AAFwk::Want>();  // no ability name: rejected by ResolveWant
        return static_cast<ErrCode>(ERR_OK);
    };
    bool callbackCalled = false;
    auto callback = [&callbackCalled](ErrCode) { callbackCalled = true; };

    EXPECT_EQ(Domain::UserReplyService::Trigger(info, recordSource, wantResolver, queue,
        NoAppIndexResolver(), NoTargetResolver(), NoRunner(), callback),
        ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED);
    EXPECT_EQ(wantResolverCalls, 1);
    EXPECT_FALSE(wantResolvedOnQueue);
    EXPECT_FALSE(callbackCalled);
}

/**
 * @tc.name: TriggerUserReply_NativeCallerNoPermission_201
 * @tc.desc: A native caller still needs the controller permission: without it the reply is
 *           refused before the record is looked up.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationUserReplyTest, TriggerUserReply_NativeCallerNoPermission_201,
    Function | SmallTest | Level1)
{
    ASSERT_NE(service_, nullptr);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_NATIVE);
    MockIsVerfyPermisson(false);
    sptr<MockOperationCallback> callback = new (std::nothrow) MockOperationCallback();
    ASSERT_NE(callback, nullptr);
    EXPECT_EQ(service_->TriggerUserReply(USER_REPLY_OPERATION_NAME, MakeInfo(), callback), ERR_ANS_INNER_PERMISSION_DENIED);
    EXPECT_EQ(callback->GetOperationResult(), -1);
}

/**
 * @tc.name: TriggerUserReply_NativeCallerRecordMissing_1600007
 * @tc.desc: A native caller with the permission gets past the facade: the record is looked up on
 *           the service's own queue and, being unknown, is reported as 1600007 with no callback.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationUserReplyTest, TriggerUserReply_NativeCallerRecordMissing_1600007,
    Function | SmallTest | Level1)
{
    ASSERT_NE(service_, nullptr);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_NATIVE);
    MockIsVerfyPermisson(true);
    sptr<MockOperationCallback> callback = new (std::nothrow) MockOperationCallback();
    ASSERT_NE(callback, nullptr);
    MockOperationCallback::ResetOperationResult();
    EXPECT_EQ(service_->TriggerUserReply(USER_REPLY_OPERATION_NAME, MakeInfo("no-such-record"), callback),
        ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
    EXPECT_EQ(callback->GetOperationResult(), -1);
    EXPECT_EQ(service_->GetFromNotificationList("no-such-record"), nullptr);
}
} // namespace Notification
} // namespace OHOS
