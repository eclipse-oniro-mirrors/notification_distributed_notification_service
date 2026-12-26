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
#include <string>

#include "app_operation_test_fakes.h"
#include "notification_action_button.h"
#include "notification_content.h"
#include "notification_live_view_content.h"
#include "want.h"

#include "user_reply_constants.h"
#include "user_reply_service.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {
namespace Domain {
using namespace Test;

namespace {
const std::string BUNDLE = "com.example.app";
constexpr int32_t UID = 20020123;
/** @brief The request's ownerUid differs from UID on purpose: the reply identity comes from
 *         the stored record's bundleOption (UserReplyRecord::ownerUid), never this field. */
constexpr int32_t REQUEST_OWNER_UID = UID + 1;

/** @brief A common live view carrying one reply button (the stored record of a replyable notification). */
sptr<NotificationRequest> MakeReplyableRecord()
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    if (request == nullptr) {
        return nullptr;
    }
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->SetOwnerUid(REQUEST_OWNER_UID);
    auto liveView = std::make_shared<NotificationLiveViewContent>();
    liveView->AddReplyButton(NotificationActionButton::Create(nullptr, "reply", nullptr));
    request->SetContent(std::make_shared<NotificationContent>(liveView));
    return request;
}

/** @brief The want a button resolves to: an explicit local ability of the publisher. */
std::shared_ptr<AAFwk::Want> MakeValidWant()
{
    auto want = std::make_shared<AAFwk::Want>();
    want->SetElementName("", BUNDLE, "EntryAbility", "entry");
    want->SetParam("operation", std::string("accept"));
    return want;
}
} // namespace

// The business rules of one user reply: record/button checks on the record owner's queue, the want
// checks off it, and the mapping onto the shared runner injected here instead of process-wide.
class UserReplyServiceTest : public testing::Test {
protected:
    void SetUp() override
    {
        f = std::make_unique<Fixture>();
    }
    void TearDown() override
    {
        if (runner) {
            runner->Shutdown();
            f->Drain();
        }
    }
    /** @brief Runs Trigger with the standard wiring; every collaborator is a test double. */
    ErrCode Trigger(const sptr<NotificationRequest>& request, int32_t buttonIndex,
        const std::shared_ptr<AAFwk::Want>& want, bool& callbackCalled, int32_t ownerUid = UID)
    {
        sptr<NotificationOperationInfo> info = new (std::nothrow) NotificationOperationInfo();
        if (info == nullptr) {
            return ERR_ANS_INNER_NO_MEMORY;
        }
        info->SetHashCode("hash");
        info->SetBtnIndex(buttonIndex);
        info->SetActionName("action");
        info->SetUserInput("hello");
        auto recordSource = [&request, ownerUid, &info](const std::string&, UserReplyRecord& record) -> ErrCode {
            if (request == nullptr) {
                return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
            }
            record.ownerBundleName = BUNDLE;
            record.ownerUid = ownerUid;
            return UserReplyService::PrepareRecord(info, *request, record);
        };
        auto wantResolver = [&want](const std::shared_ptr<AbilityRuntime::WantAgent::WantAgent>&,
            std::shared_ptr<AAFwk::Want>& out) {
            out = want;
            return static_cast<ErrCode>(ERR_OK);
        };
        auto queue = [](std::function<void()> task) {
            task();
            return static_cast<int32_t>(ERR_OK);
        };
        auto appIndexResolver = [](int32_t) -> int32_t { return 0; };
        auto targetResolver = [](const std::shared_ptr<AAFwk::Want>&, const UserReplyRecord&,
            ResolvedTarget&) -> ErrCode {
            return static_cast<ErrCode>(ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED);
        };
        auto runnerSource = [this]() -> std::shared_ptr<AppOperationRunner> { return runner; };
        auto callback = [&callbackCalled](ErrCode) { callbackCalled = true; };
        return UserReplyService::Trigger(info, recordSource, wantResolver, queue, appIndexResolver, targetResolver,
            runnerSource, callback);
    }

    std::unique_ptr<Fixture> f;
    std::shared_ptr<AppOperationRunner> runner;
};

/**
 * @tc.name: RecordMissing_1600007
 * @tc.desc: An unknown hashcode is reported as "notification not exists" before anything else runs.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceTest, RecordMissing_1600007, Function | SmallTest | Level1)
{
    bool callbackCalled = false;
    EXPECT_EQ(Trigger(nullptr, 0, MakeValidWant(), callbackCalled), ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
    EXPECT_FALSE(callbackCalled);
}

/**
 * @tc.name: NotLiveView_1600010
 * @tc.desc: Only a common live view carrying reply buttons can be replied to.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceTest, NotLiveView_1600010, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    bool callbackCalled = false;
    EXPECT_EQ(Trigger(request, 0, MakeValidWant(), callbackCalled), ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED);
    EXPECT_FALSE(callbackCalled);
}

/**
 * @tc.name: ButtonIndexOutOfRange_401
 * @tc.desc: The button index is matched strictly against the record's buttons.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceTest, ButtonIndexOutOfRange_401, Function | SmallTest | Level1)
{
    bool callbackCalled = false;
    EXPECT_EQ(Trigger(MakeReplyableRecord(), 5, MakeValidWant(), callbackCalled), ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_FALSE(callbackCalled);
}

/**
 * @tc.name: WantWithoutAbility_1600010
 * @tc.desc: A button whose want names no ability is rejected off the record queue.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceTest, WantWithoutAbility_1600010, Function | SmallTest | Level1)
{
    bool callbackCalled = false;
    EXPECT_EQ(Trigger(MakeReplyableRecord(), 0, std::make_shared<AAFwk::Want>(), callbackCalled),
        ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED);
    EXPECT_FALSE(callbackCalled);
}

/**
 * @tc.name: RunnerUnavailable_1600001
 * @tc.desc: A validated request without a running runner is a submission-stage failure.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceTest, RunnerUnavailable_1600001, Function | SmallTest | Level1)
{
    bool callbackCalled = false;
    EXPECT_EQ(Trigger(MakeReplyableRecord(), 0, MakeValidWant(), callbackCalled),
        ERR_ANS_INNER_REPLY_SCHEDULE_FAILED);
    EXPECT_FALSE(callbackCalled);
}

/**
 * @tc.name: RecordWithoutOwnerUid_1600010
 * @tc.desc: A record whose bundleOption carried no uid cannot name the reply target: it is rejected
 *           before the application is started, because the result channel authenticates by uid.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceTest, RecordWithoutOwnerUid_1600010, Function | SmallTest | Level1)
{
    runner = AppOperationRunner::Create(f->Deps());
    ASSERT_NE(runner, nullptr);
    bool callbackCalled = false;
    EXPECT_EQ(Trigger(MakeReplyableRecord(), 0, MakeValidWant(), callbackCalled, -1),
        ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED);
    EXPECT_FALSE(callbackCalled);
    f->Drain();
    EXPECT_TRUE(f->call->starts.empty());
}

/**
 * @tc.name: Accepted_DispatchesMethodName_ButtonWant_ThenResultChannel
 * @tc.desc: A valid reply is accepted, the publisher application is started once with the record's
 *           identity, and the message is the agreed method name, the button's Want exactly as
 *           resolved (so the publisher can read its own parameters), then the result channel.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceTest, Accepted_DispatchesMethodName_ButtonWant_ThenResultChannel,
    Function | SmallTest | Level1)
{
    runner = AppOperationRunner::Create(f->Deps());
    ASSERT_NE(runner, nullptr);
    f->call->readBody = [](MessageParcel& parcel) -> std::shared_ptr<Parcelable> {
        return std::shared_ptr<Parcelable>(parcel.ReadParcelable<AAFwk::Want>());
    };
    bool callbackCalled = false;
    EXPECT_EQ(Trigger(MakeReplyableRecord(), 0, MakeValidWant(), callbackCalled), ERR_OK);
    EXPECT_FALSE(callbackCalled);

    f->Drain();
    ASSERT_EQ(f->call->starts.size(), 1u);
    EXPECT_EQ(f->call->starts[0].target.bundleName, BUNDLE);
    EXPECT_EQ(f->call->starts[0].target.abilityName, "EntryAbility");

    int64_t conn = f->call->createdConnections.empty() ? 0 : f->call->createdConnections.back();
    f->call->SimulateConnect(conn, MakeRemote());
    f->Drain();
    // The identity comes from the record's bundleOption, not from the request's ownerUid: the run
    // assurance mark taken at connect is reported for that uid, and the pid is matched under it.
    ASSERT_FALSE(f->report->starts.empty());
    EXPECT_EQ(f->report->starts.front().first, UID);
    ASSERT_EQ(f->call->sends.size(), 1u);
    EXPECT_EQ(f->call->sends.back().method, UserReply::METHOD);
    EXPECT_EQ(f->call->sends.back().method, "com.ohos.liveview.receiveUserReply");
    ASSERT_NE(f->call->sends.back().body, nullptr);
    std::shared_ptr<AAFwk::Want> sentWant = std::static_pointer_cast<AAFwk::Want>(f->call->sends.back().body);
    EXPECT_EQ(sentWant->GetElement().GetBundleName(), BUNDLE);
    EXPECT_EQ(sentWant->GetElement().GetAbilityName(), "EntryAbility");
    EXPECT_EQ(sentWant->GetStringParam("operation"), "accept");
    // The result channel follows the body. The trigger side's data is not part of the message.
    EXPECT_NE(f->call->sends.back().proxy, nullptr);
}

} // namespace Domain
} // namespace Notification
} // namespace OHOS
