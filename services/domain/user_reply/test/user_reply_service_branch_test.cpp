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
#include <vector>

#include "ans_service_errors.h"
#include "app_operation/app_operation_runner.h"
#include "app_operation_test_fakes.h"
#include "notification_action_button.h"
#include "notification_content.h"
#include "notification_live_view_content.h"
#include "notification_operation_info.h"
#include "int_wrapper.h"
#include "want.h"
#include "want_params.h"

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

/** @brief A common live view carrying one reply button (the stored record of a replyable notification). */
sptr<NotificationRequest> MakeReplyableRecord()
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    if (request == nullptr) {
        return nullptr;
    }
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveView = std::make_shared<NotificationLiveViewContent>();
    liveView->AddReplyButton(NotificationActionButton::Create(nullptr, "reply", nullptr));
    request->SetContent(std::make_shared<NotificationContent>(liveView));
    return request;
}

/** @brief The want a button normally resolves to: an explicit local ability of the publisher. */
std::shared_ptr<AAFwk::Want> MakeValidWant()
{
    auto want = std::make_shared<AAFwk::Want>();
    want->SetElementName("", BUNDLE, "EntryAbility", "entry");
    return want;
}
} // namespace

// The rules the main test file does not reach: incomplete wiring, an unavailable record queue, a
// failing want resolver, the remaining refusals, the runner's errors, and the outcome mapping.
class UserReplyServiceBranchTest : public testing::Test {
protected:
    void SetUp() override
    {
        f = std::make_unique<Fixture>();
        // The body is a Want: unmarshal it with its own reader so the result channel is found.
        f->call->readBody = [](MessageParcel& parcel) -> std::shared_ptr<Parcelable> {
            return std::shared_ptr<Parcelable>(parcel.ReadParcelable<AAFwk::Want>());
        };
    }

    void TearDown() override
    {
        if (runner) {
            runner->Shutdown();
            f->Drain();
        }
    }

    void CreateRunner()
    {
        runner = AppOperationRunner::Create(f->Deps());
        ASSERT_NE(runner, nullptr);
    }

    /** @brief The standard wiring; the collaborators a test needs to vary are members it may overwrite. */
    struct Wiring {
        sptr<NotificationRequest> request {MakeReplyableRecord()};
        std::string ownerBundleName {BUNDLE};
        int32_t ownerUid {UID};
        std::shared_ptr<AAFwk::Want> want {MakeValidWant()};
        bool recordFound {true};
        bool mutateRequestAfterQueue {false};
        int32_t queueResult {ERR_OK};
        int32_t wantResolverResult {ERR_OK};
        int32_t targetResolverResult {ERR_OK};
        int32_t recordSourceCalls {0};
        int32_t wantResolverCalls {0};
        int32_t appIndexResolverCalls {0};
        int32_t targetResolverCalls {0};
        int32_t targetResolverUserId {-1};
        int32_t resolvedAppIndex {0};
        std::string resolvedBundleName {BUNDLE};
        std::string resolvedModuleName {"entry"};
        std::string resolvedAbilityName {"EntryAbility"};
    };

    /**
     * @brief Results handed to Trigger's callback. A fixture member, not part of Wiring: an operation
     *        still in flight when a test body ends is failed by TearDown, and its callback must then
     *        write somewhere that is still alive.
     */
    std::vector<ErrCode> codes_;

    /** @brief Runs Trigger with the standard wiring; every collaborator is a test double. */
    ErrCode Trigger(Wiring& wiring, int32_t buttonIndex = 0,
        const sptr<NotificationOperationInfo>& info = nullptr)
    {
        sptr<NotificationOperationInfo> operationInfo = info;
        if (operationInfo == nullptr) {
            operationInfo = new (std::nothrow) NotificationOperationInfo();
            if (operationInfo == nullptr) {
                return ERR_ANS_INNER_NO_MEMORY;
            }
            operationInfo->SetHashCode("hash");
            operationInfo->SetBtnIndex(buttonIndex);
        }
        auto recordSource = [&wiring, operationInfo](const std::string&, UserReplyRecord& record) -> ErrCode {
            wiring.recordSourceCalls++;
            if (!wiring.recordFound || wiring.request == nullptr) {
                return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
            }
            record.ownerBundleName = wiring.ownerBundleName;
            record.ownerUid = wiring.ownerUid;
            return UserReplyService::PrepareRecord(operationInfo, *wiring.request, record);
        };
        auto wantResolver = [&wiring](const std::shared_ptr<AbilityRuntime::WantAgent::WantAgent>&,
            std::shared_ptr<AAFwk::Want>& out) {
            wiring.wantResolverCalls++;
            out = wiring.want;
            return static_cast<ErrCode>(wiring.wantResolverResult);
        };
        auto queue = [&wiring](std::function<void()> task) {
            if (wiring.queueResult == ERR_OK) {
                task();
                if (wiring.mutateRequestAfterQueue && wiring.request != nullptr) {
                    // Simulate a concurrent update after the queue task produced its snapshot.
                    wiring.request->SetReceiverUserId(999);
                }
            }
            return wiring.queueResult;
        };
        auto appIndexResolver = [&wiring](int32_t uid) {
            wiring.appIndexResolverCalls++;
            return wiring.resolvedAppIndex;
        };
        auto targetResolver = [&wiring](const std::shared_ptr<AAFwk::Want>&, const UserReplyRecord& record,
            ResolvedTarget& target) -> ErrCode {
            wiring.targetResolverCalls++;
            wiring.targetResolverUserId = record.receiverUserId;
            if (wiring.targetResolverResult != ERR_OK) {
                return static_cast<ErrCode>(wiring.targetResolverResult);
            }
            target.bundleName = wiring.resolvedBundleName;
            target.moduleName = wiring.resolvedModuleName;
            target.abilityName = wiring.resolvedAbilityName;
            return static_cast<ErrCode>(ERR_OK);
        };
        auto runnerSource = [this]() -> std::shared_ptr<AppOperationRunner> { return runner; };
        auto callback = [this](ErrCode code) { codes_.push_back(code); };
        return UserReplyService::Trigger(operationInfo, recordSource, wantResolver, queue, appIndexResolver,
            targetResolver, runnerSource, callback);
    }

    /** @brief Lets the application report through the result proxy of the last dispatch. */
    void AppReports(int32_t code)
    {
        ASSERT_FALSE(f->call->sends.empty());
        auto* proxy = static_cast<AppOperationResultStub*>(f->call->sends.back().proxy.GetRefPtr());
        ASSERT_NE(proxy, nullptr);
        proxy->OnOperationResult(code);
        f->Drain();
    }

    std::unique_ptr<Fixture> f;
    std::shared_ptr<AppOperationRunner> runner;
};

/**
 * @tc.name: Trigger_IncompleteInput_401_001
 * @tc.desc: Every collaborator is mandatory: a null operation info, or any one of the nine
 *           callables missing, is a parameter error and nothing runs.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_IncompleteInput_401_001, Function | SmallTest | Level1)
{
    Wiring wiring;
    sptr<NotificationOperationInfo> info = new (std::nothrow) NotificationOperationInfo();
    ASSERT_NE(info, nullptr);
    info->SetHashCode("hash");
    auto recordSource = [&wiring](const std::string&, UserReplyRecord& r) -> ErrCode {
        wiring.recordSourceCalls++;
        r.ownerBundleName = BUNDLE;
        r.ownerUid = UID;
        return ERR_OK;
    };
    auto wantResolver = [](const std::shared_ptr<AbilityRuntime::WantAgent::WantAgent>&,
        std::shared_ptr<AAFwk::Want>&) {
        return static_cast<ErrCode>(ERR_OK);
    };
    auto queue = [](std::function<void()> task) {
        task();
        return static_cast<int32_t>(ERR_OK);
    };
    auto appIndexResolver = [](int32_t) -> int32_t { return 0; };
    auto targetResolver = [](const std::shared_ptr<AAFwk::Want>&, const UserReplyRecord&,
        ResolvedTarget&) -> ErrCode {
        return static_cast<ErrCode>(ERR_OK);
    };
    auto runnerSource = [this]() -> std::shared_ptr<AppOperationRunner> { return runner; };
    auto callback = [](ErrCode) {};

    EXPECT_EQ(UserReplyService::Trigger(nullptr, recordSource, wantResolver, queue, appIndexResolver,
        targetResolver, runnerSource, callback), ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ(UserReplyService::Trigger(info, nullptr, wantResolver, queue, appIndexResolver, targetResolver,
        runnerSource, callback), ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ(UserReplyService::Trigger(info, recordSource, nullptr, queue, appIndexResolver, targetResolver,
        runnerSource, callback), ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ(UserReplyService::Trigger(info, recordSource, wantResolver, nullptr, appIndexResolver,
        targetResolver, runnerSource, callback), ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ(UserReplyService::Trigger(info, recordSource, wantResolver, queue, nullptr, targetResolver,
        runnerSource, callback), ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ(UserReplyService::Trigger(info, recordSource, wantResolver, queue, appIndexResolver, nullptr,
        runnerSource, callback), ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ(UserReplyService::Trigger(info, recordSource, wantResolver, queue, appIndexResolver,
        targetResolver, nullptr, callback), ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ(UserReplyService::Trigger(info, recordSource, wantResolver, queue, appIndexResolver,
        targetResolver, runnerSource, nullptr), ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ(wiring.recordSourceCalls, 0);
    EXPECT_EQ(wiring.wantResolverCalls, 0);
}

/**
 * @tc.name: Trigger_RecordQueueUnavailable_1600001_001
 * @tc.desc: When the record owner's queue cannot run the lookup, the reply is a submission-stage
 *           failure; the record is never looked up and no want is resolved.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_RecordQueueUnavailable_1600001_001, Function | SmallTest | Level1)
{
    Wiring wiring;
    wiring.queueResult = ERR_INVALID_OPERATION;
    EXPECT_EQ(Trigger(wiring), ERR_ANS_INNER_REPLY_SCHEDULE_FAILED);
    EXPECT_EQ(wiring.recordSourceCalls, 0);
    EXPECT_EQ(wiring.wantResolverCalls, 0);
    EXPECT_TRUE(codes_.empty());
}

/**
 * @tc.name: Trigger_WantResolverFails_ReturnsItsCode_001
 * @tc.desc: A want resolver that fails has its own error code returned to the caller; the runner
 *           is not consulted and nothing is started.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_WantResolverFails_ReturnsItsCode_001, Function | SmallTest | Level1)
{
    CreateRunner();
    Wiring wiring;
    wiring.wantResolverResult = ERR_ANS_INNER_SERVICE_NOT_READY;
    EXPECT_EQ(Trigger(wiring), ERR_ANS_INNER_SERVICE_NOT_READY);
    EXPECT_EQ(wiring.wantResolverCalls, 1);
    f->Drain();
    EXPECT_EQ(f->call->StartCount(), 0u);
    EXPECT_TRUE(codes_.empty());
}

/**
 * @tc.name: Trigger_RecordWithoutRequest_1600007_001
 * @tc.desc: A record that is found but carries no request is reported as "notification not
 *           exists", like a record that is not found at all.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_RecordWithoutRequest_1600007_001, Function | SmallTest | Level1)
{
    Wiring wiring;
    wiring.request = nullptr;
    EXPECT_EQ(Trigger(wiring), ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
    EXPECT_EQ(wiring.recordSourceCalls, 1);
    EXPECT_EQ(wiring.wantResolverCalls, 0);
}

/**
 * @tc.name: Trigger_CollaborationLiveView_1600010_001
 * @tc.desc: A collaboration live view cannot be replied to even though it is a common live view
 *           carrying reply buttons.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_CollaborationLiveView_1600010_001, Function | SmallTest | Level1)
{
    Wiring wiring;
    ASSERT_NE(wiring.request, nullptr);
    wiring.request->SetDistributedCollaborate(true);
    EXPECT_EQ(Trigger(wiring), ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED);
    EXPECT_EQ(wiring.wantResolverCalls, 0);
}

/**
 * @tc.name: Trigger_SharedLiveView_1600010_001
 * @tc.desc: A live view shared by a third-party application cannot be replied to.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_SharedLiveView_1600010_001, Function | SmallTest | Level1)
{
    Wiring wiring;
    ASSERT_NE(wiring.request, nullptr);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("isShared", AAFwk::Integer::Box(1));
    wiring.request->SetExtendInfo(extendInfo);
    ASSERT_TRUE(wiring.request->IsSharedThirdpartyLiveView());
    EXPECT_EQ(Trigger(wiring), ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED);
    EXPECT_EQ(wiring.wantResolverCalls, 0);
}

/**
 * @tc.name: Trigger_NoReplyButtons_1600010_001
 * @tc.desc: A common live view without reply buttons has nothing to select: not supported.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_NoReplyButtons_1600010_001, Function | SmallTest | Level1)
{
    Wiring wiring;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->SetContent(std::make_shared<NotificationContent>(std::make_shared<NotificationLiveViewContent>()));
    wiring.request = request;
    EXPECT_EQ(Trigger(wiring), ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED);
    EXPECT_EQ(wiring.wantResolverCalls, 0);
}

/**
 * @tc.name: Trigger_NegativeButtonIndex_401_001
 * @tc.desc: A negative button index is out of range like an index past the last button.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_NegativeButtonIndex_401_001, Function | SmallTest | Level1)
{
    Wiring wiring;
    EXPECT_EQ(Trigger(wiring, -1), ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ(wiring.wantResolverCalls, 0);
}

/**
 * @tc.name: Trigger_OwnerBundleEmpty_1600010_001
 * @tc.desc: A record whose owner bundle is empty cannot name the application to call.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_OwnerBundleEmpty_1600010_001, Function | SmallTest | Level1)
{
    Wiring wiring;
    wiring.ownerBundleName = "";
    EXPECT_EQ(Trigger(wiring), ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED);
    EXPECT_EQ(wiring.wantResolverCalls, 0);
}

/**
 * @tc.name: Trigger_WantNull_1600010_001
 * @tc.desc: A resolver that succeeds with no want at all is refused off the record queue.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_WantNull_1600010_001, Function | SmallTest | Level1)
{
    Wiring wiring;
    wiring.want = nullptr;
    EXPECT_EQ(Trigger(wiring), ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED);
    EXPECT_EQ(wiring.wantResolverCalls, 1);
}

/**
 * @tc.name: Trigger_WantTargetsAnotherDevice_1600010_001
 * @tc.desc: A reply is local only: a want naming a remote device is refused.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_WantTargetsAnotherDevice_1600010_001, Function | SmallTest | Level1)
{
    Wiring wiring;
    wiring.want->SetDeviceId("remote-device");
    EXPECT_EQ(Trigger(wiring), ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED);
}

/**
 * @tc.name: Trigger_WantRequestsForeground_StillBackgroundCall_001
 * @tc.desc: The reply launch is a background call regardless of the button want's foreground flag;
 *           the flag is not forwarded because the launch want is rebuilt from the target identity.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_WantRequestsForeground_StillBackgroundCall_001,
    Function | SmallTest | Level1)
{
    CreateRunner();
    Wiring wiring;
    wiring.want->SetParam(AAFwk::Want::PARAM_RESV_CALL_TO_FOREGROUND, true);
    EXPECT_EQ(Trigger(wiring), ERR_OK);
    f->Drain();
    ASSERT_EQ(f->call->starts.size(), 1u);
    EXPECT_EQ(f->call->starts[0].target.bundleName, BUNDLE);
    EXPECT_FALSE(f->call->starts[0].options.visible);
}

/**
 * @tc.name: Trigger_WantBundleMismatch_1600010_001
 * @tc.desc: An explicit want naming another bundle is refused before any start; the record owner is
 *           the only application the reply may call.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_WantBundleMismatch_1600010_001, Function | SmallTest | Level1)
{
    CreateRunner();
    Wiring wiring;
    wiring.want->SetElementName("", "com.other.app", "EntryAbility", "entry");
    EXPECT_EQ(Trigger(wiring), ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED);
    f->Drain();
    EXPECT_EQ(f->call->StartCount(), 0u);
    EXPECT_TRUE(codes_.empty());
}

/**
 * @tc.name: Trigger_WantBundleMissing_UsesOwnerBundle_001
 * @tc.desc: A want with an explicit ability but no bundle name uses the notification owner bundle.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_WantBundleMissing_UsesOwnerBundle_001, Function | SmallTest | Level1)
{
    CreateRunner();
    Wiring wiring;
    wiring.want = std::make_shared<AAFwk::Want>();
    wiring.want->SetElementName("", "", "EntryAbility", "entry");
    ASSERT_TRUE(wiring.want->GetBundleNameRef().empty());
    EXPECT_EQ(Trigger(wiring), ERR_OK);
    f->Drain();
    ASSERT_EQ(f->call->starts.size(), 1u);
    EXPECT_EQ(f->call->starts[0].target.bundleName, BUNDLE);
    EXPECT_EQ(f->call->starts[0].target.abilityName, "EntryAbility");
}

/**
 * @tc.name: Trigger_RunnerStopped_1600001_001
 * @tc.desc: A runner that was shut down answers STOPPED, which the caller sees as the
 *           submission-stage failure (1600001).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_RunnerStopped_1600001_001, Function | SmallTest | Level1)
{
    CreateRunner();
    runner->Shutdown();
    f->Drain();
    Wiring wiring;
    EXPECT_EQ(Trigger(wiring), ERR_ANS_INNER_REPLY_SCHEDULE_FAILED);
    f->Drain();
    EXPECT_EQ(f->call->StartCount(), 0u);
    EXPECT_TRUE(codes_.empty());
}

/**
 * @tc.name: Trigger_DeadlineCannotBeArmed_1600002_001
 * @tc.desc: When the runner cannot arm its alarm for the request, the reply fails with the timer
 *           error (1600002) and nothing is started.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_DeadlineCannotBeArmed_1600002_001, Function | SmallTest | Level1)
{
    CreateRunner();
    f->alarm->failStarts = 1;
    Wiring wiring;
    EXPECT_EQ(Trigger(wiring), ERR_ANS_INNER_REPLY_TIMER_FAILED);
    f->Drain();
    EXPECT_EQ(f->call->StartCount(), 0u);
    EXPECT_EQ(runner->GetOperationCount(), 0u);
    EXPECT_TRUE(codes_.empty());
}

/**
 * @tc.name: Trigger_TargetCarriesRecordIdentity_001
 * @tc.desc: The application is called with the record owner's bundle and uid, the request's app
 *           index and user, the want's module name, in the background and with the priority
 *           report the reply scenario asks for; the process name comes from the resolver.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_TargetCarriesRecordIdentity_001, Function | SmallTest | Level1)
{
    CreateRunner();
    Wiring wiring;
    ASSERT_NE(wiring.request, nullptr);
    wiring.request->SetAppIndex(2);
    wiring.request->SetReceiverUserId(100);
    wiring.request->SetOwnerUid(UID + 7);  // a proxy publisher's uid: must not become the target
    EXPECT_EQ(Trigger(wiring), ERR_OK);
    f->Drain();
    ASSERT_EQ(f->call->starts.size(), 1u);
    const Infra::CallTarget& target = f->call->starts[0].target;
    EXPECT_EQ(target.bundleName, BUNDLE);
    EXPECT_EQ(target.userId, 100);
    EXPECT_EQ(target.appIndex, 2);
    EXPECT_EQ(target.abilityName, "EntryAbility");
    EXPECT_EQ(target.moduleName, "entry");
    const Infra::CallOptions& options = f->call->starts[0].options;
    EXPECT_TRUE(options.silent);
    EXPECT_TRUE(options.promotePriority);
    EXPECT_FALSE(options.visible);
    EXPECT_EQ(f->call->starts[0].connectionId, f->call->createdConnections.back());
}

/**
 * @tc.name: Trigger_AppIndexInvalid_ResolvedByOwnerUid_001
 * @tc.desc: A recovered live view may carry appIndex -1; the owner uid resolves it to the real index
 *           and the application is called with that index.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_AppIndexInvalid_ResolvedByOwnerUid_001,
    Function | SmallTest | Level1)
{
    CreateRunner();
    Wiring wiring;
    ASSERT_NE(wiring.request, nullptr);
    wiring.request->SetAppIndex(-1);
    wiring.resolvedAppIndex = 2;
    EXPECT_EQ(Trigger(wiring), ERR_OK);
    f->Drain();
    EXPECT_EQ(wiring.appIndexResolverCalls, 1);
    ASSERT_EQ(f->call->starts.size(), 1u);
    EXPECT_EQ(f->call->starts[0].target.appIndex, 2);
    int64_t conn = f->call->createdConnections[0];
    f->call->SimulateConnect(conn, MakeRemote());
    f->Drain();
    AppReports(0);
    ASSERT_FALSE(codes_.empty());
    EXPECT_EQ(codes_.back(), ERR_OK);
}

/**
 * @tc.name: Trigger_ImplicitWant_ResolvedAndValidated_001
 * @tc.desc: A want with action/uri but no abilityName is resolved inside the owner bundle; the
 *           resolved ability/module are used for the call and the original want is still the body.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_ImplicitWant_ResolvedAndValidated_001,
    Function | SmallTest | Level1)
{
    CreateRunner();
    Wiring wiring;
    wiring.want = std::make_shared<AAFwk::Want>();
    wiring.want->SetAction("com.example.action.REPLY");
    EXPECT_EQ(Trigger(wiring), ERR_OK);
    f->Drain();
    EXPECT_EQ(wiring.targetResolverCalls, 1);
    ASSERT_EQ(f->call->starts.size(), 1u);
    EXPECT_EQ(f->call->starts[0].target.abilityName, "EntryAbility");
    EXPECT_EQ(f->call->starts[0].target.moduleName, "entry");
    int64_t conn = f->call->createdConnections[0];
    f->call->SimulateConnect(conn, MakeRemote());
    f->Drain();
    ASSERT_EQ(f->call->sends.size(), 1u);
    auto body = std::static_pointer_cast<AAFwk::Want>(f->call->sends[0].body);
    ASSERT_NE(body, nullptr);
    EXPECT_EQ(body->GetAction(), "com.example.action.REPLY");
    AppReports(0);
    ASSERT_FALSE(codes_.empty());
    EXPECT_EQ(codes_.back(), ERR_OK);
}

/**
 * @tc.name: Trigger_RecordSnapshotSurvivesRequestMutation_001
 * @tc.desc: The identity used after the record queue is a copied snapshot: a request mutation that
 *           happens after the queue task returned must not change the user id handed to the target
 *           resolver.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_RecordSnapshotSurvivesRequestMutation_001,
    Function | SmallTest | Level1)
{
    CreateRunner();
    Wiring wiring;
    ASSERT_NE(wiring.request, nullptr);
    wiring.request->SetReceiverUserId(100);
    wiring.want = std::make_shared<AAFwk::Want>();
    wiring.want->SetAction("com.example.action.REPLY");
    wiring.mutateRequestAfterQueue = true;
    EXPECT_EQ(Trigger(wiring), ERR_OK);
    f->Drain();
    EXPECT_EQ(wiring.targetResolverCalls, 1);
    EXPECT_EQ(wiring.targetResolverUserId, 100);
}

/**
 * @tc.name: Trigger_ImplicitWant_TargetBundleMismatch_1600010_001
 * @tc.desc: A resolver result outside the notification owner bundle is rejected before any start.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_ImplicitWant_TargetBundleMismatch_1600010_001,
    Function | SmallTest | Level1)
{
    CreateRunner();
    Wiring wiring;
    wiring.want = std::make_shared<AAFwk::Want>();
    wiring.want->SetAction("com.example.action.REPLY");
    wiring.resolvedBundleName = "com.other.app";
    EXPECT_EQ(Trigger(wiring), ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED);
    EXPECT_EQ(wiring.targetResolverCalls, 1);
    f->Drain();
    EXPECT_EQ(f->call->StartCount(), 0u);
}

/**
 * @tc.name: Trigger_ConnectTimeout_ReportsOperationTimeout_001
 * @tc.desc: The application never connects within the connect stage: the caller's callback
 *           receives the operation-timeout code.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_ConnectTimeout_ReportsOperationTimeout_001, Function | SmallTest | Level1)
{
    CreateRunner();
    Wiring wiring;
    EXPECT_EQ(Trigger(wiring), ERR_OK);
    f->Drain();
    EXPECT_EQ(f->call->StartCount(), 1u);
    f->Elapse(UserReply::CONNECT_TIMEOUT_MS - 1);
    EXPECT_TRUE(codes_.empty());
    f->Elapse(1);
    EXPECT_EQ(codes_, std::vector<ErrCode> {ERR_ANS_INNER_OPERATION_TIMEOUT});
    EXPECT_EQ(f->call->SendCount(), 0u);
}

/**
 * @tc.name: Trigger_ApplicationAccepts_ReportsOk_001
 * @tc.desc: The application reports success through the result channel: the caller's callback
 *           receives ERR_OK, once.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_ApplicationAccepts_ReportsOk_001, Function | SmallTest | Level1)
{
    CreateRunner();
    Wiring wiring;
    EXPECT_EQ(Trigger(wiring), ERR_OK);
    f->Drain();
    f->call->SimulateConnect(f->call->createdConnections.back(), MakeRemote());
    f->Drain();
    ASSERT_EQ(f->call->sends.size(), 1u);
    EXPECT_TRUE(codes_.empty());
    AppReports(0);
    EXPECT_EQ(codes_, std::vector<ErrCode> {ERR_OK});
    EXPECT_EQ(runner->GetOperationCount(), 0u);
}

/**
 * @tc.name: Trigger_ApplicationRejects_ReportsOperationFailed_001
 * @tc.desc: A non-zero application result reaches the caller as the operation-failed code
 *           (1600010).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_ApplicationRejects_ReportsOperationFailed_001,
    Function | SmallTest | Level1)
{
    CreateRunner();
    Wiring wiring;
    EXPECT_EQ(Trigger(wiring), ERR_OK);
    f->Drain();
    f->call->SimulateConnect(f->call->createdConnections.back(), MakeRemote());
    f->Drain();
    ASSERT_EQ(f->call->sends.size(), 1u);
    AppReports(7);
    EXPECT_EQ(codes_, std::vector<ErrCode> {ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED});
}

/**
 * @tc.name: Trigger_ApplicationSilent_ReportsOperationTimeout_001
 * @tc.desc: The application received the request but never reports: the process-stage deadline
 *           ends the wait with the operation-timeout code.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(UserReplyServiceBranchTest, Trigger_ApplicationSilent_ReportsOperationTimeout_001,
    Function | SmallTest | Level1)
{
    CreateRunner();
    Wiring wiring;
    EXPECT_EQ(Trigger(wiring), ERR_OK);
    f->Drain();
    f->call->SimulateConnect(f->call->createdConnections.back(), MakeRemote());
    f->Drain();
    ASSERT_EQ(f->call->sends.size(), 1u);
    f->Elapse(UserReply::PROCESS_TIMEOUT_MS - 1);
    EXPECT_TRUE(codes_.empty());
    f->Elapse(1);
    EXPECT_EQ(codes_, std::vector<ErrCode> {ERR_ANS_INNER_OPERATION_TIMEOUT});
}

} // namespace Domain
} // namespace Notification
} // namespace OHOS
