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

#include "gtest/gtest.h"
#include "accesstoken_kit.h"
#define private public
#include "advanced_notification_service.h"
#include "notification_bundle_option.h"
#include "notification_request.h"
#include "notification_content.h"
#include "bool_wrapper.h"
#include "string_wrapper.h"
#include "mock_common_event_manager.h"
#include "notification_analytics_util.h"
#include "want.h"
#include "ipc_skeleton.h"

using namespace testing::ext;
using namespace OHOS::Security::AccessToken;

extern void MockGetOsAccountLocalIdFromUid(bool mockRet, uint8_t mockCase = 0);

namespace OHOS {
namespace Notification {

extern void MockIsSystemApp(bool isSystemApp);
extern void MockIsVerfyPermisson(bool isVerify);
extern void MockGetTokenTypeFlag(ATokenTypeEnum mockRet);

class AdvancedNotificationPublishTest : public testing::Test {
public:
    void SetUp() override
    {
        MockIsSystemApp(true);
        MockIsVerfyPermisson(true);
    }
    void TearDown() override {}
};

static sptr<AdvancedNotificationService> GetService()
{
    return new AdvancedNotificationService();
}

static void DrainReportCache()
{
    // ExecuteCacheList publishes only the front entry per call, so drain a bounded number of times.
    constexpr int32_t MAX_DRAIN_TIMES = 64;
    for (int32_t i = 0; i < MAX_DRAIN_TIMES; ++i) {
        NotificationAnalyticsUtil::ExecuteCacheList();
    }
}

/**
 * @tc.name: CheckNotificationRequest_NullRequest_00001
 * @tc.desc: Test CheckNotificationRequest with nullptr request
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, CheckNotificationRequest_NullRequest_00001, Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> nullRequest = nullptr;
    
    auto result = service->CheckNotificationRequest(nullRequest);
    EXPECT_NE(result, ERR_OK);
}

/**
 * @tc.name: SetControlFlagsByFlags_NullRequest_00001
 * @tc.desc: Test SetControlFlagsByFlags with nullptr request
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, SetControlFlagsByFlags_NullRequest_00001, Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> nullRequest = nullptr;
    
    service->SetControlFlagsByFlags(nullRequest);
    EXPECT_EQ(nullRequest, nullptr);
}

/**
 * @tc.name: SetControlFlagsByFlags_NullFlags_00001
 * @tc.desc: Test SetControlFlagsByFlags with request without flags
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, SetControlFlagsByFlags_NullFlags_00001, Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    
    service->SetControlFlagsByFlags(request);
    EXPECT_NE(request, nullptr);
}

/**
 * @tc.name: SetIsFromSAToExtendInfo_NullRequest_00001
 * @tc.desc: Test SetIsFromSAToExtendInfo with nullptr request
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, SetIsFromSAToExtendInfo_NullRequest_00001, Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> nullRequest = nullptr;
    
    service->SetIsFromSAToExtendInfo(nullRequest);
    EXPECT_EQ(nullRequest, nullptr);
}

/**
 * @tc.name: SetIsFromSAToExtendInfo_NullExtendInfo_00001
 * @tc.desc: Test SetIsFromSAToExtendInfo with nullptr extendInfo
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, SetIsFromSAToExtendInfo_NullExtendInfo_00001, Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    
    service->SetIsFromSAToExtendInfo(request);
    EXPECT_NE(request, nullptr);
}

/**
 * @tc.name: SetIsFromIndirectProxyToExtendInfo_NullRequestAndExtendInfo_00001
 * @tc.desc: Test SetIsFromIndirectProxyToExtendInfo ignores a null request safely, and creates a new
 *           extendInfo stamped with the indirect-proxy marker for a request without extendInfo.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, SetIsFromIndirectProxyToExtendInfo_NullRequestAndExtendInfo_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    service->SetIsFromIndirectProxyToExtendInfo(nullptr);

    sptr<NotificationRequest> request = new NotificationRequest();
    EXPECT_EQ(request->GetExtendInfo(), nullptr);
    service->SetIsFromIndirectProxyToExtendInfo(request);
    ASSERT_NE(request->GetExtendInfo(), nullptr);
    EXPECT_EQ(request->GetExtendInfo()->GetStringParam(EXTENDINFO_PUBLISH_FOR_INDIRECT_PROXY), "1");
    EXPECT_TRUE(service->IsSnoozeNotificationFromIndirectProxy(request));
}

/**
 * @tc.name: SetIsFromIndirectProxyToExtendInfo_PreserveExistingExtendInfo_00001
 * @tc.desc: Test SetIsFromIndirectProxyToExtendInfo reuses the existing extendInfo object, keeps its
 *           params and stamps the indirect-proxy marker.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, SetIsFromIndirectProxyToExtendInfo_PreserveExistingExtendInfo_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam(EXTENDINFO_PUBLISH_BY_SA, AAFwk::String::Box("0"));
    request->SetExtendInfo(extendInfo);

    service->SetIsFromIndirectProxyToExtendInfo(request);
    EXPECT_EQ(request->GetExtendInfo(), extendInfo);
    EXPECT_EQ(request->GetExtendInfo()->GetStringParam(EXTENDINFO_PUBLISH_BY_SA), "0");
    EXPECT_EQ(request->GetExtendInfo()->GetStringParam(EXTENDINFO_PUBLISH_FOR_INDIRECT_PROXY), "1");
}

static bool IsNonSystemAppFlagSet(const sptr<NotificationRequest> &request)
{
    if (request == nullptr || request->GetExtendInfo() == nullptr) {
        return false;
    }
    auto boolean = AAFwk::IBoolean::Query(request->GetExtendInfo()->GetParam(EXTENDINFO_PUBLISH_BY_NON_SYSTEM_APP));
    return boolean != nullptr && AAFwk::Boolean::Unbox(boolean);
}

/**
 * @tc.name: SetPublishByNonSystemAppToExtendInfo_NullRequest_00001
 * @tc.desc: Test SetPublishByNonSystemAppToExtendInfo ignores a null request safely
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, SetPublishByNonSystemAppToExtendInfo_NullRequest_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> nullRequest = nullptr;

    service->SetPublishByNonSystemAppToExtendInfo(nullRequest);
    EXPECT_EQ(nullRequest, nullptr);
}

/**
 * @tc.name: SetPublishByNonSystemAppToExtendInfo_NonSystemApp_00001
 * @tc.desc: Test SetPublishByNonSystemAppToExtendInfo stamps the flag on a request which is not published by a
 *           system app and creates the extendInfo for it
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, SetPublishByNonSystemAppToExtendInfo_NonSystemApp_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    EXPECT_EQ(request->GetExtendInfo(), nullptr);

    service->SetPublishByNonSystemAppToExtendInfo(request);
    EXPECT_TRUE(IsNonSystemAppFlagSet(request));
}

/**
 * @tc.name: SetPublishByNonSystemAppToExtendInfo_SystemApp_00001
 * @tc.desc: Test SetPublishByNonSystemAppToExtendInfo leaves a request published by a system app untouched
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, SetPublishByNonSystemAppToExtendInfo_SystemApp_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetIsSystemApp(true);

    service->SetPublishByNonSystemAppToExtendInfo(request);
    EXPECT_EQ(request->GetExtendInfo(), nullptr);
}

/**
 * @tc.name: SetPublishByNonSystemAppToExtendInfo_PreserveExistingExtendInfo_00001
 * @tc.desc: Test SetPublishByNonSystemAppToExtendInfo reuses the existing extendInfo object, keeps its params
 *           and stamps the flag
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, SetPublishByNonSystemAppToExtendInfo_PreserveExistingExtendInfo_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam(EXTENDINFO_PUBLISH_BY_SA, AAFwk::String::Box("0"));
    request->SetExtendInfo(extendInfo);

    service->SetPublishByNonSystemAppToExtendInfo(request);
    EXPECT_EQ(request->GetExtendInfo(), extendInfo);
    EXPECT_EQ(request->GetExtendInfo()->GetStringParam(EXTENDINFO_PUBLISH_BY_SA), "0");
    EXPECT_TRUE(IsNonSystemAppFlagSet(request));
}

/**
 * @tc.name: SetIsAgentControllerToExtendInfo_NullRequest_00001
 * @tc.desc: Test SetIsAgentControllerToExtendInfo ignores a null request safely.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, SetIsAgentControllerToExtendInfo_NullRequest_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    service->SetIsAgentControllerToExtendInfo(nullptr, true);
    EXPECT_TRUE(true);
}

/**
 * @tc.name: SetIsAgentControllerToExtendInfo_SetMarker_00001
 * @tc.desc: Test SetIsAgentControllerToExtendInfo stamps the publish-time agent-controller state
 *           into extendInfo, reuses an existing extendInfo object and keeps its params, and the
 *           snooze reader detects both the "1" and "0" states.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, SetIsAgentControllerToExtendInfo_SetMarker_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    EXPECT_EQ(request->GetExtendInfo(), nullptr);
    service->SetIsAgentControllerToExtendInfo(request, true);
    ASSERT_NE(request->GetExtendInfo(), nullptr);
    EXPECT_EQ(request->GetExtendInfo()->GetStringParam(EXTENDINFO_PUBLISH_BY_AGENT_CONTROLLER), "1");
    EXPECT_TRUE(service->IsSnoozeNotificationFromAgentController(request));

    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam(EXTENDINFO_PUBLISH_BY_SA, AAFwk::String::Box("0"));
    request->SetExtendInfo(extendInfo);
    service->SetIsAgentControllerToExtendInfo(request, false);
    EXPECT_EQ(request->GetExtendInfo(), extendInfo);
    EXPECT_EQ(request->GetExtendInfo()->GetStringParam(EXTENDINFO_PUBLISH_BY_SA), "0");
    EXPECT_EQ(request->GetExtendInfo()->GetStringParam(EXTENDINFO_PUBLISH_BY_AGENT_CONTROLLER), "0");
    EXPECT_FALSE(service->IsSnoozeNotificationFromAgentController(request));
}

/**
 * @tc.name: GrantSoundPermission_NullRequest_00001
 * @tc.desc: Test GrantSoundPermission with nullptr request
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, GrantSoundPermission_NullRequest_00001, Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> nullRequest = nullptr;
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("testBundle", 100);
    
    auto result = service->GrantSoundPermission(nullRequest, bundle);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: GrantSoundPermission_NullBundleOption_00001
 * @tc.desc: Test GrantSoundPermission with nullptr bundleOption
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, GrantSoundPermission_NullBundleOption_00001, Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    sptr<NotificationBundleOption> nullBundle = nullptr;
    
    auto result = service->GrantSoundPermission(request, nullBundle);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: GrantSoundPermission_EmptySoundPath_00001
 * @tc.desc: Test GrantSoundPermission with empty soundPath
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, GrantSoundPermission_EmptySoundPath_00001, Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSound("");
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("testBundle", 100);
    
    auto result = service->GrantSoundPermission(request, bundle);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.name: UpdateNotificationTimerByUid_NonSystemService_00001
 * @tc.desc: Test UpdateNotificationTimerByUid with non-system service
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest,
    UpdateNotificationTimerByUid_NonSystemService_00001, Function | SmallTest | Level1)
{
    MockIsSystemApp(false);
    auto service = GetService();
    
    auto result = service->UpdateNotificationTimerByUid(100, 1);
    EXPECT_NE(result, ERR_OK);
}

/**
 * @tc.name: BuildRequestWithUri_NullRequest_00001
 * @tc.desc: Test BuildRequestWithUri with nullptr request
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, BuildRequestWithUri_NullRequest_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> nullRequest = nullptr;

    auto result = service->BuildRequestWithUri(nullRequest);
    EXPECT_EQ(result.GetRefPtr(), nullptr);
}

/**
 * @tc.name: BuildRequestWithUri_NullAdditionalData_00001
 * @tc.desc: Test BuildRequestWithUri with nullptr additionalData
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, BuildRequestWithUri_NullAdditionalData_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();

    auto result = service->BuildRequestWithUri(request);
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->GetAdditionalData(), nullptr);
}

/**
 * @tc.name: BuildRequestWithUri_NullWantAgent_00001
 * @tc.desc: Test BuildRequestWithUri with nullptr wantAgent
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, BuildRequestWithUri_NullWantAgent_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    auto additionalData = std::make_shared<AAFwk::WantParams>();
    request->SetAdditionalData(additionalData);

    auto result = service->BuildRequestWithUri(request);
    ASSERT_NE(result, nullptr);
    EXPECT_FALSE(additionalData->HasParam("ohos.notificationManager.wantUri"));
    auto resultData = result->GetAdditionalData();
    ASSERT_NE(resultData, nullptr);
    EXPECT_TRUE(resultData->HasParam("ohos.notificationManager.wantUri"));
}

/**
 * @tc.name: CheckNotificationRequest_PublishDelayTimeTooLarge_00001
 * @tc.desc: Test CheckNotificationRequest with publishDelayTime > MAX_PUBLISH_DELAY_TIME
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest,
    CheckNotificationRequest_PublishDelayTimeTooLarge_00001, Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();

    request->SetPublishDelayTime(MAX_PUBLISH_DELAY_TIME + 1);

    auto result = service->CheckNotificationRequest(request);
    EXPECT_EQ(result, ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: PublishContinuousTaskNotification_GetOsAccountFailed_00001
 * @tc.desc: Test PublishContinuousTaskNotification returns early when GetOsAccountLocalIdFromUid fails
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest,
    PublishContinuousTaskNotification_GetOsAccountFailed_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_NATIVE);
    MockGetOsAccountLocalIdFromUid(false, 1); // resolution fails
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();

    auto result = service->PublishContinuousTaskNotification(request);
    EXPECT_EQ(result, ERR_ANS_INNER_GET_ACTIVE_USER_FAILED); // resolution failure is rejected
    EXPECT_EQ(request->GetCreatorUserId(), SUBSCRIBE_USER_INIT); // creatorUserId is not set

    MockGetOsAccountLocalIdFromUid(true, 0);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
}

/**
 * @tc.name: PublishContinuousTaskNotification_InvalidUserId_00001
 * @tc.desc: Test PublishContinuousTaskNotification returns early when resolved userId is invalid
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest,
    PublishContinuousTaskNotification_InvalidUserId_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_NATIVE);
    MockGetOsAccountLocalIdFromUid(true, 1); // mock invalid userId (-2)
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();

    auto result = service->PublishContinuousTaskNotification(request);
    EXPECT_EQ(result, ERR_ANS_INNER_GET_ACTIVE_USER_FAILED); // invalid resolved userId is rejected
    EXPECT_EQ(request->GetCreatorUserId(), SUBSCRIBE_USER_INIT); // creatorUserId is not set

    MockGetOsAccountLocalIdFromUid(true, 0);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
}

/**
 * @tc.name: GrantSoundPermission_GetOsAccountFailed_00001
 * @tc.desc: Test GrantSoundPermission returns false when GetOsAccountLocalIdFromUid fails
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, GrantSoundPermission_GetOsAccountFailed_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSound("uri::com.test.bundle/files/sound.mp3");
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("testBundle", 100);

    MockGetOsAccountLocalIdFromUid(false, 0); // resolution fails
    auto result = service->GrantSoundPermission(request, bundle);
    EXPECT_FALSE(result); // resolution failure is rejected
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: GrantSoundPermission_InvalidUserId_00001
 * @tc.desc: Test GrantSoundPermission returns false when resolved userId is invalid (< 0)
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, GrantSoundPermission_InvalidUserId_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSound("uri::com.test.bundle/files/sound.mp3");
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("testBundle", 100);

    MockGetOsAccountLocalIdFromUid(true, 1); // mock invalid userId (-2)
    auto result = service->GrantSoundPermission(request, bundle);
    EXPECT_FALSE(result); // invalid resolved userId is rejected
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: CheckNotificationRequest_UserDeletableOnly_00001
 * @tc.desc: Test CheckNotificationRequest downgrades userDeletableOnly for unprivileged caller
 * @tc.type: FUNC
 * @tc.require: issue#4424
 */
HWTEST_F(AdvancedNotificationPublishTest, CheckNotificationRequest_UserDeletableOnly_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();

    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_NATIVE);
    MockIsVerfyPermisson(true);
    request->SetUserDeletableOnly(true);
    EXPECT_EQ(service->CheckNotificationRequest(request), ERR_OK);
    EXPECT_TRUE(request->IsUserDeletableOnly());

    MockIsVerfyPermisson(false);
    request->SetUserDeletableOnly(true);
    EXPECT_EQ(service->CheckNotificationRequest(request), ERR_OK);
    EXPECT_FALSE(request->IsUserDeletableOnly());

    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsVerfyPermisson(true);
    request->SetUserDeletableOnly(true);
    EXPECT_EQ(service->CheckNotificationRequest(request), ERR_OK);
    EXPECT_FALSE(request->IsUserDeletableOnly());

    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
}

/**
 * @tc.name: ResetIdentityInfoForNonSystemApp_NullRequest_00001
 * @tc.desc: Test ResetIdentityInfoForNonSystemApp with nullptr request
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, ResetIdentityInfoForNonSystemApp_NullRequest_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> nullRequest = nullptr;
 
    service->ResetIdentityInfoForNonSystemApp(nullRequest, false, false);
    EXPECT_EQ(nullRequest, nullptr);
}
 
/**
 * @tc.name: ResetIdentityInfoForNonSystemApp_ResetForgedOwnerInfo_00001
 * @tc.desc: Test ResetIdentityInfoForNonSystemApp resets forged owner uid/bundleName to default
 *           values but keeps ownerUserId, which alone does not identify another bundle.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, ResetIdentityInfoForNonSystemApp_ResetForgedOwnerInfo_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerUid(200); // forged ownerUid, e.g. uid of the victim app
    request->SetOwnerBundleName("com.victim.bundle"); // forged ownerBundleName
    request->SetOwnerUserId(100); // ownerUserId is kept, not reset
 
    service->ResetIdentityInfoForNonSystemApp(request, false, false);
    EXPECT_EQ(request->GetOwnerUid(), DEFAULT_UID);
    EXPECT_TRUE(request->GetOwnerBundleName().empty());
    EXPECT_EQ(request->GetOwnerUserId(), 100);
}
 
/**
 * @tc.name: ResetIdentityInfoForNonSystemApp_DefaultValueNotChanged_00001
 * @tc.desc: Test ResetIdentityInfoForNonSystemApp keeps default owner info unchanged
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, ResetIdentityInfoForNonSystemApp_DefaultValueNotChanged_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
 
    service->ResetIdentityInfoForNonSystemApp(request, false, false);
    EXPECT_EQ(request->GetOwnerUid(), DEFAULT_UID);
    EXPECT_TRUE(request->GetOwnerBundleName().empty());
    EXPECT_EQ(request->GetOwnerUserId(), SUBSCRIBE_USER_INIT);
}
 
/**
 * @tc.name: ResetIdentityInfoForNonSystemApp_PartialForged_00001
 * @tc.desc: Test ResetIdentityInfoForNonSystemApp only resets the forged field
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, ResetIdentityInfoForNonSystemApp_PartialForged_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerUid(200); // only ownerUid is forged
 
    service->ResetIdentityInfoForNonSystemApp(request, false, false);
    EXPECT_EQ(request->GetOwnerUid(), DEFAULT_UID);
    EXPECT_TRUE(request->GetOwnerBundleName().empty());
    EXPECT_EQ(request->GetOwnerUserId(), SUBSCRIBE_USER_INIT);
}
 
/**
 * @tc.name: ResetIdentityInfoForNonSystemApp_ResetForgedCreatorInfo_00001
 * @tc.desc: Test ResetIdentityInfoForNonSystemApp resets forged creator uid/bundleName to default
 *           values but keeps creatorUserId. Creator fields are restored from IPC parcels and must
 *           be controlled the same way as owner fields, otherwise a non-system client could spoof
 *           creatorBundleName and pollute per-bundle statistics.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, ResetIdentityInfoForNonSystemApp_ResetForgedCreatorInfo_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetCreatorUid(300); // forged creatorUid, e.g. uid of the victim app
    request->SetCreatorBundleName("com.victim.bundle"); // forged creatorBundleName
    request->SetCreatorUserId(100); // creatorUserId is kept, not reset
 
    service->ResetIdentityInfoForNonSystemApp(request, false, false);
    EXPECT_EQ(request->GetCreatorUid(), DEFAULT_UID);
    EXPECT_TRUE(request->GetCreatorBundleName().empty());
    EXPECT_EQ(request->GetCreatorUserId(), 100);
}
 
/**
 * @tc.name: ResetIdentityInfoForNonSystemApp_KeepIdentityForSystemApp_00001
 * @tc.desc: Test ResetIdentityInfoForNonSystemApp keeps owner/creator identity when the caller is
 *           a system app, so that agent/proxy publish capability is not broken by the reset.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, ResetIdentityInfoForNonSystemApp_KeepIdentityForSystemApp_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerUid(200); // owner specified by trusted agent
    request->SetOwnerBundleName("com.proxied.bundle");
    request->SetCreatorUid(300);
    request->SetCreatorBundleName("com.agent.bundle");
 
    service->ResetIdentityInfoForNonSystemApp(request, true, false);
    // identity kept: system app is exempt from the reset
    EXPECT_EQ(request->GetOwnerUid(), 200);
    EXPECT_EQ(request->GetOwnerBundleName(), "com.proxied.bundle");
    EXPECT_EQ(request->GetCreatorUid(), 300);
    EXPECT_EQ(request->GetCreatorBundleName(), "com.agent.bundle");
}
 
/**
 * @tc.name: ResetIdentityInfoForNonSystemApp_KeepIdentityForSubsystem_00001
 * @tc.desc: Test ResetIdentityInfoForNonSystemApp keeps owner/creator identity when the caller is
 *           a subsystem (native token), matching the system-app exemption.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, ResetIdentityInfoForNonSystemApp_KeepIdentityForSubsystem_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerUid(200);
    request->SetOwnerBundleName("com.proxied.bundle");
    request->SetOwnerUserId(100);
 
    service->ResetIdentityInfoForNonSystemApp(request, false, true);
    // identity kept: subsystem is exempt from the reset
    EXPECT_EQ(request->GetOwnerUid(), 200);
    EXPECT_EQ(request->GetOwnerBundleName(), "com.proxied.bundle");
    EXPECT_EQ(request->GetOwnerUserId(), 100);
}
 
/**
 * @tc.name: CheckNotificationRequest_ResetForgedIdentityForNonSystemApp_00001
 * @tc.desc: Test CheckNotificationRequest resets forged owner/creator uid/bundleName for a
 *           non-system app before entering the publish flow, so that early failure-reporting
 *           branches can no longer forward a spoofed bundle name to analytics, while
 *           ownerUserId/creatorUserId are kept.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, CheckNotificationRequest_ResetForgedIdentityForNonSystemApp_00001,
    Function | SmallTest | Level1)
{
    MockIsSystemApp(false); // non-system app
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID); // non-native token
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerUid(200);
    request->SetOwnerBundleName("com.victim.bundle");
    request->SetOwnerUserId(100);
    request->SetCreatorUid(300);
    request->SetCreatorBundleName("com.victim.bundle");
    request->SetCreatorUserId(101);
 
    auto result = service->CheckNotificationRequest(request);
    EXPECT_EQ(result, ERR_OK);
    // owner identity reset, ownerUserId kept
    EXPECT_EQ(request->GetOwnerUid(), DEFAULT_UID);
    EXPECT_TRUE(request->GetOwnerBundleName().empty());
    EXPECT_EQ(request->GetOwnerUserId(), 100);
    // creator identity reset, creatorUserId kept
    EXPECT_EQ(request->GetCreatorUid(), DEFAULT_UID);
    EXPECT_TRUE(request->GetCreatorBundleName().empty());
    EXPECT_EQ(request->GetCreatorUserId(), 101);
    MockIsSystemApp(true); // restore mock for subsequent tests
}
 
/**
 * @tc.name: CheckNotificationRequest_KeepIdentityForSystemApp_00001
 * @tc.desc: Test CheckNotificationRequest keeps owner/creator identity for a system app, so that
 *           agent/proxy publish capability (owner specified by a trusted system component) is not
 *           broken by the anti-spoofing reset.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, CheckNotificationRequest_KeepIdentityForSystemApp_00001,
    Function | SmallTest | Level1)
{
    MockIsSystemApp(true); // system app
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP); // HAP token, so IsSystemApp() consults the system-app mock
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerUid(200);
    request->SetOwnerBundleName("com.proxied.bundle"); // owner specified by trusted agent
    request->SetCreatorBundleName("com.agent.bundle");

    auto result = service->CheckNotificationRequest(request);
    EXPECT_EQ(result, ERR_OK);
    // identity kept: system app is exempt from the reset
    EXPECT_EQ(request->GetOwnerUid(), 200);
    EXPECT_EQ(request->GetOwnerBundleName(), "com.proxied.bundle");
    EXPECT_EQ(request->GetCreatorBundleName(), "com.agent.bundle");
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID); // restore mock for subsequent tests
}

/**
 * @tc.name: CheckNotificationRequest_DropForgedIsFromAccountForNonSystemApp_00001
 * @tc.desc: Test the precondition of the Publish order (CheckNotificationRequest, then
 *           SetIsFromSAToExtendInfo): for a non-system app the client extendInfo carrying
 *           isFromAccount is dropped and the forged identity is reset first, so that
 *           SetIsFromSAToExtendInfo no longer enters its isFromAccount permission branch and only
 *           stamps the server-owned flag.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest,
    CheckNotificationRequest_DropForgedIsFromAccountForNonSystemApp_00001, Function | SmallTest | Level1)
{
    MockIsSystemApp(false); // non-system app
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID); // non-native token
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam(EXTENDINFO_IS_FROM_ACCOUNT, AAFwk::Boolean::Box(true));
    request->SetExtendInfo(extendInfo);
    request->SetOwnerBundleName("com.victim.bundle");
    request->SetCreatorBundleName("com.victim.bundle");

    // Same sequence as Publish: sanitize first, then stamp the SA flag.
    EXPECT_EQ(service->CheckNotificationRequest(request), ERR_OK);
    EXPECT_EQ(request->GetExtendInfo(), nullptr); // client extendInfo dropped
    service->SetIsFromSAToExtendInfo(request);

    // isFromAccount is gone, so the permission branch and its analytics report are not entered.
    EXPECT_FALSE(service->IsFromAccountNotification(request));
    auto outExtendInfo = request->GetExtendInfo();
    ASSERT_NE(outExtendInfo, nullptr);
    EXPECT_FALSE(outExtendInfo->HasParam(EXTENDINFO_IS_FROM_ACCOUNT));
    EXPECT_EQ(outExtendInfo->GetStringParam("notification_publish_by_sa"), "0");
    // forged identity was reset before the SA flag was stamped
    EXPECT_TRUE(request->GetOwnerBundleName().empty());
    EXPECT_TRUE(request->GetCreatorBundleName().empty());
    MockIsSystemApp(true); // restore mock for subsequent tests
}

/**
 * @tc.name: IsLiveViewSlotWithNonLiveViewContent_00001
 * @tc.desc: Test IsLiveViewSlotWithNonLiveViewContent: true only when the slot is LIVE_VIEW and the
 *           content is neither a common live view nor a local live view.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, IsLiveViewSlotWithNonLiveViewContent_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    EXPECT_FALSE(service->IsLiveViewSlotWithNonLiveViewContent(nullptr));

    sptr<NotificationRequest> liveView = new NotificationRequest();
    liveView->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    liveView->SetContent(std::make_shared<NotificationContent>(std::make_shared<NotificationLiveViewContent>()));
    EXPECT_FALSE(service->IsLiveViewSlotWithNonLiveViewContent(liveView));

    sptr<NotificationRequest> localLiveView = new NotificationRequest();
    localLiveView->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    localLiveView->SetContent(
        std::make_shared<NotificationContent>(std::make_shared<NotificationLocalLiveViewContent>()));
    EXPECT_FALSE(service->IsLiveViewSlotWithNonLiveViewContent(localLiveView));

    sptr<NotificationRequest> normalInLiveViewSlot = new NotificationRequest();
    normalInLiveViewSlot->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    normalInLiveViewSlot->SetContent(
        std::make_shared<NotificationContent>(std::make_shared<NotificationNormalContent>()));
    EXPECT_TRUE(service->IsLiveViewSlotWithNonLiveViewContent(normalInLiveViewSlot));

    sptr<NotificationRequest> normal = new NotificationRequest();
    normal->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    normal->SetContent(std::make_shared<NotificationContent>(std::make_shared<NotificationNormalContent>()));
    EXPECT_FALSE(service->IsLiveViewSlotWithNonLiveViewContent(normal));

    sptr<NotificationRequest> noContent = new NotificationRequest(); // content type NONE
    noContent->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    EXPECT_TRUE(service->IsLiveViewSlotWithNonLiveViewContent(noContent));
}

/**
 * @tc.name: ReportLiveViewSlotWithNonLiveViewContent_Skip_00001
 * @tc.desc: Test ReportLiveViewSlotWithNonLiveViewContent does not report when the publish failed or
 *           when the slot and the content match.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, ReportLiveViewSlotWithNonLiveViewContent_Skip_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> normalInLiveViewSlot = new NotificationRequest();
    normalInLiveViewSlot->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    normalInLiveViewSlot->SetContent(
        std::make_shared<NotificationContent>(std::make_shared<NotificationNormalContent>()));
    // the publish flow failed: not reported
    service->ReportLiveViewSlotWithNonLiveViewContent(normalInLiveViewSlot, ERR_ANS_INNER_INVALID_PARAM);

    sptr<NotificationRequest> liveView = new NotificationRequest();
    liveView->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    liveView->SetContent(std::make_shared<NotificationContent>(std::make_shared<NotificationLiveViewContent>()));
    // slot and content match: not reported
    service->ReportLiveViewSlotWithNonLiveViewContent(liveView, ERR_OK);
    // null request: not reported
    service->ReportLiveViewSlotWithNonLiveViewContent(nullptr, ERR_OK);
}

/**
 * @tc.name: ReportLiveViewSlotWithNonLiveViewContent_Report_00001
 * @tc.desc: Test ReportLiveViewSlotWithNonLiveViewContent reports a modify event of scene 1 / branch 5
 *           with the same fields as the SCENE_4 / BRANCH_16 point when the notification was published.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, ReportLiveViewSlotWithNonLiveViewContent_Report_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->SetContent(std::make_shared<NotificationContent>(std::make_shared<NotificationNormalContent>()));
    request->SetNotificationId(100);
    request->SetCreatorUid(200);
    request->SetCreatorBundleName("com.test.creator");
    request->SetOwnerUid(300);
    request->SetOwnerBundleName("com.test.owner");
    std::string expectedDetail = "type unmatch, cuid:" + std::to_string(IPCSkeleton::GetCallingAppUid()) +
        ", ct:" + std::to_string(static_cast<int32_t>(NotificationContent::Type::BASIC_TEXT)) +
        ", id:100, crUid:200, crBn:com.test.creator, owUid:300, owBn:com.test.owner";
    DrainReportCache();
    ResetPublishCommonEventCount();

    service->ReportLiveViewSlotWithNonLiveViewContent(request, ERR_OK);
    NotificationAnalyticsUtil::ExecuteCacheList();

    EXPECT_EQ(GetPublishCommonEventCount(), 1);
    EventFwk::Want want = GetLastPublishedWant();
    EXPECT_EQ(want.GetIntParam("slotType", -1), static_cast<int>(NotificationConstant::SlotType::LIVE_VIEW));
    std::string extraInfo = want.GetStringParam("extraInfo");
    EXPECT_NE(extraInfo.find("\"scene\":1"), std::string::npos);
    EXPECT_NE(extraInfo.find("\"branch\":5"), std::string::npos);
    EXPECT_NE(extraInfo.find(expectedDetail), std::string::npos);
}

/**
 * @tc.name: ReportSystemLiveViewPublish_Skip_00001
 * @tc.desc: Test ReportSystemLiveViewPublish does not report when the publish failed or when the
 *           content type is not LOCAL_LIVE_VIEW.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, ReportSystemLiveViewPublish_Skip_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    DrainReportCache();
    ResetPublishCommonEventCount();

    sptr<NotificationRequest> systemLiveView = new NotificationRequest();
    systemLiveView->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    systemLiveView->SetContent(
        std::make_shared<NotificationContent>(std::make_shared<NotificationLocalLiveViewContent>()));
    // the publish flow failed: not reported
    service->ReportSystemLiveViewPublish(systemLiveView, ERR_ANS_INNER_INVALID_PARAM);
    // null request: not reported
    service->ReportSystemLiveViewPublish(nullptr, ERR_OK);

    sptr<NotificationRequest> commonLiveView = new NotificationRequest();
    commonLiveView->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    commonLiveView->SetContent(std::make_shared<NotificationContent>(std::make_shared<NotificationLiveViewContent>()));
    // content type is LIVE_VIEW instead of LOCAL_LIVE_VIEW: not reported
    service->ReportSystemLiveViewPublish(commonLiveView, ERR_OK);

    NotificationAnalyticsUtil::ExecuteCacheList();
    EXPECT_EQ(GetPublishCommonEventCount(), 0);
}

/**
 * @tc.name: ReportSystemLiveViewPublish_Report_00001
 * @tc.desc: Test ReportSystemLiveViewPublish reports a modify event of scene 1 / branch 33 that
 *           records who published the system live view.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationPublishTest, ReportSystemLiveViewPublish_Report_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->SetContent(
        std::make_shared<NotificationContent>(std::make_shared<NotificationLocalLiveViewContent>()));
    request->SetNotificationId(100);
    request->SetCreatorUid(200);
    request->SetCreatorBundleName("com.test.creator");
    request->SetOwnerUid(300);
    request->SetOwnerBundleName("com.test.owner");
    std::string expectedDetail = "sysLiveView published, cuid:" + std::to_string(IPCSkeleton::GetCallingAppUid()) +
        ", ct:" + std::to_string(static_cast<int32_t>(NotificationContent::Type::LOCAL_LIVE_VIEW)) +
        ", id:100, crUid:200, crBn:com.test.creator, owUid:300, owBn:com.test.owner";
    DrainReportCache();
    ResetPublishCommonEventCount();

    service->ReportSystemLiveViewPublish(request, ERR_OK);
    NotificationAnalyticsUtil::ExecuteCacheList();

    EXPECT_EQ(GetPublishCommonEventCount(), 1);
    EventFwk::Want want = GetLastPublishedWant();
    EXPECT_EQ(want.GetIntParam("slotType", -1), static_cast<int>(NotificationConstant::SlotType::LIVE_VIEW));
    std::string extraInfo = want.GetStringParam("extraInfo");
    EXPECT_NE(extraInfo.find("\"scene\":1"), std::string::npos);
    EXPECT_NE(extraInfo.find("\"branch\":33"), std::string::npos);
    EXPECT_NE(extraInfo.find(expectedDetail), std::string::npos);
}

}  // namespace Notification
}  // namespace OHOS