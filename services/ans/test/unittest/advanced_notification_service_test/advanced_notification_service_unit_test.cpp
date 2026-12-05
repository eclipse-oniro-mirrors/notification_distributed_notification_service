/*
 * Copyright (c) 2021-2024 Huawei Device Co., Ltd.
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

#include <thread>
#include "singleton.h"
#include "gtest/gtest.h"

#define private public

#include "advanced_notification_service.h"
#include "advanced_notification_reminder_flags_service.h"
#include "ans_service_errors.h"
#include "advanced_datashare_helper.h"
#include "notification_check_request.h"

#include "ans_ut_constant.h"
#include "mock_ipc_skeleton.h"
#include "mock_bundle_mgr.h"
#include "mock_accesstoken_kit.h"
#include "mock_time_service_client.h"
#include "mock_common_event_manager.h"
#include "mock_datashare.h"
#include "mock_notification_request.h"
#include "mock_notification_rdb_data_mgr.h"

#include "bool_wrapper.h"
#include "string_wrapper.h"
#include "int_wrapper.h"
#include "iremote_broker.h"
#include "long_wrapper.h"
#include "notification_live_view_content.h"
#include "notification_content.h"
#include "want_params.h"
#include "mock_push_callback_stub.h"
#include "advanced_notdisturb_enabled_observer.h"
#include "advanced_notdisturb_white_list_observer.h"
#include "system_event_observer.h"
#include "notification_preferences.h"
#include "common_event_support.h"
#include "common_event_data.h"
#include "want.h"

extern void MockQueryForgroundOsAccountId(bool mockRet, uint8_t mockCase);
extern void MockIsOsAccountExists(bool mockRet);
extern void MockEncrypt(bool mockRet);
extern void MockGetOsAccountLocalIdFromUid(bool mockRet, uint8_t mockCase = 0);
extern void ResetAccountMock();

using namespace testing::ext;
using namespace OHOS::Security::AccessToken;

namespace OHOS {
namespace Notification {
class AdvancedNotificationServiceUnitTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

private:
    static sptr<AdvancedNotificationService> advancedNotificationService_;
};

sptr<AdvancedNotificationService> AdvancedNotificationServiceUnitTest::advancedNotificationService_ = nullptr;

void AdvancedNotificationServiceUnitTest::SetUpTestCase() {}

void AdvancedNotificationServiceUnitTest::TearDownTestCase()
{
    sptr<AdvancedNotificationService> instance = AdvancedNotificationService::GetInstance();
    if (instance != nullptr) {
        instance->SelfClean(false);
    }
    BrokerRegistration &registration = BrokerRegistration::Get();
    std::lock_guard<std::mutex> lockGuard(registration.creatorMutex_);
    registration.isUnloading = true;
    registration.objects_.clear();
    registration.creators_.clear();
}

void AdvancedNotificationServiceUnitTest::SetUp()
{
    GTEST_LOG_(INFO) << "SetUp start";

    advancedNotificationService_ = new (std::nothrow) AdvancedNotificationService();

    GTEST_LOG_(INFO) << "SetUp end";
}

void AdvancedNotificationServiceUnitTest::TearDown()
{
    advancedNotificationService_ = nullptr;
    GTEST_LOG_(INFO) << "TearDown";
}

/**
 * @tc.name: PrepareNotificationRequest_100
 * @tc.desc: Test PrepareNotificationRequest when GetClientBundleName returns an empty string.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationRequest_100, Function | SmallTest | Level1)
{
    MockIsNonBundleName(true);

    auto ret = advancedNotificationService_->PrepareNotificationRequest(nullptr);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.name: PrepareNotificationRequest_200
 * @tc.desc: Test PrepareNotificationRequest when request is nullptr.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationRequest_200, Function | SmallTest | Level1)
{
    MockIsNonBundleName(false);

    auto ret = advancedNotificationService_->PrepareNotificationRequest(nullptr);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: PrepareNotificationRequest_300
 * @tc.desc: Test PrepareNotificationRequest when notification is agent notification and  the caller is not subsystem
 *           or system app.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationRequest_300, Function | SmallTest | Level1)
{
    MockIsNonBundleName(false);
    sptr<NotificationRequest> req = new NotificationRequest();
    req->SetIsAgentNotification(true);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);

    auto ret = advancedNotificationService_->PrepareNotificationRequest(req);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: PrepareNotificationRequest_400
 * @tc.desc: Test PrepareNotificationRequest when notification is agent notification and  the caller is without
 *           permission. This test case must be executed in the context of an application to accurately reflect
 *           the scenario, and cannot be run as a standalone sub-system.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationRequest_400, Function | SmallTest | Level1)
{
    MockIsNonBundleName(false);
    sptr<NotificationRequest> req = new NotificationRequest();
    req->SetIsAgentNotification(true);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);

    auto ret = advancedNotificationService_->PrepareNotificationRequest(req);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: PrepareNotificationRequest_500
 * @tc.desc: Test PrepareNotificationRequest when notification is agent notification and  request's
 *           owner userId is not SUBSCRIBE_USER_INIT(-1).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationRequest_500, Function | SmallTest | Level1)
{
    MockIsNonBundleName(false);
    sptr<NotificationRequest> req = new NotificationRequest();
    req->SetIsAgentNotification(true);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    req->SetOwnerUserId(0);

    auto ret = advancedNotificationService_->PrepareNotificationRequest(req);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_ANS_INNER_INVALID_UID);
}

/**
 * @tc.name: PrepareNotificationRequest_600
 * @tc.desc: Test PrepareNotificationRequest when notification is agent notification and  request's
 *           owner userId is SUBSCRIBE_USER_INIT(-1) and owner uid is less than DEFAULT_UID(0).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationRequest_600, Function | SmallTest | Level1)
{
    MockIsNonBundleName(false);
    sptr<NotificationRequest> req = new NotificationRequest();
    req->SetIsAgentNotification(true);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    req->SetOwnerUserId(TEST_SUBSCRIBE_USER_INIT);
    req->SetOwnerUid(-1);

    auto ret = advancedNotificationService_->PrepareNotificationRequest(req);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
}

/**
 * @tc.name: PrepareNotificationRequest_700
 * @tc.desc: Test PrepareNotificationRequest when notification is agent notification and  request's
 *           owner userId is SUBSCRIBE_USER_INIT(-1) and owner uid equals to DEFAULT_UID(0).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationRequest_700, Function | SmallTest | Level1)
{
    MockIsNonBundleName(false);
    sptr<NotificationRequest> req = new NotificationRequest();
    req->SetIsAgentNotification(true);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    req->SetOwnerUserId(TEST_SUBSCRIBE_USER_INIT);
    req->SetOwnerUid(0); // DEFAULT_UID

    auto ret = advancedNotificationService_->PrepareNotificationRequest(req);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_OK);
}

/**
 * @tc.name: PrepareNotificationRequest_800
 * @tc.desc: Test PrepareNotificationRequest when notification is agent notification and  request's
 *           owner userId is not SUBSCRIBE_USER_INIT(-1) and owner uid equals to SYSTEM_APP_UID(100).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationRequest_800, Function | SmallTest | Level1)
{
    MockIsNonBundleName(false);
    sptr<NotificationRequest> req = new NotificationRequest();
    req->SetIsAgentNotification(true);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    req->SetOwnerUserId(TEST_SUBSCRIBE_USER_INIT);
    req->SetOwnerUid(SYSTEM_APP_UID); // SYSTEM_APP_UID

    auto ret = advancedNotificationService_->PrepareNotificationRequest(req);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_OK);
}

/**
 * @tc.name: PrepareNotificationRequest_900
 * @tc.desc: Test PrepareNotificationRequest when notification is not agent notification and uid in
 *           bundleOption of request is less than DEFAULT_UID(0).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationRequest_900, Function | SmallTest | Level1)
{
    MockIsNonBundleName(false);
    sptr<NotificationRequest> req = new NotificationRequest();
    req->SetIsAgentNotification(false);
    std::shared_ptr<NotificationBundleOption> bundleOption =
        std::make_shared<NotificationBundleOption>("bundle", -1);
    req->SetBundleOption(bundleOption);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);

    auto ret = advancedNotificationService_->PrepareNotificationRequest(req);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_ANS_INNER_INVALID_UID);
}

/**
 * @tc.name: PrepareNotificationRequest_1000
 * @tc.desc: Test PrepareNotificationRequest when notification is not agent notification and uid in
 *           bundleOption of request equals to DEFAULT_UID(0).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationRequest_1000, Function | SmallTest | Level1)
{
    MockIsNonBundleName(false);
    sptr<NotificationRequest> req = new NotificationRequest();
    req->SetIsAgentNotification(false);
    std::shared_ptr<NotificationBundleOption> bundleOption =
        std::make_shared<NotificationBundleOption>("bundle", 0);
    req->SetBundleOption(bundleOption);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    req->SetOwnerUserId(0);

    auto ret = advancedNotificationService_->PrepareNotificationRequest(req);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_ANS_INNER_INVALID_UID);
}

/**
 * @tc.name: PrepareNotificationRequest_1100
 * @tc.desc: Test PrepareNotificationRequest when notification is not agent notification and uid in
 *           bundleOption of request equals to DEFAULT_UID(0).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationRequest_1100, Function | SmallTest | Level1)
{
    MockIsNonBundleName(false);
    sptr<NotificationRequest> req = new NotificationRequest();
    req->SetIsAgentNotification(false);
    std::shared_ptr<NotificationBundleOption> bundleOption =
        std::make_shared<NotificationBundleOption>("bundle", SYSTEM_APP_UID);
    req->SetBundleOption(bundleOption);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    req->SetOwnerUserId(SYSTEM_APP_UID);

    auto ret = advancedNotificationService_->PrepareNotificationRequest(req);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_OK);
}

/**
 * @tc.name: PrepareNotificationRequest_1200
 * @tc.desc: Test PrepareNotificationRequest when notification is not agent notification and bundle in
 *           bundleOption of request is empty and uid in bundleOption of request equals to DEFAULT_UID(0).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationRequest_1200, Function | SmallTest | Level1)
{
    MockIsNonBundleName(false);
    sptr<NotificationRequest> req = new NotificationRequest();
    req->SetIsAgentNotification(false);
    std::shared_ptr<NotificationBundleOption> bundleOption =
        std::make_shared<NotificationBundleOption>("", 0);
    req->SetBundleOption(bundleOption);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    req->SetOwnerUserId(0);

    auto ret = advancedNotificationService_->PrepareNotificationRequest(req);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_OK);
}

/**
 * @tc.name: PrepareNotificationRequest_SharedLiveView_GetActiveUserFailed_1300
 * @tc.desc: Test PrepareNotificationRequest when isShared live view and GetCurrentActiveUserId fails.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    PrepareNotificationRequest_SharedLiveView_GetActiveUserFailed_1300, Function | SmallTest | Level1)
{
    MockIsNonBundleName(false);
    sptr<NotificationRequest> req = new NotificationRequest();
    req->SetIsAgentNotification(true);
    req->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    req->SetContent(content);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("isShared", AAFwk::Integer::Box(1));
    req->SetExtendInfo(extendInfo);
    ASSERT_TRUE(req->IsSharedThirdpartyLiveView());
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    MockQueryForgroundOsAccountId(false, 0);

    auto ret = advancedNotificationService_->PrepareNotificationRequest(req);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
    ASSERT_EQ(req->GetOwnerUid(), DEFAULT_UID);
    MockQueryForgroundOsAccountId(true, 0);
}

/**
 * @tc.name: PrepareNotificationRequest_SharedLiveView_Success_1400
 * @tc.desc: Test PrepareNotificationRequest when isShared live view and GetCurrentActiveUserId succeeds.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    PrepareNotificationRequest_SharedLiveView_Success_1400, Function | SmallTest | Level1)
{
    MockIsNonBundleName(false);
    sptr<NotificationRequest> req = new NotificationRequest();
    req->SetIsAgentNotification(true);
    req->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    req->SetContent(content);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("isShared", AAFwk::Integer::Box(1));
    req->SetExtendInfo(extendInfo);
    ASSERT_TRUE(req->IsSharedThirdpartyLiveView());
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    MockQueryForgroundOsAccountId(true, 0);

    auto ret = advancedNotificationService_->PrepareNotificationRequest(req);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_OK);
    ASSERT_EQ(req->GetOwnerUid(), DEFAULT_UID);
    MockQueryForgroundOsAccountId(true, 0);
}

/**
 * @tc.name: PrepareNotificationRequest_SharedLiveView_OwnerUserIdNotExists_1500
 * @tc.desc: Test PrepareNotificationRequest when isShared live view with ownerUserId set but user not exists.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    PrepareNotificationRequest_SharedLiveView_OwnerUserIdNotExists_1500, Function | SmallTest | Level1)
{
    MockIsNonBundleName(false);
    sptr<NotificationRequest> req = new NotificationRequest();
    req->SetIsAgentNotification(true);
    req->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    req->SetContent(content);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("isShared", AAFwk::Integer::Box(1));
    req->SetExtendInfo(extendInfo);
    ASSERT_TRUE(req->IsSharedThirdpartyLiveView());
    constexpr int32_t testOwnerUserId = 101;
    req->SetOwnerUserId(testOwnerUserId);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    MockQueryForgroundOsAccountId(true, 0);
    MockIsOsAccountExists(false);

    auto ret = advancedNotificationService_->PrepareNotificationRequest(req);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_ANS_INNER_INVALID_PARAM);
    ASSERT_EQ(req->GetOwnerUid(), DEFAULT_UID);
    ASSERT_EQ(req->GetOwnerUserId(), testOwnerUserId);
    MockIsOsAccountExists(true);
}

/**
 * @tc.name: PrepareNotificationRequest_SharedLiveView_ValidOwnerUserId_1600
 * @tc.desc: Test PrepareNotificationRequest when isShared live view with valid ownerUserId, userId should be kept.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    PrepareNotificationRequest_SharedLiveView_ValidOwnerUserId_1600, Function | SmallTest | Level1)
{
    MockIsNonBundleName(false);
    sptr<NotificationRequest> req = new NotificationRequest();
    req->SetIsAgentNotification(true);
    req->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    req->SetContent(content);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("isShared", AAFwk::Integer::Box(1));
    req->SetExtendInfo(extendInfo);
    ASSERT_TRUE(req->IsSharedThirdpartyLiveView());
    constexpr int32_t testOwnerUserId = 101;
    req->SetOwnerUserId(testOwnerUserId);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    MockQueryForgroundOsAccountId(true, 0);
    MockIsOsAccountExists(true);

    auto ret = advancedNotificationService_->PrepareNotificationRequest(req);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_OK);
    ASSERT_EQ(req->GetOwnerUid(), DEFAULT_UID);
    ASSERT_EQ(req->GetOwnerUserId(), testOwnerUserId);
    MockIsOsAccountExists(true);
}

/**
 * @tc.name: AssignToNotificationList_100
 * @tc.desc: Test AssignToNotificationList.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, AssignToNotificationList_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    auto ret = advancedNotificationService_->AssignToNotificationList(record);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: AssignToNotificationList_200
 * @tc.desc: Test AssignToNotificationList when NotificationRequest's updateOnly is true but notification ID not exists.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, AssignToNotificationList_200, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetUpdateOnly(true);
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    auto ret = advancedNotificationService_->AssignToNotificationList(record);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
}

/**
 * @tc.name: AssignToNotificationList_300
 * @tc.desc: Test AssignToNotificationList when NotificationRequest's updateOnly is true and notification ID exists.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, AssignToNotificationList_300, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    auto ret = advancedNotificationService_->AssignToNotificationList(record);
    request->SetUpdateOnly(true);

    ret = advancedNotificationService_->AssignToNotificationList(record);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: AssignToNotificationList_400
 * @tc.desc: Test AssignToNotificationList when notification ID exists and notification alerts once.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, AssignToNotificationList_400, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetNotificationId(1);
    request->SetAlertOneTime(true);
    auto flags = std::make_shared<NotificationFlags>();
    request->SetFlags(flags);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    auto ret = advancedNotificationService_->AssignToNotificationList(record);

    ret = advancedNotificationService_->AssignToNotificationList(record);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: AssignToNotificationList_CreateTimeInExtendInfo_00001
 * @tc.desc: Test AssignToNotificationList stores createTime in extendInfo on create.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    AssignToNotificationList_CreateTimeInExtendInfo_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    auto ret = advancedNotificationService_->AssignToNotificationList(record);
    ASSERT_EQ(ret, (int)ERR_OK);

    auto extendInfo = request->GetExtendInfo();
    ASSERT_NE(extendInfo, nullptr);
    EXPECT_TRUE(extendInfo->HasParam(EXTENDINFO_CREATE_TIME));
    auto param = extendInfo->GetParam(EXTENDINFO_CREATE_TIME);
    AAFwk::ILong* iLong = AAFwk::ILong::Query(param);
    ASSERT_NE(iLong, nullptr);
    EXPECT_EQ(AAFwk::Long::Unbox(iLong), request->GetCreateTime());
}

/**
 * @tc.name: AssignToNotificationList_RecoverPreserveCreateTime_00001
 * @tc.desc: Test AssignToNotificationList with isRecover=true resets request createTime to
 *           current time but preserves createTime in extendInfo restored from db.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    AssignToNotificationList_RecoverPreserveCreateTime_00001, Function | SmallTest | Level1)
{
    const int64_t fixedCreateTime = 1718000000000;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetNotificationId(2);
    request->SetCreateTime(fixedCreateTime);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam(EXTENDINFO_CREATE_TIME, AAFwk::Long::Box(static_cast<long>(fixedCreateTime)));
    request->SetExtendInfo(extendInfo);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    auto ret = advancedNotificationService_->AssignToNotificationList(record, true);

    ASSERT_EQ(ret, (int)ERR_OK);
    // request createTime keeps the original reset logic
    EXPECT_GT(request->GetCreateTime(), fixedCreateTime);
    // createTime in extendInfo is preserved from db
    auto newExtendInfo = request->GetExtendInfo();
    ASSERT_NE(newExtendInfo, nullptr);
    EXPECT_TRUE(newExtendInfo->HasParam(EXTENDINFO_CREATE_TIME));
    auto param = newExtendInfo->GetParam(EXTENDINFO_CREATE_TIME);
    AAFwk::ILong* iLong = AAFwk::ILong::Query(param);
    ASSERT_NE(iLong, nullptr);
    EXPECT_EQ(AAFwk::Long::Unbox(iLong), fixedCreateTime);
}

/**
 * @tc.name: AssignToNotificationList_RecoverNoExtendInfoCreateTime_00002
 * @tc.desc: Test AssignToNotificationList with isRecover=true leaves extendInfo untouched
 *           when restored extendInfo has no createTime param.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    AssignToNotificationList_RecoverNoExtendInfoCreateTime_00002, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetNotificationId(3);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("otherParam", AAFwk::String::Box("value"));
    request->SetExtendInfo(extendInfo);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    auto ret = advancedNotificationService_->AssignToNotificationList(record, true);

    ASSERT_EQ(ret, (int)ERR_OK);
    EXPECT_GT(request->GetCreateTime(), 0);
    auto newExtendInfo = request->GetExtendInfo();
    ASSERT_NE(newExtendInfo, nullptr);
    EXPECT_FALSE(newExtendInfo->HasParam(EXTENDINFO_CREATE_TIME));
    EXPECT_TRUE(newExtendInfo->HasParam("otherParam"));
}

/**
 * @tc.name: FillMissingParameters_PreserveCreateTime_00001
 * @tc.desc: Test FillMissingParameters preserves createTime from old request on update.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    FillMissingParameters_PreserveCreateTime_00001, Function | SmallTest | Level1)
{
    const int64_t fixedCreateTime = 1718000000000;
    sptr<NotificationRequest> oldRequest = new (std::nothrow) NotificationRequest();
    auto oldExtendInfo = std::make_shared<AAFwk::WantParams>();
    oldExtendInfo->SetParam(EXTENDINFO_CREATE_TIME,
        AAFwk::Long::Box(static_cast<long>(fixedCreateTime)));
    oldRequest->SetExtendInfo(oldExtendInfo);

    sptr<NotificationRequest> newRequest = new (std::nothrow) NotificationRequest();
    newRequest->FillMissingParameters(oldRequest);

    auto newExtendInfo = newRequest->GetExtendInfo();
    ASSERT_NE(newExtendInfo, nullptr);
    EXPECT_TRUE(newExtendInfo->HasParam(EXTENDINFO_CREATE_TIME));
    auto param = newExtendInfo->GetParam(EXTENDINFO_CREATE_TIME);
    AAFwk::ILong* iLong = AAFwk::ILong::Query(param);
    ASSERT_NE(iLong, nullptr);
    EXPECT_EQ(AAFwk::Long::Unbox(iLong), fixedCreateTime);
}

/**
 * @tc.name: FillMissingParameters_NoCreateTimeInOld_00001
 * @tc.desc: Test FillMissingParameters does not write createTime when old request lacks it.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    FillMissingParameters_NoCreateTimeInOld_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> oldRequest = new (std::nothrow) NotificationRequest();
    auto oldExtendInfo = std::make_shared<AAFwk::WantParams>();
    oldExtendInfo->SetParam("otherParam", AAFwk::String::Box("value"));
    oldRequest->SetExtendInfo(oldExtendInfo);

    sptr<NotificationRequest> newRequest = new (std::nothrow) NotificationRequest();
    newRequest->FillMissingParameters(oldRequest);

    auto newExtendInfo = newRequest->GetExtendInfo();
    if (newExtendInfo != nullptr) {
        EXPECT_FALSE(newExtendInfo->HasParam(EXTENDINFO_CREATE_TIME));
    }
}

/**
 * @tc.name: SetCreateTimeToExtendInfo_00001
 * @tc.desc: Test SetCreateTimeToExtendInfo for nullptr request, null and existing extendInfo.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetCreateTimeToExtendInfo_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->SetCreateTimeToExtendInfo(nullptr, 1000);

    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    advancedNotificationService_->SetCreateTimeToExtendInfo(request, 2000);
    auto extendInfo = request->GetExtendInfo();
    ASSERT_NE(extendInfo, nullptr);
    EXPECT_TRUE(extendInfo->HasParam(EXTENDINFO_CREATE_TIME));

    auto existingExtendInfo = std::make_shared<AAFwk::WantParams>();
    existingExtendInfo->SetParam("existingParam", AAFwk::String::Box("value"));
    request->SetExtendInfo(existingExtendInfo);
    advancedNotificationService_->SetCreateTimeToExtendInfo(request, 3000);
    auto newExtendInfo = request->GetExtendInfo();
    ASSERT_NE(newExtendInfo, nullptr);
    EXPECT_TRUE(newExtendInfo->HasParam(EXTENDINFO_CREATE_TIME));
    EXPECT_TRUE(newExtendInfo->HasParam("existingParam"));
}

/**
 * @tc.name: PrepareNotificationInfoTest_100
 * @tc.desc: Test PrepareNotificationInfo when request is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationInfoTest_100, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundleOption = nullptr;
    auto ret = advancedNotificationService_->PrepareNotificationInfo(nullptr, bundleOption);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: PrepareNotificationInfoTest_200
 * @tc.desc: Test PrepareNotificationInfo when caller is not system app
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationInfoTest_200, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundleOption = nullptr;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::CUSTOM);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);

    auto ret = advancedNotificationService_->PrepareNotificationInfo(request, bundleOption);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: PrepareNotificationInfoTest_300
 * @tc.desc: Test PrepareNotificationInfo when PrepareNotificationRequest failed to check permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationInfoTest_300, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundleOption = nullptr;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetIsAgentNotification(true);
    MockIsNonBundleName(true);

    auto ret = advancedNotificationService_->PrepareNotificationInfo(request, bundleOption);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.name: PrepareNotificationInfoTest_400
 * @tc.desc: Test PrepareNotificationInfo when PrepareNotificationRequest failed to check permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationInfoTest_400, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundleOption = nullptr;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetIsAgentNotification(true);
    MockIsNonBundleName(false);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    request->SetOwnerUserId(TEST_SUBSCRIBE_USER_INIT);
    request->SetOwnerUid(0); // DEFAULT_UID

    auto ret = advancedNotificationService_->PrepareNotificationInfo(request, bundleOption);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_OK);
}

/**
 * @tc.name: PrepareNotificationInfoTest_500
 * @tc.desc: Test PrepareNotificationInfo when PrepareNotificationRequest failed to check permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PrepareNotificationInfoTest_500, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = nullptr;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetIsAgentNotification(false);
    std::shared_ptr<NotificationBundleOption> bundleOption =
        std::make_shared<NotificationBundleOption>("bundle", SYSTEM_APP_UID);
    request->SetBundleOption(bundleOption);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    request->SetOwnerUserId(SYSTEM_APP_UID);

    auto ret = advancedNotificationService_->PrepareNotificationInfo(request, bundle);

    ASSERT_EQ(ret.GetErrCode(), (int)ERR_OK);
}

/**
 * @tc.name: StartFinishTimer_100
 * @tc.desc: Test StartFinishTimer when Timer failed to create.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, StartFinishTimer_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    auto now = std::chrono::system_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch());
    MockCreateTimerFailed(true);

    auto ret = advancedNotificationService_->StartFinishTimer(record, duration.count(),
        NotificationConstant::TRIGGER_EIGHT_HOUR_REASON_DELETE);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_TASK_ERR);
    MockCreateTimerFailed(false);
}

/**
 * @tc.name: StartFinishTimer_200
 * @tc.desc: Test StartFinishTimer when Timer succeeded to create.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, StartFinishTimer_200, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    auto now = std::chrono::system_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch());
    MockCreateTimerFailed(false);

    auto ret = advancedNotificationService_->StartFinishTimer(record, duration.count(),
        NotificationConstant::TRIGGER_EIGHT_HOUR_REASON_DELETE);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: StartUpdateTimer_100
 * @tc.desc: Test StartUpdateTimer when Timer failed to create.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, StartUpdateTimer_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    auto now = std::chrono::system_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch());
    MockCreateTimerFailed(true);

    auto ret = advancedNotificationService_->StartUpdateTimer(record, duration.count(),
        NotificationConstant::MAX_UPDATE_TIME);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_TASK_ERR);
    MockCreateTimerFailed(false);
}

/**
 * @tc.name: StartUpdateTimer_200
 * @tc.desc: Test StartUpdateTimer when Timer succeeded to create.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, StartUpdateTimer_200, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    auto now = std::chrono::system_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch());
    MockCreateTimerFailed(false);

    auto ret = advancedNotificationService_->StartUpdateTimer(record, duration.count(),
        NotificationConstant::MAX_UPDATE_TIME);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: SetUpdateTimer_100
 * @tc.desc: Test SetUpdateTimer when Timer failed to create.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetUpdateTimer_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    MockCreateTimerFailed(true);

    auto ret = advancedNotificationService_->SetUpdateTimer(record);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_TASK_ERR);
    MockCreateTimerFailed(false);
}

/**
 * @tc.name: SetUpdateTimer_200
 * @tc.desc: Test SetUpdateTimer when Timer succeeded to create.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetUpdateTimer_200, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    MockCreateTimerFailed(false);

    auto ret = advancedNotificationService_->SetUpdateTimer(record);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: StartArchiveTimer_100
 * @tc.desc: Test StartArchiveTimer when trigger auto delete at once.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, StartArchiveTimer_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetNotificationId(1);
    request->SetAutoDeletedTime(0);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);

    advancedNotificationService_->StartArchiveTimer(record);

    ASSERT_FALSE(advancedNotificationService_->IsNotificationExists(record->notification->GetKey()));
}

/**
 * @tc.name: StartArchiveTimer_200
 * @tc.desc: Test StartArchiveTimer when timer failed to create.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, StartArchiveTimer_200, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    MockCreateTimerFailed(true);

    advancedNotificationService_->StartArchiveTimer(record);

    ASSERT_EQ(record->notification->GetArchiveTimer(), NotificationConstant::INVALID_TIMER_ID);
    MockCreateTimerFailed(false);
}

/**
 * @tc.name: StartAutoDeletedTimer_100
 * @tc.desc: Test StartAutoDeletedTimer when timer failed to create.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, StartAutoDeletedTimer_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    MockCreateTimerFailed(true);

    auto ret = advancedNotificationService_->StartAutoDeletedTimer(record);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_TASK_ERR);
    MockCreateTimerFailed(false);
}

/**
 * @tc.name: StartAutoDeletedTimer_200
 * @tc.desc: Test StartAutoDeletedTimer when timer succeeded to create.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, StartAutoDeletedTimer_200, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    auto ret = advancedNotificationService_->StartAutoDeletedTimer(record);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: StartAutoDeletedTimer_300
 * @tc.desc: Test StartAutoDeletedTimer when timer succeeded to create and cancel origin timer.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, StartAutoDeletedTimer_300, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    record->notification->SetAutoDeletedTimer(1);

    auto ret = advancedNotificationService_->StartAutoDeletedTimer(record);
    advancedNotificationService_->TriggerAutoDelete("hashCode", 27);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: ReportDoNotDisturbModeChanged_100
 * @tc.desc: Test ReportDoNotDisturbModeChanged.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, ReportDoNotDisturbModeChanged_100, Function | SmallTest | Level1)
{
    int32_t userId = 100;
    std::string enable = "1";

    advancedNotificationService_->ReportDoNotDisturbModeChanged(userId, enable);
    enable = "0";
    advancedNotificationService_->ReportDoNotDisturbModeChanged(userId, enable);

    ASSERT_EQ(advancedNotificationService_->doNotDisturbEnableRecord_.size(), 1);
}

/**
 * @tc.name: DoNotDisturbUpdataReminderFlags_100
 * @tc.desc: Test DoNotDisturbUpdataReminderFlags when notificationFlags is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, DoNotDisturbUpdataReminderFlags_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    AdvancedNotificationReminderFlagsService::GetInstance()->DoNotDisturbUpdataReminderFlags(record);

    ASSERT_EQ(record->request->GetFlags(), nullptr);
}

/**
 * @tc.name: ChangeNotificationByControlFlags_100
 * @tc.desc: Test ChangeNotificationByControlFlags when notificationFlags is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, ChangeNotificationByControlFlags_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    AdvancedNotificationReminderFlagsService::GetInstance()->ChangeNotificationByControlFlags(record, false);

    ASSERT_EQ(record->request->GetFlags(), nullptr);
}

/**
 * @tc.name: CheckPublishPreparedNotification_200
 * @tc.desc: Test CheckPublishPreparedNotification when record is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, CheckPublishPreparedNotification_200, Function | SmallTest | Level1)
{
    std::shared_ptr<NotificationRecord> record = nullptr;

    auto ret = advancedNotificationService_->CheckPublishPreparedNotification(record, false);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NO_MEMORY);
}

/**
 * @tc.name: CheckPublishPreparedNotification_300
 * @tc.desc: Test CheckPublishPreparedNotification when isSystemApp is false and slot type is
             NotificationConstant::SlotType::EMERGENCY_INFORMATION.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, CheckPublishPreparedNotification_300, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::EMERGENCY_INFORMATION);
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    auto ret = advancedNotificationService_->CheckPublishPreparedNotification(record, false);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: ReplyDistributeOperation_100
 * @tc.desc: Test ReplyDistributeOperation when caller is not system app.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, ReplyDistributeOperation_100, Function | SmallTest | Level1)
{
    std::string hashCode;
    int32_t result = 0;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);

    auto ret = advancedNotificationService_->ReplyDistributeOperation(hashCode, result);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: ReplyDistributeOperation_200
 * @tc.desc: Test ReplyDistributeOperation when caller has no permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, ReplyDistributeOperation_200, Function | SmallTest | Level1)
{
    std::string hashCode;
    int32_t result = 0;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);

    auto ret = advancedNotificationService_->ReplyDistributeOperation(hashCode, result);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: ReplyDistributeOperation_300
 * @tc.desc: Test ReplyDistributeOperation when hashCode is empty.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, ReplyDistributeOperation_300, Function | SmallTest | Level1)
{
    std::string hashCode;
    int32_t result = 0;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);

    auto ret = advancedNotificationService_->ReplyDistributeOperation(hashCode, result);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: ReplyDistributeOperation_400
 * @tc.desc: Test ReplyDistributeOperation when hashCode is not empty.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, ReplyDistributeOperation_400, Function | SmallTest | Level1)
{
    std::string hashCode = "hashCode";
    int32_t result = 0;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);

    auto ret = advancedNotificationService_->ReplyDistributeOperation(hashCode, result);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: GetNotificationRequestByHashCode_100
 * @tc.desc: Test GetNotificationRequestByHashCode when caller is not system app.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetNotificationRequestByHashCode_100, Function | SmallTest | Level1)
{
    std::string hashCode = "hashCode";
    sptr<NotificationRequest> request= nullptr;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);

    auto ret = advancedNotificationService_->GetNotificationRequestByHashCode(hashCode, request);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: GetNotificationRequestByHashCode_200
 * @tc.desc: Test GetNotificationRequestByHashCode when caller has no permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetNotificationRequestByHashCode_200, Function | SmallTest | Level1)
{
    std::string hashCode = "hashCode";
    sptr<NotificationRequest> request= nullptr;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);

    auto ret = advancedNotificationService_->GetNotificationRequestByHashCode(hashCode, request);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: GetNotificationRequestByHashCode_300
 * @tc.desc: Test GetNotificationRequestByHashCode when notificationSvrQueue_ is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetNotificationRequestByHashCode_300, Function | SmallTest | Level1)
{
    std::string hashCode = "hashCode";
    sptr<NotificationRequest> request= nullptr;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    advancedNotificationService_->notificationSvrQueue_.Reset();

    auto ret = advancedNotificationService_->GetNotificationRequestByHashCode(hashCode, request);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetNotificationRequestByHashCode_400
 * @tc.desc: Test GetNotificationRequestByHashCode.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetNotificationRequestByHashCode_400, Function | SmallTest | Level1)
{
    std::string hashCode = "hashCode";
    sptr<NotificationRequest> request= nullptr;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);

    auto ret = advancedNotificationService_->GetNotificationRequestByHashCode(hashCode, request);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: QueryDoNotDisturbProfile_100
 * @tc.desc: Test QueryDoNotDisturbProfile when dataShareHelper failed to be created.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, QueryDoNotDisturbProfile_100, Function | SmallTest | Level1)
{
    int32_t userId = 100;
    std::string enable;
    std::string profileId;
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->SetIsDataShareReady(true);
    MockIsFailedToCreateDataShareHelper(true);
    MockGetStringValue("1");

    advancedNotificationService_->QueryDoNotDisturbProfile(userId, enable, profileId);

    ASSERT_EQ(enable, "");
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->SetIsDataShareReady(false);
}

/**
 * @tc.name: QueryIntelligentExperienceEnable_100
 * @tc.desc: Test QueryIntelligentExperienceEnable when dataShareHelper failed to be created.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, QueryIntelligentExperienceEnable_100, Function | SmallTest | Level1)
{
    int32_t userId = 100;
    std::string enable = "";
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->SetIsDataShareReady(true);
    MockIsFailedToCreateDataShareHelper(true);
    MockGetStringValue("1");

    advancedNotificationService_->QueryIntelligentExperienceEnable(userId, enable);

    ASSERT_EQ(enable, "");
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->SetIsDataShareReady(false);
}

/**
 * @tc.name: QueryDoNotDisturbProfile_200
 * @tc.desc: Test QueryDoNotDisturbProfile when dataShareHelper failed to Query.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, QueryDoNotDisturbProfile_200, Function | SmallTest | Level1)
{
    int32_t userId = 100;
    std::string enable = "";
    std::string profileId;
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->SetIsDataShareReady(true);
    MockIsFailedToCreateDataShareHelper(false);
    MockIsFailedToQueryDataShareResultSet(false);
    MockGetStringValue("");
    MockIsFailedGoToFirstRow(0);

    advancedNotificationService_->QueryDoNotDisturbProfile(userId, enable, profileId);

    ASSERT_EQ(enable, "");
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->SetIsDataShareReady(false);
}

/**
 * @tc.name: QueryDoNotDisturbProfile_300
 * @tc.desc: Test QueryDoNotDisturbProfile when dataShareHelper succeeded to Query.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, QueryDoNotDisturbProfile_300, Function | SmallTest | Level1)
{
    int32_t userId = 100;
    std::string enable;
    std::string profileId;
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->SetIsDataShareReady(true);
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->dataShareItems_.clear();
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->Init();
    MockIsFailedToCreateDataShareHelper(false);
    MockIsFailedToQueryDataShareResultSet(false);
    MockIsFailedGoToFirstRow(0);
    MockGetStringValue("1");
    for (auto dataObserver : DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->dataObservers_) {
        dataObserver.second->OnChange();
    }
    advancedNotificationService_->QueryDoNotDisturbProfile(userId, enable, profileId);

    ASSERT_EQ(enable, "1");
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->SetIsDataShareReady(false);
}

/**
 * @tc.name: QueryIntelligentExperienceEnable_200
 * @tc.desc: Test QueryIntelligentExperienceEnable when dataShareHelper succeeded to query.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, QueryIntelligentExperienceEnable_200, Function | SmallTest | Level1)
{
    int32_t userId = 100;
    std::string enable = "";
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->SetIsDataShareReady(true);
    MockIsFailedToCreateDataShareHelper(false);
    MockIsFailedToQueryDataShareResultSet(false);
    MockIsFailedGoToFirstRow(0);
    MockGetStringValue("1"); // INTELLIGENT_EXPERIENCE

    advancedNotificationService_->QueryIntelligentExperienceEnable(userId, enable);

    ASSERT_EQ(enable, "1");
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->SetIsDataShareReady(false);
}

/**
 * @tc.name: CheckDoNotDisturbProfile_100
 * @tc.desc: test CheckDoNotDisturbProfile when under the DoNotDisturbMode and classification is ANS_VERIFICATION_CODE.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, CheckDoNotDisturbProfile_100, Function | SmallTest | Level1)
{
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto request = new (std::nothrow) NotificationRequest();
    request->SetNotificationControlFlags(0);
    request->SetReceiverUserId(0); // FIRST_USERID
    request->SetClassification("ANS_VERIFICATION_CODE"); // ANS_VERIFICATION_CODE
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->SetIsDataShareReady(true);
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->dataShareItems_.clear();
    MockIsFailedToCreateDataShareHelper(false);
    MockIsFailedToQueryDataShareResultSet(false);
    MockIsFailedGoToFirstRow(0);
    MockGetStringValue("1");

    advancedNotificationService_->CheckDoNotDisturbProfile(record);
    int32_t expect = (1 << 31) | (1 << 14); // CONTROL_BY_INTELLIGENT_EXPERIENCE | CONTROL_BY_DO_NOT_DISTURB_MODE
    ASSERT_EQ(record->request->GetNotificationControlFlags(), expect);
}

/**
 * @tc.name: GetNotificationKeys_100
 * @tc.desc: test GetNotificationKeys when record exists in delayNotificationList_.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetNotificationKeys_100, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetOwnerUid(SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    std::vector<std::string> expect;
    expect.push_back(record->notification->GetKey());

    advancedNotificationService_->AddToDelayNotificationList(record);
    auto res = advancedNotificationService_->GetNotificationKeys(bundle);

    ASSERT_EQ(res, expect);
}

/**
 * @tc.name: GetNotificationKeys_SkipSharedThirdpartyLiveView_200
 * @tc.desc: test GetNotificationKeys skips records whose request is a shared thirdparty live view.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetNotificationKeys_SkipSharedThirdpartyLiveView_200,
    Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);

    sptr<NotificationRequest> request1 = new (std::nothrow) NotificationRequest();
    request1->SetNotificationId(1);
    request1->SetOwnerUid(SYSTEM_APP_UID);
    auto record1 = advancedNotificationService_->MakeNotificationRecord(request1, bundle);

    sptr<NotificationRequest> request2 = new (std::nothrow) NotificationRequest();
    request2->SetNotificationId(2);
    request2->SetOwnerUid(SYSTEM_APP_UID);
    request2->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request2->SetContent(content);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("isShared", AAFwk::Integer::Box(1));
    request2->SetExtendInfo(extendInfo);
    auto record2 = advancedNotificationService_->MakeNotificationRecord(request2, bundle);
    ASSERT_TRUE(record2->request->IsSharedThirdpartyLiveView());

    advancedNotificationService_->AddToNotificationList(record1);
    advancedNotificationService_->AddToNotificationList(record2);

    auto res = advancedNotificationService_->GetNotificationKeys(bundle);

    ASSERT_EQ(res.size(), 1);
    ASSERT_EQ(res[0], record1->notification->GetKey());
}

/**
 * @tc.name: GetNotificationKeysByBundle_100
 * @tc.desc: test GetNotificationKeysByBundle when bundleOption is nullptr and record exists in delayNotificationList_
 *           and notificationList_.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetNotificationKeysByBundle_100, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request1 = new (std::nothrow) NotificationRequest();
    request1->SetNotificationId(1);
    auto record1 = advancedNotificationService_->MakeNotificationRecord(request1, bundle);

    std::vector<std::string> expect;

    advancedNotificationService_->AddToNotificationList(record1);
    auto res = advancedNotificationService_->GetNotificationKeysByBundle(nullptr);

    ASSERT_EQ(res, expect);
}

/**
 * @tc.name: GetNotificationKeysByBundle_200
 * @tc.desc: test GetNotificationKeysByBundle when bundleOption is not nullptr and record exists in
 *           delayNotificationList_ and notificationList_.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetNotificationKeysByBundle_200, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle1 = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request1 = new (std::nothrow) NotificationRequest();
    request1->SetNotificationId(1);
    auto record1 = advancedNotificationService_->MakeNotificationRecord(request1, bundle1);

    sptr<NotificationBundleOption> bundle2 = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    sptr<NotificationRequest> request2 = new (std::nothrow) NotificationRequest();
    request2->SetNotificationId(2);
    auto record2 = advancedNotificationService_->MakeNotificationRecord(request2, bundle2);

    sptr<NotificationBundleOption> bundle3 = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    sptr<NotificationRequest> request3 = new (std::nothrow) NotificationRequest();
    request3->SetOwnerUid(NON_SYSTEM_APP_UID);
    request2->SetNotificationId(3);
    auto record3 = advancedNotificationService_->MakeNotificationRecord(request3, bundle3);

    std::vector<std::string> expect;
    expect.push_back(record2->notification->GetKey());
    expect.push_back(record3->notification->GetKey());

    advancedNotificationService_->AddToNotificationList(record1);
    advancedNotificationService_->AddToNotificationList(record2);
    advancedNotificationService_->AddToDelayNotificationList(record3);
    auto res = advancedNotificationService_->GetNotificationKeysByBundle(bundle2);

    ASSERT_EQ(res, expect);
}

/**
 * @tc.name: RemoveFromNotificationList_100
 * @tc.desc: test RemoveFromNotificationList when notification in notificationList_ is unremovable.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationList_100, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    record->notification->SetRemoveAllowed(false);
    advancedNotificationService_->AddToNotificationList(record);
    auto bundleOption = record->bundleOption;
    NotificationKey notificationKey = {.id = request->GetNotificationId(), .label = request->GetLabel()};

    auto res = advancedNotificationService_->RemoveFromNotificationList(bundleOption, notificationKey,
        record->notification, 8, false);

    ASSERT_EQ(res, (int)ERR_ANS_INNER_NOTIFICATION_IS_UNALLOWED_REMOVEALLOWED);
}

/**
 * @tc.name: RemoveFromNotificationList_200
 * @tc.desc: test RemoveFromNotificationList when notification in notificationList_ is local liveview.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationList_200, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto localLiveViewContent = std::make_shared<NotificationLocalLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(localLiveViewContent);
    request->SetContent(content);
    int creatorUid = 1;
    request->SetCreatorUid(creatorUid);
    int ownerUid = 2;
    request->SetOwnerUid(ownerUid);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", creatorUid);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);
    auto bundleOption = record->bundleOption;
    NotificationKey notificationKey = {.id = request->GetNotificationId(), .label = request->GetLabel()};

    auto res = advancedNotificationService_->RemoveFromNotificationList(bundleOption, notificationKey,
        record->notification, 8, false);

    ASSERT_EQ(res, (int)ERR_OK);
}

/**
 * @tc.name: RemoveFromNotificationList_300
 * @tc.desc: test RemoveFromNotificationList when notification in delayNotificationList_.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationList_300, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToDelayNotificationList(record);
    auto bundleOption = record->bundleOption;
    NotificationKey notificationKey = {.id = request->GetNotificationId(), .label = request->GetLabel()};

    auto res = advancedNotificationService_->RemoveFromNotificationList(bundleOption, notificationKey,
        record->notification, 8, false);

    ASSERT_EQ(res, (int)ERR_OK);
}

/**
 * @tc.name: RemoveFromNotificationList_400
 * @tc.desc: test RemoveFromNotificationList when notification in notificationList_ is unremovable.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationList_400, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    record->notification->SetRemoveAllowed(false);
    advancedNotificationService_->AddToNotificationList(record);
    std::string key = record->notification->GetKey();

    auto res = advancedNotificationService_->RemoveFromNotificationList(key, record->notification, false, 8);

    ASSERT_EQ(res, (int)ERR_ANS_INNER_NOTIFICATION_IS_UNALLOWED_REMOVEALLOWED);
}


/**
 * @tc.name: RemoveFromNotificationList_1000
 * @tc.desc: test RemoveFromNotificationList when isCancel is false & reason is Onclick
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationList_1000, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);
    std::string key = record->notification->GetKey();

    auto res = advancedNotificationService_->RemoveFromNotificationList(key,
        record->notification, false, NotificationConstant::CLICK_REASON_DELETE);

    ASSERT_EQ(res, (int)ERR_OK);
}

/**
 * @tc.name: RemoveFromNotificationList_1001
 * @tc.desc: test RemoveFromNotificationList when isCancel is true & reason is Onclick
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationList_1001, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);
    std::string key = record->notification->GetKey();

    auto res = advancedNotificationService_->RemoveFromNotificationList(key,
        record->notification, true, NotificationConstant::CLICK_REASON_DELETE);
    ASSERT_EQ(res, (int)ERR_OK);
}

/**
 * @tc.name: RemoveFromNotificationList_1002
 * @tc.desc: test RemoveFromNotificationList when isCancel is true & reason is not Onclick
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationList_1002, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);
    std::string key = record->notification->GetKey();
    auto res = advancedNotificationService_->RemoveFromNotificationList(key,
        record->notification, true, NotificationConstant::DISTRIBUTED_ENABLE_CLOSE_DELETE);
    ASSERT_EQ(res, (int)ERR_OK);
}

/**
 * @tc.name: RemoveFromNotificationList_1003
 * @tc.desc: test RemoveFromNotificationList when reason is Onclick && isSystemLiveView
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationList_1003, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto localLiveViewContent = std::make_shared<NotificationLocalLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(localLiveViewContent);
    request->SetContent(content);
    int creatorUid = 1;
    request->SetCreatorUid(creatorUid);
    int ownerUid = 2;
    request->SetOwnerUid(ownerUid);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", creatorUid);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);
    std::string key = record->notification->GetKey();
    auto res = advancedNotificationService_->RemoveFromNotificationList(key,
        record->notification, false, NotificationConstant::CLICK_REASON_DELETE);
    ASSERT_EQ(res, (int)ERR_OK);
}

/**
 * @tc.name: RemoveFromNotificationList_1004
 * @tc.desc: test RemoveFromNotificationList when reason is Onclick && isCommonLiveView
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationList_1004, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    int creatorUid = 1;
    request->SetCreatorUid(creatorUid);
    int ownerUid = 2;
    request->SetOwnerUid(ownerUid);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", creatorUid);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);
    std::string key = record->notification->GetKey();
    auto res = advancedNotificationService_->RemoveFromNotificationList(key,
        record->notification, false, NotificationConstant::CLICK_REASON_DELETE);
    ASSERT_EQ(res, (int)ERR_OK);
}

/**
 * @tc.name: RemoveFromNotificationList_1005
 * @tc.desc: test RemoveFromNotificationList when reason is Onclick && normal notification
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationList_1005, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    int creatorUid = 1;
    request->SetCreatorUid(creatorUid);
    int ownerUid = 2;
    request->SetOwnerUid(ownerUid);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", creatorUid);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);
    std::string key = record->notification->GetKey();
    auto res = advancedNotificationService_->RemoveFromNotificationList(key,
        record->notification, false, NotificationConstant::CLICK_REASON_DELETE);
    ASSERT_EQ(res, (int)ERR_OK);
}

/**
 * @tc.name: RemoveFromNotificationListForDeleteAll_100
 * @tc.desc: test RemoveFromNotificationListForDeleteAll when notification in notificationList_ is unremovable.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationListForDeleteAll_100, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    request->SetCreatorUserId(100);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    record->notification->SetRemoveAllowed(false);
    advancedNotificationService_->AddToNotificationList(record);
    std::string key = record->notification->GetKey();
    int32_t userId = record->notification->GetUserId();

    auto res = advancedNotificationService_->RemoveFromNotificationListForDeleteAll(key, userId, record->notification);

    ASSERT_EQ(res, (int)ERR_ANS_INNER_NOTIFICATION_IS_UNALLOWED_REMOVEALLOWED);
}

/**
 * @tc.name: RemoveFromNotificationListForDeleteAll_200
 * @tc.desc: test RemoveFromNotificationListForDeleteAll when notification in notificationList_ is unremovable.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationListForDeleteAll_200, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetCreatorUserId(100);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    record->notification->SetRemoveAllowed(true);
    record->request->SetUnremovable(true);
    advancedNotificationService_->AddToNotificationList(record);
    std::string key = record->notification->GetKey();
    int32_t userId = record->notification->GetUserId();

    auto res = advancedNotificationService_->RemoveFromNotificationListForDeleteAll(key, userId, record->notification);

    ASSERT_EQ(res, (int)ERR_ANS_INNER_NOTIFICATION_IS_UNREMOVABLE);
}

/**
 * @tc.name: RemoveFromDelayedNotificationList_100
 * @tc.desc: test RemoveFromDelayedNotificationList when notification in delayNotificationList_.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromDelayedNotificationList_100, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToDelayNotificationList(record);
    std::string key = record->notification->GetKey();

    auto res1 = advancedNotificationService_->RemoveFromDelayedNotificationList(key);
    auto res2 = advancedNotificationService_->RemoveFromDelayedNotificationList(key + "1");

    ASSERT_TRUE(res1);
    ASSERT_FALSE(res2);
}

/**
 * @tc.name: GetFromDelayedNotificationList_100
 * @tc.desc: test GetFromDelayedNotificationList when notification in delayNotificationList_.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetFromDelayedNotificationList_100, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    request->SetOwnerUid(SYSTEM_APP_UID);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto localLiveViewContent = std::make_shared<NotificationLocalLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(localLiveViewContent);
    request->SetContent(content);
    request->SetUpdateByOwnerAllowed(true);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToDelayNotificationList(record);

    auto res1 = advancedNotificationService_->GetFromDelayedNotificationList(SYSTEM_APP_UID, 1);
    auto res2 = advancedNotificationService_->GetFromDelayedNotificationList(SYSTEM_APP_UID, 2);

    ASSERT_EQ(res1, record);
    ASSERT_EQ(res2, nullptr);
}

static sptr<NotificationRequest> CreateAtomicServiceRequest(
    int32_t notificationId, const std::string &bundleName, int32_t uid, int32_t userId, int32_t installStatus)
{
    sptr<NotificationRequest> request = new NotificationRequest(notificationId);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    request->SetIsAgentNotification(true);
    request->SetOwnerBundleName(bundleName);
    request->SetOwnerUid(uid);
    request->SetOwnerUserId(userId);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("autoServiceInstallStatus", AAFwk::Integer::Box(installStatus));
    request->SetExtendInfo(extendInfo);
    return request;
}

static std::shared_ptr<NotificationRecord> CreateAtomicServiceRecord(
    int32_t notificationId, const std::string &bundleName, int32_t uid, int32_t userId)
{
    sptr<NotificationRequest> request = new NotificationRequest(notificationId);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    request->SetIsAgentNotification(true);
    request->SetOwnerBundleName(bundleName);
    request->SetOwnerUid(uid);
    request->SetOwnerUserId(userId);
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->isAtomicService = true;
    return record;
}

/**
 * @tc.name: GetFromNotificationListByAtomicServiceKey_00001
 * @tc.desc: test GetFromNotificationListByAtomicServiceKey
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    GetFromNotificationListByAtomicServiceKey_00001, Function | SmallTest | Level1)
{
    sptr request = CreateAtomicServiceRequest(1, "com.test.bundle", 100, 100, 0);
    auto record = CreateAtomicServiceRecord(1, "com.test.bundle", 100, 100);
    record->request->SetLabel("testLabel");
    request->SetLabel("testLabel");
    advancedNotificationService_->notificationList_.push_back(record);

    auto result = advancedNotificationService_->GetFromNotificationListByAtomicServiceKey(request);
    EXPECT_NE(result, nullptr);
    EXPECT_EQ(result->request->GetNotificationId(), 1);
}

/**
 * @tc.name: GetFromNotificationListByAtomicServiceKey_00002
 * @tc.desc: test GetFromNotificationListByAtomicServiceKey
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    GetFromNotificationListByAtomicServiceKey_00002, Function | SmallTest | Level1)
{
    sptr request = CreateAtomicServiceRequest(1, "com.test.bundle", 100, 100, 0);
    request->SetLabel("testLabel");
    auto record = CreateAtomicServiceRecord(2, "com.other.bundle", 200, 200);
    record->request->SetLabel("otherLabel");
    advancedNotificationService_->notificationList_.push_back(record);

    auto result = advancedNotificationService_->GetFromNotificationListByAtomicServiceKey(request);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: GetFromNotificationListByAtomicServiceKey_00003
 * @tc.desc: test GetFromNotificationListByAtomicServiceKey
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    GetFromNotificationListByAtomicServiceKey_00003, Function | SmallTest | Level1)
{
    sptr request = CreateAtomicServiceRequest(1, "com.test.bundle", 100, 100, 0);
    request->SetLabel("testLabel");
    auto record = std::make_shared<NotificationRecord>();
    record->request = new NotificationRequest(1);
    record->request->SetOwnerBundleName("com.test.bundle");
    record->request->SetNotificationId(1);
    record->request->SetOwnerUserId(100);
    record->request->SetLabel("testLabel");
    record->isAtomicService = false;
    advancedNotificationService_->notificationList_.push_back(record);

    auto result = advancedNotificationService_->GetFromNotificationListByAtomicServiceKey(request);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: GetFromNotificationListByAtomicServiceKey_00004
 * @tc.desc: test GetFromNotificationListByAtomicServiceKey
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    GetFromNotificationListByAtomicServiceKey_00004, Function | SmallTest | Level1)
{
    sptr request = CreateAtomicServiceRequest(1, "com.test.bundle", 100, 100, 0);
    request->SetLabel("testLabel");
    auto record = std::make_shared<NotificationRecord>();
    record->request = new NotificationRequest(1);
    record->request->SetOwnerBundleName("com.test.bundle");
    record->request->SetNotificationId(1);
    record->request->SetOwnerUserId(100);
    record->request->SetLabel("testLabel");
    record->isAtomicService = true;
    advancedNotificationService_->notificationList_.push_back(record);

    auto result = advancedNotificationService_->GetFromNotificationListByAtomicServiceKey(request);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: GetFromNotificationListByAtomicServiceKey_00005
 * @tc.desc: test GetFromNotificationListByAtomicServiceKey
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    GetFromNotificationListByAtomicServiceKey_00005, Function | SmallTest | Level1)
{
    sptr request = CreateAtomicServiceRequest(1, "com.test.bundle", DEFAULT_UID, INVALID_USER_ID, 0);
    request->SetLabel("testLabel");

    auto result = advancedNotificationService_->GetFromNotificationListByAtomicServiceKey(request);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: GetFromNotificationListByAtomicServiceKey_00006
 * @tc.desc: test GetFromNotificationListByAtomicServiceKey when GetOsAccountLocalIdFromUid fails
 *           with non-default owner uid, returns nullptr
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    GetFromNotificationListByAtomicServiceKey_00006, Function | SmallTest | Level1)
{
    sptr request = CreateAtomicServiceRequest(1, "com.test.bundle", NON_SYSTEM_APP_UID, INVALID_USER_ID, 0);
    request->SetLabel("testLabel");
    auto record = CreateAtomicServiceRecord(1, "com.test.bundle", NON_SYSTEM_APP_UID, 100);
    record->request->SetLabel("testLabel");
    advancedNotificationService_->notificationList_.push_back(record);

    MockGetOsAccountLocalIdFromUid(false, 1);
    auto result = advancedNotificationService_->GetFromNotificationListByAtomicServiceKey(request);
    EXPECT_EQ(result, nullptr);
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: GetFromNotificationListByAtomicServiceKey_00007
 * @tc.desc: test GetFromNotificationListByAtomicServiceKey when resolved ownerUserId is invalid (<= 0),
 *           returns nullptr
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    GetFromNotificationListByAtomicServiceKey_00007, Function | SmallTest | Level1)
{
    sptr request = CreateAtomicServiceRequest(1, "com.test.bundle", NON_SYSTEM_APP_UID, INVALID_USER_ID, 0);
    request->SetLabel("testLabel");
    auto record = CreateAtomicServiceRecord(1, "com.test.bundle", NON_SYSTEM_APP_UID, 100);
    record->request->SetLabel("testLabel");
    advancedNotificationService_->notificationList_.push_back(record);

    MockGetOsAccountLocalIdFromUid(true, 1); // mock invalid userId (-2)
    auto result = advancedNotificationService_->GetFromNotificationListByAtomicServiceKey(request);
    EXPECT_EQ(result, nullptr);
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: GetFromNotificationListByAtomicServiceKey_00008
 * @tc.desc: test GetFromNotificationListByAtomicServiceKey resolves ownerUserId from uid and matches record
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    GetFromNotificationListByAtomicServiceKey_00008, Function | SmallTest | Level1)
{
    sptr request = CreateAtomicServiceRequest(1, "com.test.bundle", NON_SYSTEM_APP_UID, INVALID_USER_ID, 0);
    request->SetLabel("testLabel");
    auto record = CreateAtomicServiceRecord(1, "com.test.bundle", NON_SYSTEM_APP_UID, 100);
    record->request->SetLabel("testLabel");
    advancedNotificationService_->notificationList_.push_back(record);

    // annex mock default resolves uid to userId 100, request ownerUserId becomes 100 and matches record
    auto result = advancedNotificationService_->GetFromNotificationListByAtomicServiceKey(request);
    EXPECT_NE(result, nullptr);
    EXPECT_EQ(result->request->GetNotificationId(), 1);
}

/**
 * @tc.name: IsAtomicServiceCreateOrUpdateByUninstall_00001
 * @tc.desc: test IsAtomicServiceCreateOrUpdateByUninstall
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    IsAtomicServiceCreateOrUpdateByUninstall_00001, Function | SmallTest | Level1)
{
    sptr request = CreateAtomicServiceRequest(1, "com.test.bundle", 100, 100, PKG_INSTALL_STATUS_UNKMOWN);

    bool result = advancedNotificationService_->IsAtomicServiceCreateOrUpdateByUninstall(request);
    EXPECT_EQ(result, false);
}

/**
 * @tc.name: IsAtomicServiceCreateOrUpdateByUninstall_00002
 * @tc.desc: test IsAtomicServiceCreateOrUpdateByUninstall
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    IsAtomicServiceCreateOrUpdateByUninstall_00002, Function | SmallTest | Level1)
{
    sptr request = CreateAtomicServiceRequest(1, "com.test.bundle", 100, 100, PKG_INSTALL_STATUS_UNINSTALL);

    bool result = advancedNotificationService_->IsAtomicServiceCreateOrUpdateByUninstall(request);
    EXPECT_EQ(result, true);
}

/**
 * @tc.name: IsAtomicServiceCreateOrUpdateByUninstall_00003
 * @tc.desc: test IsAtomicServiceCreateOrUpdateByUninstall
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    IsAtomicServiceCreateOrUpdateByUninstall_00003, Function | SmallTest | Level1)
{
    sptr request = CreateAtomicServiceRequest(1, "com.test.bundle", 100, 100, PKG_INSTALL_STATUS_INSTALL);
    request->SetLabel("testLabel");
    auto record = CreateAtomicServiceRecord(1, "com.test.bundle", 100, 100);
    record->request->SetLabel("testLabel");
    advancedNotificationService_->notificationList_.push_back(record);

    bool result = advancedNotificationService_->IsAtomicServiceCreateOrUpdateByUninstall(request);
    EXPECT_EQ(result, true);
    auto extendInfo = request->GetExtendInfo();
    if (extendInfo != nullptr) {
        int32_t status = extendInfo->GetIntParam("autoServiceInstallStatus", PKG_INSTALL_STATUS_UNKMOWN);
        EXPECT_EQ(status, PKG_INSTALL_STATUS_UNINSTALL);
    }
}

/**
 * @tc.name: IsAtomicServiceCreateOrUpdateByUninstall_00004
 * @tc.desc: test IsAtomicServiceCreateOrUpdateByUninstall
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    IsAtomicServiceCreateOrUpdateByUninstall_00004, Function | SmallTest | Level1)
{
    sptr request = CreateAtomicServiceRequest(1, "com.test.bundle", 100, 100, PKG_INSTALL_STATUS_INSTALL);
    request->SetLabel("testLabel");

    bool result = advancedNotificationService_->IsAtomicServiceCreateOrUpdateByUninstall(request);
    EXPECT_EQ(result, false);
}

/**
 * @tc.name: GetAllNotificationsBySlotType_100
 * @tc.desc: test GetAllNotificationsBySlotType when caller is not subsystem and system app.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetAllNotificationsBySlotType_100, Function | SmallTest | Level1)
{
    std::vector<sptr<Notification>> notifications;
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);

    auto res = advancedNotificationService_->GetAllNotificationsBySlotType(notifications, slotType);

    ASSERT_EQ(res, (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: GetAllNotificationsBySlotType_200
 * @tc.desc: test GetAllNotificationsBySlotType when caller has no permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetAllNotificationsBySlotType_200, Function | SmallTest | Level1)
{
    std::vector<sptr<Notification>> notifications;
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);

    auto res = advancedNotificationService_->GetAllNotificationsBySlotType(notifications, slotType);

    ASSERT_EQ(res, (int)ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: GetAllNotificationsBySlotType_300
 * @tc.desc: test GetAllNotificationsBySlotType when notificationSvrQueue_ is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetAllNotificationsBySlotType_300, Function | SmallTest | Level1)
{
    std::vector<sptr<Notification>> notifications;
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    advancedNotificationService_->notificationSvrQueue_.Reset();

    auto res = advancedNotificationService_->GetAllNotificationsBySlotType(notifications, slotType);

    ASSERT_EQ(res, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetAllNotificationsBySlotType_400
 * @tc.desc: test GetAllNotificationsBySlotType.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetAllNotificationsBySlotType_400, Function | SmallTest | Level1)
{
    std::vector<sptr<Notification>> notifications;
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    advancedNotificationService_->notificationList_.clear();
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);

    auto res = advancedNotificationService_->GetAllNotificationsBySlotType(notifications, slotType);

    ASSERT_EQ(res, (int)ERR_OK);
    ASSERT_EQ(notifications.size(), 0);
}

/**
 * @tc.name: GetAllNotificationsBySlotType_500
 * @tc.desc: test GetAllNotificationsBySlotType.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetAllNotificationsBySlotType_500, Function | SmallTest | Level1)
{
    std::vector<sptr<Notification>> notifications;
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetReceiverUserId(100);
    advancedNotificationService_->notificationList_.clear();
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);

    auto res = advancedNotificationService_->GetAllNotificationsBySlotType(notifications, slotType);

    ASSERT_EQ(res, (int)ERR_OK);
    ASSERT_EQ(notifications.size(), 1);
}

/**
 * @tc.name: GetAllNotificationsBySlotType_600
 * @tc.desc: test GetAllNotificationsBySlotType when caller has no permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetAllNotificationsBySlotType_600, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(true, 100);
    std::vector<sptr<Notification>> notifications;
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    auto res = advancedNotificationService_->GetAllNotificationsBySlotType(notifications, slotType);
    ASSERT_EQ(res, (int)ERR_OK);
}

/**
 * @tc.name: GetAllNotificationsBySlotType_700
 * @tc.desc: test GetAllNotificationsBySlotType when caller has no permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetAllNotificationsBySlotType_700, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(false, 0);
    std::vector<sptr<Notification>> notifications;
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    auto res = advancedNotificationService_->GetAllNotificationsBySlotType(notifications, slotType);
    ASSERT_EQ(res, (int)ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
    MockQueryForgroundOsAccountId(true, 0);
}

/**
 * @tc.name: IsSystemUser_100
 * @tc.desc: test IsSystemUser when userId belongs to system user.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, IsSystemUser_100, Function | SmallTest | Level1)
{
    int32_t userId = 1;

    auto res = advancedNotificationService_->IsSystemUser(userId);

    ASSERT_TRUE(res);
}

/**
 * @tc.name: PublishInNotificationList_100
 * @tc.desc: test PublishInNotificationList when notifications in notificationList_ exceed MAX_ACTIVE_NUM(1000).
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PublishInNotificationList_100, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = nullptr;
    sptr<NotificationRequest> request = nullptr;
    for (auto i = 0; i < MAX_ACTIVE_NUM; ++i) {
        bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE + std::to_string(i), SYSTEM_APP_UID + i);
        request = new (std::nothrow) NotificationRequest();
        request->SetNotificationId(i);
        request->SetOwnerBundleName(TEST_DEFUALT_BUNDLE + std::to_string(i));
        auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
        advancedNotificationService_->AddToNotificationList(record);
    }
    bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE + "10", SYSTEM_APP_UID + 10);
    request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(MAX_ACTIVE_NUM + 1);
    request->SetOwnerBundleName(TEST_DEFUALT_BUNDLE + "10");
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    auto res = advancedNotificationService_->PublishInNotificationList(record);

    request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(10);
    ASSERT_FALSE(advancedNotificationService_->IsNotificationExists(request->GetKey()));
}

/**
 * @tc.name: PublishInNotificationList_200
 * @tc.desc: test PublishInNotificationList when notifications in notificationList_ exceed MAX_ACTIVE_NUM(1000).
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PublishInNotificationList_200, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = nullptr;
    sptr<NotificationRequest> request = nullptr;
    for (auto i = 0; i < MAX_ACTIVE_NUM; ++i) {
        bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE + std::to_string(i), SYSTEM_APP_UID + i);
        request = new (std::nothrow) NotificationRequest();
        request->SetNotificationId(i);
        request->SetOwnerBundleName(TEST_DEFUALT_BUNDLE + std::to_string(i));
        auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
        advancedNotificationService_->AddToNotificationList(record);
    }
    bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE + std::to_string(MAX_ACTIVE_NUM),
        SYSTEM_APP_UID + MAX_ACTIVE_NUM);
    request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(MAX_ACTIVE_NUM + 1);
    request->SetOwnerBundleName(TEST_DEFUALT_BUNDLE + std::to_string(MAX_ACTIVE_NUM));
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    auto res = advancedNotificationService_->PublishInNotificationList(record);

    request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(0);
    ASSERT_FALSE(advancedNotificationService_->IsNotificationExists(request->GetKey()));
}

/**
 * @tc.name: RegisterPushCallback_100
 * @tc.desc: test RegisterPushCallback when notifications in notificationList_ exceed MAX_ACTIVE_NUM(1000).
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RegisterPushCallback_100, Function | SmallTest | Level1)
{
    sptr<IRemoteObject> pushCallback;
    sptr<NotificationCheckRequest> notificationCheckRequest;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);

    auto res = advancedNotificationService_->RegisterPushCallback(pushCallback, notificationCheckRequest);

    ASSERT_EQ(res, (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: FillExtraInfoToJson_100
 * @tc.desc: test FillExtraInfoToJson when extraInfo is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, FillExtraInfoToJson_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest(1);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetExtraInfo(nullptr);
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    sptr<NotificationCheckRequest> checkRequest = new (std::nothrow) NotificationCheckRequest(
        NotificationContent::Type::BASIC_TEXT,
        NotificationConstant::SlotType::SOCIAL_COMMUNICATION,
        {});
    nlohmann::json jsonObject;

    advancedNotificationService_->FillExtraInfoToJson(request, checkRequest, jsonObject);

    ASSERT_FALSE(jsonObject.contains("extraInfo"));
}

/**
 * @tc.name: FillExtraInfoToJson_200
 * @tc.desc: test FillExtraInfoToJson when extraInfo is not nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, FillExtraInfoToJson_200, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest(1);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    auto extraInfo = std::make_shared<AAFwk::WantParams>();
    extraInfo->SetParam("key1", nullptr);
    liveViewContent->SetExtraInfo(extraInfo);
    request->SetContent(content);
    sptr<NotificationCheckRequest> checkRequest = new (std::nothrow) NotificationCheckRequest(
        NotificationContent::Type::BASIC_TEXT,
        NotificationConstant::SlotType::SOCIAL_COMMUNICATION,
        {"key1", "key2"});
    nlohmann::json jsonObject;

    advancedNotificationService_->FillExtraInfoToJson(request, checkRequest, jsonObject);

    ASSERT_TRUE(jsonObject.contains("extraInfo"));
}

/**
 * @tc.name: CreatePushCheckJson_100
 * @tc.desc: test CreatePushCheckJson when notification is an agent notification.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, CreatePushCheckJson_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest(1);
    std::string bundle = "bundle";
    request->SetIsAgentNotification(true);
    request->SetOwnerBundleName(bundle);
    sptr<NotificationCheckRequest> checkRequest = nullptr;
    nlohmann::json jsonObject;

    advancedNotificationService_->CreatePushCheckJson(request, checkRequest, jsonObject);

    ASSERT_EQ(jsonObject["pkgName"], bundle);
}

/**
 * @tc.name: CreatePushCheckJson_200
 * @tc.desc: test CreatePushCheckJson when notification is not an agent notification.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, CreatePushCheckJson_200, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest(1);
    std::string bundle = "bundle";
    request->SetIsAgentNotification(false);
    request->SetCreatorBundleName(bundle);
    sptr<NotificationCheckRequest> checkRequest = nullptr;
    nlohmann::json jsonObject;

    advancedNotificationService_->CreatePushCheckJson(request, checkRequest, jsonObject);

    ASSERT_EQ(jsonObject["pkgName"], bundle);
}

/**
 * @tc.name: CreatePushCheckJson_300
 * @tc.desc: test CreatePushCheckJson when notification is common liveview but
 *           not an agent notification.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, CreatePushCheckJson_300, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest(1);
    std::string bundle = "bundle";
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->SetIsAgentNotification(false);
    request->SetCreatorBundleName(bundle);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    auto extraInfo = std::make_shared<AAFwk::WantParams>();
    extraInfo->SetParam("key1", nullptr);
    liveViewContent->SetExtraInfo(extraInfo);
    request->SetContent(content);
    sptr<NotificationCheckRequest> checkRequest = new (std::nothrow) NotificationCheckRequest(
        NotificationContent::Type::BASIC_TEXT,
        NotificationConstant::SlotType::SOCIAL_COMMUNICATION,
        {"key1", "key2"});
    nlohmann::json jsonObject;

    advancedNotificationService_->CreatePushCheckJson(request, checkRequest, jsonObject);

    ASSERT_EQ(jsonObject["pkgName"], bundle);
    ASSERT_TRUE(jsonObject.contains("extraInfo"));
}

/**
 * @tc.name: PushCheck_100
 * @tc.desc: test PushCheck when notification is common liveview.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PushCheck_100, Function | SmallTest | Level1)
{
    auto pushCallbackProxy = new (std::nothrow)MockPushCallBackStub();
    EXPECT_NE(pushCallbackProxy, nullptr);
    sptr<IRemoteObject> pushCallback = pushCallbackProxy->AsObject();
    sptr<NotificationCheckRequest> notificationCheckRequest = new (std::nothrow)NotificationCheckRequest();
    notificationCheckRequest->SetUid(SYSTEM_APP_UID);
    notificationCheckRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    sptr<IPushCallBack> pushCallBack = iface_cast<IPushCallBack>(pushCallback);
    advancedNotificationService_->pushCallBacks_.insert_or_assign(
        notificationCheckRequest->GetSlotType(), pushCallBack);
    advancedNotificationService_->checkRequests_.insert_or_assign(
        notificationCheckRequest->GetSlotType(), notificationCheckRequest);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto extraInfo = std::make_shared<AAFwk::WantParams>();
    sptr<AAFwk::IInterface> value = AAFwk::String::Box("EVENTS");
    extraInfo->SetParam("event", value);
    liveViewContent->SetExtraInfo(extraInfo);
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetCreatorUid(NON_SYSTEM_APP_UID);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    MockOnCheckNotification(ERR_INVALID_STATE);

    auto ret = advancedNotificationService_->PushCheck(request);
    ASSERT_EQ(ret.GetErrCode(), (int)ERR_OK);

    MockIsVerfyPermisson(false);
    ret = advancedNotificationService_->PushCheck(request);
    ASSERT_EQ(ret.GetErrCode(), (int)ERR_INVALID_STATE);
    MockOnCheckNotification(ERR_OK);
}

/**
 * @tc.name: CheckSoundPermission_100
 * @tc.desc: test CheckSoundPermission when sound length exceeds maximum.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, CheckSoundPermission_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    std::string sound = "1";
    for (int i = 0; i < 20; i++) {
        sound += sound;
    }
    sound += "."; // sound length larger than 2048
    request->SetSound(sound);
    std::string bundle = "bundle";
    int32_t uid = 10;
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption(bundle, uid);

    auto ret = advancedNotificationService_->CheckSoundPermission(request, bundleOption);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: CheckSoundPermission_200
 * @tc.desc: test CheckSoundPermission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, CheckSoundPermission_200, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    std::string sound = "1";
    request->SetSound(sound);
    std::string bundle = "bundle";
    int32_t uid = 10;
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption(bundle, uid);

    auto ret = advancedNotificationService_->CheckSoundPermission(request, bundleOption);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: CheckLongTermLiveView_100
 * @tc.desc: test CheckLongTermLiveView when system update only is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, CheckLongTermLiveView_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    auto additionalData = std::make_shared<AAFwk::WantParams>();
    additionalData->SetParam("SYSTEM_UPDATE_ONLY", nullptr);
    request->SetAdditionalData(additionalData);

    auto ret = advancedNotificationService_->CheckLongTermLiveView(request, "");

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: CheckLongTermLiveView_200
 * @tc.desc: test CheckLongTermLiveView when notification doesn't exist.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, CheckLongTermLiveView_200, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    auto additionalData = std::make_shared<AAFwk::WantParams>();
    sptr<AAFwk::IInterface> value = AAFwk::Boolean::Box(true);
    additionalData->SetParam("SYSTEM_UPDATE_ONLY", value);
    request->SetAdditionalData(additionalData);

    auto ret = advancedNotificationService_->CheckLongTermLiveView(request, "");

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
/**
 * @tc.name: RegisterSwingCallback_100
 * @tc.desc: test RegisterSwingCallback when caller is not subsystem and system app.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RegisterSwingCallback_100, Function | SmallTest | Level1)
{
    sptr<IRemoteObject> swingCallback = nullptr;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);

    auto ret = advancedNotificationService_->RegisterSwingCallback(swingCallback);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: RegisterSwingCallback_200
 * @tc.desc: test RegisterSwingCallback when caller has no permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RegisterSwingCallback_200, Function | SmallTest | Level1)
{
    sptr<IRemoteObject> swingCallback = nullptr;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_NATIVE);
    MockIsVerfyPermisson(false);

    auto ret = advancedNotificationService_->RegisterSwingCallback(swingCallback);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: RegisterSwingCallback_300
 * @tc.desc: test RegisterSwingCallback when caller has no permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RegisterSwingCallback_300, Function | SmallTest | Level1)
{
    sptr<IRemoteObject> swingCallback = nullptr;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_NATIVE);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);

    auto ret = advancedNotificationService_->RegisterSwingCallback(swingCallback);

    ASSERT_EQ(ret, (int)ERR_INVALID_VALUE);
}
#endif

/**
 * @tc.name: UpdateNotificationTimerByUid_100
 * @tc.desc: test UpdateNotificationTimerByUid when caller is not subsystem and system app.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, UpdateNotificationTimerByUid_100, Function | SmallTest | Level1)
{
    int32_t uid = SYSTEM_APP_UID;
    bool isPaused = false;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);

    auto ret = advancedNotificationService_->UpdateNotificationTimerByUid(uid, isPaused);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NOT_SYSTEM_SERVICE);
}

/**
 * @tc.name: UpdateNotificationTimerByUid_200
 * @tc.desc: test UpdateNotificationTimerByUid when notificationSvrQueue_ is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, UpdateNotificationTimerByUid_200, Function | SmallTest | Level1)
{
    int32_t uid = SYSTEM_APP_UID;
    bool isPaused = false;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_NATIVE);
    IPCSkeleton::SetCallingUid(1096); // RESSCHED_UID
    advancedNotificationService_->notificationSvrQueue_.Reset();

    auto ret = advancedNotificationService_->UpdateNotificationTimerByUid(uid, isPaused);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: UpdateNotificationTimerByUid_300
 * @tc.desc: test UpdateNotificationTimerByUid.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, UpdateNotificationTimerByUid_300, Function | SmallTest | Level1)
{
    int32_t uid = SYSTEM_APP_UID;
    bool isPaused = false;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_NATIVE);
    IPCSkeleton::SetCallingUid(1096); // RESSCHED_UID

    auto ret = advancedNotificationService_->UpdateNotificationTimerByUid(uid, isPaused);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: DisableNotificationFeature_100
 * @tc.desc: test DisableNotificationFeature when caller is not subsystem and system app.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, DisableNotificationFeature_100, Function | SmallTest | Level1)
{
    sptr<NotificationDisable> notificationDisable = new (std::nothrow) NotificationDisable();
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);

    auto ret = advancedNotificationService_->DisableNotificationFeature(notificationDisable);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: DisableNotificationFeature_200
 * @tc.desc: test DisableNotificationFeature when caller has no permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, DisableNotificationFeature_200, Function | SmallTest | Level1)
{
    sptr<NotificationDisable> notificationDisable = new (std::nothrow) NotificationDisable();
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);

    auto ret = advancedNotificationService_->DisableNotificationFeature(notificationDisable);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: DisableNotificationFeature_300
 * @tc.desc: test DisableNotificationFeature when notificationSvrQueue_ is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, DisableNotificationFeature_300, Function | SmallTest | Level1)
{
    sptr<NotificationDisable> notificationDisable = new (std::nothrow) NotificationDisable();
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    advancedNotificationService_->notificationSvrQueue_.Reset();

    auto ret = advancedNotificationService_->DisableNotificationFeature(notificationDisable);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: DisableNotificationFeature_400
 * @tc.desc: test DisableNotificationFeature when disabiled is true.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, DisableNotificationFeature_400, Function | SmallTest | Level1)
{
    sptr<NotificationDisable> notificationDisable = new (std::nothrow) NotificationDisable();
    notificationDisable->SetDisabled(true);
    std::vector<std::string> bundleList = {"bundle1", "bundle2"};
    notificationDisable->SetBundleList(bundleList);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);

    auto ret = advancedNotificationService_->DisableNotificationFeature(notificationDisable);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: GetAllNotification_100
 * @tc.desc: test GetAllNotification success.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetAllNotification_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest(10000);
    sptr<NotificationRequest> request1 = new (std::nothrow) NotificationRequest(10001);
    sptr<NotificationRequest> request2 = new (std::nothrow) NotificationRequest(10002);
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption("bundleName", -1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundleOption);
    auto record1 = advancedNotificationService_->MakeNotificationRecord(request1, bundleOption);
    auto record2 = advancedNotificationService_->MakeNotificationRecord(request2, bundleOption);
    advancedNotificationService_->notificationList_.emplace_back(record);
    advancedNotificationService_->triggerNotificationList_.emplace_back(record1);
    advancedNotificationService_->delayNotificationList_.emplace_back(std::make_pair(record2, 0));
    size_t notificationListSize = advancedNotificationService_->notificationList_.size() +
    advancedNotificationService_->triggerNotificationList_.size() +
    advancedNotificationService_->delayNotificationList_.size();
    std::vector<sptr<Notification>> resultNotifications = advancedNotificationService_->GetAllNotification();
    EXPECT_EQ(resultNotifications.size(), notificationListSize);
}

/**
 * @tc.name: GetNotificationsByBundle_100
 * @tc.desc: test GetNotificationsByBundle success.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetNotificationsByBundle_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest(10003);
    sptr<NotificationRequest> request1 = new (std::nothrow) NotificationRequest(10004);
    sptr<NotificationRequest> request2 = new (std::nothrow) NotificationRequest(10005);
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption("bundleName", -1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundleOption);
    auto record1 = advancedNotificationService_->MakeNotificationRecord(request1, bundleOption);
    auto record2 = advancedNotificationService_->MakeNotificationRecord(request2, bundleOption);
    advancedNotificationService_->notificationList_.emplace_back(record);
    advancedNotificationService_->triggerNotificationList_.emplace_back(record1);
    advancedNotificationService_->delayNotificationList_.emplace_back(std::make_pair(record2, 0));
    std::vector<sptr<Notification>> resultNotifications =
        advancedNotificationService_->GetNotificationsByBundle(bundleOption);
    EXPECT_NE(resultNotifications.size(), 0);
}

/**
 * @tc.name: GetNotificationsByBundle_200
 * @tc.desc: test GetNotificationsByBundle fail.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetNotificationsByBundle_200, Function | SmallTest | Level1)
{
    std::vector<sptr<Notification>> resultNotifications =
        advancedNotificationService_->GetNotificationsByBundle(nullptr);
    EXPECT_EQ(resultNotifications.size(), 0);
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption("bundleName", 1001);
    resultNotifications = advancedNotificationService_->GetNotificationsByBundle(bundleOption);
    EXPECT_EQ(resultNotifications.size(), 0);
}

/**
 * @tc.name: IsDoNotDisturbEnabled_NoPermission
 * @tc.desc: Test IsDoNotDisturbEnabled_NoPermission when caller has no permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, IsDoNotDisturbEnabled_NoPermission, Function | SmallTest | Level1)
{
    int32_t userId = 100;
    bool isEnabled = false;
    MockIsVerfyPermisson(false);
    auto ret = advancedNotificationService_->IsDoNotDisturbEnabled(userId, isEnabled);
    ASSERT_EQ(ret, ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: IsDoNotDisturbEnabled_200
 * @tc.desc: Test IsDoNotDisturbEnabled_200 when dataShareHelper succeeded to query.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, IsDoNotDisturbEnabled_200, Function | SmallTest | Level1)
{
    int32_t userId = 100;
    bool isEnabled = false;
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->SetIsDataShareReady(true);
    MockIsFailedToCreateDataShareHelper(false);
    MockIsFailedToQueryDataShareResultSet(false);
    MockIsFailedGoToFirstRow(0);
    MockGetStringValue("1");
    MockIsVerfyPermisson(true);
    advancedNotificationService_->RefreshNotDisturbEnableState();
    auto ret = advancedNotificationService_->IsDoNotDisturbEnabled(userId, isEnabled);

    ASSERT_EQ(ret, ERR_OK);
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->SetIsDataShareReady(false);
}

/**
 * @tc.name: IsNotifyAllowedInDoNotDisturb_100
 * @tc.desc: Test IsNotifyAllowedInDoNotDisturb_100 when caller has no permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, IsNotifyAllowedInDoNotDisturb_100, Function | SmallTest | Level1)
{
    bool isEnabled = false;
    int32_t userId = 100;
    MockIsVerfyPermisson(false);
    auto ret = advancedNotificationService_->IsNotifyAllowedInDoNotDisturb(userId, isEnabled);
    ASSERT_EQ(ret, ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: IsNotifyAllowedInDoNotDisturb_200
 * @tc.desc: Test IsNotifyAllowedInDoNotDisturb_200 when dataShareHelper succeeded to query.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, IsNotifyAllowedInDoNotDisturb_200, Function | SmallTest | Level1)
{
    int32_t userId = 100;
    bool isEnabled = false;
    DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->SetIsDataShareReady(true);
    MockIsFailedToCreateDataShareHelper(false);
    MockIsFailedToQueryDataShareResultSet(false);
    MockIsFailedGoToFirstRow(0);
    MockGetStringValue("1");
    MockIsVerfyPermisson(true);
    advancedNotificationService_->RefreshNotDisturbWhiteList();
    auto ret = advancedNotificationService_->IsNotifyAllowedInDoNotDisturb(userId, isEnabled);

    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: IsDoNotDisturbEnabled_300
 * @tc.desc: Test IsDoNotDisturbEnabled_300 when caller has permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, IsDoNotDisturbEnabled_300, Function | SmallTest | Level1)
{
    int32_t userId = 100;
    bool isEnabled = false;
    MockIsVerfyPermisson(true);
    auto ret = advancedNotificationService_->IsDoNotDisturbEnabled(userId, isEnabled);
    sptr<AdvancedNotdisturbEnabledObserver> enabledObserver = new (std::nothrow) AdvancedNotdisturbEnabledObserver();
    if (enabledObserver != nullptr) {
        enabledObserver->OnChange();
    }
    enabledObserver = nullptr;

    sptr<AdvancedNotdisturbWhiteListObserver> observer = new (std::nothrow) AdvancedNotdisturbWhiteListObserver();
    if (observer != nullptr) {
        observer->OnChange();
    }
    observer = nullptr;
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: GetStatisticsByBundle_100
 * @tc.desc: Test GetStatisticsByBundle when VerifyNativeToken true.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetStatisticsByBundle_100, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    std::vector<NotificationStatistics> statistics;
    MockIsSystemApp(false);
    auto ret = advancedNotificationService_->GetStatisticsByBundle(bundleOptions, statistics);
    ASSERT_EQ(ret, ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: GetStatisticsByBundle_101
 * @tc.desc: Test GetStatisticsByBundle when VerifyNativeToken true.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetStatisticsByBundle_101, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    std::vector<NotificationStatistics> statistics;
    MockIsSystemApp(true);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_INVALID);
    auto ret = advancedNotificationService_->GetStatisticsByBundle(bundleOptions, statistics);
    ASSERT_EQ(ret, ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: GetStatisticsByBundle_102
 * @tc.desc: Test GetStatisticsByBundle when VerfyPermisson false.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetStatisticsByBundle_102, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    std::vector<NotificationStatistics> statistics;
    MockIsSystemApp(true);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_NATIVE);
    MockIsVerfyPermisson(false);
    auto ret = advancedNotificationService_->GetStatisticsByBundle(bundleOptions, statistics);
    ASSERT_EQ(ret, ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: GetStatisticsByBundle_103
 * @tc.desc: Test GetStatisticsByBundle when ATokenTypeEnum::TOKEN_NATIVE.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, GetStatisticsByBundle_103, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    sptr<NotificationBundleOption> bundle01 = sptr<NotificationBundleOption>::MakeSptr();
    bundle01->SetBundleName("testBundleName01");
    bundle01->SetUid(-1);
    sptr<NotificationBundleOption> bundle02 = sptr<NotificationBundleOption>::MakeSptr();
    bundle02->SetBundleName("testBundleName02");
    bundle02->SetUid(100);
    bundleOptions.push_back(bundle01);
    bundleOptions.push_back(bundle02);
    std::vector<NotificationStatistics> statistics;
    MockIsSystemApp(true);
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_NATIVE);
    MockIsVerfyPermisson(true);
    auto ret = advancedNotificationService_->GetStatisticsByBundle(bundleOptions, statistics);
    ASSERT_EQ(ret, ERR_OK);
}

#ifdef ANS_FEATURE_DIST_NOTIFICATION_PERSIST
/**
 * @tc.name: SetNotificationRequestToDbCommon_100
 * @tc.desc: Test SetNotificationRequestToDbCommon when VerifyNativeToken true.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetNotificationRequestToDbCommon_100, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "SetNotificationRequestToDb_100 test start";
    advancedNotificationService_->notificationList_.clear();
    sptr<MockNotificationRequest> request = new MockNotificationRequest();
    EXPECT_CALL(*request, ToJson(testing::_))
        .WillOnce(testing::DoAll(
            testing::SetArgReferee<0>(nlohmann::json{{"status", "success"}}),
            testing::Return(false)
        ));
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    normalContent->SetTitle("title_1");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    request->SetContent(content);
    request->SetCreatorUid(100);
    request->SetCreatorUserId(100);
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    std::string bundleName = "BundleName_04";
    int32_t uid = 100;
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(bundleName, uid);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDbCommon(requestDbObj);
    ASSERT_EQ(result, (int)ERR_ANS_INNER_TASK_ERR);
}

/**
 * @tc.name: SetNotificationRequestToDbCommon_200
 * @tc.desc: Test SetNotificationRequestToDbCommon when VerifyNativeToken true.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetNotificationRequestToDbCommon_200, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    normalContent->SetTitle("title_1");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    request->SetContent(content);
    request->SetCreatorUid(100);
    request->SetCreatorUserId(100);
    request->SetLabel("test_4");
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    std::string bundleName = "BundleName_04";
    int32_t uid = 100;
    sptr<MockNotificationBundleOption> bundleOption = new MockNotificationBundleOption();
    EXPECT_CALL(*bundleOption, ToJson(testing::_))
        .WillOnce(testing::DoAll(
            testing::SetArgReferee<0>(nlohmann::json{{"status", "success"}}),
            testing::Return(false)
        ));
    bundleOption->SetBundleName(bundleName);
    bundleOption->SetUid(uid);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDbCommon(requestDbObj);
    ASSERT_EQ(result, (int)ERR_ANS_INNER_TASK_ERR);
}

/**
 * @tc.name: SetNotificationRequestToDbCommon_300
 * @tc.desc: Test SetNotificationRequestToDbCommon when VerifyNativeToken true.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetNotificationRequestToDbCommon_300, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    normalContent->SetTitle("title_1");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    request->SetContent(content);
    request->SetCreatorUid(100);
    request->SetCreatorUserId(100);
    request->SetLabel("test_4");
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    std::string bundleName = "BundleName_04";
    int32_t uid = 100;
    sptr<MockNotificationBundleOption> bundleOption = new MockNotificationBundleOption();
    EXPECT_CALL(*bundleOption, ToJson(testing::_))
        .WillOnce(testing::DoAll(
            testing::SetArgReferee<0>(nlohmann::json{""}),
            testing::Return(true)
        ));
    bundleOption->SetBundleName(bundleName);
    bundleOption->SetUid(uid);
    MockEncrypt(false);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDbCommon(requestDbObj);
    ASSERT_EQ(result, (int)ERR_ANS_INNER_ENCRYPT_FAIL);
    MockEncrypt(true);
}

/**
 * @tc.name: SetNotificationRequestToDbCommon_400
 * @tc.desc: Test SetNotificationRequestToDbCommon when VerifyNativeToken true.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetNotificationRequestToDbCommon_400, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    normalContent->SetTitle("title_1");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    request->SetContent(content);
    request->SetCreatorUid(100);
    request->SetCreatorUserId(100);
    request->SetLabel("test_4");
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    std::string bundleName = "BundleName_04";
    int32_t uid = 100;
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption();
    bundleOption->SetBundleName(bundleName);
    bundleOption->SetUid(uid);
    MockInsertData(false);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDbCommon(requestDbObj);
    ASSERT_NE(result, ERR_OK);
}

/**
 * @tc.name: SetNotificationRequestToDbCommon_500
 * @tc.desc: Test SetNotificationRequestToDbCommon when VerifyNativeToken true.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetNotificationRequestToDbCommon_500, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    IPCSkeleton::SetCallingUid(5557);
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    normalContent->SetTitle("title_1");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    request->SetContent(content);
    request->SetCreatorUid(100);
    request->SetCreatorUserId(100);
    request->SetLabel("test_4");
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    MockInsertData(false);
    auto result = advancedNotificationService_->PublishNotificationForIndirectProxy(request);
    ASSERT_NE(result, ERR_OK);
    std::this_thread::sleep_for(std::chrono::seconds(1));
    MockInsertData(true);
}

/**
 * @tc.name: SetNotificationRequestToDbCommon_600
 * @tc.desc: Test SetNotificationRequestToDbCommon when VerifyNativeToken true.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetNotificationRequestToDbCommon_600, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    normalContent->SetTitle("title_1");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    std::string bundleName = "BundleName_04";
    request->SetContent(content);
    request->SetCreatorUid(100);
    request->SetCreatorUserId(100);
    request->SetOwnerBundleName(bundleName);
    request->SetOwnerUid(100);
    request->SetLabel("test_4");
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetIsAgentNotification(true);
    MockInsertData(false);
    auto result = advancedNotificationService_->PublishNotificationBySa(request);
    ASSERT_EQ(result.Ok(), false);
    std::this_thread::sleep_for(std::chrono::seconds(1));
    MockInsertData(true);
}

/**
 * @tc.name: PublishNotificationBySa_InInProgress_100
 * @tc.desc: Test SA publish notification with isInProgress true, isInProgress should keep true and report event.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, PublishNotificationBySa_InInProgress_100, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    normalContent->SetTitle("title_1");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    std::string bundleName = "BundleName_04";
    request->SetContent(content);
    request->SetCreatorUid(100);
    request->SetCreatorUserId(100);
    request->SetOwnerBundleName(bundleName);
    request->SetOwnerUid(100);
    request->SetLabel("test_4");
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetIsAgentNotification(true);
    request->SetInProgress(true);
    MockInsertData(false);
    auto result = advancedNotificationService_->PublishNotificationBySa(request);
    ASSERT_EQ(request->IsInProgress(), true);
    ASSERT_EQ(result.Ok(), false);
    std::this_thread::sleep_for(std::chrono::seconds(1));
    MockInsertData(true);
}


/**
 * @tc.name: SetEncryptToDB_100
 * @tc.desc: Test SetEncryptToDB.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetEncryptToDB_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest(1);
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption();
    bundleOption->SetBundleName("testBundle");
    bundleOption->SetUid(100);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = nullptr };
    auto result = advancedNotificationService_->SetEncryptToDB(requestDbObj);
    ASSERT_EQ(result, false);

    AdvancedNotificationService::NotificationRequestDb requestDbObj1 =
        { .request = nullptr, .bundleOption = bundleOption };
    result = advancedNotificationService_->SetEncryptToDB(requestDbObj1);
    ASSERT_EQ(result, false);
}

/**
 * @tc.name: SetEncryptToDB_200
 * @tc.desc: Test SetEncryptToDB.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetEncryptToDB_200, Function | SmallTest | Level1)
{
    std::string bundleName = "BundleName_04";
    int32_t uid = 100;
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption();
    bundleOption->SetBundleName(bundleName);
    bundleOption->SetUid(uid);
    sptr<MockNotificationRequest> request = new MockNotificationRequest();
    EXPECT_CALL(*request, ToJson(testing::_))
        .WillOnce(testing::DoAll(
            testing::SetArgReferee<0>(nlohmann::json{{"status", "success"}}),
            testing::Return(false)
        ));

    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetEncryptToDB(requestDbObj);
    ASSERT_EQ(result, false);
}

/**
 * @tc.name: SetEncryptToDB_300
 * @tc.desc: Test SetEncryptToDB.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetEncryptToDB_300, Function | SmallTest | Level1)
{
    std::string bundleName = "BundleName_04";
    int32_t uid = 100;
    sptr<MockNotificationBundleOption> bundleOption = new MockNotificationBundleOption();
    EXPECT_CALL(*bundleOption, ToJson(testing::_))
        .WillOnce(testing::DoAll(
            testing::SetArgReferee<0>(nlohmann::json{{"status", "success"}}),
            testing::Return(false)
        ));
    bundleOption->SetBundleName(bundleName);
    bundleOption->SetUid(uid);
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    normalContent->SetTitle("title_1");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    request->SetContent(content);
    request->SetCreatorUid(100);
    request->SetCreatorUserId(100);
    request->SetLabel("test_4");
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);

    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetEncryptToDB(requestDbObj);
    ASSERT_EQ(result, false);
}

/**
 * @tc.name: SetSnoozeDelayTimeToDB_100
 * @tc.desc: Test SetSnoozeDelayTimeToDB.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetSnoozeDelayTimeToDB_100, Function | SmallTest | Level1)
{
    std::string bundleName = "BundleName_04";
    int32_t uid = 100;
    sptr<MockNotificationBundleOption> bundleOption = new MockNotificationBundleOption();
    EXPECT_CALL(*bundleOption, ToJson(testing::_))
        .WillOnce(testing::DoAll(
            testing::SetArgReferee<0>(nlohmann::json{{"status", "success"}}),
            testing::Return(false)
        ));
    bundleOption->SetBundleName(bundleName);
    bundleOption->SetUid(uid);
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    normalContent->SetTitle("title_1");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    request->SetContent(content);
    request->SetCreatorUid(100);
    request->SetCreatorUserId(100);
    request->SetLabel("test_4");
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundleOption);

    auto result = advancedNotificationService_->SetSnoozeDelayTimeToDB(100, record);
    ASSERT_EQ(result, false);
}
#endif

#ifdef ANS_FEATURE_NOTIFICATION_STATISTICS
/**
 * @tc.name: SetNotificationStatisticsToDB_100
 * @tc.desc: Test SetNotificationStatisticsToDB
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetNotificationStatisticsToDB_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetNotificationId(100);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    sptr<NotificationBundleOption> bundle01 = sptr<NotificationBundleOption>::MakeSptr();
    bundle01->SetBundleName(TEST_DEFUALT_BUNDLE);
    bundle01->SetUid(SYSTEM_APP_UID);
    advancedNotificationService_->SetNotificationStatisticsToDB(record, bundle01, false);
    std::vector<sptr<NotificationBundleOption>> bundles;
    bundles.push_back(bundle01);
    std::vector<NotificationStatistics> statistic;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_NATIVE);
    MockIsVerfyPermisson(true);
    advancedNotificationService_->GetStatisticsByBundle(bundles, statistic);
    int ret = statistic.size();
    ASSERT_EQ(ret, 1);
}

/**
 * @tc.name: SetNotificationStatisticsToDB_200
 * @tc.desc: Test SetNotificationStatisticsToDB returns early when ResolveStatisticsTableUserId < 0 (line 802),
 *           so no statistics row is written.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetNotificationStatisticsToDB_200, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetNotificationId(200);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    sptr<NotificationBundleOption> bundle01 = sptr<NotificationBundleOption>::MakeSptr();
    bundle01->SetBundleName(TEST_DEFUALT_BUNDLE);
    bundle01->SetUid(200200);

    // userId resolution fails -> ResolveStatisticsTableUserId returns INVALID_USER_ID (< 0) -> line 802 early return.
    MockGetOsAccountLocalIdFromUid(false, 1);
    advancedNotificationService_->SetNotificationStatisticsToDB(record, bundle01, false);

    // Keep the failing mock so the query also targets notification_statistics_-1; a buggy write (tableUserId < 0
    // not guarded) would land in that table and surface as recentCount > 0.
    std::vector<sptr<NotificationBundleOption>> bundles;
    bundles.push_back(bundle01);
    std::vector<NotificationStatistics> statistic;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_NATIVE);
    MockIsVerfyPermisson(true);
    advancedNotificationService_->GetStatisticsByBundle(bundles, statistic);
    ASSERT_FALSE(statistic.empty());
    EXPECT_EQ(statistic[0].GetRecentCount(), 0);

    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default
}

/**
 * @tc.name: SystemEventObserver_OnReceiveEvent_TimeChanged_001
 * @tc.desc: Verify OnReceiveEvent enters the TIME_CHANGED judgment (line 140): the handler calls
 *           UpdateCustomTimeData, which shifts the seeded row's notificationTime in the active user's
 *           statistics table (QueryStatisticsByBundle requires a positive tableUserId).
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SystemEventObserver_OnReceiveEvent_TimeChanged_001,
    Function | SmallTest | Level1)
{
    ASSERT_NE(advancedNotificationService_, nullptr);
    ASSERT_NE(advancedNotificationService_->systemEventObserver_, nullptr);

    constexpr int32_t STATS_USER_ID = 100; // positive userId required by QueryStatisticsByBundle
    // Seed a row in the active user's statistics table; UpdateCustomTimeData shifts active user tables.
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("testBundleStats140", 20014044);
    ASSERT_EQ(NotificationPreferences::GetInstance()->PutNotificationStatistics(STATS_USER_ID, bundle), ERR_OK);

    int32_t recentCount = 0;
    int64_t lastTimeBefore = 0;
    ASSERT_TRUE(NotificationPreferences::GetInstance()->preferncesDB_->QueryStatisticsByBundle(
        bundle->GetUid(), STATS_USER_ID, recentCount, lastTimeBefore));
    ASSERT_GT(recentCount, 0);

    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetAction(EventFwk::CommonEventSupport::COMMON_EVENT_TIME_CHANGED);
    data.SetWant(want);
    advancedNotificationService_->systemEventObserver_->OnReceiveEvent(data); // line 140 -> shifts user rows

    int64_t lastTimeAfter = 0;
    ASSERT_TRUE(NotificationPreferences::GetInstance()->preferncesDB_->QueryStatisticsByBundle(
        bundle->GetUid(), STATS_USER_ID, recentCount, lastTimeAfter));
    // line 140 entered -> UpdateCustomTimeData shifted notificationTime -> lastTime must change.
    EXPECT_NE(lastTimeAfter, lastTimeBefore);
}

/**
 * @tc.name: SystemEventObserver_OnReceiveEvent_PackageRemoved_001
 * @tc.desc: Verify OnReceiveEvent enters the PACKAGE_REMOVED statistics block (line 175) with
 *           bundleOption != nullptr (the onBundleRemovedByUserId spy fires).
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SystemEventObserver_OnReceiveEvent_PackageRemoved_001,
    Function | SmallTest | Level1)
{
    ISystemEvent callbacks = {};
    bool spyFired = false;
    callbacks.onBundleRemovedByUserId = [&spyFired](const sptr<NotificationBundleOption> &, int32_t) {
        spyFired = true;
    };
    SystemEventObserver observer(callbacks);

    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetAction(EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_REMOVED);
    data.SetWant(want);

    observer.OnReceiveEvent(data);
    // bundleOption != nullptr -> PACKAGE_REMOVED handler runs -> line 175 entered
    EXPECT_TRUE(spyFired);
}
#endif

/**
 * @tc.name: SystemEventObserver_Constructor_001
 * @tc.desc: Test SystemEventObserver constructor completes and initializes both subscribers
 *           when common event subscription succeeds.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SystemEventObserver_Constructor_001,
    Function | SmallTest | Level1)
{
    MockSubscribeCommonEventResult(true);
    ISystemEvent callbacks = {};

    SystemEventObserver observer(callbacks);

    EXPECT_NE(observer.subscriber_, nullptr);
    EXPECT_NE(observer.cloneStartSubscriber_, nullptr);

    MockSubscribeCommonEventResult(true);
}

/**
 * @tc.name: SystemEventObserver_Constructor_002
 * @tc.desc: Test SystemEventObserver constructor still completes and initializes both
 *           subscribers when both common event subscriptions fail.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SystemEventObserver_Constructor_002,
    Function | SmallTest | Level1)
{
    MockSubscribeCommonEventResult(false);
    ISystemEvent callbacks = {};

    SystemEventObserver observer(callbacks);

    EXPECT_NE(observer.subscriber_, nullptr);
    EXPECT_NE(observer.cloneStartSubscriber_, nullptr);

    MockSubscribeCommonEventResult(true);
}

/**
 * @tc.name: SystemEventObserver_OnReceiveEvent_UserRemoved_001
 * @tc.desc: Verify OnReceiveEvent routes USER_REMOVED cleanup solely through the
 *           onResourceRemove callback: the statistics table drop now runs inside that
 *           callback's serial-queue task instead of on the observer event thread.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SystemEventObserver_OnReceiveEvent_UserRemoved_001,
    Function | SmallTest | Level1)
{
    ISystemEvent callbacks = {};
    bool spyFired = false;
    int32_t spyUserId = -1; // sentinel: must be overwritten with the event's user id
    callbacks.onResourceRemove = [&spyFired, &spyUserId](int32_t userId) {
        spyFired = true;
        spyUserId = userId;
    };
    SystemEventObserver observer(callbacks);

    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetAction(EventFwk::CommonEventSupport::COMMON_EVENT_USER_REMOVED);
    data.SetWant(want);
    data.SetCode(100);

    observer.OnReceiveEvent(data);
    EXPECT_TRUE(spyFired);
    EXPECT_EQ(spyUserId, 100);
}

/**
 * @tc.name: RemoveFromNotificationList_2000
 * @tc.desc: Test RemoveFromNotificationList when id/label/instanceKey all match the record.
 * @tc.type: FUNC
 * @tc.require: issue#743
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationList_2000, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    request->SetLabel("testLabel");
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);
    NotificationKey notificationKey = {.id = 1, .label = "testLabel"};

    sptr<Notification> notification = nullptr;
    auto res = advancedNotificationService_->RemoveFromNotificationList(record->bundleOption, notificationKey,
        notification, NotificationConstant::APP_CANCEL_ALL_REASON_DELETE, true);

    ASSERT_EQ(res, (int)ERR_OK);
    EXPECT_NE(notification, nullptr);
    EXPECT_TRUE(advancedNotificationService_->notificationList_.empty());
}

/**
 * @tc.name: RemoveFromNotificationList_2100
 * @tc.desc: Test RemoveFromNotificationList when id matches but label mismatches the record.
 * @tc.type: FUNC
 * @tc.require: issue#743
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationList_2100, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    request->SetLabel("testLabel");
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);
    NotificationKey notificationKey = {.id = 1, .label = "wrongLabel"};

    sptr<Notification> notification = nullptr;
    auto res = advancedNotificationService_->RemoveFromNotificationList(record->bundleOption, notificationKey,
        notification, NotificationConstant::APP_CANCEL_ALL_REASON_DELETE, true);

    ASSERT_EQ(res, (int)ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
    EXPECT_EQ(notification, nullptr);
    EXPECT_EQ(advancedNotificationService_->notificationList_.size(), 1);
}

/**
 * @tc.name: RemoveFromNotificationList_2200
 * @tc.desc: Test RemoveFromNotificationList when label matches but id mismatches the record.
 * @tc.type: FUNC
 * @tc.require: issue#743
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationList_2200, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    request->SetLabel("testLabel");
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);
    NotificationKey notificationKey = {.id = 2, .label = "testLabel"};

    sptr<Notification> notification = nullptr;
    auto res = advancedNotificationService_->RemoveFromNotificationList(record->bundleOption, notificationKey,
        notification, NotificationConstant::APP_CANCEL_ALL_REASON_DELETE, true);

    ASSERT_EQ(res, (int)ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
    EXPECT_EQ(notification, nullptr);
    EXPECT_EQ(advancedNotificationService_->notificationList_.size(), 1);
}

/**
 * @tc.name: RemoveFromNotificationList_2300
 * @tc.desc: Test RemoveFromNotificationList when only instanceKey mismatches the record.
 * @tc.type: FUNC
 * @tc.require: issue#743
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationList_2300, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    request->SetLabel("testLabel");
    request->SetAppInstanceKey("recordInstanceKey");
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    bundleOption->SetAppInstanceKey("queryInstanceKey");
    NotificationKey notificationKey = {.id = 1, .label = "testLabel"};

    sptr<Notification> notification = nullptr;
    auto res = advancedNotificationService_->RemoveFromNotificationList(bundleOption, notificationKey,
        notification, NotificationConstant::APP_CANCEL_ALL_REASON_DELETE, true);

    ASSERT_EQ(res, (int)ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
    EXPECT_EQ(notification, nullptr);
    EXPECT_EQ(advancedNotificationService_->notificationList_.size(), 1);
}

/**
 * @tc.name: RemoveFromNotificationList_2400
 * @tc.desc: Test RemoveFromNotificationList when id/label and non-empty instanceKey all match.
 * @tc.type: FUNC
 * @tc.require: issue#743
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, RemoveFromNotificationList_2400, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    request->SetLabel("testLabel");
    request->SetAppInstanceKey("sameInstanceKey");
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    bundleOption->SetAppInstanceKey("sameInstanceKey");
    NotificationKey notificationKey = {.id = 1, .label = "testLabel"};

    sptr<Notification> notification = nullptr;
    auto res = advancedNotificationService_->RemoveFromNotificationList(bundleOption, notificationKey,
        notification, NotificationConstant::APP_CANCEL_ALL_REASON_DELETE, true);

    ASSERT_EQ(res, (int)ERR_OK);
    EXPECT_NE(notification, nullptr);
    EXPECT_TRUE(advancedNotificationService_->notificationList_.empty());
}

/**
 * @tc.name: ExcuteCancelAll_0100
 * @tc.desc: Test ExcuteCancelAll removes the matching record and returns ERR_OK.
 * @tc.type: FUNC
 * @tc.require: issue#743
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, ExcuteCancelAll_0100, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    request->SetLabel("testLabel");
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto res = advancedNotificationService_->ExcuteCancelAll(bundleOption,
        NotificationConstant::APP_CANCEL_ALL_REASON_DELETE);

    ASSERT_EQ(res, (int)ERR_OK);
    EXPECT_TRUE(advancedNotificationService_->notificationList_.empty());
}

/**
 * @tc.name: SystemEventObserver_OnReceiveEvent_DistributedAccountLogout_001
 * @tc.desc: Verify OnReceiveEvent enters the DISTRIBUTED_ACCOUNT_LOGOUT judgment with a valid
 *           userId: the onDistributedAccountLogout spy fires with the userId from want params.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    SystemEventObserver_OnReceiveEvent_DistributedAccountLogout_001, Function | SmallTest | Level1)
{
    ISystemEvent callbacks = {};
    bool spyFired = false;
    int32_t spyUserId = SUBSCRIBE_USER_INIT;
    callbacks.onDistributedAccountLogout = [&spyFired, &spyUserId](int32_t userId) {
        spyFired = true;
        spyUserId = userId;
    };
    SystemEventObserver observer(callbacks);

    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetAction(EventFwk::CommonEventSupport::COMMON_EVENT_DISTRIBUTED_ACCOUNT_LOGOUT);
    want.SetParam("userId", 100);
    data.SetWant(want);

    observer.OnReceiveEvent(data);
    EXPECT_TRUE(spyFired);
    EXPECT_EQ(spyUserId, 100);
}

/**
 * @tc.name: SystemEventObserver_OnReceiveEvent_DistributedAccountLogout_002
 * @tc.desc: Verify OnReceiveEvent skips the onDistributedAccountLogout callback when the
 *           DISTRIBUTED_ACCOUNT_LOGOUT event carries no valid userId.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest,
    SystemEventObserver_OnReceiveEvent_DistributedAccountLogout_002, Function | SmallTest | Level1)
{
    ISystemEvent callbacks = {};
    bool spyFired = false;
    callbacks.onDistributedAccountLogout = [&spyFired](int32_t) {
        spyFired = true;
    };
    SystemEventObserver observer(callbacks);

    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetAction(EventFwk::CommonEventSupport::COMMON_EVENT_DISTRIBUTED_ACCOUNT_LOGOUT);
    data.SetWant(want);

    observer.OnReceiveEvent(data);
    // no userId param -> default SUBSCRIBE_USER_INIT -> illegal -> callback not fired
    EXPECT_FALSE(spyFired);
}

/**
 * @tc.name: IsFromAccountNotification_100
 * @tc.desc: Test IsFromAccountNotification with nullptr request, nullptr extendInfo,
 *           isFromAccount=false and isFromAccount=true.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, IsFromAccountNotification_100, Function | SmallTest | Level1)
{
    ASSERT_NE(advancedNotificationService_, nullptr);
    EXPECT_FALSE(advancedNotificationService_->IsFromAccountNotification(nullptr));

    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    EXPECT_FALSE(advancedNotificationService_->IsFromAccountNotification(request));

    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("isFromAccount", AAFwk::Boolean::Box(false));
    request->SetExtendInfo(extendInfo);
    EXPECT_FALSE(advancedNotificationService_->IsFromAccountNotification(request));

    extendInfo->SetParam("isFromAccount", AAFwk::Boolean::Box(true));
    EXPECT_TRUE(advancedNotificationService_->IsFromAccountNotification(request));
}

/**
 * @tc.name: DeleteNotificationsByAccountLogout_100
 * @tc.desc: Test DeleteNotificationsByAccountLogout only removes the notifications whose
 *           receiverUserId matches and extendInfo isFromAccount is true.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, DeleteNotificationsByAccountLogout_100,
    Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);

    // record with isFromAccount=true and matching receiverUserId -> deleted
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    request->SetReceiverUserId(100);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("isFromAccount", AAFwk::Boolean::Box(true));
    request->SetExtendInfo(extendInfo);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    ASSERT_NE(record, nullptr);
    advancedNotificationService_->AddToNotificationList(record);

    // record without isFromAccount -> kept
    sptr<NotificationRequest> requestTwo = new (std::nothrow) NotificationRequest();
    requestTwo->SetNotificationId(2);
    requestTwo->SetReceiverUserId(100);
    auto recordTwo = advancedNotificationService_->MakeNotificationRecord(requestTwo, bundle);
    ASSERT_NE(recordTwo, nullptr);
    advancedNotificationService_->AddToNotificationList(recordTwo);

    // record with isFromAccount=true but different receiverUserId -> kept
    sptr<NotificationRequest> requestThree = new (std::nothrow) NotificationRequest();
    requestThree->SetNotificationId(3);
    requestThree->SetReceiverUserId(101);
    auto extendInfoThree = std::make_shared<AAFwk::WantParams>();
    extendInfoThree->SetParam("isFromAccount", AAFwk::Boolean::Box(true));
    requestThree->SetExtendInfo(extendInfoThree);
    auto recordThree = advancedNotificationService_->MakeNotificationRecord(requestThree, bundle);
    ASSERT_NE(recordThree, nullptr);
    advancedNotificationService_->AddToNotificationList(recordThree);

    advancedNotificationService_->DeleteNotificationsByAccountLogout(100);

    EXPECT_EQ(advancedNotificationService_->notificationList_.size(), 2);
    advancedNotificationService_->notificationList_.clear();
}

/**
 * @tc.name: OnDistributedAccountLogout_100
 * @tc.desc: Test OnDistributedAccountLogout deletes the matching notification asynchronously.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, OnDistributedAccountLogout_100, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetNotificationId(1);
    request->SetReceiverUserId(100);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("isFromAccount", AAFwk::Boolean::Box(true));
    request->SetExtendInfo(extendInfo);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    ASSERT_NE(record, nullptr);
    advancedNotificationService_->AddToNotificationList(record);

    advancedNotificationService_->OnDistributedAccountLogout(100);

    // conditional wait for the async ffrt task instead of a blind sleep
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (!advancedNotificationService_->notificationList_.empty()) {
        if (std::chrono::steady_clock::now() >= deadline) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    EXPECT_EQ(advancedNotificationService_->notificationList_.size(), 0);
    advancedNotificationService_->notificationList_.clear();
}

/**
 * @tc.name: SetIsFromSAToExtendInfo_100
 * @tc.desc: Test SetIsFromSAToExtendInfo keeps isFromAccount when caller is system app
 *           with agent permission, and writes notification_publish_by_sa.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetIsFromSAToExtendInfo_100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("isFromAccount", AAFwk::Boolean::Box(true));
    request->SetExtendInfo(extendInfo);

    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);

    advancedNotificationService_->SetIsFromSAToExtendInfo(request);
    EXPECT_TRUE(advancedNotificationService_->IsFromAccountNotification(request));
    EXPECT_EQ(request->GetExtendInfo()->GetStringParam("notification_publish_by_sa"), "0");
}

/**
 * @tc.name: SetIsFromSAToExtendInfo_200
 * @tc.desc: Test SetIsFromSAToExtendInfo resets isFromAccount when system app caller
 *           has no agent permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetIsFromSAToExtendInfo_200, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("isFromAccount", AAFwk::Boolean::Box(true));
    request->SetExtendInfo(extendInfo);

    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);

    advancedNotificationService_->SetIsFromSAToExtendInfo(request);
    EXPECT_FALSE(advancedNotificationService_->IsFromAccountNotification(request));
    EXPECT_EQ(request->GetExtendInfo()->GetStringParam("notification_publish_by_sa"), "0");
}

/**
 * @tc.name: SetIsFromSAToExtendInfo_300
 * @tc.desc: Test SetIsFromSAToExtendInfo resets isFromAccount when caller is not
 *           system app even if it has the permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetIsFromSAToExtendInfo_300, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("isFromAccount", AAFwk::Boolean::Box(true));
    request->SetExtendInfo(extendInfo);

    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);

    advancedNotificationService_->SetIsFromSAToExtendInfo(request);
    EXPECT_FALSE(advancedNotificationService_->IsFromAccountNotification(request));
    EXPECT_EQ(request->GetExtendInfo()->GetStringParam("notification_publish_by_sa"), "0");
}

/**
 * @tc.name: SetIsFromSAToExtendInfo_400
 * @tc.desc: Test SetIsFromSAToExtendInfo does not touch isFromAccount when extendInfo
 *           has no isFromAccount param, but still writes notification_publish_by_sa.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetIsFromSAToExtendInfo_400, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("otherKey", AAFwk::Boolean::Box(true));
    request->SetExtendInfo(extendInfo);

    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(false);
    IPCSkeleton::SetCallingTokenID(NON_NATIVE_TOKEN);

    advancedNotificationService_->SetIsFromSAToExtendInfo(request);
    // no isFromAccount param -> not treated as account notification, no permission check
    EXPECT_FALSE(advancedNotificationService_->IsFromAccountNotification(request));
    EXPECT_EQ(request->GetExtendInfo()->GetStringParam("notification_publish_by_sa"), "0");
}

/**
 * @tc.name: SetIsFromSAToExtendInfo_500
 * @tc.desc: Test SetIsFromSAToExtendInfo resets isFromAccount for native token caller
 *           because a native token is not a system app, and writes
 *           notification_publish_by_sa as "1" for subsystem caller.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetIsFromSAToExtendInfo_500, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("isFromAccount", AAFwk::Boolean::Box(true));
    request->SetExtendInfo(extendInfo);

    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_NATIVE);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);

    advancedNotificationService_->SetIsFromSAToExtendInfo(request);
    EXPECT_FALSE(advancedNotificationService_->IsFromAccountNotification(request));
    EXPECT_EQ(request->GetExtendInfo()->GetStringParam("notification_publish_by_sa"), "1");
}

/**
 * @tc.name: SetSilentAuthNotificationInfo_100
 * @tc.desc: Set silent auth info with a db write failure returns DB_OPERATION_FAILED.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceUnitTest, SetSilentAuthNotificationInfo_100, Function | SmallTest | Level1)
{
    ResetAccountMock();
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    sptr<NotificationSilentAuth> info = new (std::nothrow) NotificationSilentAuth();
    ASSERT_NE(info, nullptr);
    info->SetBundleList({"sa_db_fail"});
    info->SetUserId(0); // explicit valid userId required, no active-user fallback
    // db write failure propagates as DB_OPERATION_FAILED instead of success.
    MockInit(true);
    MockInsertData(false);
    ASSERT_EQ(advancedNotificationService_->SetSilentAuthNotificationInfo(info),
        ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED);
    MockInsertData(true);
}
}
}
