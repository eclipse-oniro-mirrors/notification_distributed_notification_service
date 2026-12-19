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
#define private public
#include "advanced_notification_service.h"
#include "ans_service_errors.h"
#include "mock_accesstoken_kit.h"
#include "mock_ipc_skeleton.h"
#include "notification_bundle_option.h"
#include "notification_request.h"
#include "notification_record.h"
#include "notification_parameters.h"
#include "notification_query_filter.h"
#include "notification_content.h"
#include "notification_live_view_content.h"
#include "notification_local_live_view_content.h"
#include "string_wrapper.h"

using namespace testing::ext;
extern void MockGetOsAccountLocalIdFromUid(bool mockRet, uint8_t mockCase = 0);

extern void MockQueryForgroundOsAccountId(bool mockRet, uint8_t mockCase);

namespace OHOS {
namespace Notification {
extern void MockIsNonBundleName(bool isNonBundleName);

class AdvancedNotificationQueryTest : public testing::Test {
public:
    void SetUp() override
    {
        MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
        MockIsSystemApp(true);
        MockIsVerfyPermisson(true);
    }
    void TearDown() override {}
};

static sptr<AdvancedNotificationService> GetService()
{
    return new AdvancedNotificationService();
}

static std::shared_ptr<NotificationRecord> CreateActiveNotificationRecord(
    const sptr<AdvancedNotificationService> &service, const std::string &bundleName,
    int32_t uid, const std::string &instanceKey, bool withRequest)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    if (request == nullptr) {
        return nullptr;
    }
    request->SetNotificationId(1);
    request->SetOwnerBundleName(bundleName);
    request->SetOwnerUid(uid);
    request->SetAppInstanceKey(instanceKey);
    auto additionalData = std::make_shared<AAFwk::WantParams>();
    additionalData->SetParam("appKey", AAFwk::String::Box("appValue"));
    request->SetAdditionalData(additionalData);
    std::shared_ptr<AAFwk::Want> want = std::make_shared<AAFwk::Want>();
    want->SetUri("test://uri");
    request->SetWantAgent(std::make_shared<AbilityRuntime::WantAgent::WantAgent>(
        std::make_shared<AbilityRuntime::WantAgent::LocalPendingWant>(bundleName, want, 0)));

    sptr<NotificationBundleOption> bundle = new (std::nothrow) NotificationBundleOption(bundleName, uid);
    auto record = service->MakeNotificationRecord(request, bundle);
    if (record == nullptr) {
        return nullptr;
    }
    if (!withRequest) {
        record->request = nullptr;
    }
    return record;
}

// Turns an existing record into a system live view (LIVE_VIEW slot + LOCAL_LIVE_VIEW content).
// The notification shares the request pointer, so the type change is visible to both.
static void MakeRecordSystemLiveView(const std::shared_ptr<NotificationRecord> &record)
{
    record->request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto localContent = std::make_shared<NotificationLocalLiveViewContent>();
    record->request->SetContent(std::make_shared<NotificationContent>(localContent));
}


/**
 * @tc.name: GetAllActiveNotifications_PermissionDenied_00001
 * @tc.desc: Test GetAllActiveNotifications with permission denied
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetAllActiveNotifications_PermissionDenied_00001, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(false);
    MockIsSystemApp(false);
    auto service = GetService();
    std::vector<sptr<Notification>> notifications;

    auto result = service->GetAllActiveNotifications(notifications);
    EXPECT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: ExtractWantAgentInfo_NullWantAgent_00001
 * @tc.desc: Test ExtractWantAgentInfo with nullptr wantAgent
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, ExtractWantAgentInfo_NullWantAgent_00001, Function | SmallTest | Level1)
{
    auto service = GetService();
    std::shared_ptr<NotificationRecord> record = std::make_shared<NotificationRecord>();
    record->request = new NotificationRequest();
    sptr<NotificationParameters> parameters = new NotificationParameters();

    service->ExtractWantAgentInfo(record, parameters);
    EXPECT_NE(parameters, nullptr);
}

/**
 * @tc.name: GetAllNotificationsBySlotType_CheckPermissionFailed_00001
 * @tc.desc: Test GetAllNotificationsBySlotType with permission check failed
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest,
    GetAllNotificationsBySlotType_CheckPermissionFailed_00001, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(false);
    MockIsSystemApp(false);
    auto service = GetService();
    std::vector<sptr<Notification>> notifications;
    int32_t userId = 100;

    auto result = service->GetAllNotificationsBySlotType(notifications,
        static_cast<int32_t>(NotificationConstant::SlotType::SERVICE_REMINDER), userId);
    EXPECT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: QueryNotificationParameters_NullRecord_00001
 * @tc.desc: Test QueryNotificationParameters with null record
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, QueryNotificationParameters_NullRecord_00001, Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationParameters> parameters = new NotificationParameters();
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("testBundle", 100);

    auto result = service->QueryNotificationParameters(1, "testLabel", bundle, parameters);
    EXPECT_NE(result, ERR_OK);
}

/**
 * @tc.name: QueryNotificationParameters_GetOsAccountFailed_00001
 * @tc.desc: Test QueryNotificationParameters when GetOsAccountLocalIdFromUid fails
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, QueryNotificationParameters_GetOsAccountFailed_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationParameters> parameters = new NotificationParameters();
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("testBundle", 100);

    MockGetOsAccountLocalIdFromUid(false, 0);
    auto result = service->QueryNotificationParameters(1, "testLabel", bundle, parameters);
    EXPECT_EQ(result, ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: QueryNotificationParameters_InvalidUserId_00001
 * @tc.desc: Test QueryNotificationParameters when userId is invalid (<= 0)
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, QueryNotificationParameters_InvalidUserId_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationParameters> parameters = new NotificationParameters();
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("testBundle", 100);

    MockGetOsAccountLocalIdFromUid(true, 1); // mock invalid userId (-2)
    auto result = service->QueryNotificationParameters(1, "testLabel", bundle, parameters);
    EXPECT_EQ(result, ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: GetActiveNotificationByFilter_NullBundleOption_00001
 * @tc.desc: Test GetActiveNotificationByFilter with nullptr bundleOption
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetActiveNotificationByFilter_NullBundleOption_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request;
    std::vector<std::string> extraInfoKeys;

    auto result = service->GetActiveNotificationByFilter(nullptr, 1, "label", 0, extraInfoKeys, request);
    EXPECT_EQ(result, ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.name: GetActiveNotificationByFilter_InvalidBundleWithUserIdInit_00001
 * @tc.desc: Test GetActiveNotificationByFilter with invalid bundleOption and userId -1
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetActiveNotificationByFilter_InvalidBundleWithUserIdInit_00001,
    Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(false, 0);
    auto service = GetService();
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption("testBundleName", 0);
    sptr<NotificationRequest> request;
    std::vector<std::string> extraInfoKeys;

    auto result = service->GetActiveNotificationByFilter(bundleOption, 1, "label", -1, extraInfoKeys, request);
    EXPECT_EQ(result, ERR_ANS_INNER_INVALID_BUNDLE);
    MockQueryForgroundOsAccountId(true, 0);
}

/**
 * @tc.name: GetActiveNotificationByFilter_FallbackBundleCreated_00001
 * @tc.desc: Test GetActiveNotificationByFilter creates fallback bundle when bundleOption is valid
 *           but GenerateValidBundleOption fails
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetActiveNotificationByFilter_FallbackBundleCreated_00001,
    Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(false, 0);
    auto service = GetService();
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption("testBundleName", 0);
    sptr<NotificationRequest> request;
    std::vector<std::string> extraInfoKeys;

    auto result = service->GetActiveNotificationByFilter(bundleOption, 1, "label", 0, extraInfoKeys, request);
    EXPECT_NE(result, ERR_ANS_INNER_INVALID_BUNDLE);
    MockQueryForgroundOsAccountId(true, 0);
}


constexpr const char *WANT_URI_PARAM = "ohos.notificationManager.wantUri";

/**
 * @tc.name: BuildRequestWithUriTest_0100
 * @tc.desc: Test BuildRequestWithUri function with nullptr additionalData.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, BuildRequestWithUriTest_0100, Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);

    auto result = service->BuildRequestWithUri(request);
    ASSERT_NE(result, nullptr);
    EXPECT_NE(result.GetRefPtr(), request.GetRefPtr());
    EXPECT_EQ(result->GetAdditionalData(), nullptr);
}

/**
 * @tc.name: BuildRequestWithUriTest_0200
 * @tc.desc: Test BuildRequestWithUri function with nullptr wantAgent.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, BuildRequestWithUriTest_0200, Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto additionalData = std::make_shared<AAFwk::WantParams>();
    ASSERT_NE(additionalData, nullptr);
    request->SetAdditionalData(additionalData);

    auto result = service->BuildRequestWithUri(request);
    ASSERT_NE(result, nullptr);
    EXPECT_NE(result.GetRefPtr(), request.GetRefPtr());
    // The source request must not be modified.
    EXPECT_FALSE(additionalData->HasParam(WANT_URI_PARAM));
    auto resultData = result->GetAdditionalData();
    ASSERT_NE(resultData, nullptr);
    EXPECT_NE(resultData, additionalData);
    auto value = resultData->GetParam(WANT_URI_PARAM);
    ASSERT_NE(value, nullptr);
    auto strValue = AAFwk::IString::Query(value);
    ASSERT_NE(strValue, nullptr);
    EXPECT_EQ(AAFwk::String::Unbox(strValue), "");
}

/**
 * @tc.name: BuildRequestWithUriTest_0300
 * @tc.desc: Test BuildRequestWithUri function with empty wantAgent.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, BuildRequestWithUriTest_0300, Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto additionalData = std::make_shared<AAFwk::WantParams>();
    ASSERT_NE(additionalData, nullptr);
    request->SetAdditionalData(additionalData);
    std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> wantAgent =
        std::make_shared<AbilityRuntime::WantAgent::WantAgent>();
    ASSERT_NE(wantAgent, nullptr);
    request->SetWantAgent(wantAgent);

    auto result = service->BuildRequestWithUri(request);
    ASSERT_NE(result, nullptr);
    EXPECT_NE(result.GetRefPtr(), request.GetRefPtr());
    EXPECT_FALSE(additionalData->HasParam(WANT_URI_PARAM));
    auto resultData = result->GetAdditionalData();
    ASSERT_NE(resultData, nullptr);
    auto value = resultData->GetParam(WANT_URI_PARAM);
    ASSERT_NE(value, nullptr);
    auto strValue = AAFwk::IString::Query(value);
    ASSERT_NE(strValue, nullptr);
    EXPECT_EQ(AAFwk::String::Unbox(strValue), "");
}

/**
 * @tc.name: BuildRequestWithUriTest_0400
 * @tc.desc: Test BuildRequestWithUri function with empty uri in want.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, BuildRequestWithUriTest_0400, Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto additionalData = std::make_shared<AAFwk::WantParams>();
    ASSERT_NE(additionalData, nullptr);
    request->SetAdditionalData(additionalData);

    std::shared_ptr<AAFwk::Want> want = std::make_shared<AAFwk::Want>();
    std::shared_ptr<AbilityRuntime::WantAgent::LocalPendingWant> localPendingWant =
        std::make_shared<AbilityRuntime::WantAgent::LocalPendingWant>("TestBundleName", want, 0);
    std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> wantAgent =
        std::make_shared<AbilityRuntime::WantAgent::WantAgent>(localPendingWant);
    ASSERT_NE(wantAgent, nullptr);
    request->SetWantAgent(wantAgent);

    auto result = service->BuildRequestWithUri(request);
    ASSERT_NE(result, nullptr);
    EXPECT_NE(result.GetRefPtr(), request.GetRefPtr());
    EXPECT_FALSE(additionalData->HasParam(WANT_URI_PARAM));
    auto resultData = result->GetAdditionalData();
    ASSERT_NE(resultData, nullptr);
    auto value = resultData->GetParam(WANT_URI_PARAM);
    ASSERT_NE(value, nullptr);
    auto strValue = AAFwk::IString::Query(value);
    ASSERT_NE(strValue, nullptr);
    EXPECT_EQ(AAFwk::String::Unbox(strValue), "");
}

/**
 * @tc.name: BuildRequestWithUriTest_0500
 * @tc.desc: Test BuildRequestWithUri function with uri in want.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, BuildRequestWithUriTest_0500, Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto additionalData = std::make_shared<AAFwk::WantParams>();
    ASSERT_NE(additionalData, nullptr);
    request->SetAdditionalData(additionalData);

    std::shared_ptr<AAFwk::Want> want = std::make_shared<AAFwk::Want>();
    want->SetUri("test");
    std::shared_ptr<AbilityRuntime::WantAgent::LocalPendingWant> localPendingWant =
        std::make_shared<AbilityRuntime::WantAgent::LocalPendingWant>("TestBundleName", want, 0);
    std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> wantAgent =
        std::make_shared<AbilityRuntime::WantAgent::WantAgent>(localPendingWant);
    ASSERT_NE(wantAgent, nullptr);
    request->SetWantAgent(wantAgent);

    auto result = service->BuildRequestWithUri(request);
    ASSERT_NE(result, nullptr);
    EXPECT_NE(result.GetRefPtr(), request.GetRefPtr());
    EXPECT_FALSE(additionalData->HasParam(WANT_URI_PARAM));
    auto resultData = result->GetAdditionalData();
    ASSERT_NE(resultData, nullptr);
    auto value = resultData->GetParam(WANT_URI_PARAM);
    ASSERT_NE(value, nullptr);
    auto strValue = AAFwk::IString::Query(value);
    ASSERT_NE(strValue, nullptr);
    EXPECT_EQ(AAFwk::String::Unbox(strValue), "test");
}

/**
 * @tc.name: BuildRequestWithUriTest_0600
 * @tc.desc: Test BuildRequestWithUri function with nullptr request.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, BuildRequestWithUriTest_0600, Function | SmallTest | Level1)
{
    auto service = GetService();
    sptr<NotificationRequest> request = nullptr;

    auto result = service->BuildRequestWithUri(request);
    EXPECT_EQ(result.GetRefPtr(), nullptr);
}

/**
 * @tc.name: GetNotificationRequestByHashCode_500
 * @tc.desc: Test GetNotificationRequestByHashCode returns a private copy and does not
 *           modify the request stored in notificationList_.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetNotificationRequestByHashCode_500, Function | SmallTest | Level1)
{
    auto service = GetService();
    const std::string bundleName = "com.test.bundle";
    const int32_t uid = 100;

    sptr<NotificationRequest> storedRequest = new (std::nothrow) NotificationRequest();
    ASSERT_NE(storedRequest, nullptr);
    storedRequest->SetNotificationId(1);
    storedRequest->SetOwnerBundleName(bundleName);
    storedRequest->SetOwnerUid(uid);
    auto additionalData = std::make_shared<AAFwk::WantParams>();
    ASSERT_NE(additionalData, nullptr);
    additionalData->SetParam("appKey", AAFwk::String::Box("appValue"));
    storedRequest->SetAdditionalData(additionalData);

    std::shared_ptr<AAFwk::Want> want = std::make_shared<AAFwk::Want>();
    want->SetUri("test://uri");
    std::shared_ptr<AbilityRuntime::WantAgent::LocalPendingWant> localPendingWant =
        std::make_shared<AbilityRuntime::WantAgent::LocalPendingWant>(bundleName, want, 0);
    storedRequest->SetWantAgent(
        std::make_shared<AbilityRuntime::WantAgent::WantAgent>(localPendingWant));

    sptr<NotificationBundleOption> bundle = new (std::nothrow) NotificationBundleOption(bundleName, uid);
    auto record = service->MakeNotificationRecord(storedRequest, bundle);
    ASSERT_NE(record, nullptr);
    ASSERT_NE(record->notification, nullptr);
    service->notificationList_.push_back(record);

    sptr<NotificationRequest> request = nullptr;
    auto ret = service->GetNotificationRequestByHashCode(record->notification->GetKey(), request);

    ASSERT_EQ(ret, ERR_OK);
    ASSERT_NE(request, nullptr);
    EXPECT_NE(request.GetRefPtr(), storedRequest.GetRefPtr());
    // The stored request must not be polluted by the query only field.
    EXPECT_FALSE(additionalData->HasParam(WANT_URI_PARAM));
    // The returned copy keeps the original extra data and carries the want uri.
    auto resultData = request->GetAdditionalData();
    ASSERT_NE(resultData, nullptr);
    EXPECT_TRUE(resultData->HasParam("appKey"));
    auto uriValue = resultData->GetParam(WANT_URI_PARAM);
    ASSERT_NE(uriValue, nullptr);
    auto uriStr = AAFwk::IString::Query(uriValue);
    ASSERT_NE(uriStr, nullptr);
    EXPECT_EQ(AAFwk::String::Unbox(uriStr), "test://uri");
}


/**
 * @tc.name: GetActiveNotifications_InvalidBundle_00001
 * @tc.desc: Test GetActiveNotifications when the caller bundle can not be resolved.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetActiveNotifications_InvalidBundle_00001, Function | SmallTest | Level1)
{
    auto service = GetService();
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsNonBundleName(true);
    std::vector<sptr<NotificationRequest>> notifications;

    auto result = service->GetActiveNotifications(notifications, "");
    EXPECT_EQ(result, ERR_ANS_INNER_INVALID_BUNDLE);

    MockIsNonBundleName(false);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
}

/**
 * @tc.name: GetActiveNotifications_QueueInvalid_00001
 * @tc.desc: Test GetActiveNotifications when the ffrt queue is invalid.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetActiveNotifications_QueueInvalid_00001, Function | SmallTest | Level1)
{
    auto service = GetService();
    service->notificationSvrQueue_.Reset();
    std::vector<sptr<NotificationRequest>> notifications;

    auto result = service->GetActiveNotifications(notifications, "");
    EXPECT_EQ(result, ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetActiveNotifications_FilterAndCopy_00001
 * @tc.desc: Test GetActiveNotifications only returns a private copy for the matched records.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetActiveNotifications_FilterAndCopy_00001, Function | SmallTest | Level1)
{
    auto service = GetService();
    const int32_t callingUid = 100;
    IPCSkeleton::SetCallingUid(callingUid);

    auto otherBundle = CreateActiveNotificationRecord(service, "otherBundle", callingUid, "", true);
    auto otherUid = CreateActiveNotificationRecord(service, "", callingUid + 1, "", true);
    auto otherInstance = CreateActiveNotificationRecord(service, "", callingUid, "instance", true);
    auto nullRequest = CreateActiveNotificationRecord(service, "", callingUid, "", false);
    auto matched = CreateActiveNotificationRecord(service, "", callingUid, "", true);
    ASSERT_NE(matched, nullptr);
    service->notificationList_.push_back(otherBundle);
    service->notificationList_.push_back(otherUid);
    service->notificationList_.push_back(otherInstance);
    service->notificationList_.push_back(nullRequest);
    service->notificationList_.push_back(matched);

    std::vector<sptr<NotificationRequest>> notifications;
    auto result = service->GetActiveNotifications(notifications, "");
    EXPECT_EQ(result, ERR_OK);
    ASSERT_EQ(notifications.size(), 1);
    EXPECT_NE(notifications[0].GetRefPtr(), matched->request.GetRefPtr());
    auto storedData = matched->request->GetAdditionalData();
    ASSERT_NE(storedData, nullptr);
    EXPECT_FALSE(storedData->HasParam(WANT_URI_PARAM));
    auto resultData = notifications[0]->GetAdditionalData();
    ASSERT_NE(resultData, nullptr);
    auto value = resultData->GetParam(WANT_URI_PARAM);
    ASSERT_NE(value, nullptr);
    auto strValue = AAFwk::IString::Query(value);
    ASSERT_NE(strValue, nullptr);
    EXPECT_EQ(AAFwk::String::Unbox(strValue), "test://uri");

    IPCSkeleton::SetCallingUid(1);
}

/**
 * @tc.name: GetAllActiveNotifications_SkipTransientLiveView_00002
 * @tc.desc: Test GetAllActiveNotifications skips transient system live views but keeps regular ones.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationQueryTest, GetAllActiveNotifications_SkipTransientLiveView_00002,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    auto flagged = CreateActiveNotificationRecord(service, "testFlagged", 1, "", true);
    auto matched = CreateActiveNotificationRecord(service, "testMatched", 1, "", true);
    ASSERT_NE(flagged, nullptr);
    ASSERT_NE(matched, nullptr);
    flagged->request->SetNotificationId(1);
    MakeRecordSystemLiveView(flagged);
    flagged->isRecovered = true;
    matched->request->SetNotificationId(2);
    service->notificationList_.push_back(flagged);
    service->notificationList_.push_back(matched);

    std::vector<sptr<Notification>> notifications;
    auto result = service->GetAllActiveNotifications(notifications);
    EXPECT_EQ(result, ERR_OK);
    ASSERT_EQ(notifications.size(), 1);
    sptr<NotificationRequest> request = notifications[0]->GetNotificationRequestPoint();
    ASSERT_NE(request, nullptr);
    EXPECT_EQ(request->GetNotificationId(), 2);
    EXPECT_FALSE(AdvancedNotificationService::IsTransientLiveView(matched));
}

/**
 * @tc.name: GetActiveNotifications_SkipTransientLiveView_00002
 * @tc.desc: Test GetActiveNotifications skips transient system live views but keeps regular ones.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationQueryTest, GetActiveNotifications_SkipTransientLiveView_00002,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    const int32_t callingUid = 100;
    IPCSkeleton::SetCallingUid(callingUid);

    auto flagged = CreateActiveNotificationRecord(service, "", callingUid, "", true);
    auto matched = CreateActiveNotificationRecord(service, "", callingUid, "", true);
    ASSERT_NE(flagged, nullptr);
    ASSERT_NE(matched, nullptr);
    flagged->request->SetNotificationId(1);
    MakeRecordSystemLiveView(flagged);
    flagged->isRecovered = true;
    matched->request->SetNotificationId(2);
    service->notificationList_.push_back(flagged);
    service->notificationList_.push_back(matched);

    std::vector<sptr<NotificationRequest>> notifications;
    auto result = service->GetActiveNotifications(notifications, "");
    EXPECT_EQ(result, ERR_OK);
    ASSERT_EQ(notifications.size(), 1);
    EXPECT_EQ(notifications[0]->GetNotificationId(), 2);
    EXPECT_FALSE(AdvancedNotificationService::IsTransientLiveView(matched));

    IPCSkeleton::SetCallingUid(1);
}

/**
 * @tc.name: GetActiveNotificationNums_SkipTransientLiveView_00001
 * @tc.desc: Test GetActiveNotificationNums does not count transient system live views.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationQueryTest, GetActiveNotificationNums_SkipTransientLiveView_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    const int32_t callingUid = 100;
    IPCSkeleton::SetCallingUid(callingUid);

    auto flagged = CreateActiveNotificationRecord(service, "", callingUid, "", true);
    auto matched = CreateActiveNotificationRecord(service, "", callingUid, "", true);
    ASSERT_NE(flagged, nullptr);
    ASSERT_NE(matched, nullptr);
    MakeRecordSystemLiveView(flagged);
    flagged->isRecovered = true;
    service->notificationList_.push_back(flagged);
    service->notificationList_.push_back(matched);

    uint64_t num = 0;
    auto result = service->GetActiveNotificationNums(num);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_EQ(num, 1U);

    IPCSkeleton::SetCallingUid(1);
}

/**
 * @tc.name: GetAllNotificationsBySlotType_SkipTransientLiveView_00002
 * @tc.desc: Test GetAllNotificationsBySlotType skips transient system live views in the same slot.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationQueryTest, GetAllNotificationsBySlotType_SkipTransientLiveView_00002,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    const int32_t userId = 100;
    auto makeRecord = [&service, userId](int32_t notificationId, bool isSystemLiveView) {
        sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
        request->SetNotificationId(notificationId);
        request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
        request->SetReceiverUserId(userId);
        request->SetOwnerBundleName("testBundle");
        request->SetOwnerUid(1);
        if (isSystemLiveView) {
            auto localContent = std::make_shared<NotificationLocalLiveViewContent>();
            request->SetContent(std::make_shared<NotificationContent>(localContent));
        } else {
            auto commonContent = std::make_shared<NotificationLiveViewContent>();
            request->SetContent(std::make_shared<NotificationContent>(commonContent));
        }
        sptr<NotificationBundleOption> bundle = new NotificationBundleOption("testBundle", 1);
        return service->MakeNotificationRecord(request, bundle);
    };
    auto flagged = makeRecord(1, true);
    auto matched = makeRecord(2, false);
    ASSERT_NE(flagged, nullptr);
    ASSERT_NE(matched, nullptr);
    ASSERT_TRUE(flagged->request->IsSystemLiveView());
    ASSERT_FALSE(matched->request->IsSystemLiveView());
    flagged->isRecovered = true;
    service->notificationList_.push_back(flagged);
    service->notificationList_.push_back(matched);

    std::vector<sptr<Notification>> notifications;
    auto result = service->GetAllNotificationsBySlotTypeInner(notifications,
        static_cast<int32_t>(NotificationConstant::SlotType::LIVE_VIEW), userId);
    EXPECT_EQ(result, ERR_OK);
    ASSERT_EQ(notifications.size(), 1);
    sptr<NotificationRequest> replayedRequest = notifications[0]->GetNotificationRequestPoint();
    ASSERT_NE(replayedRequest, nullptr);
    EXPECT_EQ(replayedRequest->GetNotificationId(), 2);
}

/**
 * @tc.name: GetActiveNotifications_KeepPublishedSystemLiveView_00003
 * @tc.desc: Test GetActiveNotifications returns a newly published system live view while still
 *           skipping a db-recovered one (issue #4574).
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationQueryTest, GetActiveNotifications_KeepPublishedSystemLiveView_00003,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    const int32_t callingUid = 100;
    IPCSkeleton::SetCallingUid(callingUid);

    auto recovered = CreateActiveNotificationRecord(service, "", callingUid, "", true);
    auto published = CreateActiveNotificationRecord(service, "", callingUid, "", true);
    auto normal = CreateActiveNotificationRecord(service, "", callingUid, "", true);
    ASSERT_NE(recovered, nullptr);
    ASSERT_NE(published, nullptr);
    ASSERT_NE(normal, nullptr);
    recovered->request->SetNotificationId(1);
    MakeRecordSystemLiveView(recovered);
    recovered->isRecovered = true;
    published->request->SetNotificationId(2);
    MakeRecordSystemLiveView(published);
    published->isRecovered = false;
    normal->request->SetNotificationId(3);
    service->notificationList_.push_back(recovered);
    service->notificationList_.push_back(published);
    service->notificationList_.push_back(normal);

    std::vector<sptr<NotificationRequest>> notifications;
    auto result = service->GetActiveNotifications(notifications, "");
    EXPECT_EQ(result, ERR_OK);
    ASSERT_EQ(notifications.size(), 2);
    EXPECT_EQ(notifications[0]->GetNotificationId(), 2);
    EXPECT_TRUE(notifications[0]->IsSystemLiveView());
    EXPECT_EQ(notifications[1]->GetNotificationId(), 3);

    IPCSkeleton::SetCallingUid(1);
}

/**
 * @tc.name: GetAllActiveNotifications_KeepPublishedSystemLiveView_00003
 * @tc.desc: Test GetAllActiveNotifications returns a newly published system live view while still
 *           skipping a db-recovered one (issue #4574).
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationQueryTest, GetAllActiveNotifications_KeepPublishedSystemLiveView_00003,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    auto recovered = CreateActiveNotificationRecord(service, "testRecovered", 1, "", true);
    auto published = CreateActiveNotificationRecord(service, "testPublished", 1, "", true);
    ASSERT_NE(recovered, nullptr);
    ASSERT_NE(published, nullptr);
    recovered->request->SetNotificationId(1);
    MakeRecordSystemLiveView(recovered);
    recovered->isRecovered = true;
    published->request->SetNotificationId(2);
    MakeRecordSystemLiveView(published);
    published->isRecovered = false;
    service->notificationList_.push_back(recovered);
    service->notificationList_.push_back(published);

    std::vector<sptr<Notification>> notifications;
    auto result = service->GetAllActiveNotifications(notifications);
    EXPECT_EQ(result, ERR_OK);
    ASSERT_EQ(notifications.size(), 1);
    sptr<NotificationRequest> request = notifications[0]->GetNotificationRequestPoint();
    ASSERT_NE(request, nullptr);
    EXPECT_EQ(request->GetNotificationId(), 2);
    EXPECT_TRUE(request->IsSystemLiveView());
}

/**
 * @tc.name: GetNotificationRequestByHashCode_NullRequest_00001
 * @tc.desc: Test GetNotificationRequestByHashCode when the matched record has no request.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetNotificationRequestByHashCode_NullRequest_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    const std::string bundleName = "com.test.bundle";
    sptr<NotificationRequest> storedRequest = new (std::nothrow) NotificationRequest();
    ASSERT_NE(storedRequest, nullptr);
    storedRequest->SetNotificationId(1);
    storedRequest->SetOwnerBundleName(bundleName);
    storedRequest->SetOwnerUid(100);

    sptr<NotificationBundleOption> bundle = new (std::nothrow) NotificationBundleOption(bundleName, 100);
    auto record = service->MakeNotificationRecord(storedRequest, bundle);
    ASSERT_NE(record, nullptr);
    ASSERT_NE(record->notification, nullptr);
    service->notificationList_.push_back(record);
    record->request = nullptr;

    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto ret = service->GetNotificationRequestByHashCode(record->notification->GetKey(), request);

    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(request.GetRefPtr(), nullptr);
}

static sptr<NotificationBundleOption> CreateQueryBundleOption(const std::string &bundleName, int32_t uid)
{
    return new (std::nothrow) NotificationBundleOption(bundleName, uid);
}

static sptr<NotificationQueryFilter> CreateQueryFilter(const std::string &groupName)
{
    sptr<NotificationQueryFilter> filter = new (std::nothrow) NotificationQueryFilter();
    filter->SetGroupName(groupName);
    return filter;
}

/**
 * @tc.name: GetNotificationsByFilter_NotNativeCaller_00001
 * @tc.desc: Test GetNotificationsByFilter when the caller is not a native process.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetNotificationsByFilter_NotNativeCaller_00001,
    Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    auto service = GetService();
    auto bundleOption = CreateQueryBundleOption("testBundle", 100);
    auto filter = CreateQueryFilter("");
    std::vector<sptr<Notification>> notifications;

    auto result = service->GetNotificationsByFilter(bundleOption, filter, notifications);
    EXPECT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);
    EXPECT_TRUE(notifications.empty());

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
}

/**
 * @tc.name: GetNotificationsByFilter_PermissionDenied_00001
 * @tc.desc: Test GetNotificationsByFilter when the caller has no NOTIFICATION_CONTROLLER permission.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetNotificationsByFilter_PermissionDenied_00001,
    Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(false);
    auto service = GetService();
    auto bundleOption = CreateQueryBundleOption("testBundle", 100);
    auto filter = CreateQueryFilter("");
    std::vector<sptr<Notification>> notifications;

    auto result = service->GetNotificationsByFilter(bundleOption, filter, notifications);
    EXPECT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: GetNotificationsByFilter_InvalidParam_00001
 * @tc.desc: Test GetNotificationsByFilter with an empty bundle name, an invalid uid or a null parameter.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetNotificationsByFilter_InvalidParam_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    auto filter = CreateQueryFilter("");
    auto validBundleOption = CreateQueryBundleOption("testBundle", 100);
    std::vector<sptr<Notification>> notifications;

    auto result = service->GetNotificationsByFilter(CreateQueryBundleOption("", 100), filter, notifications);
    EXPECT_EQ(result, ERR_ANS_INNER_INVALID_PARAM);

    result = service->GetNotificationsByFilter(CreateQueryBundleOption("testBundle", 0), filter, notifications);
    EXPECT_EQ(result, ERR_ANS_INNER_INVALID_PARAM);

    result = service->GetNotificationsByFilter(nullptr, filter, notifications);
    EXPECT_EQ(result, ERR_ANS_INNER_INVALID_PARAM);

    result = service->GetNotificationsByFilter(validBundleOption, nullptr, notifications);
    EXPECT_EQ(result, ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetNotificationsByFilter_WithoutGroupName_00001
 * @tc.desc: Test GetNotificationsByFilter returns all active notifications of the bundle when groupName is not set.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetNotificationsByFilter_WithoutGroupName_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    const int32_t uid = 100;
    auto matchedGroupA = CreateActiveNotificationRecord(service, "testBundle", uid, "", true);
    auto matchedGroupB = CreateActiveNotificationRecord(service, "testBundle", uid, "", true);
    auto otherBundle = CreateActiveNotificationRecord(service, "otherBundle", uid, "", true);
    auto otherUid = CreateActiveNotificationRecord(service, "testBundle", uid + 1, "", true);
    ASSERT_NE(matchedGroupA, nullptr);
    ASSERT_NE(matchedGroupB, nullptr);
    ASSERT_NE(otherBundle, nullptr);
    ASSERT_NE(otherUid, nullptr);
    matchedGroupA->request->SetGroupName("groupA");
    matchedGroupB->request->SetGroupName("groupB");
    service->notificationList_.push_back(matchedGroupA);
    service->notificationList_.push_back(otherBundle);
    service->notificationList_.push_back(matchedGroupB);
    service->notificationList_.push_back(otherUid);

    auto bundleOption = CreateQueryBundleOption("testBundle", uid);
    auto filter = CreateQueryFilter("");
    std::vector<sptr<Notification>> notifications;
    auto result = service->GetNotificationsByFilter(bundleOption, filter, notifications);
    EXPECT_EQ(result, ERR_OK);
    ASSERT_EQ(notifications.size(), 2);
    EXPECT_EQ(notifications[0].GetRefPtr(), matchedGroupA->notification.GetRefPtr());
    EXPECT_EQ(notifications[1].GetRefPtr(), matchedGroupB->notification.GetRefPtr());
}

/**
 * @tc.name: GetNotificationsByFilter_WithGroupName_00001
 * @tc.desc: Test GetNotificationsByFilter only returns the notifications whose group name matches exactly.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetNotificationsByFilter_WithGroupName_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    const int32_t uid = 100;
    auto matched = CreateActiveNotificationRecord(service, "testBundle", uid, "", true);
    auto otherGroup = CreateActiveNotificationRecord(service, "testBundle", uid, "", true);
    auto prefixGroup = CreateActiveNotificationRecord(service, "testBundle", uid, "", true);
    auto noGroup = CreateActiveNotificationRecord(service, "testBundle", uid, "", true);
    ASSERT_NE(matched, nullptr);
    ASSERT_NE(otherGroup, nullptr);
    ASSERT_NE(prefixGroup, nullptr);
    ASSERT_NE(noGroup, nullptr);
    matched->request->SetGroupName("groupA");
    otherGroup->request->SetGroupName("groupB");
    prefixGroup->request->SetGroupName("groupAExtra");
    service->notificationList_.push_back(otherGroup);
    service->notificationList_.push_back(prefixGroup);
    service->notificationList_.push_back(noGroup);
    service->notificationList_.push_back(matched);

    auto bundleOption = CreateQueryBundleOption("testBundle", uid);
    auto filter = CreateQueryFilter("groupA");
    std::vector<sptr<Notification>> notifications;
    notifications.push_back(otherGroup->notification);
    auto result = service->GetNotificationsByFilter(bundleOption, filter, notifications);
    EXPECT_EQ(result, ERR_OK);
    ASSERT_EQ(notifications.size(), 1);
    EXPECT_EQ(notifications[0].GetRefPtr(), matched->notification.GetRefPtr());
}

/**
 * @tc.name: GetNotificationsByFilter_SkipInvalidRecord_00001
 * @tc.desc: Test GetNotificationsByFilter skips the records without request, notification or bundle option.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetNotificationsByFilter_SkipInvalidRecord_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    const int32_t uid = 100;
    auto matched = CreateActiveNotificationRecord(service, "testBundle", uid, "", true);
    auto nullRequest = CreateActiveNotificationRecord(service, "testBundle", uid, "", false);
    auto nullNotification = CreateActiveNotificationRecord(service, "testBundle", uid, "", true);
    auto nullBundleOption = CreateActiveNotificationRecord(service, "testBundle", uid, "", true);
    ASSERT_NE(matched, nullptr);
    ASSERT_NE(nullRequest, nullptr);
    ASSERT_NE(nullNotification, nullptr);
    ASSERT_NE(nullBundleOption, nullptr);
    matched->request->SetGroupName("groupA");
    nullNotification->notification = nullptr;
    nullBundleOption->bundleOption = nullptr;
    service->notificationList_.push_back(nullRequest);
    service->notificationList_.push_back(nullNotification);
    service->notificationList_.push_back(nullBundleOption);
    service->notificationList_.push_back(matched);

    auto bundleOption = CreateQueryBundleOption("testBundle", uid);
    auto filter = CreateQueryFilter("groupA");
    std::vector<sptr<Notification>> notifications;
    auto result = service->GetNotificationsByFilter(bundleOption, filter, notifications);
    EXPECT_EQ(result, ERR_OK);
    ASSERT_EQ(notifications.size(), 1);
    EXPECT_EQ(notifications[0].GetRefPtr(), matched->notification.GetRefPtr());
}

/**
 * @tc.name: GetNotificationsByFilter_SkipTransientLiveView_00001
 * @tc.desc: Test GetNotificationsByFilter skips db-recovered system live views but keeps published ones.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetNotificationsByFilter_SkipTransientLiveView_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    const int32_t uid = 100;
    auto recovered = CreateActiveNotificationRecord(service, "testBundle", uid, "", true);
    auto published = CreateActiveNotificationRecord(service, "testBundle", uid, "", true);
    ASSERT_NE(recovered, nullptr);
    ASSERT_NE(published, nullptr);
    MakeRecordSystemLiveView(recovered);
    recovered->isRecovered = true;
    MakeRecordSystemLiveView(published);
    service->notificationList_.push_back(recovered);
    service->notificationList_.push_back(published);

    auto bundleOption = CreateQueryBundleOption("testBundle", uid);
    auto filter = CreateQueryFilter("");
    std::vector<sptr<Notification>> notifications;
    auto result = service->GetNotificationsByFilter(bundleOption, filter, notifications);
    EXPECT_EQ(result, ERR_OK);
    ASSERT_EQ(notifications.size(), 1);
    EXPECT_EQ(notifications[0].GetRefPtr(), published->notification.GetRefPtr());
}

/**
 * @tc.name: GetNotificationsByFilter_NoMatch_00001
 * @tc.desc: Test GetNotificationsByFilter returns ERR_OK and an empty list when nothing matches.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetNotificationsByFilter_NoMatch_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    auto record = CreateActiveNotificationRecord(service, "testBundle", 100, "", true);
    ASSERT_NE(record, nullptr);
    record->request->SetGroupName("groupA");
    service->notificationList_.push_back(record);

    auto bundleOption = CreateQueryBundleOption("testBundle", 100);
    auto filter = CreateQueryFilter("groupNotExist");
    std::vector<sptr<Notification>> notifications;
    auto result = service->GetNotificationsByFilter(bundleOption, filter, notifications);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_TRUE(notifications.empty());
}

/**
 * @tc.name: GetNotificationsByFilter_QueueInvalid_00001
 * @tc.desc: Test GetNotificationsByFilter when the ffrt queue is invalid.
 * @tc.type: FUNC
 * @tc.require: I00001
 */
HWTEST_F(AdvancedNotificationQueryTest, GetNotificationsByFilter_QueueInvalid_00001,
    Function | SmallTest | Level1)
{
    auto service = GetService();
    service->notificationSvrQueue_.Reset();
    auto bundleOption = CreateQueryBundleOption("testBundle", 100);
    auto filter = CreateQueryFilter("");
    std::vector<sptr<Notification>> notifications;

    auto result = service->GetNotificationsByFilter(bundleOption, filter, notifications);
    EXPECT_EQ(result, ERR_ANS_INNER_INVALID_PARAM);
}

}  // namespace Notification
}  // namespace OHOS
