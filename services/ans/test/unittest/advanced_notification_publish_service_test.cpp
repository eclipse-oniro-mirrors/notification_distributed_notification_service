/*
 * Copyright (c) 2024-2025 Huawei Device Co., Ltd.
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

#include <chrono>
#include "singleton.h"
#include <functional>
#include <memory>
#include <thread>
#include <vector>

#include "gtest/gtest.h"

#define private public
#include "mock_ability_manager_client.h"

#define private public
#include "advanced_notification_priority_helper.h"
#include "advanced_notification_service.h"
#include "advanced_notification_reminder_flags_service.h"
#include "advanced_datashare_helper.h"
#include "ability_manager_errors.h"
#include "ans_inner_errors.h"
#include "ans_service_errors.h"
#include "ans_log_wrapper.h"
#include "accesstoken_kit.h"
#include "notification_mode_mgr.h"
#include "notification_preferences.h"
#include "notification_constant.h"
#include "ans_ut_constant.h"
#include "ans_dialog_host_client.h"
#include "mock_parameters.h"
#include "mock_push_callback_stub.h"
#include "mock_ipc_skeleton.h"
#include "mock_notification_rdb_data_mgr.h"
#include "bool_wrapper.h"
#include "string_wrapper.h"
#include "want_params.h"
#include "int_wrapper.h"
#include "iremote_broker.h"
#include "long_wrapper.h"
#include "os_account_manager.h"
#include "os_account_manager_helper.h"
#include "notification_extension_wrapper.h"
#include "notification_flags.h"
#include "notification_classification_mgr.h"
#include "all_scenarios_extension_wrapper.h"
#include "notification_live_view_content.h"
#include "live_view_user_reply/live_view_user_reply_utils.h"
#include "smart_reminder_center.h"
#include "notification_local_live_view_subscriber_manager.h"

extern void MockIsOsAccountExists(bool exists);
extern void MockGetOsAccountLocalIdFromUid(bool mockRet, uint8_t mockCase);
extern void MockQueryForgroundOsAccountId(bool mockRet, uint8_t mockCase);

using namespace testing::ext;
using namespace OHOS::Security::AccessToken;

namespace OHOS {
namespace Notification {
extern void MockIsVerfyPermisson(bool isVerify);
extern void MockGetTokenTypeFlag(ATokenTypeEnum mockRet);
extern void MockIsSystemApp(bool isSystemApp);
extern void MockIsAtomicServiceByFullTokenID(bool isAtomicService);

// Destroy live time-service timers before the owning records and the service
// instance die: the time service holds ITimerCallback references that outlive
// this process, and a callback dispatched during exit crashes inside cesfwk
// teardown (cppcrash: OHOS.MiscServices.ITimerCallback).
static void CancelAllNotificationTimers(AdvancedNotificationService &service)
{
    auto cancelRecordTimers = [&service](const std::shared_ptr<NotificationRecord> &record) {
        if (record == nullptr || record->notification == nullptr) {
            return;
        }
        service.CancelTimer(record->notification->GetAutoDeletedTimer());
        service.CancelTimer(record->notification->GetFinishTimer());
        service.CancelTimer(record->notification->GetUpdateTimer());
        service.CancelTimer(record->notification->GetArchiveTimer());
    };
    for (auto &record : service.notificationList_) {
        cancelRecordTimers(record);
    }
    for (auto &record : service.triggerNotificationList_) {
        cancelRecordTimers(record);
    }
    for (auto &record : service.snoozeDelayTimerList_) {
        cancelRecordTimers(record);
    }
    service.timerImpl_.StopTimer();
    service.timerImpl_.DestroyTimer();
}

class AnsPublishServiceTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

private:
    void TestAddNotification(int notificationId, const sptr<NotificationBundleOption> &bundle);
    void RegisterPushCheck();

private:
    static sptr<AdvancedNotificationService> advancedNotificationService_;
};

sptr<AdvancedNotificationService> AnsPublishServiceTest::advancedNotificationService_ = nullptr;

void AnsPublishServiceTest::SetUpTestCase()
{
    MockInit(true);
    MockQueryData(0);
    MockInsertData(true);
}

void AnsPublishServiceTest::TearDownTestCase()
{
    sptr<AdvancedNotificationService> instance = AdvancedNotificationService::GetInstance();
    if (instance != nullptr) {
        instance->SelfClean(false);
        CancelAllNotificationTimers(*instance);
    }
    BrokerRegistration &registration = BrokerRegistration::Get();
    std::lock_guard<std::mutex> lockGuard(registration.creatorMutex_);
    registration.isUnloading = true;
    registration.objects_.clear();
    registration.creators_.clear();
    // Release manager FFRT queues as the very last suite-level step:
    // SelfClean(false) above re-creates these singletons (their constructors
    // create fresh queues), and their static destructors at process exit
    // submit to those queues, which crashes once the global FFRT runtime is
    // already torn down (cppcrash in ffrt::queue::submit_h). ResetFfrtQueue()
    // nulls the queue so those destructors skip the submit path.
    NotificationSubscriberManager::GetInstance()->ResetFfrtQueue();
    NotificationLocalLiveViewSubscriberManager::GetInstance()->ResetFfrtQueue();
    NotificationPreferences::GetInstance()->StopCacheCleanupTimer();
}

void AnsPublishServiceTest::SetUp()
{
    GTEST_LOG_(INFO) << "SetUp start";
    AAFwk::MockResetKioskStatus();
#ifdef ENABLE_ANS_PRIVILEGED_MESSAGE_EXT_WRAPPER
    EXTENTION_WRAPPER->isPrivilegeMessage_ = nullptr;
#endif
    NotificationPreferences::GetInstance()->ClearNotificationInRestoreFactorySettings();
    advancedNotificationService_ = new (std::nothrow) AdvancedNotificationService();
    advancedNotificationService_->CancelAll("");
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockSetDataValue("");
    std::unordered_map<std::string, std::string> mockDataValues;
    MockSetDataValues(mockDataValues);
    GTEST_LOG_(INFO) << "SetUp end";
}

void AnsPublishServiceTest::TearDown()
{
    advancedNotificationService_->SelfClean();
    CancelAllNotificationTimers(*advancedNotificationService_);
    advancedNotificationService_->publishProcess_.clear();
    NotificationPreferences::GetInstance()->StopCacheCleanupTimer();
    NotificationSubscriberManager::DestroyInstance();
#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
    DelayedSingleton<SmartReminderCenter>::GetInstance()->currentReminderMethods_.clear();
    DelayedSingleton<SmartReminderCenter>::GetInstance()->reminderMethods_.clear();
    SmartReminderCenter::DestroyInstance();
#endif
    delete advancedNotificationService_;
    advancedNotificationService_ = nullptr;
    GTEST_LOG_(INFO) << "TearDown";
}

void AnsPublishServiceTest::TestAddNotification(int notificationId, const sptr<NotificationBundleOption> &bundle)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetOwnerUserId(1);
    request->SetCreatorUserId(1);
    request->SetOwnerBundleName("test");
    request->SetOwnerUid(0);
    request->SetNotificationId(notificationId);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    auto ret = advancedNotificationService_->AssignToNotificationList(record);
}

void AnsPublishServiceTest::RegisterPushCheck()
{
    auto pushCallbackProxy = new (std::nothrow)MockPushCallBackStub();
    EXPECT_NE(pushCallbackProxy, nullptr);
    sptr<IRemoteObject> pushCallback = pushCallbackProxy->AsObject();
    sptr<NotificationCheckRequest> checkRequest = new (std::nothrow) NotificationCheckRequest();
    checkRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    ASSERT_EQ(advancedNotificationService_->RegisterPushCallback(pushCallback, checkRequest), ERR_OK);
}

/**
 * @tc.name: Publish_00001
 * @tc.desc: Test Publish
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, Publish_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    std::string label = "";
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto localLiveContent = std::make_shared<NotificationLocalLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(localLiveContent);
    request->SetContent(content);
    request->SetCreatorUid(1);
    request->SetOwnerUid(1);
    MockIsOsAccountExists(true);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    auto ret = advancedNotificationService_->Publish(label, request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: Publish_00006
 * @tc.desc: Publish test receiver user and checkUserExists is false
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, Publish_00006, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    std::string label = "";
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->SetNotificationId(1);
    request->SetReceiverUserId(101);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    MockIsOsAccountExists(false);

    auto ret = advancedNotificationService_->Publish(label, request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_USER_NOT_EXIST);
}

/**
 * @tc.name: Publish_00007
 * @tc.desc: Test Publish
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, Publish_00007, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    std::string label = "";
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetOwnerUid(1);
    request->SetIsAgentNotification(true);
    request->SetIsDoNotDisturbByPassed(true);
    MockIsOsAccountExists(true);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(false);
    auto ret = advancedNotificationService_->Publish(label, request);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: Publish_00008
 * @tc.desc: Test Publish
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, Publish_00008, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    std::string label = "";
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetOwnerUid(1);
    request->SetCreatorUid(1);
    request->SetCreatorUserId(100);
    request->SetIsAgentNotification(true);
    MockIsOsAccountExists(true);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(false);
    auto ret = advancedNotificationService_->Publish(label, request);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: Publish_00009
 * @tc.desc: Test Publish
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, Publish_00009, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    std::string label = "";
    auto normalContent = std::make_shared<NotificationNormalContent>();
    auto content = std::make_shared<NotificationContent>(normalContent);
    request->SetContent(content);
    MockIsAtomicServiceByFullTokenID(true);

    auto ret = advancedNotificationService_->Publish(label, request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingUid(5557);
    ret = advancedNotificationService_->PublishNotificationForIndirectProxy(request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);

    MockIsAtomicServiceByFullTokenID(false);
}

/**
 * @tc.name: Publish_SanitizeBeforeIsFromSACheck_00001
 * @tc.desc: Test Publish runs CheckNotificationRequest before SetIsFromSAToExtendInfo. A non-system
 *           app forges isFromAccount in extendInfo together with the bundle info: the client
 *           extendInfo must be dropped first, so the branch of SetIsFromSAToExtendInfo that reports
 *           a publish-failed event is not entered with forged data, and only the server-owned
 *           notification_publish_by_sa flag remains.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, Publish_SanitizeBeforeIsFromSACheck_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    std::string label = "";
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto localLiveContent = std::make_shared<NotificationLocalLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(localLiveContent);
    request->SetContent(content);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam(EXTENDINFO_IS_FROM_ACCOUNT, AAFwk::Boolean::Box(true));
    request->SetExtendInfo(extendInfo);
    request->SetOwnerBundleName("com.victim.bundle");
    request->SetCreatorBundleName("com.victim.bundle");
    MockIsOsAccountExists(true);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    auto ret = advancedNotificationService_->Publish(label, request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);

    // The forged isFromAccount is discarded before SetIsFromSAToExtendInfo reads it, so its
    // publish-failed report, which would carry the still-forged bundle names, is never triggered.
    EXPECT_FALSE(advancedNotificationService_->IsFromAccountNotification(request));
    // The SA flag is stamped on a server-owned extendInfo after the client one has been dropped.
    auto outExtendInfo = request->GetExtendInfo();
    ASSERT_NE(outExtendInfo, nullptr);
    EXPECT_FALSE(outExtendInfo->HasParam(EXTENDINFO_IS_FROM_ACCOUNT));
    EXPECT_EQ(outExtendInfo->GetStringParam("notification_publish_by_sa"), "0");
    // The forged owner info does not survive the sanitize step.
    EXPECT_TRUE(request->GetOwnerBundleName().empty());
    MockIsSystemApp(true);
}

/**
 * @tc.name: Publish_TypeUnmatchLiveViewSlotBySa_00001
 * @tc.desc: Test Publish by SA with a LIVE_VIEW slot but normal content: the notification is still
 *           published, so the type unmatch report at the end of the SA path is reached.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, Publish_TypeUnmatchLiveViewSlotBySa_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    std::string label = "";
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto normalContent = std::make_shared<NotificationNormalContent>();
    request->SetContent(std::make_shared<NotificationContent>(normalContent));
    request->SetOwnerUid(1);
    request->SetIsAgentNotification(true);
    MockIsOsAccountExists(true);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(false);
    auto ret = advancedNotificationService_->Publish(label, request);
    ASSERT_EQ(ret, (int)ERR_OK);
    // the mismatched slot and content are kept as published
    EXPECT_EQ(request->GetSlotType(), NotificationConstant::SlotType::LIVE_VIEW);
    EXPECT_EQ(request->GetNotificationType(), NotificationContent::Type::BASIC_TEXT);
}

/**
 * @tc.name: Publish_InvalidRequestNotStamped_00001
 * @tc.desc: Test Publish rejects an invalid request before SetIsFromSAToExtendInfo runs: no extendInfo
 *           is created for a system app, whose extendInfo is not dropped by CheckNotificationRequest.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, Publish_InvalidRequestNotStamped_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    std::string label = "";
    request->SetPublishDelayTime(MAX_PUBLISH_DELAY_TIME + 1);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    auto ret = advancedNotificationService_->Publish(label, request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
    // CheckNotificationRequest runs first, so the SA flag is never stamped on a rejected request.
    EXPECT_EQ(request->GetExtendInfo(), nullptr);
}

/**
 * @tc.name: Publish_NonSystemAppFlag_00001
 * @tc.desc: Test Publish stamps the non-system app flag before the request enters PublishNotificationByApp
 *           when the caller is not a system app, and leaves a system app request untouched.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, Publish_NonSystemAppFlag_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    std::string label = "";
    request->SetContent(std::make_shared<NotificationContent>(std::make_shared<NotificationNormalContent>()));
    MockIsOsAccountExists(true);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    advancedNotificationService_->Publish(label, request);
    // The flag is stamped right before PublishNotificationByApp, no matter how the rest of the publish goes.
    ASSERT_NE(request->GetExtendInfo(), nullptr);
    EXPECT_FALSE(request->IsSystemApp());
    auto boolean = AAFwk::IBoolean::Query(
        request->GetExtendInfo()->GetParam(EXTENDINFO_PUBLISH_BY_NON_SYSTEM_APP));
    ASSERT_NE(boolean, nullptr);
    EXPECT_TRUE(AAFwk::Boolean::Unbox(boolean));

    sptr<NotificationRequest> systemRequest = new (std::nothrow) NotificationRequest();
    ASSERT_NE(systemRequest, nullptr);
    systemRequest->SetContent(std::make_shared<NotificationContent>(
        std::make_shared<NotificationNormalContent>()));
    MockIsSystemApp(true);
    advancedNotificationService_->Publish(label, systemRequest);
    EXPECT_TRUE(systemRequest->IsSystemApp());
    EXPECT_TRUE(systemRequest->GetExtendInfo() == nullptr ||
        !systemRequest->GetExtendInfo()->HasParam(EXTENDINFO_PUBLISH_BY_NON_SYSTEM_APP));
    MockIsSystemApp(true);
}

/**
 * @tc.name: DeleteByBundle_00001
 * @tc.desc: Test DeleteByBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, DeleteByBundle_00001, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    sptr<NotificationBundleOption> bundleOption = nullptr;
    auto ret = advancedNotificationService_->DeleteByBundle(bundleOption);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.name: DeleteByBundle_00002
 * @tc.desc: Test DeleteByBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, DeleteByBundle_00002, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    advancedNotificationService_->notificationSvrQueue_.Reset();;
    auto ret = advancedNotificationService_->DeleteByBundle(bundle);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: DeleteByBundle_00003
 * @tc.desc: Test DeleteByBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, DeleteByBundle_00003, Function | SmallTest | Level1)
{
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    TestAddNotification(1, bundle);
    auto ret = advancedNotificationService_->DeleteByBundle(bundle);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
}

/**
 * @tc.name: DeleteByBundle_00004
 * @tc.desc: Test DeleteByBundle,
 *  1. Non-subsystem (HAP token) and non-system app -> return ERR_ANS_INNER_NON_SYSTEM_APP
 *  2. Non-subsystem (HAP token) and system app -> return ERR_OK
 *  3. Subsystem (Native token) and non-system app -> return ERR_OK
 *  4. Subsystem (Native token) and system app -> return ERR_OK
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, DeleteByBundle_00004, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("bundleName", 1);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    auto result = advancedNotificationService_->DeleteByBundle(bundle);
    ASSERT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    result = advancedNotificationService_->DeleteByBundle(bundle);
    ASSERT_EQ(result, ERR_OK);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(false);
    result = advancedNotificationService_->DeleteByBundle(bundle);
    ASSERT_EQ(result, ERR_OK);

    MockIsSystemApp(true);
    result = advancedNotificationService_->DeleteByBundle(bundle);
    ASSERT_EQ(result, ERR_OK);
}

/**
 * @tc.name: DeleteAll_00001
 * @tc.desc: Test DeleteAll
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, DeleteAll_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationSvrQueue_.Reset();
    auto ret = advancedNotificationService_->DeleteAll();
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: RemoveDistributedNotifications_00001
 * @tc.desc: delete distributed notificaitons test permission and param
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveDistributedNotifications_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);

    MockIsSystemApp(false);
    std::vector<std::string> hashcodes;
    auto ret = advancedNotificationService_->RemoveDistributedNotifications(
        hashcodes, 99, 99, 99);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);

    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    ret = advancedNotificationService_->RemoveDistributedNotifications(
        hashcodes, 99, 99, 99);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);

    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    advancedNotificationService_->notificationSvrQueue_.Reset();
    int32_t deleteType = static_cast<int32_t>(NotificationConstant::DistributedDeleteType::ALL);
    ret = advancedNotificationService_->RemoveDistributedNotifications(
        hashcodes, 99, deleteType, 99);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}


/**
 * @tc.name: RemoveDistributedNotifications_00002
 * @tc.desc: delete distributed notificaitons test permission and param
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveDistributedNotifications_00002, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);

    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::vector<std::string> hashcodes;
    auto ret = advancedNotificationService_->RemoveDistributedNotifications(
        hashcodes, 99, NotificationConstant::DistributedDeleteType::ALL, 99);
    ASSERT_EQ(ret, (int)ERR_OK);

    ret = advancedNotificationService_->RemoveDistributedNotifications(
        hashcodes, 99, NotificationConstant::DistributedDeleteType::SLOT, 99);
    ASSERT_EQ(ret, (int)ERR_OK);

    ret = advancedNotificationService_->RemoveDistributedNotifications(
        hashcodes, 99, NotificationConstant::DistributedDeleteType::HASHCODES, 99);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: RemoveDistributedNotifications_00003
 * @tc.desc: delete distributed notificaitons test permission and param
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveDistributedNotifications_00003, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request(new (std::nothrow) NotificationRequest());
    request->SetDistributedCollaborate(true);
    sptr<Notification> notification(new (std::nothrow) Notification(request));
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = notification;
    advancedNotificationService_->notificationList_.push_back(record);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    sptr<NotificationRequest> request1(new (std::nothrow) NotificationRequest());
    request1->SetLabel("123");
    sptr<Notification> notification1(new (std::nothrow) Notification(request1));
    auto record1 = std::make_shared<NotificationRecord>();
    record1->request = request1;
    record1->notification = notification1;
    advancedNotificationService_->notificationList_.push_back(record1);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 2);

    std::vector<std::string> hashcodes;
    hashcodes.push_back(notification->GetKey());
    auto ret = advancedNotificationService_->RemoveDistributedNotifications(
        hashcodes, 99);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
}

/**
 * @tc.name: RemoveDistributedNotifications_00004
 * @tc.desc: delete distributed notificaitons test permission and param
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveDistributedNotifications_00004, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request(new (std::nothrow) NotificationRequest());
    request->SetDistributedCollaborate(true);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    sptr<Notification> notification(new (std::nothrow) Notification(request));
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = notification;
    advancedNotificationService_->notificationList_.push_back(record);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    sptr<NotificationRequest> request1(new (std::nothrow) NotificationRequest());
    request1->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    sptr<Notification> notification1(new (std::nothrow) Notification(request1));
    auto record1 = std::make_shared<NotificationRecord>();
    record1->request = request1;
    record1->notification = notification1;
    advancedNotificationService_->notificationList_.push_back(record1);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 2);

    std::vector<std::string> hashcodes;
    hashcodes.push_back(notification->GetKey());
    auto ret = advancedNotificationService_->RemoveDistributedNotifications(
        NotificationConstant::SlotType::LIVE_VIEW, 99,
        NotificationConstant::DistributedDeleteType::SLOT);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
}

/**
 * @tc.name: RemoveDistributedNotifications_00005
 * @tc.desc: delete distributed notificaitons test permission and param
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveDistributedNotifications_00005, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request(new (std::nothrow) NotificationRequest());
    request->SetDistributedCollaborate(true);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    sptr<Notification> notification(new (std::nothrow) Notification(request));
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = notification;
    advancedNotificationService_->notificationList_.push_back(record);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    sptr<NotificationRequest> request1(new (std::nothrow) NotificationRequest());
    request1->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request1->SetDistributedCollaborate(true);
    sptr<Notification> notification1(new (std::nothrow) Notification(request1));
    auto record1 = std::make_shared<NotificationRecord>();
    record1->request = request1;
    record1->notification = notification1;
    advancedNotificationService_->notificationList_.push_back(record1);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 2);

    std::vector<std::string> hashcodes;
    hashcodes.push_back(notification->GetKey());
    auto ret = advancedNotificationService_->RemoveDistributedNotifications(
        NotificationConstant::SlotType::LIVE_VIEW, 99,
        NotificationConstant::DistributedDeleteType::EXCLUDE_ONE_SLOT);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
}

/**
 * @tc.name: RemoveDistributedNotifications_DeviceFilter_00001
 * @tc.desc: slot-based removal only deletes distributed notifications from the specified device.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveDistributedNotifications_DeviceFilter_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    auto addRecord = [this](bool collaborate, NotificationConstant::SlotType slotType,
        const std::string& deviceUdid) {
        sptr<NotificationRequest> request(new (std::nothrow) NotificationRequest());
        request->SetDistributedCollaborate(collaborate);
        request->SetSlotType(slotType);
        if (!deviceUdid.empty()) {
            auto extendInfo = std::make_shared<AAFwk::WantParams>();
            extendInfo->SetParam(ANS_EXTENDINFO_INFO_PRE + ANS_EXTENDINFO_DEVICE_ID,
                AAFwk::String::Box(deviceUdid));
            request->SetExtendInfo(extendInfo);
        }
        sptr<Notification> notification(new (std::nothrow) Notification(request));
        auto record = std::make_shared<NotificationRecord>();
        record->request = request;
        record->notification = notification;
        advancedNotificationService_->notificationList_.push_back(record);
    };
    addRecord(true, NotificationConstant::SlotType::SOCIAL_COMMUNICATION, "targetUdid");
    addRecord(true, NotificationConstant::SlotType::SOCIAL_COMMUNICATION, "otherUdid");
    addRecord(false, NotificationConstant::SlotType::SOCIAL_COMMUNICATION, "");
    addRecord(true, NotificationConstant::SlotType::LIVE_VIEW, "targetUdid");
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 4);

    auto ret = advancedNotificationService_->RemoveDistributedNotifications(
        NotificationConstant::SlotType::LIVE_VIEW, 99,
        NotificationConstant::DistributedDeleteType::EXCLUDE_ONE_SLOT, "targetUdid");
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 3);
}

/**
 * @tc.name: RemoveDistributedNotifications_00006
 * @tc.desc: delete distributed notificaitons test permission and param
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveDistributedNotifications_00006, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request(new (std::nothrow) NotificationRequest());
    request->SetDistributedCollaborate(false);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    sptr<Notification> notification(new (std::nothrow) Notification(request));
    auto record = std::make_shared<NotificationRecord>();
    advancedNotificationService_->notificationList_.push_back(record);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    advancedNotificationService_->RemoveDistributedNotificationsByBundle(nullptr, false);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption("com.test.demo", 20020001);
    advancedNotificationService_->RemoveDistributedNotificationsByBundle(bundleOption, false);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    record->bundleOption = new NotificationBundleOption("com.test.demo1", 20020002);
    advancedNotificationService_->RemoveDistributedNotificationsByBundle(bundleOption, false);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    record->bundleOption = new NotificationBundleOption("com.test.demo", 20020002);
    advancedNotificationService_->RemoveDistributedNotificationsByBundle(bundleOption, false);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    record->bundleOption = new NotificationBundleOption("com.test.demo1", 20020001);
    advancedNotificationService_->RemoveDistributedNotificationsByBundle(bundleOption, false);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    record->bundleOption = new NotificationBundleOption("com.test.demo", 20020001);
    advancedNotificationService_->RemoveDistributedNotificationsByBundle(bundleOption, false);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    sptr<Notification> notificationNull(new (std::nothrow) Notification(nullptr));
    record->notification = notificationNull;
    advancedNotificationService_->RemoveDistributedNotificationsByBundle(bundleOption, false);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    record->notification = notification;
    advancedNotificationService_->RemoveDistributedNotificationsByBundle(bundleOption, false);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    request->SetDistributedCollaborate(true);
    advancedNotificationService_->RemoveDistributedNotificationsByBundle(bundleOption, true);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    advancedNotificationService_->RemoveDistributedNotificationsByBundle(bundleOption, false);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
}

/**
 * @tc.name: RemoveAllDistributedNotifications_00001
 * @tc.desc: delete ALL distributed notificaitons
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveAllDistributedNotifications_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request(new (std::nothrow) NotificationRequest());
    request->SetDistributedCollaborate(true);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    sptr<Notification> notification(new (std::nothrow) Notification(request));
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = notification;
    advancedNotificationService_->notificationList_.push_back(record);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    sptr<NotificationRequest> request1(new (std::nothrow) NotificationRequest());
    request1->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    sptr<Notification> notification1(new (std::nothrow) Notification(request1));
    auto record1 = std::make_shared<NotificationRecord>();
    record1->request = request1;
    record1->notification = notification1;
    advancedNotificationService_->notificationList_.push_back(record1);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 2);

    std::vector<std::string> hashcodes;
    hashcodes.push_back(notification->GetKey());
    auto ret = advancedNotificationService_->RemoveAllDistributedNotifications(99);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
}

/**
 * @tc.name: ExecuteDeleteDistributedNotification_00001
 * @tc.desc: delete ALL distributed notificaitons
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, ExecuteDeleteDistributedNotification_00001, Function | SmallTest | Level1)
{
    std::vector<sptr<Notification>> notifications;
    std::shared_ptr<NotificationRecord> record;
    auto res = advancedNotificationService_->ExecuteDeleteDistributedNotification(
        record, notifications, 99);
    ASSERT_FALSE(res);
    ASSERT_EQ(notifications.size(), 0);

    record = std::make_shared<NotificationRecord>();
    res = advancedNotificationService_->ExecuteDeleteDistributedNotification(
        record, notifications, 99);
    ASSERT_FALSE(res);
    ASSERT_EQ(notifications.size(), 0);

    sptr<NotificationRequest> request(new (std::nothrow) NotificationRequest());
    request->SetDistributedCollaborate(true);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    sptr<Notification> notification(new (std::nothrow) Notification(request));

    record->request = request;
    record->notification = notification;
    advancedNotificationService_->notificationList_.push_back(record);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    res = advancedNotificationService_->ExecuteDeleteDistributedNotification(
        record, notifications, 99);
    ASSERT_TRUE(res);
    ASSERT_EQ(notifications.size(), 1);
}

/**
 * @tc.name: IsDistributedNotification_00001
 * @tc.desc: delete ALL distributed notificaitons
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDistributedNotification_00001, Function | SmallTest | Level1)
{
    auto res = advancedNotificationService_->IsDistributedNotification(nullptr);
    ASSERT_FALSE(res);

    sptr<NotificationRequest> request(new (std::nothrow) NotificationRequest());
    request->SetDistributedCollaborate(true);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    res = advancedNotificationService_->IsDistributedNotification(request);
    ASSERT_TRUE(res);

    request->SetDistributedCollaborate(false);
    res = advancedNotificationService_->IsDistributedNotification(request);
    ASSERT_FALSE(res);
}

/**
 * @tc.name: DeleteAll_00002
 * @tc.desc: Test DeleteAll,
 *  1. Non-subsystem (HAP token) and non-system app -> return ERR_ANS_INNER_NON_SYSTEM_APP
 *  2. Non-subsystem (HAP token) and system app -> return ERR_OK
 *  3. Subsystem (Native token) and non-system app -> return ERR_OK
 *  4. Subsystem (Native token) and system app -> return ERR_OK
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, DeleteAll_00002, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    auto result = advancedNotificationService_->DeleteAll();
    ASSERT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    result = advancedNotificationService_->DeleteAll();
    ASSERT_EQ(result, ERR_OK);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(false);
    result = advancedNotificationService_->DeleteAll();
    ASSERT_EQ(result, ERR_OK);

    MockIsSystemApp(true);
    result = advancedNotificationService_->DeleteAll();
    ASSERT_EQ(result, ERR_OK);
}

/**
 * @tc.name: DeleteAll_00003
 * @tc.desc: Test DeleteAll when GetCurrentActiveUserId faild, except is ERR_OK
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, DeleteAll_00003, Function | SmallTest | Level1)
{
    MockGetOsAccountLocalIdFromUid(false, 1);
    auto ret = advancedNotificationService_->DeleteAll();
    ASSERT_EQ(ret, (int)ERR_OK);
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}


/**
 * @tc.name: SetShowBadgeEnabledForBundle_100001
 * @tc.desc: Test SetShowBadgeEnabledForBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetShowBadgeEnabledForBundle_100001, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundleOption = nullptr;
    auto ret = advancedNotificationService_->SetShowBadgeEnabledForBundle(bundleOption, true);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_BUNDLE);

    bool enabled = false;
    ret = advancedNotificationService_->GetShowBadgeEnabledForBundle(bundleOption, enabled);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_BUNDLE);
}


/**
 * @tc.name: SetShowBadgeEnabledForBundle_100002
 * @tc.desc: Test SetShowBadgeEnabledForBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetShowBadgeEnabledForBundle_100002, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    advancedNotificationService_->notificationSvrQueue_.Reset();
    auto ret = advancedNotificationService_->SetShowBadgeEnabledForBundle(bundle, true);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    bool enabled = false;
    ret = advancedNotificationService_->GetShowBadgeEnabledForBundle(bundle, enabled);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}


/**
 * @tc.name: SetShowBadgeEnabledForBundle_100003
 * @tc.desc: Test SetShowBadgeEnabledForBundle,
 *  1. Non-subsystem (HAP token) and non-system app -> return ERR_ANS_INNER_NON_SYSTEM_APP
 *  2. Non-subsystem (HAP token) and system app -> return ERR_OK
 *  3. Subsystem (Native token) and non-system app -> return ERR_OK
 *  4. Subsystem (Native token) and system app -> return ERR_OK
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetShowBadgeEnabledForBundle_100003, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    bool enabled = true;
    auto result = advancedNotificationService_->SetShowBadgeEnabledForBundle(bundle, enabled);
    ASSERT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);
    result = advancedNotificationService_->GetShowBadgeEnabledForBundle(bundle, enabled);
    ASSERT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockSetDataValue("bundleName1000");
    std::unordered_map<std::string, std::string> mockDataValues;
    mockDataValues["ans_bundle_bundleName1000_name"] = "bundleName";
    MockSetDataValues(mockDataValues);
    result = advancedNotificationService_->SetShowBadgeEnabledForBundle(bundle, enabled);
    ASSERT_EQ(result, ERR_OK);
    result = advancedNotificationService_->GetShowBadgeEnabledForBundle(bundle, enabled);
    ASSERT_EQ(result, ERR_OK);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(false);
    result = advancedNotificationService_->SetShowBadgeEnabledForBundle(bundle, enabled);
    ASSERT_EQ(result, ERR_OK);
    result = advancedNotificationService_->GetShowBadgeEnabledForBundle(bundle, enabled);
    ASSERT_EQ(result, ERR_OK);
    MockIsSystemApp(true);
    result = advancedNotificationService_->SetShowBadgeEnabledForBundle(bundle, enabled);
    ASSERT_EQ(result, ERR_OK);
    result = advancedNotificationService_->GetShowBadgeEnabledForBundle(bundle, enabled);
    ASSERT_EQ(result, ERR_OK);
}


/**
 * @tc.name: GetShowBadgeEnabled_100001
 * @tc.desc: Test GetShowBadgeEnabled
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, GetShowBadgeEnabled_100001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationSvrQueue_.Reset();
    bool enabled = false;
    auto ret = advancedNotificationService_->GetShowBadgeEnabled(enabled);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}


/**
 * @tc.name: GetShowBadgeEnabled_100002
 * @tc.desc: Test GetShowBadgeEnabled
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, GetShowBadgeEnabled_100002, Function | SmallTest | Level1)
{
    bool enabled = true;
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    auto ret = advancedNotificationService_->GetShowBadgeEnabled(enabled);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(enabled, true);
}

/**
 * @tc.name: RequestEnableNotification_00001
 * @tc.desc: Test RequestEnableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RequestEnableNotification_00001, Function | SmallTest | Level1)
{
    std::string deviceId = "deviceId";
    sptr<AnsDialogHostClient> client = nullptr;
    AnsDialogHostClient::CreateIfNullptr(client);
    client = AnsDialogHostClient::GetInstance();
    sptr<IRemoteObject> callerToken = nullptr;

    auto ret = advancedNotificationService_->SetNotificationsEnabledForAllBundles(std::string(), false);
    ASSERT_EQ(ret, (int)ERR_OK);

    ret = advancedNotificationService_->RequestEnableNotification(deviceId, client, callerToken);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_TASK_ERR);
}

/**
 * @tc.name: RequestEnableNotification_00002
 * @tc.desc: Test RequestEnableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RequestEnableNotification_00002, Function | SmallTest | Level1)
{
    std::string deviceId = "deviceId";
    sptr<AnsDialogHostClient> client = nullptr;
    AnsDialogHostClient::CreateIfNullptr(client);
    client = AnsDialogHostClient::GetInstance();
    sptr<IRemoteObject> callerToken = nullptr;

    auto ret = advancedNotificationService_->SetNotificationsEnabledForAllBundles(std::string(), true);
    ASSERT_EQ(ret, (int)ERR_OK);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    ret = advancedNotificationService_->RequestEnableNotification(deviceId, client, callerToken);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.name: RequestEnableNotification_00003
 * @tc.desc: Test RequestEnableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RequestEnableNotification_00003, Function | SmallTest | Level1)
{
    std::string deviceId = "deviceId";
    sptr<AnsDialogHostClient> client = nullptr;
    AnsDialogHostClient::CreateIfNullptr(client);
    client = AnsDialogHostClient::GetInstance();
    sptr<IRemoteObject> callerToken = nullptr;

    auto ret = advancedNotificationService_->SetNotificationsEnabledForAllBundles(std::string(), false);
    ASSERT_EQ(ret, (int)ERR_OK);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);

    auto bundle = advancedNotificationService_->GenerateBundleOption();
    NotificationPreferences::GetInstance()->SetHasPoppedDialog(bundle, false);
    ret = advancedNotificationService_->RequestEnableNotification(deviceId, client, callerToken);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.name: RequestEnableNotification_00004
 * @tc.desc: Test RequestEnableNotification,two parameters,except is ERR_ANS_INNER_NOT_ALLOWED
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RequestEnableNotification_00004, Function | SmallTest | Level1)
{
    std::string bundleName = "bundleName1";
    int32_t uid = 1;
    auto ret = advancedNotificationService_->RequestEnableNotification(bundleName, uid);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NOT_ALLOWED);
}

/**
 * @tc.name: RequestEnableNotification_00005
 * @tc.desc: Test RequestEnableNotification,
 *  without permission, except is ERR_ANS_INNER_PERMISSION_DENIED
 *  with permission, zyt, except is ERR_ANS_INNER_NOT_ALLOWED
 *  with permission, easy, except is ERR_ANS_INNER_NOT_ALLOWED
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RequestEnableNotification_00005, Function | SmallTest | Level1)
{
    std::string bundleName = "com.zhuoyi.appstore.lite";
    int32_t uid = 1;
    MockIsVerfyPermisson(false);
    auto ret = advancedNotificationService_->RequestEnableNotification(bundleName, uid);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);
    MockIsVerfyPermisson(true);
    ret = advancedNotificationService_->RequestEnableNotification(bundleName, uid);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NOT_ALLOWED);
    bundleName = "com.easy.abroad";
    ret = advancedNotificationService_->RequestEnableNotification(bundleName, uid);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NOT_ALLOWED);
}

/**
 * @tc.name: CommonRequestEnableNotification_00001
 * @tc.desc: Test CommonRequestEnableNotification, when bundleOption is nullptr, except is ERR_ANS_INNER_TASK_ERR
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CommonRequestEnableNotification_00001, Function | SmallTest | Level1)
{
    std::string deviceId = "";
    sptr<NotificationBundleOption> bundleOption = nullptr;
    bool innerLake = true;
    auto ret = advancedNotificationService_->
        CommonRequestEnableNotification(deviceId, nullptr, nullptr, bundleOption, innerLake, false);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_TASK_ERR);
}

/**
 * @tc.name: CommonRequestEnableNotification_00002
 * @tc.desc: Test CommonRequestEnableNotification, when bundleOption is not nullptr,
 *          IsAllowedNotifySelf is true, RequestEnableNotificationDailog falid,
 *          except is ERR_ANS_INNER_TASK_ERR
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CommonRequestEnableNotification_00002, Function | SmallTest | Level1)
{
    std::string deviceId = "";
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    bool innerLake = true;
    auto ret = advancedNotificationService_->SetNotificationsEnabledForAllBundles(std::string(), true);
    ASSERT_EQ(ret, (int)ERR_OK);
    ret = advancedNotificationService_->
        CommonRequestEnableNotification(deviceId, nullptr, nullptr, bundle, innerLake, false);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.name: CommonRequestEnableNotification_00003
 * @tc.desc: Test CommonRequestEnableNotification, when bundleOption is not nullptr,
 *          IsAllowedNotifySelf is false, except is ERR_ANS_INNER_TASK_ERR
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CommonRequestEnableNotification_00003, Function | SmallTest | Level1)
{
    std::string deviceId = "";
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    bool innerLake = true;
    auto ret = advancedNotificationService_->
        CommonRequestEnableNotification(deviceId, nullptr, nullptr, bundle, innerLake, false);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_TASK_ERR);
}

/**
 * @tc.name: SetNotificationsEnabledForAllBundles_00001
 * @tc.desc: Test SetNotificationsEnabledForAllBundles
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetNotificationsEnabledForAllBundles_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationSvrQueue_.Reset();
    bool enabled = false;
    auto ret = advancedNotificationService_->SetNotificationsEnabledForAllBundles("", enabled);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: SetNotificationsEnabledForAllBundles_00002
 * @tc.desc: Test SetNotificationsEnabledForAllBundles,
 *  1. Non-subsystem (HAP token) and non-system app -> return ERR_ANS_INNER_NON_SYSTEM_APP
 *  2. Non-subsystem (HAP token) and system app -> return ERR_OK
 *  3. Subsystem (Native token) and non-system app -> return ERR_OK
 *  4. Subsystem (Native token) and system app -> return ERR_OK
 *  5. GetcurrentActiveUserId faild -> return ERR_ANS_INNER_GET_ACTIVE_USER_FAILED
 *  6. GetcurrentActiveUserId success -> return ERR_OK
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetNotificationsEnabledForAllBundles_00002, Function | SmallTest | Level1)
{
    std::string deviceId = "";
    bool enabled = true;
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    auto result = advancedNotificationService_->SetNotificationsEnabledForAllBundles(deviceId, enabled);
    ASSERT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    result = advancedNotificationService_->SetNotificationsEnabledForAllBundles(deviceId, enabled);
    ASSERT_EQ(result, ERR_OK);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(false);
    result = advancedNotificationService_->SetNotificationsEnabledForAllBundles(deviceId, enabled);
    ASSERT_EQ(result, ERR_OK);

    MockIsSystemApp(true);
    result = advancedNotificationService_->SetNotificationsEnabledForAllBundles(deviceId, enabled);
    ASSERT_EQ(result, ERR_OK);

    MockQueryForgroundOsAccountId(false, 1);
    result = advancedNotificationService_->SetNotificationsEnabledForAllBundles(deviceId, enabled);
    ASSERT_EQ(result, ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);

    MockQueryForgroundOsAccountId(true, 1);
    result = advancedNotificationService_->SetNotificationsEnabledForAllBundles(deviceId, enabled);
    ASSERT_EQ(result, ERR_OK);
    MockQueryForgroundOsAccountId(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: SetNotificationsEnabledForSpecialBundle_00001
 * @tc.desc: Test SetNotificationsEnabledForSpecialBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetNotificationsEnabledForSpecialBundle_00001, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = nullptr;
    bool enabled = false;
    std::string deviceId = "deviceId";
    auto ret = advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(deviceId, bundle, enabled);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.name: SetNotificationsEnabledForSpecialBundle_00002
 * @tc.desc: Test SetNotificationsEnabledForSpecialBundle,
 *  1. Non-subsystem (HAP token) and non-system app -> return ERR_ANS_INNER_NON_SYSTEM_APP
 *  2. Non-subsystem (HAP token) and system app -> return ERR_OK
 *  3. Subsystem (Native token) and non-system app -> return ERR_OK
 *  4. Subsystem (Native token) and system app -> return ERR_OK
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetNotificationsEnabledForSpecialBundle_00002, Function | SmallTest | Level1)
{
    std::string deviceId = "";
    bool enabled = true;
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    auto result = advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(deviceId, bundle, enabled);
    ASSERT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);

    MockSetDataValue("bundleName1000");
    std::unordered_map<std::string, std::string> mockDataValues;
    mockDataValues["ans_bundle_bundleName1000_name"] = "bundleName";
    MockSetDataValues(mockDataValues);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    result = advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(deviceId, bundle, enabled);
    ASSERT_EQ(result, ERR_OK);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(false);
    result = advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(deviceId, bundle, enabled);
    ASSERT_EQ(result, ERR_OK);

    MockIsSystemApp(true);
    result = advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(deviceId, bundle, enabled);
    ASSERT_EQ(result, ERR_OK);
}

/**
 * @tc.name: SetNotificationsEnabledForSpecialBundle_00003
 * @tc.desc: Test SetNotificationsEnabledForSpecialBundle,
 *  1. callingUid is not ans uid, and without permission -> return ERR_ANS_INNER_PERMISSION_DENIED
 *  2. callingUid is not ans uid, and with permission -> return ERR_OK
 *  3. callingUid is ans uid, and without permission -> return ERR_OK
 *  4. callingUid is ans uid, and with permission -> return ERR_OK
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetNotificationsEnabledForSpecialBundle_00003, Function | SmallTest | Level1)
{
    std::string deviceId = "";
    bool enabled = true;
    int32_t ansUid = NotificationConstant::ANS_UID;
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    MockIsVerfyPermisson(false);
    IPCSkeleton::SetCallingUid(12345);
    auto result = advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(deviceId, bundle, enabled);
    ASSERT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);

    MockSetDataValue("bundleName1000");
    std::unordered_map<std::string, std::string> mockDataValues;
    mockDataValues["ans_bundle_bundleName1000_name"] = "bundleName";
    MockSetDataValues(mockDataValues);
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingUid(12345);
    result = advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(deviceId, bundle, enabled);
    ASSERT_EQ(result, ERR_OK);

    MockIsVerfyPermisson(false);
    IPCSkeleton::SetCallingUid(ansUid);
    result = advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(deviceId, bundle, enabled);
    ASSERT_EQ(result, ERR_OK);

    MockIsSystemApp(true);
    result = advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(deviceId, bundle, enabled);
    ASSERT_EQ(result, ERR_OK);
}

/**
 * @tc.name: IsAllowedNotify_00001
 * @tc.desc: Test IsAllowedNotify, when notificationSvrQueue_ is nullptr
 *  without permission
 *  1. Non-subsystem (HAP token) and non-system app -> return ERR_ANS_INNER_NON_SYSTEM_APP
 *  2. Non-subsystem (HAP token) and system app -> return ERR_ANS_INNER_PERMISSION_DENIED
 *  3. Subsystem (Native token) and non-system app -> return ERR_ANS_INNER_PERMISSION_DENIED
 *  4. Subsystem (Native token) and system app -> return ERR_ANS_INNER_PERMISSION_DENIED
 *  with permission
 *  5. GetCurrentCallingUserId faild -> return ERR_ANS_INNER_GET_ACTIVE_USER_FAILED
 *  6. GetCurrentCallingUserId success, no enabled-all preference for user -> return ERR_ANS_INNER_INVALID_PARAM
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsAllowedNotify_00001, Function | SmallTest | Level1)
{
    bool enabled = true;
    advancedNotificationService_->notificationSvrQueue_.Reset();
    MockIsVerfyPermisson(false);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    auto result = advancedNotificationService_->IsAllowedNotify(enabled);
    ASSERT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);

    MockIsSystemApp(true);
    result = advancedNotificationService_->IsAllowedNotify(enabled);
    ASSERT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(false);
    result = advancedNotificationService_->IsAllowedNotify(enabled);
    ASSERT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);

    MockIsSystemApp(true);
    result = advancedNotificationService_->IsAllowedNotify(enabled);
    ASSERT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);

    MockIsVerfyPermisson(true);
    // IsAllowedNotify resolves userId via GetOsAccountLocalIdFromUid (GetCurrentCallingUserId)
    MockGetOsAccountLocalIdFromUid(false, 0);
    result = advancedNotificationService_->IsAllowedNotify(enabled);
    ASSERT_EQ(result, ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);

    MockGetOsAccountLocalIdFromUid(true, 0);
    result = advancedNotificationService_->IsAllowedNotify(enabled);
    ASSERT_EQ(result, ERR_ANS_INNER_INVALID_PARAM);
    // reset shared mocks to defaults for subsequent tests
    MockIsVerfyPermisson(true);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockQueryForgroundOsAccountId(true, 0);
    MockGetOsAccountLocalIdFromUid(true, 0);
}

/**
 * @tc.name: IsAllowedNotifyForBundle_00001
 * @tc.desc: Test IsAllowedNotifyForBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsAllowedNotifyForBundle_00001, Function | SmallTest | Level1)
{
    bool allowed = false;
    sptr<NotificationBundleOption> bundle = nullptr;
    auto ret = advancedNotificationService_->IsAllowedNotifyForBundle(bundle, allowed);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.name: TriggerLocalLiveView_00001
 * @tc.desc: Test TriggerLocalLiveView
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, TriggerLocalLiveView_00001, Function | SmallTest | Level1)
{
    int notificationId = 1;
    sptr<NotificationBundleOption> bundle = nullptr;
    sptr<NotificationButtonOption> buttonOption = nullptr;

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(false);

    auto ret = advancedNotificationService_->TriggerLocalLiveView(bundle, notificationId, buttonOption);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);

    MockIsSystemApp(true);
    ret = advancedNotificationService_->TriggerLocalLiveView(bundle, notificationId, buttonOption);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);

    MockIsVerfyPermisson(true);
    ret = advancedNotificationService_->TriggerLocalLiveView(bundle, notificationId, buttonOption);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.name: RemoveNotification_00001
 * @tc.desc: Test RemoveNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveNotification_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationSvrQueue_.Reset();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    std::string label = "label";
    int notificationId = 1;
    auto ret = advancedNotificationService_->RemoveNotification(bundle, notificationId, label, 0);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: RemoveNotifications_00001
 * @tc.desc: Test RemoveNotifications
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveNotifications_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    std::vector<std::string> keys;
    int removeReason = 1;
    auto ret = advancedNotificationService_->RemoveNotifications(keys, removeReason);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);

    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    ret = advancedNotificationService_->RemoveNotifications(keys, removeReason);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);

    advancedNotificationService_->notificationSvrQueue_.Reset();
    MockIsVerfyPermisson(true);
    ret = advancedNotificationService_->RemoveNotifications(keys, removeReason);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: RemoveNotifications_00002
 * @tc.desc: Test RemoveNotifications
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveNotifications_00002, Function | SmallTest | Level1)
{
    std::vector<std::string> keys;
    int removeReason = 1;

    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    sptr<NotificationRequest> req = new (std::nothrow) NotificationRequest();
    req->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    req->SetOwnerUserId(1);
    req->SetOwnerBundleName(TEST_DEFUALT_BUNDLE);
    req->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(req, bundle);
    auto ret = advancedNotificationService_->AssignToNotificationList(record);
    keys.emplace_back(record->notification->GetKey());

    ret = advancedNotificationService_->RemoveNotifications(keys, removeReason);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: RemoveNotificationBySlot_00001
 * @tc.desc: Test RemoveNotificationBySlot
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveNotificationBySlot_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    sptr<NotificationBundleOption> bundle = nullptr;
    sptr<NotificationSlot> slot = nullptr;
    auto ret = advancedNotificationService_->RemoveNotificationBySlot(bundle, slot,
        NotificationConstant::DEFAULT_REASON_DELETE);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);

    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    ret = advancedNotificationService_->RemoveNotificationBySlot(bundle, slot,
        NotificationConstant::DEFAULT_REASON_DELETE);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.name: RemoveNotificationBySlot_00002
 * @tc.desc: Test RemoveNotificationBySlot
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveNotificationBySlot_00002, Function | SmallTest | Level1)
{
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    sptr<NotificationRequest> req = new (std::nothrow) NotificationRequest();
    req->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    req->SetOwnerUserId(1);
    req->SetOwnerBundleName(TEST_DEFUALT_BUNDLE);
    req->SetNotificationId(1);
    auto multiLineContent = std::make_shared<NotificationMultiLineContent>();
    auto content = std::make_shared<NotificationContent>(multiLineContent);
    req->SetContent(content);
    auto record = advancedNotificationService_->MakeNotificationRecord(req, bundle);
    auto ret = advancedNotificationService_->AssignToNotificationList(record);
    auto slot = new NotificationSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);

    ret = advancedNotificationService_->RemoveNotificationBySlot(bundle, slot,
        NotificationConstant::DEFAULT_REASON_DELETE);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: NotificationSvrQueue_00001
 * @tc.desc: Test notificationSvrQueue is nullptr
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, NotificationSvrQueue_00001, Function | SmallTest | Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    advancedNotificationService_->notificationSvrQueue_.Reset();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);

    auto ret = advancedNotificationService_->CancelAll("");
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
    ret = advancedNotificationService_->Delete("", 1);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    ret = advancedNotificationService_->CancelGroup("group", "");
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    ret = advancedNotificationService_->RemoveGroupByBundle(bundle, "group");
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    bool allowed = false;
    ret = advancedNotificationService_->IsSpecialUserAllowedNotify(1, allowed);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    ret = advancedNotificationService_->SetNotificationsEnabledByUser(1, false);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    ret = advancedNotificationService_->SetBadgeNumber(1, "");
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    ret = advancedNotificationService_->SubscribeLocalLiveView(nullptr, nullptr, true);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/*
 * @tc.name: SetDistributedEnabledByBundle_0100
 * @tc.desc: test SetDistributedEnabledByBundle with parameters
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, SetDistributedEnabledByBundle_0100, TestSize.Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    MockQueryForgroundOsAccountId(true, 0);
    sptr<NotificationBundleOption> bundleOption(new NotificationBundleOption("bundleName", 1));
    std::string deviceType = "testDeviceType";

    ErrCode res = advancedNotificationService_->SetDistributedEnabledByBundle(bundleOption, deviceType, true, true);
    ASSERT_EQ(res, ERR_OK);
}

/*
 * @tc.name: SetDistributedEnabledByBundle_0200
 * @tc.desc: test SetDistributedEnabledByBundle with parameters, expect errorCode ERR_ANS_INNER_NON_SYSTEM_APP.
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, SetDistributedEnabledByBundle_0200, TestSize.Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    sptr<NotificationBundleOption> bundleOption(new NotificationBundleOption("bundleName", 1));
    std::string deviceType = "testDeviceType";

    ErrCode res = advancedNotificationService_->SetDistributedEnabledByBundle(bundleOption, deviceType, true, true);
    ASSERT_EQ(res, ERR_ANS_INNER_NON_SYSTEM_APP);
}

/*
 * @tc.name: SetDistributedEnabledByBundle_0300
 * @tc.desc: test SetDistributedEnabledByBundle with parameters, expect errorCode ERR_ANS_INNER_PERMISSION_DENIED.
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, SetDistributedEnabledByBundle_0300, TestSize.Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    sptr<NotificationBundleOption> bundleOption(new NotificationBundleOption("bundleName", 1));
    std::string deviceType = "testDeviceType";

    ErrCode res = advancedNotificationService_->SetDistributedEnabledByBundle(bundleOption, deviceType, true, true);
    ASSERT_EQ(res, ERR_ANS_INNER_PERMISSION_DENIED);
}


/**
 * @tc.name: IsDistributedEnabledByBundle_0100
 * @tc.desc: test IsDistributedEnabledByBundle with parameters
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, IsDistributedEnabledByBundle_0100, TestSize.Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    MockQueryForgroundOsAccountId(true, 0);
    sptr<NotificationBundleOption> bundleOption(new NotificationBundleOption("bundleName", 1));
    std::string deviceType = "testDeviceType1111";
    int32_t enable;
    ErrCode result = advancedNotificationService_->IsDistributedEnabledByBundle(bundleOption, deviceType, true, enable);
    ASSERT_EQ(result, ERR_OK);
}

/**
 * @tc.name: IsDistributedEnabledByBundle_0200
 * @tc.desc: test IsDistributedEnabledByBundle with parameters
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, IsDistributedEnabledByBundle_0200, TestSize.Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    MockQueryForgroundOsAccountId(true, 0);
    sptr<NotificationBundleOption> bundleOption(new NotificationBundleOption("bundleName", 1));
    std::string deviceType = "testDeviceType";

    ErrCode ret = advancedNotificationService_->SetDistributedEnabledByBundle(bundleOption, deviceType, true, true);
    ASSERT_EQ(ret, ERR_OK);
    int32_t enable;
    MockSetDataValue("1");
    ret = advancedNotificationService_->IsDistributedEnabledByBundle(bundleOption, deviceType, true, enable);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(enable, true);
}

/**
 * @tc.name: IsDistributedEnabledByBundle_0300
 * @tc.desc: test IsDistributedEnabledByBundle with parameters, expect errorCode ERR_ANS_INNER_NON_SYSTEM_APP.
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, IsDistributedEnabledByBundle_0300, TestSize.Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    sptr<NotificationBundleOption> bundleOption(new NotificationBundleOption("bundleName", 1));
    std::string deviceType = "testDeviceType1111";
    int32_t enable;
    ErrCode result = advancedNotificationService_->IsDistributedEnabledByBundle(bundleOption, deviceType, true, enable);
    ASSERT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: IsDistributedEnabledByBundle_0400
 * @tc.desc: test IsDistributedEnabledByBundle with parameters, expect errorCode ERR_ANS_INNER_PERMISSION_DENIED.
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, IsDistributedEnabledByBundle_0400, TestSize.Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    sptr<NotificationBundleOption> bundleOption(new NotificationBundleOption("bundleName", 1));
    std::string deviceType = "testDeviceType1111";
    int32_t enable;
    ErrCode result = advancedNotificationService_->IsDistributedEnabledByBundle(bundleOption, deviceType, true, enable);
    ASSERT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: DuplicateMsgControl_00001
 * @tc.desc: Test DuplicateMsgControl
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, DuplicateMsgControl_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);

    auto ret = advancedNotificationService_->DuplicateMsgControl(request);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: DuplicateMsgControl_00002
 * @tc.desc: Test DuplicateMsgControl
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, DuplicateMsgControl_00002, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetAppMessageId("test1");
    auto uniqueKey = request->GenerateUniqueKey();
    advancedNotificationService_->uniqueKeyList_.emplace_back(
        std::make_pair(std::chrono::system_clock::now(), uniqueKey));

    auto ret = advancedNotificationService_->DuplicateMsgControl(request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_DUPLICATE_MSG);
}

/**
 * @tc.name: DuplicateMsgControl_00003
 * @tc.desc: Test DuplicateMsgControl
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, DuplicateMsgControl_00003, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetAppMessageId("test2");

    auto ret = advancedNotificationService_->DuplicateMsgControl(request);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->uniqueKeyList_.size(), 1);
}

/**
 * @tc.name: IsDuplicateMsg_00001
 * @tc.desc: Test IsDuplicateMsg
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDuplicateMsg_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetAppMessageId("test2");
    auto uniqueKey = request->GenerateUniqueKey();
    auto ret = advancedNotificationService_->IsDuplicateMsg(advancedNotificationService_->uniqueKeyList_, uniqueKey);
    ASSERT_EQ(ret, false);
}

/**
 * @tc.name: IsDuplicateMsg_00002
 * @tc.desc: Test IsDuplicateMsg
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDuplicateMsg_00002, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetAppMessageId("test2");
    auto uniqueKey = request->GenerateUniqueKey();
    advancedNotificationService_->uniqueKeyList_.emplace_back(
        std::make_pair(std::chrono::system_clock::now(), uniqueKey));
    auto ret = advancedNotificationService_->IsDuplicateMsg(advancedNotificationService_->uniqueKeyList_, uniqueKey);
    ASSERT_EQ(ret, true);
}

/**
 * @tc.name: RemoveExpiredUniqueKey_00001
 * @tc.desc: Test RemoveExpiredUniqueKey
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveExpiredUniqueKey_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetAppMessageId("test2");
    auto uniqueKey = request->GenerateUniqueKey();
    advancedNotificationService_->uniqueKeyList_.emplace_back(
        std::make_pair(std::chrono::system_clock::now() - std::chrono::hours(24), uniqueKey));

    sleep(1);
    ASSERT_EQ(advancedNotificationService_->uniqueKeyList_.size(), 1);
    advancedNotificationService_->RemoveExpiredUniqueKey();
    ASSERT_EQ(advancedNotificationService_->uniqueKeyList_.size(), 0);
}

/**
 * @tc.name: RemoveExpiredDistributedUniqueKey_00001
 * @tc.desc: Test RemoveExpiredDistributedUniqueKey
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveExpiredDistributedUniqueKey_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetAppMessageId("test3");
    auto distributedUniqueKey = request->GenerateDistributedUniqueKey();
    advancedNotificationService_->distributedUniqueKeyList_.emplace_back(
        std::make_pair(std::chrono::system_clock::now() - std::chrono::hours(24), distributedUniqueKey));

    sleep(1);
    ASSERT_EQ(advancedNotificationService_->distributedUniqueKeyList_.size(), 1);
    advancedNotificationService_->RemoveExpiredDistributedUniqueKey();
    ASSERT_EQ(advancedNotificationService_->distributedUniqueKeyList_.size(), 0);
}

/**
 * @tc.name: RemoveExpiredLocalUniqueKey_00001
 * @tc.desc: Test RemoveExpiredLocalUniqueKey
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveExpiredLocalUniqueKey_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetAppMessageId("test4");
    auto localUniqueKey = request->GenerateDistributedUniqueKey();
    advancedNotificationService_->localUniqueKeyList_.emplace_back(
        std::make_pair(std::chrono::system_clock::now() - std::chrono::hours(24), localUniqueKey));

    sleep(1);
    ASSERT_EQ(advancedNotificationService_->localUniqueKeyList_.size(), 1);
    advancedNotificationService_->RemoveExpiredLocalUniqueKey();
    ASSERT_EQ(advancedNotificationService_->localUniqueKeyList_.size(), 0);
}

/*
 * @tc.name: SetSmartReminderEnabled_0100
 * @tc.desc: test SetSmartReminderEnabled with parameters
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, SetSmartReminderEnabled_0100, TestSize.Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    MockQueryForgroundOsAccountId(true, 0);
    ErrCode res = advancedNotificationService_->SetSmartReminderEnabled("testDeviceType", true);
    ASSERT_EQ(res, ERR_OK);
}

/*
 * @tc.name: SetSmartReminderEnabled_0200
 * @tc.desc: test SetSmartReminderEnabled with parameters, expect errorCode ERR_ANS_INNER_NON_SYSTEM_APP.
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, SetSmartReminderEnabled_0200, TestSize.Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);

    ErrCode res = advancedNotificationService_->SetSmartReminderEnabled("testDeviceType", true);
    ASSERT_EQ(res, ERR_ANS_INNER_NON_SYSTEM_APP);
}

/*
 * @tc.name: SetSmartReminderEnabled_0300
 * @tc.desc: test SetSmartReminderEnabled with parameters, expect errorCode ERR_ANS_INNER_PERMISSION_DENIED.
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, SetSmartReminderEnabled_0300, TestSize.Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);

    ErrCode res = advancedNotificationService_->SetSmartReminderEnabled("testDeviceType", true);
    ASSERT_EQ(res, ERR_ANS_INNER_PERMISSION_DENIED);
}


/**
 * @tc.name: IsSmartReminderEnabled_0100
 * @tc.desc: test IsSmartReminderEnabled with parameters
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, IsSmartReminderEnabled_0100, TestSize.Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    MockQueryForgroundOsAccountId(true, 0);
    bool enable = true;
    ErrCode result = advancedNotificationService_->IsSmartReminderEnabled("testDeviceType1111", enable);
    ASSERT_EQ(result, ERR_OK);
}

/**
 * @tc.name: IsSmartReminderEnabled_0200
 * @tc.desc: test IsSmartReminderEnabled with parameters
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, IsSmartReminderEnabled_0200, TestSize.Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    MockQueryForgroundOsAccountId(true, 0);
    ErrCode ret = advancedNotificationService_->SetSmartReminderEnabled("testDeviceType", true);
    ASSERT_EQ(ret, ERR_OK);
    bool enable = false;
    MockSetDataValue("1");
    ret = advancedNotificationService_->IsSmartReminderEnabled("testDeviceType", enable);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(enable, true);
}

/**
 * @tc.name: IsSmartReminderEnabled_0300
 * @tc.desc: test IsSmartReminderEnabled with parameters, expect errorCode ERR_ANS_INNER_NON_SYSTEM_APP.
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, IsSmartReminderEnabled_0300, TestSize.Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    bool enable = true;
    ErrCode result = advancedNotificationService_->IsSmartReminderEnabled("testDeviceType1111", enable);
    ASSERT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: IsSmartReminderEnabled_0400
 * @tc.desc: test IsSmartReminderEnabled with parameters, expect errorCode ERR_ANS_INNER_PERMISSION_DENIED.
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, IsSmartReminderEnabled_0400, TestSize.Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    bool enable = true;
    ErrCode result = advancedNotificationService_->IsSmartReminderEnabled("testDeviceType1111", enable);
    ASSERT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: PublishRemoveDuplicateEvent_00001
 * @tc.desc: Test PublishRemoveDuplicateEvent
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, PublishRemoveDuplicateEvent_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetAppMessageId("test2");
    request->SetNotificationId(1);
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    auto ret = advancedNotificationService_->PublishRemoveDuplicateEvent(record);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: PublishRemoveDuplicateEvent_00002
 * @tc.desc: Test PublishRemoveDuplicateEvent
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, PublishRemoveDuplicateEvent_00002, Function | SmallTest | Level1)
{
    std::shared_ptr<NotificationRecord> record= nullptr;
    auto ret = advancedNotificationService_->PublishRemoveDuplicateEvent(record);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: PublishRemoveDuplicateEvent_00003
 * @tc.desc: Test PublishRemoveDuplicateEvent
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, PublishRemoveDuplicateEvent_00003, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetAppMessageId("test2");
    request->SetNotificationId(1);
    request->SetIsAgentNotification(true);
    auto normalContent = std::make_shared<NotificationNormalContent>();
    auto content = std::make_shared<NotificationContent>(normalContent);
    request->SetContent(content);
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    auto ret = advancedNotificationService_->PublishRemoveDuplicateEvent(record);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: CanPopEnableNotificationDialog_001
 * @tc.desc: Test CanPopEnableNotificationDialog
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CanPopEnableNotificationDialog_001, Function | SmallTest | Level1)
{
    sptr<IAnsDialogCallback> callback = nullptr;
    bool canPop = false;
    std::string bundleName = "";
    ErrCode result = advancedNotificationService_->CanPopEnableNotificationDialog(callback, canPop, bundleName);
    ASSERT_EQ(result, ERR_ANS_INNER_TASK_ERR);
}

/**
 * @tc.name: IsDisableNotification_001
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_001, Function | SmallTest | Level1)
{
    std::string bundleName = "";
    bool result = advancedNotificationService_->IsDisableNotification(bundleName);
    ASSERT_FALSE(result);
}

#ifdef ENABLE_ANS_PRIVILEGED_MESSAGE_EXT_WRAPPER
/**
 * @tc.name: SetDialogPoppedUnEnableTime_00001
 * @tc.desc: Test SetDialogPoppedUnEnableTime when GetOsAccountLocalIdFromUid fails, returns early
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetDialogPoppedUnEnableTime_00001, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);

    MockGetOsAccountLocalIdFromUid(false, 1);
    // early return at line 1082 before touching EXTENTION_WRAPPER; must not crash
    advancedNotificationService_->SetDialogPoppedUnEnableTime(bundle);
    EXPECT_NE(bundle, nullptr);
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: SetDialogPoppedUnEnableTime_00002
 * @tc.desc: Test SetDialogPoppedUnEnableTime with invalid userId (<= 0), returns early
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetDialogPoppedUnEnableTime_00002, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);

    MockGetOsAccountLocalIdFromUid(true, 1); // mock invalid userId (-2)
    // early return at line 1082; must not crash
    advancedNotificationService_->SetDialogPoppedUnEnableTime(bundle);
    EXPECT_NE(bundle, nullptr);
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: SetDialogPoppedUnEnableTime_00003
 * @tc.desc: Test SetDialogPoppedUnEnableTime with valid userId reaches wrapper call (symbol not loaded)
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetDialogPoppedUnEnableTime_00003, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    // SetUp leaves wrapper symbols null; valid userId path calls wrapper which safely returns false
    advancedNotificationService_->SetDialogPoppedUnEnableTime(bundle);
    EXPECT_NE(bundle, nullptr);
}

/**
 * @tc.name: HandlePrivilegeMessage_00001
 * @tc.desc: Test HandlePrivilegeMessage returns error when silent reminder query fails
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, HandlePrivilegeMessage_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(std::make_shared<NotificationFlags>());
    AnsStatus result = AdvancedNotificationReminderFlagsService::GetInstance()->HandlePrivilegeMessage(
        request, nullptr, false);
    EXPECT_FALSE(result.Ok());
    EXPECT_EQ(result.GetErrCode(), (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: HandlePrivilegeMessage_00002
 * @tc.desc: Test HandlePrivilegeMessage succeeds when silent reminder is off
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, HandlePrivilegeMessage_00002, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(std::make_shared<NotificationFlags>());
    // SetUp leaves wrapper symbols null; extension call returns safely
    AnsStatus result = AdvancedNotificationReminderFlagsService::GetInstance()->HandlePrivilegeMessage(
        request, bundle, false);
    EXPECT_TRUE(result.Ok());
}

/**
 * @tc.name: HandlePrivilegeMessage_00003
 * @tc.desc: Test HandlePrivilegeMessage succeeds when silent reminder is on
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, HandlePrivilegeMessage_00003, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    NotificationPreferences::GetInstance()->SetSilentReminderEnabled(bundle, true);
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(std::make_shared<NotificationFlags>());
    AnsStatus result = AdvancedNotificationReminderFlagsService::GetInstance()->HandlePrivilegeMessage(
        request, bundle, true);
    EXPECT_TRUE(result.Ok());
}

/**
 * @tc.name: HandlePrivilegeMessage_00004
 * @tc.desc: Test HandlePrivilegeMessage returns error when request is null
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, HandlePrivilegeMessage_00004, Function | SmallTest | Level1)
{
    AnsStatus result = AdvancedNotificationReminderFlagsService::GetInstance()->HandlePrivilegeMessage(
        nullptr, nullptr, false);
    EXPECT_FALSE(result.Ok());
    EXPECT_EQ(result.GetErrCode(), (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: HandlePrivilegeMessage_00005
 * @tc.desc: Test HandlePrivilegeMessage returns error when request flags is not initialized
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, HandlePrivilegeMessage_00005, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    sptr<NotificationRequest> request = new NotificationRequest();
    // flags not set, GetFlags() returns nullptr
    AnsStatus result = AdvancedNotificationReminderFlagsService::GetInstance()->HandlePrivilegeMessage(
        request, bundle, false);
    EXPECT_FALSE(result.Ok());
    EXPECT_EQ(result.GetErrCode(), (int)ERR_ANS_INNER_INVALID_PARAM);
}
#endif

/**
 * @tc.name: IsDisableNotification_002
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_002, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(true, 0);
    bool defaultPolicy = system::GetBoolParameter("persist.edm.notification_disable", false);
    if (!defaultPolicy) {
        system::SetBoolParameter("persist.edm.notification_disable", true);
    }
    std::string bundleName = "";
    bool result = advancedNotificationService_->IsDisableNotification(bundleName);
    ASSERT_TRUE(result);
    system::SetBoolParameter("persist.edm.notification_disable", defaultPolicy);
}

/**
 * @tc.name: IsDisableNotification_006
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_006, Function | SmallTest | Level1)
{
    MockGetOsAccountLocalIdFromUid(true, 0);
    system::SetBoolParameter("persist.edm.notification_disable", false);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("bundleName", 1);
    bool result = advancedNotificationService_->IsDisableNotification(bundle);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: IsDisableNotification_007
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_007, Function | SmallTest | Level1)
{
    MockGetOsAccountLocalIdFromUid(true, 2);
    bool defaultPolicy = system::GetBoolParameter("persist.edm.notification_disable", false);
    if (!defaultPolicy) {
        system::SetBoolParameter("persist.edm.notification_disable", true);
    }
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("bundleName", 1);
    bool result = advancedNotificationService_->IsDisableNotification(bundle);
    ASSERT_TRUE(result);
    system::SetBoolParameter("persist.edm.notification_disable", defaultPolicy);
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: IsDisableNotification_008
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_008, Function | SmallTest | Level1)
{
    bool defaultPolicy = system::GetBoolParameter("persist.edm.notification_disable", false);
    if (!defaultPolicy) {
        system::SetBoolParameter("persist.edm.notification_disable", true);
    }
    int32_t userId = 100;
    std::string bundleName = "";
    bool result = advancedNotificationService_->IsDisableNotification(bundleName, userId);
    ASSERT_TRUE(result);
    system::SetBoolParameter("persist.edm.notification_disable", defaultPolicy);
}

/**
 * @tc.name: IsDisableNotification_009
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_009, Function | SmallTest | Level1)
{
    bool defaultPolicy = system::GetBoolParameter("persist.edm.notification_disable", false);
    if (!defaultPolicy) {
        system::SetBoolParameter("persist.edm.notification_disable", true);
    }
    int32_t userId = 100;
    std::string bundleName = "";
    bool result = advancedNotificationService_->IsDisableNotification(bundleName, userId);
    ASSERT_TRUE(result);
    system::SetBoolParameter("persist.edm.notification_disable", defaultPolicy);
}

/**
 * @tc.name: IsDisableNotification_0010
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_0010, Function | SmallTest | Level1)
{
    MockGetOsAccountLocalIdFromUid(true, 2);
    bool defaultPolicy = system::GetBoolParameter("persist.edm.notification_disable", false);
    if (defaultPolicy) {
        system::SetBoolParameter("persist.edm.notification_disable", false);
    }
    int32_t uid = -1;
    std::string bundleName = "com.testDisableNotification.example";
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(bundleName, uid);
    NotificationDisable notificationDisable;
    notificationDisable.SetDisabled(true);
    notificationDisable.SetBundleList({bundleName});
    sptr<NotificationDisable> notificationDisablePtr = new (std::nothrow) NotificationDisable(notificationDisable);
    ASSERT_NE(notificationDisablePtr, nullptr);
    NotificationPreferences::GetInstance()->SetDisableNotificationInfo(notificationDisablePtr);
    bool result = advancedNotificationService_->IsDisableNotification(bundle);
    EXPECT_TRUE(result);
    NotificationPreferences::GetInstance()->preferencesInfo_.userDisableNotificationInfo_.clear();
    system::SetBoolParameter("persist.edm.notification_disable", defaultPolicy);
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: IsDisableNotification_0011
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_0011, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(true, 0);
    bool defaultPolicy = system::GetBoolParameter("persist.edm.notification_disable", false);
    if (defaultPolicy) {
        system::SetBoolParameter("persist.edm.notification_disable", false);
    }
    int32_t userId = -1;
    std::string bundleName = "com.testDisableNotification.example";
    EXPECT_EQ(OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(userId), ERR_OK);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(bundleName, 1);
    NotificationDisable notificationDisable;
    notificationDisable.SetDisabled(false);
    notificationDisable.SetBundleList({bundleName});
    notificationDisable.SetUserId(userId);
    sptr<NotificationDisable> notificationDisablePtr = new (std::nothrow) NotificationDisable(notificationDisable);
    ASSERT_NE(notificationDisablePtr, nullptr);
    NotificationPreferences::GetInstance()->preferencesInfo_.SetDisableNotificationInfo(notificationDisablePtr);
    bool result = advancedNotificationService_->IsDisableNotification(bundle);
    EXPECT_FALSE(result);
    NotificationPreferences::GetInstance()->preferencesInfo_.userDisableNotificationInfo_.clear();
    system::SetBoolParameter("persist.edm.notification_disable", defaultPolicy);
}

/**
 * @tc.name: IsDisableNotification_0012
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_0012, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(true, 0);
    bool defaultPolicy = system::GetBoolParameter("persist.edm.notification_disable", false);
    if (defaultPolicy) {
        system::SetBoolParameter("persist.edm.notification_disable", false);
    }
    int32_t userId = -1;
    std::string bundleName = "com.testDisableNotification.example";
    EXPECT_EQ(OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(userId), ERR_OK);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption(bundleName, 1);
    NotificationDisable notificationDisable;
    notificationDisable.SetDisabled(true);
    notificationDisable.SetUserId(userId);
    sptr<NotificationDisable> notificationDisablePtr = new (std::nothrow) NotificationDisable(notificationDisable);
    ASSERT_NE(notificationDisablePtr, nullptr);
    NotificationPreferences::GetInstance()->preferencesInfo_.SetDisableNotificationInfo(notificationDisablePtr);
    bool result = advancedNotificationService_->IsDisableNotification(bundle);
    EXPECT_FALSE(result);
    NotificationPreferences::GetInstance()->preferencesInfo_.userDisableNotificationInfo_.clear();
    system::SetBoolParameter("persist.edm.notification_disable", defaultPolicy);
}

/**
 * @tc.name: IsDisableNotification_0013
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_0013, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(true, 0);
    bool defaultPolicy = system::GetBoolParameter("persist.edm.notification_disable", false);
    if (defaultPolicy) {
        system::SetBoolParameter("persist.edm.notification_disable", false);
    }
    int32_t userId = -1;
    EXPECT_EQ(OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(userId), ERR_OK);
    std::string bundleName = "com.testDisableNotification.example";
    NotificationDisable notificationDisable;
    notificationDisable.SetDisabled(true);
    notificationDisable.SetBundleList({bundleName});
    notificationDisable.SetUserId(userId);
    sptr<NotificationDisable> notificationDisablePtr = new (std::nothrow) NotificationDisable(notificationDisable);
    NotificationPreferences::GetInstance()->SetDisableNotificationInfo(notificationDisablePtr);
    bool result = advancedNotificationService_->IsDisableNotification(bundleName, userId);
    EXPECT_TRUE(result);
    NotificationPreferences::GetInstance()->preferencesInfo_.userDisableNotificationInfo_.clear();
    system::SetBoolParameter("persist.edm.notification_disable", defaultPolicy);
}

/**
 * @tc.name: IsDisableNotification_0014
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_0014, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(true, 0);
    bool defaultPolicy = system::GetBoolParameter("persist.edm.notification_disable", false);
    if (defaultPolicy) {
        system::SetBoolParameter("persist.edm.notification_disable", false);
    }
    int32_t userId = -1;
    EXPECT_EQ(OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(userId), ERR_OK);
    std::string bundleName = "com.testDisableNotification.example";
    NotificationDisable notificationDisable;
    std::vector<std::string> bundleList = {bundleName};
    notificationDisable.SetDisabled(false);
    notificationDisable.SetBundleList(bundleList);
    notificationDisable.SetUserId(userId);
    sptr<NotificationDisable> notificationDisablePtr = new (std::nothrow) NotificationDisable(notificationDisable);
    NotificationPreferences::GetInstance()->preferencesInfo_.SetDisableNotificationInfo(notificationDisablePtr);
    bool result = advancedNotificationService_->IsDisableNotification(bundleName, 100);
    EXPECT_FALSE(result);
    NotificationPreferences::GetInstance()->preferencesInfo_.userDisableNotificationInfo_.clear();
    system::SetBoolParameter("persist.edm.notification_disable", defaultPolicy);
}

/**
 * @tc.name: IsDisableNotification_0015
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_0015, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(true, 0);
    bool defaultPolicy = system::GetBoolParameter("persist.edm.notification_disable", false);
    if (defaultPolicy) {
        system::SetBoolParameter("persist.edm.notification_disable", false);
    }
    int32_t userId = -1;
    EXPECT_EQ(OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(userId), ERR_OK);
    std::string bundleName = "com.testDisableNotification.example";
    NotificationDisable notificationDisable;
    notificationDisable.SetDisabled(true);
    notificationDisable.SetUserId(userId);
    sptr<NotificationDisable> notificationDisablePtr = new (std::nothrow) NotificationDisable(notificationDisable);
    NotificationPreferences::GetInstance()->preferencesInfo_.SetDisableNotificationInfo(notificationDisablePtr);
    bool result = advancedNotificationService_->IsDisableNotification(bundleName, 100);
    EXPECT_FALSE(result);
    NotificationPreferences::GetInstance()->preferencesInfo_.userDisableNotificationInfo_.clear();
    system::SetBoolParameter("persist.edm.notification_disable", defaultPolicy);
}

/**
 * @tc.name: IsDisableNotification_0016
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_0016, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(false, 0);
    bool defaultPolicy = system::GetBoolParameter("persist.edm.notification_disable", false);
    if (defaultPolicy) {
        system::SetBoolParameter("persist.edm.notification_disable", false);
    }
    std::string bundleName = "com.testDisableNotification.example";
    bool result = advancedNotificationService_->IsDisableNotification(bundleName);
    EXPECT_FALSE(result);
    MockQueryForgroundOsAccountId(true, 0);
    NotificationPreferences::GetInstance()->preferencesInfo_.userDisableNotificationInfo_.clear();
    system::SetBoolParameter("persist.edm.notification_disable", defaultPolicy);
}

/**
 * @tc.name: IsDisableNotification_0017
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_0017, Function | SmallTest | Level1)
{
    bool defaultPolicy = system::GetBoolParameter("persist.edm.notification_disable", false);
    if (defaultPolicy) {
        system::SetBoolParameter("persist.edm.notification_disable", false);
    }
    std::string bundleName = "com.testDisableNotification.example";
    sptr<NotificationBundleOption> bundle = nullptr;
    bool result = advancedNotificationService_->IsDisableNotification(bundle);
    EXPECT_FALSE(result);
    NotificationPreferences::GetInstance()->preferencesInfo_.userDisableNotificationInfo_.clear();
    system::SetBoolParameter("persist.edm.notification_disable", defaultPolicy);
}

/**
 * @tc.name: IsDisableNotification_0018
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_0018, Function | SmallTest | Level1)
{
    bool defaultPolicy = system::GetBoolParameter("persist.edm.notification_disable", false);
    if (defaultPolicy) {
        system::SetBoolParameter("persist.edm.notification_disable", false);
    }
    bool isOsAccountExists = false;
    OHOS::AccountSA::OsAccountManager::IsOsAccountExists(0, isOsAccountExists);
    MockIsOsAccountExists(false);
    std::string bundleName = "com.testDisableNotification.example";
    int32_t userId = -1;
    bool result = advancedNotificationService_->IsDisableNotification(bundleName, userId);
    EXPECT_FALSE(result);
    MockIsOsAccountExists(isOsAccountExists);
    NotificationPreferences::GetInstance()->preferencesInfo_.userDisableNotificationInfo_.clear();
    system::SetBoolParameter("persist.edm.notification_disable", defaultPolicy);
}

/**
 * @tc.name: IsNeedToControllerByDisableNotification_001
 * @tc.desc: Test IsNeedToControllerByDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsNeedToControllerByDisableNotification_001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    bool result = advancedNotificationService_->IsNeedToControllerByDisableNotification(request);
    EXPECT_TRUE(result);
}

/**
 * @tc.name: IsNeedToControllerByDisableNotification_002
 * @tc.desc: Test IsNeedToControllerByDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsNeedToControllerByDisableNotification_002, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = nullptr;
    bool result = advancedNotificationService_->IsNeedToControllerByDisableNotification(request);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: PrePublishRequest_00001
 * @tc.desc: Test PrePublishRequest
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, PrePublishRequest_00001, Function | SmallTest | Level1)
{
    MockIsOsAccountExists(false);
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetReceiverUserId(-99);
    ASSERT_EQ(advancedNotificationService_->PrePublishRequest(request).GetErrCode(), (int)ERR_ANS_INNER_USER_NOT_EXIST);
    MockIsOsAccountExists(true);
    sptr<NotificationRequest> request1 = new NotificationRequest();
    request1->SetCreatorUid(0);
    request1->SetReceiverUserId(100);
    ASSERT_EQ(advancedNotificationService_->PrePublishRequest(request1).GetErrCode(), (int)ERR_ANS_INNER_INVALID_UID);
    sptr<NotificationRequest> request2 = new NotificationRequest();
    request2->SetDeliveryTime(-1);
    request2->SetReceiverUserId(100);
    request2->SetCreatorUid(1);
    ASSERT_EQ(advancedNotificationService_->PrePublishRequest(request2).GetErrCode(), (int)ERR_OK);
}

/**
 * @tc.name: PrePublishRequest_00002
 * @tc.desc: Test PrePublishRequest when GetOsAccountLocalIdFromUid fails for CreatorUid
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, PrePublishRequest_00002, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetReceiverUserId(100);
    request->SetCreatorUid(1); // CreatorUserId stays SUBSCRIBE_USER_INIT

    MockGetOsAccountLocalIdFromUid(false, 0);
    ASSERT_EQ(advancedNotificationService_->PrePublishRequest(request).GetErrCode(),
        (int)ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: PrePublishRequest_00003
 * @tc.desc: Test PrePublishRequest when resolved userId from CreatorUid is invalid (<= 0)
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, PrePublishRequest_00003, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetReceiverUserId(100);
    request->SetCreatorUid(1); // CreatorUserId stays SUBSCRIBE_USER_INIT

    MockGetOsAccountLocalIdFromUid(true, 1); // mock invalid userId (-2)
    ASSERT_EQ(advancedNotificationService_->PrePublishRequest(request).GetErrCode(),
        (int)ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: CollaboratePublish_00001
 * @tc.desc: Test CollaboratePublish
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CollaboratePublish_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    std::string label = "";
    request->SetAppMessageId("test2");
    request->SetNotificationId(1);
    request->SetIsAgentNotification(true);
    request->SetDistributedCollaborate(true);
    MockIsVerfyPermisson(false);
    auto ret = advancedNotificationService_->Publish(label, request);
    ASSERT_EQ(ret, ERR_ANS_INNER_PERMISSION_DENIED);
    MockIsVerfyPermisson(true);
    ret = advancedNotificationService_->Publish(label, request);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: CollaboratePublish_00002
 * @tc.desc: Test CollaboratePublish,
 *  common live view without permisson, except is ERR_ANS_INNER_PERMISSION_DENIED
 *  common live view with permisson, except is ERR_OK
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CollaboratePublish_00002, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    std::shared_ptr<NotificationContent> notificationContent = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(notificationContent);
    std::string label = "";
    request->SetAppMessageId("test1");
    request->SetNotificationId(1);
    request->SetIsAgentNotification(true);
    request->SetDistributedCollaborate(true);
    MockIsVerfyPermisson(false);
    auto ret = advancedNotificationService_->Publish(label, request);
    ASSERT_EQ(ret, ERR_ANS_INNER_PERMISSION_DENIED);
    MockIsVerfyPermisson(true);
    ret = advancedNotificationService_->Publish(label, request);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: CollaboratePublish_00003
 * @tc.desc: Test permission of CollaboratePublish,
 *  Non-subsystem (HAP token), without permisson, except is ERR_ANS_INNER_PERMISSION_DENIED
 *  Non-subsystem (HAP token), with permisson, except is ERR_ANS_INNER_PERMISSION_DENIED
 *  Subsystem (Native token), without permisson, except is ERR_ANS_INNER_PERMISSION_DENIED
 *  Subsystem (Native token), with permisson, except is ERR_OK
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CollaboratePublish_00003, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsVerfyPermisson(false);
    auto ret = advancedNotificationService_->CollaboratePublish(request);
    ASSERT_EQ(ret, ERR_ANS_INNER_PERMISSION_DENIED);

    MockIsVerfyPermisson(true);
    ret = advancedNotificationService_->CollaboratePublish(request);
    ASSERT_EQ(ret, ERR_ANS_INNER_PERMISSION_DENIED);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsVerfyPermisson(false);
    ret = advancedNotificationService_->CollaboratePublish(request);
    ASSERT_EQ(ret, ERR_ANS_INNER_PERMISSION_DENIED);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsVerfyPermisson(true);
    ret = advancedNotificationService_->CollaboratePublish(request);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: PublishNotificationForIndirectProxy_00001
 * @tc.desc: Test PublishNotificationForIndirectProxy,
 *  request is nullptr, return is ERR_ANS_INNER_INVALID_PARAM
 *  request is valid, uid is invalid, return is ERR_ANS_INNER_INVALID_UID
 *  sound is empty, return is ERR_OK
 *  sound is not empty, return is ERR_OK
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, PublishNotificationForIndirectProxy_00001, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    // self-contained arrange: ensure notification is not disabled and user ids are valid
    system::SetBoolParameter("persist.edm.notification_disable", false);
    MockQueryForgroundOsAccountId(true, 0);
    MockGetOsAccountLocalIdFromUid(true, 0);
    IPCSkeleton::SetCallingUid(5557);
    auto ret = advancedNotificationService_->PublishNotificationForIndirectProxy(nullptr);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ret = advancedNotificationService_->PublishNotificationForIndirectProxy(request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_UID);
    request->SetCreatorUid(1);
    ret = advancedNotificationService_->PublishNotificationForIndirectProxy(request);
    ASSERT_EQ(ret, (int)ERR_OK);
    request->SetSound("sound");
    request->SetCreatorBundleName("creatorname");
    request->SetAppInstanceKey("key");
    ret = advancedNotificationService_->PublishNotificationForIndirectProxy(request);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: PublishNotificationForIndirectProxy_00002
 * @tc.desc: Test PublishNotificationForIndirectProxy,
 *  request is valid, creator uid is 0, PrePublishRequest faild, except is ERR_ANS_INNER_INVALID_UID
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, PublishNotificationForIndirectProxy_00002, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingUid(5557);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetCreatorUid(0);
    auto ret = advancedNotificationService_->PublishNotificationForIndirectProxy(request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_UID);
}

/**
 * @tc.name: PublishNotificationForIndirectProxy_00003
 * @tc.desc: Test PublishNotificationForIndirectProxy,
 *  NotificationContentControl return false, expected ERR_ANS_INNER_NOT_ALLOWED
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, PublishNotificationForIndirectProxy_00003, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingUid(5557);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetCreatorUid(1);
    request->SetCreatorBundleName("testBundle");

    auto originalNotificationContentControl = EXTENTION_WRAPPER->notificationContentControl_;
    EXTENTION_WRAPPER->notificationContentControl_ = [](
        const sptr<NotificationRequest> &request, const int32_t &userId) {
        return false;
    };

    auto ret = advancedNotificationService_->PublishNotificationForIndirectProxy(request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NOT_ALLOWED);

    EXTENTION_WRAPPER->notificationContentControl_ = originalNotificationContentControl;
}

/**
 * @tc.name: PublishNotificationForIndirectProxy_00004
 * @tc.desc: Test PublishNotificationForIndirectProxy,
 *  GetCurrentActiveUserId failed, expected ERR_ANS_INNER_GET_ACTIVE_USER_FAILED
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, PublishNotificationForIndirectProxy_00004, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingUid(5557);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetCreatorUid(1);
    request->SetCreatorBundleName("testBundle");

    MockQueryForgroundOsAccountId(false, 0);
    auto ret = advancedNotificationService_->PublishNotificationForIndirectProxy(request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
    MockQueryForgroundOsAccountId(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: PublishNotificationForIndirectProxy_00005
 * @tc.desc: Test PublishNotificationForIndirectProxy,
 *  NotificationContentControl return false with valid userId, expected ERR_ANS_INNER_NOT_ALLOWED
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, PublishNotificationForIndirectProxy_00005, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    IPCSkeleton::SetCallingUid(5557);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetCreatorUid(1);
    request->SetCreatorBundleName("testBundle");

    MockQueryForgroundOsAccountId(true, 0);
    auto originalNotificationContentControl = EXTENTION_WRAPPER->notificationContentControl_;
    EXTENTION_WRAPPER->notificationContentControl_ = [](
        const sptr<NotificationRequest> &request, const int32_t &userId) {
        return false;
    };

    auto ret = advancedNotificationService_->PublishNotificationForIndirectProxy(request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NOT_ALLOWED);

    EXTENTION_WRAPPER->notificationContentControl_ = originalNotificationContentControl;
}

/**
 * @tc.name: PublishNotificationForIndirectProxy_00006
 * @tc.desc: Test PublishNotificationForIndirectProxy,
 *  permission check failed, expected ERR_ANS_PERMISSION_DENIED
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, PublishNotificationForIndirectProxy_00006, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(false);
    IPCSkeleton::SetCallingUid(5557);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetCreatorUid(1);
    request->SetCreatorBundleName("testBundle");

    auto ret = advancedNotificationService_->PublishNotificationForIndirectProxy(request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: PublishNotificationForIndirectProxy_00007
 * @tc.desc: Test PublishNotificationForIndirectProxy,
 *  not native token (HAP token), expected ERR_ANS_INNER_PERMISSION_DENIED
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, PublishNotificationForIndirectProxy_00007, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    IPCSkeleton::SetCallingUid(5557);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetCreatorUid(1);
    request->SetCreatorBundleName("testBundle");

    auto ret = advancedNotificationService_->PublishNotificationForIndirectProxy(request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NOT_SYSTEM_SERVICE);
}

/**
 * @tc.name: PublishNotificationForIndirectProxy_00008
 * @tc.desc: Test PublishNotificationForIndirectProxy,
 *  uid is not ANCO_UID (5557), expected ERR_ANS_INNER_NOT_SYSTEM_SERVICE
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, PublishNotificationForIndirectProxy_00008, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    IPCSkeleton::SetCallingUid(1000);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetCreatorUid(1);
    request->SetCreatorBundleName("testBundle");

    auto ret = advancedNotificationService_->PublishNotificationForIndirectProxy(request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NOT_SYSTEM_SERVICE);
}

/**
 * @tc.name: PublishNotificationForIndirectProxy_00009
 * @tc.desc: Test PublishNotificationForIndirectProxy,
 *  permission and uid check passed, native token with ANCO_UID,
 *  request is nullptr, expected ERR_ANS_INVALID_PARAM
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, PublishNotificationForIndirectProxy_00009, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    IPCSkeleton::SetCallingUid(5557);

    auto ret = advancedNotificationService_->PublishNotificationForIndirectProxy(nullptr);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}


/**
 * @tc.name: CancelAsBundle_10000
 * @tc.desc: Test CancelAsBundle,
 *  1. Non-subsystem (HAP token) and non-system app -> return ERR_ANS_INNER_NON_SYSTEM_APP
 *  2. Non-subsystem (HAP token) and system app -> return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS
 *  3. Subsystem (Native token) and non-system app -> return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS
 *  4. Subsystem (Native token) and system app -> return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CancelAsBundle_10000, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("bundleName", 1);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    auto result = advancedNotificationService_->CancelAsBundle(bundle, 1, 1);
    ASSERT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    result = advancedNotificationService_->CancelAsBundle(bundle, 1, 1);
    ASSERT_EQ(result, ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(false);
    result = advancedNotificationService_->CancelAsBundle(bundle, 1, 1);
    ASSERT_EQ(result, ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
    MockIsSystemApp(true);
    result = advancedNotificationService_->CancelAsBundle(bundle, 1, 1);
    ASSERT_EQ(result, ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
}


/**
 * @tc.name: CancelAsBundle_20000
 * @tc.desc: Test CancelAsBundle,
 *  bundleOption is valid, userId is -2, checkUserIdParams faild, except is ERR_ANS_INNER_INVALID_UID
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CancelAsBundle_20000, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("bundleName", 1);
    MockIsOsAccountExists(false);
    auto result = advancedNotificationService_->CancelAsBundle(bundle, 1, -2);
    ASSERT_EQ(result, (int)ERR_ANS_INNER_USER_NOT_EXIST);
}


/**
 * @tc.name: CancelAsBundle_30000
 * @tc.desc: Test CancelAsBundle,
 *  uid is 0, except is ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CancelAsBundle_30000, Function | SmallTest | Level1)
{
    MockIsOsAccountExists(true);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("bundleName", 0);
    auto result = advancedNotificationService_->CancelAsBundle(bundle, 1);
    ASSERT_EQ(result, (int)ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
}


/**
 * @tc.name: CancelAsBundleWithAgent_10000
 * @tc.desc: Test CancelAsBundleWithAgent,
 *  1. Non-subsystem (HAP token) and non-system app -> return ERR_ANS_INNER_NON_SYSTEM_APP
 *  2. Non-subsystem (HAP token) and system app -> return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS
 *  3. Subsystem (Native token) and non-system app -> return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS
 *  4. Subsystem (Native token) and system app -> return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS
 *  5. Subsystem (Native token) and system app, uid < 0 -> return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CancelAsBundleWithAgent_10000, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("bundleName", 1);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    auto result = advancedNotificationService_->CancelAsBundleWithAgent(bundle, 1);
    ASSERT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    result = advancedNotificationService_->CancelAsBundleWithAgent(bundle, 1);
    ASSERT_EQ(result, ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(false);
    result = advancedNotificationService_->CancelAsBundleWithAgent(bundle, 1);
    ASSERT_EQ(result, ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
    MockIsSystemApp(true);
    result = advancedNotificationService_->CancelAsBundleWithAgent(bundle, 1);
    ASSERT_EQ(result, ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
    bundle->SetUid(-1);
    result = advancedNotificationService_->CancelAsBundleWithAgent(bundle, 1);
    ASSERT_EQ(result, ERR_ANS_INNER_INVALID_UID);
}

/**
 * @tc.name: Delete_00001
 * @tc.desc: Test Delete,
 *  1. Non-subsystem (HAP token) and non-system app -> return ERR_ANS_INNER_NON_SYSTEM_APP
 *  2. Non-subsystem (HAP token) and system app -> return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS
 *  3. Subsystem (Native token) and non-system app -> return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS
 *  4. Subsystem (Native token) and system app -> return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, Delete_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    auto result = advancedNotificationService_->Delete("key", 1);
    ASSERT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    result = advancedNotificationService_->Delete("key", 1);
    ASSERT_EQ(result, ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(false);
    result = advancedNotificationService_->Delete("key", 1);
    ASSERT_EQ(result, ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);

    MockIsSystemApp(true);
    result = advancedNotificationService_->Delete("key", 1);
    ASSERT_EQ(result, ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
}

/**
 * @tc.name: RemoveEnableNotificationDialog_00001
 * @tc.desc: Test RemoveEnableNotificationDialog, except is ERR_OK
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveEnableNotificationDialog_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto ret = advancedNotificationService_->RemoveEnableNotificationDialog();
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: QueryContactByProfileId_00001
 * @tc.desc: Test QueryContactByProfileId, except is -1
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, QueryContactByProfileId_00001, Function | SmallTest | Level1)
{
    auto datashareHelper = DelayedSingleton<AdvancedDatashareHelper>::GetInstance();
    bool isDataShareReady = true;
    datashareHelper->SetIsDataShareReady(isDataShareReady);
    std::string phoneNumber = "12345678";
    std::string policy = "5";
    int32_t userId = 100;
    auto ret = advancedNotificationService_->QueryContactByProfileId(phoneNumber, policy, userId);
    ASSERT_EQ(ret, -1);
}

/**
 * @tc.name: SetDistributedEnabledBySlot_00001
 * @tc.desc: Test SetDistributedEnabledBySlot, except is -1
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetDistributedEnabledBySlot_00001, Function | SmallTest | Level1)
{
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    std::string deviceType = "testdeviceType";
    bool enabled = true;
    MockIsVerfyPermisson(false);
    auto ret = advancedNotificationService_->SetDistributedEnabledBySlot(slotType, deviceType, enabled);
    ASSERT_EQ(ret, ERR_ANS_INNER_PERMISSION_DENIED);
    MockIsVerfyPermisson(true);
    ret = advancedNotificationService_->SetDistributedEnabledBySlot(slotType, deviceType, enabled);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetTargetDeviceStatus_00001
 * @tc.desc: Test SetTargetDeviceStatus, deviceType is empty, except is ERR_ANS_INNER_INVALID_PARAM
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetTargetDeviceStatus_00001, Function | SmallTest | Level1)
{
    std::string deviceType = "";
    uint32_t status = 0;
    std::string deviceId = "";
    auto ret = advancedNotificationService_->SetTargetDeviceStatus(deviceType, status, deviceId);
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetTargetDeviceStatus_00001
 * @tc.desc: Test GetTargetDeviceStatus, deviceType is empty, except is ERR_ANS_INNER_INVALID_PARAM
 * @tc.desc: Test GetTargetDeviceStatus, deviceType is not empty, status == inputStatus
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, GetTargetDeviceStatus_00001, Function | SmallTest | Level1)
{
    std::string deviceType = "";
    int32_t inputStatus = 1;
    int32_t status = 0;
    auto ret = advancedNotificationService_->GetTargetDeviceStatus(deviceType, status);
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);
    uint32_t controlFlag = 0;
    deviceType = "testdeviceType";
    std::string deviceId = "";
    ret = advancedNotificationService_->SetTargetDeviceStatus(deviceType, inputStatus, deviceId);
    ASSERT_EQ(ret, ERR_OK);
    ret = advancedNotificationService_->GetTargetDeviceStatus(deviceType, status);
    ASSERT_EQ(status, inputStatus);
}

/**
 * @tc.name: ClearAllNotificationGroupInfo_00001
 * @tc.desc: Test ClearAllNotificationGroupInfo, deviceType is not empty, except is ERR_OK
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, ClearAllNotificationGroupInfo_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    sptr<Notification> notification = new (std::nothrow) Notification(request);
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = notification;
    advancedNotificationService_->notificationList_.push_back(record);
    std::string localSwitch = "false";
    advancedNotificationService_->aggregateLocalSwitch_ = true;
    advancedNotificationService_->ClearAllNotificationGroupInfo(localSwitch);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(advancedNotificationService_->aggregateLocalSwitch_, false);
}

/**
 * @tc.name: RemoveAllNotificationsByBundleName_00001
 * @tc.desc: Test RemoveAllNotificationsByBundleName, except is notificationList_ == 1
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveAllNotificationsByBundleName_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    sptr<Notification> notification = new (std::nothrow) Notification(request);
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    auto record1 = std::make_shared<NotificationRecord>();
    record1->request = request;
    record1->notification = notification;
    record1->bundleOption = bundle;
    advancedNotificationService_->notificationList_.push_back(record1);
    auto record2 = nullptr;
    advancedNotificationService_->notificationList_.push_back(record2);
    std::string bundleName = TEST_DEFUALT_BUNDLE;
    int32_t reason = 0;
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 2);
    advancedNotificationService_->ExcuteRemoveAllNotificationsByBundleName(bundleName, reason, -1);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
}

/**
 * @tc.name: DistributeOperation_00001
 * @tc.desc: Test DistributeOperation,
 *  without hashcode, return is ERR_ANS_INNER_INVALID_PARAM
 *  without permisson, return is ERR_ANS_INNER_PERMISSION_DENIED
 *  DistributeOperationParamCheck faild, except is ERR_ANS_INNER_INVALID_PARAM
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, DistributeOperation_00001, Function | SmallTest | Level1)
{
    sptr<NotificationOperationInfo> operationInfo = new (std::nothrow) NotificationOperationInfo();
    sptr<IAnsOperationCallback> callback = nullptr;
    auto ret = advancedNotificationService_->DistributeOperation(operationInfo, callback);
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);
    std::string hashCode = "123456";
    operationInfo->SetHashCode(hashCode);
    MockIsVerfyPermisson(false);
    ret = advancedNotificationService_->DistributeOperation(operationInfo, callback);
    ASSERT_EQ(ret, ERR_ANS_INNER_PERMISSION_DENIED);
    MockIsVerfyPermisson(true);
    ret = advancedNotificationService_->DistributeOperation(operationInfo, callback);
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: SetBadgeNumberForDhByBundle_00001
 * @tc.desc: Test SetBadgeNumberForDhByBundle,
 *  1. Parameter validation:
 *      - bundleOption is null -> return ERR_ANS_INNER_INVALID_PARAM
 *      - bundleName is empty -> return ERR_ANS_INNER_INVALID_PARAM
 *      - uid <= 0 -> return ERR_ANS_INNER_INVALID_PARAM
 *      - badgeNumber < 0 -> return ERR_ANS_INNER_INVALID_PARAM
 *  2. Permission validation:
 *      - Non-subsystem (HAP token) and non-system app -> return ERR_ANS_INNER_NON_SYSTEM_APP
 *      - Subsystem (Native token) and non-system app -> ERR_OK
 *      - Non-subsystem (HAP token) and system app -> ERR_OK
 *      - Subsystem (Native token) and system app -> ERR_OK
 *  3. Success path:
 *      -All valid conditions (non-null bundleOption, valid bundleName, uid>0, badgeNumber>0, valid permissions)
 *       ->return ERR_OK
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetBadgeNumberForDhByBundle_00001, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = nullptr;
    auto ret = advancedNotificationService_->SetBadgeNumberForDhByBundle(bundle, -1);
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);

    bundle = new NotificationBundleOption("", 0);
    ret = advancedNotificationService_->SetBadgeNumberForDhByBundle(bundle, -1);
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);

    bundle->SetBundleName("bundle");
    ret = advancedNotificationService_->SetBadgeNumberForDhByBundle(bundle, -1);
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);

    bundle->SetUid(12345);
    ret = advancedNotificationService_->SetBadgeNumberForDhByBundle(bundle, -1);
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);

    bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    MockIsSystemApp(false);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    ret = advancedNotificationService_->SetBadgeNumberForDhByBundle(bundle, 1);
    ASSERT_EQ(ret, ERR_ANS_INNER_NON_SYSTEM_APP);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    ret = advancedNotificationService_->SetBadgeNumberForDhByBundle(bundle, 1);
    ASSERT_EQ(ret, ERR_OK);

    MockIsSystemApp(true);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    ret = advancedNotificationService_->SetBadgeNumberForDhByBundle(bundle, 1);
    ASSERT_EQ(ret, ERR_OK);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    ret = advancedNotificationService_->SetBadgeNumberForDhByBundle(bundle, 1);
    ASSERT_EQ(ret, ERR_OK);

    bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    MockIsSystemApp(true);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    ret = advancedNotificationService_->SetBadgeNumberForDhByBundle(bundle, 1);
    ASSERT_EQ(ret, ERR_OK);

    ret = advancedNotificationService_->SetBadgeNumberForDhByBundle(bundle, 0);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetHashCodeRule_00001
 * @tc.desc: Test SetHashCodeRule,
 *  1. Non-subsystem (HAP token) and non-system app -> return ERR_ANS_INNER_NON_SYSTEM_APP
 *  2. Non-subsystem (HAP token) and system app with invalid UID -> return ERR_ANS_INNER_PERMISSION_DENIED
 *  3. Non-subsystem (HAP token) and system app with valid UID -> return ERR_OK
 *  4. Subsystem (Native token) with invalid UID -> return ERR_ANS_INNER_PERMISSION_DENIED
 *  5. Subsystem (Native token) with valid UID -> return ERR_OK
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetHashCodeRule_00001, Function | SmallTest | Level1)
{
    int32_t avseesaionPid = 6700;

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    IPCSkeleton::SetCallingUid(12345);
    auto result = advancedNotificationService_->SetHashCodeRule(1);
    ASSERT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    IPCSkeleton::SetCallingUid(12345);
    result = advancedNotificationService_->SetHashCodeRule(1);
    ASSERT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);

    IPCSkeleton::SetCallingUid(avseesaionPid);
    result = advancedNotificationService_->SetHashCodeRule(1);
    ASSERT_EQ(result, ERR_OK);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(false);
    IPCSkeleton::SetCallingUid(12345);
    result = advancedNotificationService_->SetHashCodeRule(1);
    ASSERT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);

    IPCSkeleton::SetCallingUid(avseesaionPid);
    result = advancedNotificationService_->SetHashCodeRule(1);
    ASSERT_EQ(result, ERR_OK);
}

/**
 * @tc.name: SetHashCodeRule_00002
 * @tc.desc: Test SetHashCodeRule
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, SetHashCodeRule_00002, Function | SmallTest | Level1)
{
    int32_t avseesaionPid = 6700;
    int32_t userId = 100;

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    IPCSkeleton::SetCallingUid(12345);
    auto result = advancedNotificationService_->SetHashCodeRule(1, userId);
    ASSERT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    IPCSkeleton::SetCallingUid(12345);
    result = advancedNotificationService_->SetHashCodeRule(1, userId);
    ASSERT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);

    IPCSkeleton::SetCallingUid(avseesaionPid);
    result = advancedNotificationService_->SetHashCodeRule(1, userId);
    ASSERT_EQ(result, ERR_OK);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(false);
    IPCSkeleton::SetCallingUid(12345);
    result = advancedNotificationService_->SetHashCodeRule(1, userId);
    ASSERT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);

    IPCSkeleton::SetCallingUid(avseesaionPid);
    result = advancedNotificationService_->SetHashCodeRule(1, userId);
    ASSERT_EQ(result, ERR_OK);
}

/**
 * @tc.name: CollaborateFilter_00001
 * @tc.desc: Test CollaborateFilter
 * 1.extendInfo is null return ok
 * 2.notification_collaboration_check is false, return ok
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CollaborateFilter_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto ret = advancedNotificationService_->CollaborateFilter(request);
    ASSERT_EQ(ret, (int)ERR_OK);

    std::shared_ptr<AAFwk::WantParams> extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("test", AAFwk::String::Box("test"));
    request->SetExtendInfo(extendInfo);

    ret = advancedNotificationService_->CollaborateFilter(request);
    ASSERT_EQ(ret, (int)ERR_OK);

    extendInfo->SetParam("notification_collaboration_check", AAFwk::Boolean::Box(false));
    ret = advancedNotificationService_->CollaborateFilter(request);
    ASSERT_EQ(ret, (int)ERR_OK);

    extendInfo->SetParam("notification_collaboration_check", AAFwk::Boolean::Box(true));
    ret = advancedNotificationService_->CollaborateFilter(request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NOT_ALLOWED);
}

/**
 * @tc.name: CollaborateFilter_00002
 * @tc.desc: Test CollaborateFilter
 * 1.DistributedAuthStatus closed, return ERR_ANS_INNER_NOT_ALLOWED
 * 2.liveView:DistributedAuthStatus open, liveView distributed switch close, return ERR_ANS_INNER_NOT_ALLOWED
 * 3.notification:DistributedAuthStatus open, distributed switch close, return ERR_ANS_INNER_NOT_ALLOWED
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CollaborateFilter_00002, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();

    std::shared_ptr<AAFwk::WantParams> extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("notification_collaboration_check", AAFwk::Boolean::Box(true));
    request->SetExtendInfo(extendInfo);

    std::string deviceType = "deviceType";
    std::string deviceId = "deviceId";
    std::string localType = "localType";
    int32_t userId = 100;
    extendInfo->SetParam("notification_collaboration_deviceType", AAFwk::String::Box(deviceType));
    extendInfo->SetParam("notification_collaboration_deviceId", AAFwk::String::Box(deviceId));
    extendInfo->SetParam("notification_collaboration_localType", AAFwk::String::Box(localType));
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    NotificationPreferences::GetInstance()->SetDistributedAuthStatus(deviceType, deviceId, userId, true);

    NotificationConstant::SWITCH_STATE enableStatus = NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON;
    NotificationPreferences::GetInstance()->SetDistributedEnabledBySlot(
        NotificationConstant::SlotType::LIVE_VIEW, localType, enableStatus);
    MockSetDataValue("1");
    auto ret = advancedNotificationService_->CollaborateFilter(request);
    ASSERT_EQ(ret, (int)ERR_OK);

    enableStatus = NotificationConstant::SWITCH_STATE::USER_MODIFIED_OFF;
    NotificationPreferences::GetInstance()->SetDistributedEnabledBySlot(
        NotificationConstant::SlotType::LIVE_VIEW, localType, enableStatus);
    MockSetDataValue("0");
    ret = advancedNotificationService_->CollaborateFilter(request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NOT_ALLOWED);

    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    NotificationPreferences::GetInstance()->SetDistributedEnabled(
        localType, NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON);
    MockSetDataValue("1");
    ret = advancedNotificationService_->CollaborateFilter(request);
    ASSERT_EQ(ret, (int)ERR_OK);

    NotificationPreferences::GetInstance()->SetDistributedEnabled(
        localType, NotificationConstant::SWITCH_STATE::USER_MODIFIED_OFF);
    MockSetDataValue("0");
    ret = advancedNotificationService_->CollaborateFilter(request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NOT_ALLOWED);

    NotificationPreferences::GetInstance()->SetDistributedAuthStatus(deviceType, deviceId, userId, false);
}

static void ResetModeMgr()
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    modeMgr->SetKioskMode(false);
    modeMgr->SetExamMode(false);
    modeMgr->safeMode_ = false;
    modeMgr->SetKioskAppTrustListFromJson("[]");
    modeMgr->kioskTrustListNeedRefreshFromDb_ = false;
    modeMgr->SetRestrictedModeTrustListFromJson("[]");
    modeMgr->restrictedTrustListNeedRefreshFromDb_ = false;
}

static void SetKioskListFresh(const std::string &json)
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    modeMgr->SetKioskAppTrustListFromJson(json);
    modeMgr->kioskTrustListNeedRefreshFromDb_ = false;
}

static void SetRestrictedListFresh(const std::string &json)
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    modeMgr->SetRestrictedModeTrustListFromJson(json);
    modeMgr->restrictedTrustListNeedRefreshFromDb_ = false;
}

/**
 * @tc.name: IsExemptedByAnyTrustList_001
 * @tc.desc: Test IsExemptedByAnyTrustList with kiosk trust list
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, IsExemptedByAnyTrustList_001, Function | SmallTest | Level1)
{
    ResetModeMgr();
    std::string bundleName = "";
    int32_t userId = 0;
    EXPECT_FALSE(NotificationModeMgr::GetInstance()->IsExemptedByAnyTrustList(bundleName, userId));
    bundleName = "com.test.example";
    SetKioskListFresh("[\"com.test.example\"]");
    EXPECT_TRUE(NotificationModeMgr::GetInstance()->IsExemptedByAnyTrustList(bundleName, userId));
}

/**
 * @tc.name: IsExemptedByAnyTrustList_002
 * @tc.desc: Test IsExemptedByAnyTrustList with restricted mode trust list
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, IsExemptedByAnyTrustList_002, Function | SmallTest | Level1)
{
    ResetModeMgr();
    int32_t userId = 100;
    std::string bundleName = "com.test.example";
    EXPECT_FALSE(NotificationModeMgr::GetInstance()->IsExemptedByAnyTrustList(bundleName, userId));
    SetRestrictedListFresh("[{\"userId\":100,\"trustList\":[\"com.test.example\"]}]");
    EXPECT_TRUE(NotificationModeMgr::GetInstance()->IsExemptedByAnyTrustList(bundleName, userId));
    bundleName = "com.test.example1";
    EXPECT_FALSE(NotificationModeMgr::GetInstance()->IsExemptedByAnyTrustList(bundleName, userId));
}

/**
 * @tc.name: CheckPublishBlocked_001
 * @tc.desc: Test CheckPublishBlocked with kiosk mode blocking and trust-list exemption
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, CheckPublishBlocked_001, Function | SmallTest | Level1)
{
    AAFwk::MockSetKioskStatus(ERR_INVALID_OPERATION, true);
    ResetModeMgr();
    std::string bundleName = "";
    int32_t userId = 0;
    EXPECT_TRUE(NotificationModeMgr::GetInstance()->CheckPublishBlocked(bundleName, userId, SYSTEM_APP_UID).Ok());
    NotificationModeMgr::GetInstance()->SetKioskMode(true);
    EXPECT_FALSE(NotificationModeMgr::GetInstance()->CheckPublishBlocked(bundleName, userId, SYSTEM_APP_UID).Ok());
    bundleName = "com.test.example";
    SetKioskListFresh("[\"com.test.example\"]");
    EXPECT_TRUE(NotificationModeMgr::GetInstance()->CheckPublishBlocked(bundleName, userId, SYSTEM_APP_UID).Ok());
    NotificationModeMgr::GetInstance()->SetKioskMode(false);
}

/**
 * @tc.name: CheckPublishBlocked_002
 * @tc.desc: Test CheckPublishBlocked with restricted user exempted by own trust list
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, CheckPublishBlocked_002, Function | SmallTest | Level1)
{
    ResetModeMgr();
    int32_t userId = 100;
    std::string bundleName = "com.test.example";
    SetRestrictedListFresh("[{\"userId\":100,\"trustList\":[\"com.test.example\"]}]");
    EXPECT_TRUE(NotificationModeMgr::GetInstance()->CheckPublishBlocked(bundleName, userId, SYSTEM_APP_UID).Ok());
}

/**
 * @tc.name: CheckPublishBlocked_003
 * @tc.desc: Test CheckPublishBlocked with exam mode exempting kiosk mode
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, CheckPublishBlocked_003, Function | SmallTest | Level1)
{
    AAFwk::MockSetKioskStatus(ERR_INVALID_OPERATION, true);
    ResetModeMgr();
    std::string bundleName = "com.test.example";
    int32_t userId = 0;
    NotificationModeMgr::GetInstance()->SetKioskMode(true);
    NotificationModeMgr::GetInstance()->SetExamMode(true);
    EXPECT_TRUE(NotificationModeMgr::GetInstance()->CheckPublishBlocked(bundleName, userId, SYSTEM_APP_UID).Ok());

    NotificationModeMgr::GetInstance()->SetExamMode(false);
    EXPECT_FALSE(NotificationModeMgr::GetInstance()->CheckPublishBlocked(bundleName, userId, SYSTEM_APP_UID).Ok());

    NotificationModeMgr::GetInstance()->SetKioskMode(false);
}

/**
 * @tc.name: CheckPublishBlocked_004
 * @tc.desc: Test CheckPublishBlocked with safe mode blocking notifications
 * 1. Safe mode on, third-party app, expects blocked
 * 2. Safe mode on, third-party app in kiosk trust list, expects blocked
 * 3. Safe mode on with exam mode, third-party app, expects blocked
 * 4. Safe mode on, system app, expects not blocked
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, CheckPublishBlocked_004, Function | SmallTest | Level1)
{
    ResetModeMgr();
    std::string bundleName = "com.test.example";
    int32_t userId = 0;
    auto modeMgr = NotificationModeMgr::GetInstance();
    modeMgr->safeMode_ = true;
    EXPECT_FALSE(modeMgr->CheckPublishBlocked(bundleName, userId, NON_SYSTEM_APP_UID).Ok());

    SetKioskListFresh("[\"com.test.example\"]");
    EXPECT_FALSE(modeMgr->CheckPublishBlocked(bundleName, userId, NON_SYSTEM_APP_UID).Ok());

    modeMgr->SetExamMode(true);
    EXPECT_FALSE(modeMgr->CheckPublishBlocked(bundleName, userId, NON_SYSTEM_APP_UID).Ok());

    modeMgr->SetExamMode(false);
    EXPECT_TRUE(modeMgr->CheckPublishBlocked(bundleName, userId, SYSTEM_APP_UID).Ok());

    modeMgr->safeMode_ = false;
}

/**
 * @tc.name: CheckPublishBlocked_005
 * @tc.desc: Test CheckPublishBlocked rejects a restricted user outside the trust list
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, CheckPublishBlocked_005, Function | SmallTest | Level1)
{
    ResetModeMgr();
    int32_t userId = 100;
    std::string bundleName = "com.test.example";
    SetRestrictedListFresh("[{\"userId\":100,\"trustList\":[\"com.other.bundle\"]}]");
    AnsStatus blockStatus = NotificationModeMgr::GetInstance()->CheckPublishBlocked(bundleName, userId,
        SYSTEM_APP_UID);
    EXPECT_FALSE(blockStatus.Ok());
    EXPECT_EQ(blockStatus.GetErrCode(), ERR_ANS_INNER_REJECTED_WITH_DISABLE_NOTIFICATION);
}

/**
 * @tc.name: CheckPublishBlockedForSa_001
 * @tc.desc: Test CheckPublishBlockedForSa with non app-agent requests
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, CheckPublishBlockedForSa_001, Function | SmallTest | Level1)
{
    ResetModeMgr();
    int32_t userId = 0;
    std::string bundleName = "com.test.example";
    EXPECT_TRUE(NotificationModeMgr::GetInstance()->CheckPublishBlockedForSa(
        bundleName, userId, true, SYSTEM_APP_UID).Ok());

    bundleName = "";
    EXPECT_TRUE(NotificationModeMgr::GetInstance()->CheckPublishBlockedForSa(
        bundleName, userId, false, SYSTEM_APP_UID).Ok());
}

/**
 * @tc.name: CheckPublishBlockedForSa_002
 * @tc.desc: Test CheckPublishBlockedForSa with kiosk mode blocking app-agent publishing
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, CheckPublishBlockedForSa_002, Function | SmallTest | Level1)
{
    AAFwk::MockSetKioskStatus(ERR_INVALID_OPERATION, true);
    ResetModeMgr();
    int32_t userId = 0;
    std::string bundleName = "com.test.example";
    NotificationModeMgr::GetInstance()->SetKioskMode(true);
    EXPECT_FALSE(NotificationModeMgr::GetInstance()->CheckPublishBlockedForSa(
        bundleName, userId, false, SYSTEM_APP_UID).Ok());
    NotificationModeMgr::GetInstance()->SetKioskMode(false);
}

/**
 * @tc.name: CheckPublishBlockedForSa_003
 * @tc.desc: Test CheckPublishBlockedForSa with restricted user exempted by own trust list
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, CheckPublishBlockedForSa_003, Function | SmallTest | Level1)
{
    ResetModeMgr();
    int32_t userId = 100;
    std::string bundleName = "com.test.example";
    SetRestrictedListFresh("[{\"userId\":100,\"trustList\":[\"com.test.example\"]}]");
    EXPECT_TRUE(NotificationModeMgr::GetInstance()->CheckPublishBlockedForSa(
        bundleName, userId, false, SYSTEM_APP_UID).Ok());
}

/**
 * @tc.name: CheckPublishBlockedForSa_004
 * @tc.desc: Test CheckPublishBlockedForSa with exam mode exempting kiosk mode
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, CheckPublishBlockedForSa_004, Function | SmallTest | Level1)
{
    AAFwk::MockSetKioskStatus(ERR_INVALID_OPERATION, true);
    ResetModeMgr();
    int32_t userId = 0;
    std::string bundleName = "com.test.example";
    auto modeMgr = NotificationModeMgr::GetInstance();
    modeMgr->SetKioskMode(true);
    modeMgr->SetExamMode(true);
    EXPECT_TRUE(modeMgr->CheckPublishBlockedForSa(bundleName, userId, false, SYSTEM_APP_UID).Ok());

    modeMgr->SetExamMode(false);
    EXPECT_FALSE(modeMgr->CheckPublishBlockedForSa(bundleName, userId, false, SYSTEM_APP_UID).Ok());

    modeMgr->SetKioskMode(false);
}

/**
 * @tc.name: CheckPublishBlockedForSa_005
 * @tc.desc: Test CheckPublishBlockedForSa with safe mode
 * 1. Safe mode on, SA publishing on behalf of a third-party app, expects blocked
 * 2. Safe mode on, directAgency SA notification, expects not blocked
 * 3. Safe mode on, SA notification without bundle, expects not blocked
 * 4. Safe mode on, SA publishing on behalf of a system app, expects not blocked
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, CheckPublishBlockedForSa_005, Function | SmallTest | Level1)
{
    ResetModeMgr();
    int32_t userId = 0;
    std::string bundleName = "com.test.example";
    auto modeMgr = NotificationModeMgr::GetInstance();
    modeMgr->safeMode_ = true;
    EXPECT_FALSE(modeMgr->CheckPublishBlockedForSa(bundleName, userId, false, NON_SYSTEM_APP_UID).Ok());

    EXPECT_TRUE(modeMgr->CheckPublishBlockedForSa(bundleName, userId, true, NON_SYSTEM_APP_UID).Ok());

    EXPECT_TRUE(modeMgr->CheckPublishBlockedForSa("", userId, false, NON_SYSTEM_APP_UID).Ok());

    EXPECT_TRUE(modeMgr->CheckPublishBlockedForSa(bundleName, userId, false, SYSTEM_APP_UID).Ok());

    modeMgr->safeMode_ = false;
}

/**
 * @tc.name: IsThirdPartyInSafeMode_001
 * @tc.desc: Test IsThirdPartyInSafeMode resolves notification owner by uid
 * 1. Safe mode off, expects false without query
 * 2. Safe mode on, third-party owner uid, expects true
 * 3. Safe mode on, system owner uid, expects false
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, IsThirdPartyInSafeMode_001, Function | SmallTest | Level1)
{
    ResetModeMgr();
    auto modeMgr = NotificationModeMgr::GetInstance();
    bool result = modeMgr->IsThirdPartyInSafeMode(NON_SYSTEM_APP_UID);
    EXPECT_FALSE(result);

    modeMgr->safeMode_ = true;
    result = modeMgr->IsThirdPartyInSafeMode(NON_SYSTEM_APP_UID);
    EXPECT_TRUE(result);

    result = modeMgr->IsThirdPartyInSafeMode(SYSTEM_APP_UID);
    EXPECT_FALSE(result);

    modeMgr->safeMode_ = false;
}

/*
 * @tc.name: AtomicServicePublish_0200
 * @tc.desc: test PublishNotification with common liveView.
 * @tc.type: FUNC
 * @tc.require: #I62SME
 */
HWTEST_F(AnsPublishServiceTest, AtomicServicePublish_0200, Function | MediumTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    sptr<NotificationRequest> request = new NotificationRequest(1000);
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->SetIsAgentNotification(true);
    request->SetOwnerBundleName("test.com");
    request->SetOwnerUserId(-1);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("autoServiceInstallStatus", AAFwk::Integer::Box(0));
    request->SetExtendInfo(extendInfo);
    auto ret = advancedNotificationService_->Publish("", request);
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);
}

/*
 * @tc.name: AtomicServicePublish_0300
 * @tc.desc: Test AtomicServicePublish with safe mode blocking notifications
 * 1. Safe mode on, atomic service notification, expects rejected
 * 2. Safe mode off, atomic service notification, expects not rejected by safe mode
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, AtomicServicePublish_0300, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest(1000);
    request->SetOwnerBundleName("test.com");
    request->SetOwnerUserId(-1);

    NotificationModeMgr::GetInstance()->safeMode_ = true;
    auto ret = advancedNotificationService_->AtomicServicePublish(request);
    EXPECT_EQ(ret.GetErrCode(), ERR_ANS_INNER_REJECTED_WITH_DISABLE_NOTIFICATION);

    NotificationModeMgr::GetInstance()->safeMode_ = false;
    ret = advancedNotificationService_->AtomicServicePublish(request);
    EXPECT_NE(ret.GetErrCode(), ERR_ANS_INNER_REJECTED_WITH_DISABLE_NOTIFICATION);
}

/**
 * @tc.name: IsDisableNotification_003
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_003, Function | SmallTest | Level1)
{
    bool defaultPolicy = system::GetBoolParameter("persist.edm.notification_disable", false);
    if (defaultPolicy) {
        system::SetBoolParameter("persist.edm.notification_disable", false);
    }
    int32_t userId = -1;
    EXPECT_EQ(OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(userId), ERR_OK);
    std::string bundleName = "com.testDisableNotification.example";
    NotificationDisable notificationDisable;
    std::vector<std::string> bundleList = {bundleName};
    notificationDisable.SetDisabled(true);
    notificationDisable.SetBundleList(bundleList);
    notificationDisable.SetUserId(userId);
    sptr<NotificationDisable> notificationDisablePtr = new (std::nothrow) NotificationDisable(notificationDisable);
    NotificationPreferences::GetInstance()->preferencesInfo_.SetDisableNotificationInfo(notificationDisablePtr);
    bool result = advancedNotificationService_->IsDisableNotification(bundleName);
    EXPECT_TRUE(result);
    NotificationPreferences::GetInstance()->preferencesInfo_.userDisableNotificationInfo_.clear();
    system::SetBoolParameter("persist.edm.notification_disable", defaultPolicy);
}

/**
 * @tc.name: IsDisableNotification_004
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_004, Function | SmallTest | Level1)
{
    bool defaultPolicy = system::GetBoolParameter("persist.edm.notification_disable", false);
    if (defaultPolicy) {
        system::SetBoolParameter("persist.edm.notification_disable", false);
    }
    int32_t userId = -1;
    EXPECT_EQ(OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(userId), ERR_OK);
    std::string bundleName = "com.testDisableNotification.example";
    NotificationDisable notificationDisable;
    std::vector<std::string> bundleList = {bundleName};
    notificationDisable.SetDisabled(false);
    notificationDisable.SetBundleList(bundleList);
    notificationDisable.SetUserId(userId);
    sptr<NotificationDisable> notificationDisablePtr = new (std::nothrow) NotificationDisable(notificationDisable);
    NotificationPreferences::GetInstance()->preferencesInfo_.SetDisableNotificationInfo(notificationDisablePtr);
    bool result = advancedNotificationService_->IsDisableNotification(bundleName);
    EXPECT_FALSE(result);
    NotificationPreferences::GetInstance()->preferencesInfo_.userDisableNotificationInfo_.clear();
    system::SetBoolParameter("persist.edm.notification_disable", defaultPolicy);
}

/**
 * @tc.name: IsDisableNotification_005
 * @tc.desc: Test IsDisableNotification
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, IsDisableNotification_005, Function | SmallTest | Level1)
{
    bool defaultPolicy = system::GetBoolParameter("persist.edm.notification_disable", false);
    if (defaultPolicy) {
        system::SetBoolParameter("persist.edm.notification_disable", false);
    }
    int32_t userId = -1;
    EXPECT_EQ(OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(userId), ERR_OK);
    std::string bundleName = "com.testDisableNotification.example";
    NotificationDisable notificationDisable;
    notificationDisable.SetDisabled(true);
    notificationDisable.SetUserId(userId);
    sptr<NotificationDisable> notificationDisablePtr = new (std::nothrow) NotificationDisable(notificationDisable);
    NotificationPreferences::GetInstance()->preferencesInfo_.SetDisableNotificationInfo(notificationDisablePtr);
    bool result = advancedNotificationService_->IsDisableNotification(bundleName);
    EXPECT_FALSE(result);
    NotificationPreferences::GetInstance()->preferencesInfo_.userDisableNotificationInfo_.clear();
    system::SetBoolParameter("persist.edm.notification_disable", defaultPolicy);
}

/**
 * @tc.name: RemoveAllNotificationsByBundleName_00002
 * @tc.desc: Test RemoveAllNotificationsByBundleName, except is notificationList_ == 1
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveAllNotificationsByBundleName_00002, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    sptr<Notification> notification = new (std::nothrow) Notification(request);
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    auto record1 = std::make_shared<NotificationRecord>();
    record1->request = request;
    record1->notification = notification;
    record1->bundleOption = bundle;
    advancedNotificationService_->notificationList_.push_back(record1);
    auto record2 = nullptr;
    advancedNotificationService_->notificationList_.push_back(record2);
    std::string bundleName = TEST_DEFUALT_BUNDLE;
    int32_t reason = 0;
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 2);
    int32_t userId = 100;
    MockGetOsAccountLocalIdFromUid(false, 1);
    advancedNotificationService_->ExcuteRemoveAllNotificationsByBundleName(bundleName, reason, 100);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 2);
    MockGetOsAccountLocalIdFromUid(true, 1);
    advancedNotificationService_->ExcuteRemoveAllNotificationsByBundleName(bundleName, reason, 100);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 2);
    MockGetOsAccountLocalIdFromUid(true, 3);
    advancedNotificationService_->ExcuteRemoveAllNotificationsByBundleName(bundleName, reason, 100);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}


/**
 * @tc.name: RemoveAllNotificationsByBundleName_00003
 * @tc.desc: Test RemoveAllNotificationsByBundleName, except is notificationList_ == 1
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, RemoveAllNotificationsByBundleName_00003, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetReceiverUserId(100);
    sptr<Notification> notification = new (std::nothrow) Notification(request);
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    auto record1 = std::make_shared<NotificationRecord>();
    record1->request = request;
    record1->notification = notification;
    record1->bundleOption = bundle;
    advancedNotificationService_->notificationList_.push_back(record1);
    auto record2 = nullptr;
    advancedNotificationService_->notificationList_.push_back(record2);
    std::string bundleName = TEST_DEFUALT_BUNDLE;
    int32_t reason = 0;
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 2);
    int32_t userId = 100;
    MockGetOsAccountLocalIdFromUid(false, 1);
    advancedNotificationService_->ExcuteRemoveAllNotificationsByBundleName(bundleName, reason, 100);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: DuplicateMsgControlBySa_00001
 * @tc.desc: Test DuplicateMsgControlBySa
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, DuplicateMsgControlBySa_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);

    auto ret = advancedNotificationService_->DuplicateMsgControlBySa(request);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->uniqueKeyList_.size(), 0);
}

/**
 * @tc.name: DuplicateMsgControlBySa_00002
 * @tc.desc: Test DuplicateMsgControlBySa when duplicate message exists
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, DuplicateMsgControlBySa_00002, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetAppMessageId("test1");
    auto uniqueKey = request->GenerateUniqueKey();
    advancedNotificationService_->uniqueKeyList_.emplace_back(
        std::make_pair(std::chrono::system_clock::now(), uniqueKey));

    auto ret = advancedNotificationService_->DuplicateMsgControlBySa(request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_DUPLICATE_MSG);
    ASSERT_EQ(advancedNotificationService_->uniqueKeyList_.size(), 1);
}

/**
 * @tc.name: DuplicateMsgControlBySa_00003
 * @tc.desc: Test DuplicateMsgControlBySa when message is not duplicate
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, DuplicateMsgControlBySa_00003, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetAppMessageId("test2");

    auto ret = advancedNotificationService_->DuplicateMsgControlBySa(request);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->uniqueKeyList_.size(), 1);
}

/**
 * @tc.name: DuplicateMsgControlBySa_00004
 * @tc.desc: Test DuplicateMsgControlBySa when app message id is empty
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, DuplicateMsgControlBySa_00004, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);

    auto ret = advancedNotificationService_->DuplicateMsgControlBySa(request);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->uniqueKeyList_.size(), 0);
}

/**
 * @tc.name: DuplicateMsgControlBySa_00005
 * @tc.desc: Test DuplicateMsgControlBySa removes expired unique key before duplicate check
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, DuplicateMsgControlBySa_00005, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetAppMessageId("test_sa_expired");
    auto uniqueKey = request->GenerateUniqueKey();
    advancedNotificationService_->uniqueKeyList_.emplace_back(
        std::make_pair(std::chrono::system_clock::now() - std::chrono::hours(25), uniqueKey));

    auto ret = advancedNotificationService_->DuplicateMsgControlBySa(request);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->uniqueKeyList_.size(), 1);
}

/**
 * @tc.name: InitPublishProcess_00001
 * @tc.desc: Test InitPublishProcess initializes publishProcess_ correctly
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, InitPublishProcess_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->publishProcess_.clear();
    bool result = advancedNotificationService_->InitPublishProcess();
    ASSERT_EQ(result, true);
    ASSERT_EQ(advancedNotificationService_->publishProcess_.size(), static_cast<size_t>(8));
    ASSERT_NE(
        advancedNotificationService_->publishProcess_.find(NotificationConstant::SlotType::LIVE_VIEW)->second,
        nullptr);
    ASSERT_NE(
        advancedNotificationService_->publishProcess_.find(NotificationConstant::SlotType::SOCIAL_COMMUNICATION)
            ->second,
        nullptr);
}

/**
 * @tc.name: InitPublishProcess_00002
 * @tc.desc: Test InitPublishProcess returns true when already initialized
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, InitPublishProcess_00002, Function | SmallTest | Level1)
{
    advancedNotificationService_->publishProcess_.clear();
    bool result1 = advancedNotificationService_->InitPublishProcess();
    ASSERT_EQ(result1, true);
    size_t sizeAfterFirst = advancedNotificationService_->publishProcess_.size();
    bool result2 = advancedNotificationService_->InitPublishProcess();
    ASSERT_EQ(result2, true);
    ASSERT_EQ(advancedNotificationService_->publishProcess_.size(), sizeAfterFirst);
}

/**
 * @tc.name: GetPublishProcess_00001
 * @tc.desc: Test GetPublishProcess returns correct process for valid slot types
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, GetPublishProcess_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->publishProcess_.clear();
    auto process = advancedNotificationService_->GetPublishProcess(NotificationConstant::SlotType::LIVE_VIEW);
    ASSERT_NE(process, nullptr);
    auto commonProcess =
        advancedNotificationService_->GetPublishProcess(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    ASSERT_NE(commonProcess, nullptr);
}

/**
 * @tc.name: GetPublishProcess_00002
 * @tc.desc: Test GetPublishProcess returns same instance for repeated calls
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, GetPublishProcess_00002, Function | SmallTest | Level1)
{
    advancedNotificationService_->publishProcess_.clear();
    auto process1 =
        advancedNotificationService_->GetPublishProcess(NotificationConstant::SlotType::CONTENT_INFORMATION);
    ASSERT_NE(process1, nullptr);
    auto process2 =
        advancedNotificationService_->GetPublishProcess(NotificationConstant::SlotType::CONTENT_INFORMATION);
    ASSERT_EQ(process1, process2);
}

/**
 * @tc.name: GetPublishProcess_00003
 * @tc.desc: Test GetPublishProcess for all common slot types returns non-null
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, GetPublishProcess_00003, Function | SmallTest | Level1)
{
    advancedNotificationService_->publishProcess_.clear();
    auto serviceProcess =
        advancedNotificationService_->GetPublishProcess(NotificationConstant::SlotType::SERVICE_REMINDER);
    ASSERT_NE(serviceProcess, nullptr);
    auto otherProcess = advancedNotificationService_->GetPublishProcess(NotificationConstant::SlotType::OTHER);
    ASSERT_NE(otherProcess, nullptr);
    auto customProcess = advancedNotificationService_->GetPublishProcess(NotificationConstant::SlotType::CUSTOM);
    ASSERT_NE(customProcess, nullptr);
    auto customerServiceProcess =
        advancedNotificationService_->GetPublishProcess(NotificationConstant::SlotType::CUSTOMER_SERVICE);
    ASSERT_NE(customerServiceProcess, nullptr);
    auto emergencyProcess =
        advancedNotificationService_->GetPublishProcess(NotificationConstant::SlotType::EMERGENCY_INFORMATION);
    ASSERT_NE(emergencyProcess, nullptr);
}

/**
 * @tc.name: GetPublishProcess_00004
 * @tc.desc: Test GetPublishProcess returns same common process for all common slot types
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, GetPublishProcess_00004, Function | SmallTest | Level1)
{
    advancedNotificationService_->publishProcess_.clear();
    auto socialProcess =
        advancedNotificationService_->GetPublishProcess(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    auto serviceProcess =
        advancedNotificationService_->GetPublishProcess(NotificationConstant::SlotType::SERVICE_REMINDER);
    ASSERT_EQ(socialProcess, serviceProcess);
}

/**
 * @tc.name: GetPublishProcess_00005
 * @tc.desc: Test GetPublishProcess returns different process for LIVE_VIEW vs common slot types
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, GetPublishProcess_00005, Function | SmallTest | Level1)
{
    advancedNotificationService_->publishProcess_.clear();
    auto liveProcess = advancedNotificationService_->GetPublishProcess(NotificationConstant::SlotType::LIVE_VIEW);
    auto commonProcess =
        advancedNotificationService_->GetPublishProcess(NotificationConstant::SlotType::OTHER);
    ASSERT_NE(liveProcess, commonProcess);
}

/**
 * @tc.name: InitPublishProcess_Concurrency_00001
 * @tc.desc: Test InitPublishProcess thread safety - concurrent calls should not cause data corruption
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, InitPublishProcess_Concurrency_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->publishProcess_.clear();
    const int threadCount = 10;
    std::vector<std::thread> threads;
    std::vector<bool> results(threadCount, false);
    for (int i = 0; i < threadCount; i++) {
        threads.emplace_back([this, &results, i]() {
            results[i] = advancedNotificationService_->InitPublishProcess();
        });
    }
    for (auto& thread : threads) {
        thread.join();
    }
    for (int i = 0; i < threadCount; i++) {
        ASSERT_EQ(results[i], true);
    }
    ASSERT_EQ(advancedNotificationService_->publishProcess_.size(), static_cast<size_t>(8));
}

/**
 * @tc.name: GetPublishProcess_Concurrency_00001
 * @tc.desc: Test GetPublishProcess thread safety - concurrent reads should not cause data corruption
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, GetPublishProcess_Concurrency_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->publishProcess_.clear();
    const int threadCount = 10;
    std::vector<std::thread> threads;
    std::vector<std::shared_ptr<BasePublishProcess>> results(threadCount);
    for (int i = 0; i < threadCount; i++) {
        threads.emplace_back([this, &results, i]() {
            results[i] =
                advancedNotificationService_->GetPublishProcess(NotificationConstant::SlotType::LIVE_VIEW);
        });
    }
    for (auto& thread : threads) {
        thread.join();
    }
    for (int i = 0; i < threadCount; i++) {
        ASSERT_NE(results[i], nullptr);
    }
    ASSERT_EQ(advancedNotificationService_->publishProcess_.size(), static_cast<size_t>(8));
}

/**
 * @tc.name: ClassificationMgr_Remove_CancelGroup_00001
 * @tc.desc: Test ClassificationMgr Remove in CancelGroupNotification.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, ClassificationMgr_Remove_CancelGroup_00001, Function | SmallTest | Level1)
{
    NotificationClassificationMgr::GetInstance().Clear();
    std::string key = "publish_cancel_group_test_key";
    sptr<NotificationClassification> classification = new NotificationClassification();
    NotificationClassificationMgr::GetInstance().AddOrUpdate(key, classification);
    EXPECT_TRUE(NotificationClassificationMgr::GetInstance().Exists(key));
    EXPECT_TRUE(NotificationClassificationMgr::GetInstance().Remove(key));
    EXPECT_FALSE(NotificationClassificationMgr::GetInstance().Exists(key));
}

/**
 * @tc.name: ClassificationMgr_Remove_RemoveGroupByBundle_00001
 * @tc.desc: Test ClassificationMgr Remove in RemoveGroupByBundle.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, ClassificationMgr_Remove_RemoveGroupByBundle_00001, Function | SmallTest | Level1)
{
    NotificationClassificationMgr::GetInstance().Clear();
    std::string key = "publish_remove_group_bundle_test_key";
    sptr<NotificationClassification> classification = new NotificationClassification();
    NotificationClassificationMgr::GetInstance().AddOrUpdate(key, classification);
    EXPECT_TRUE(NotificationClassificationMgr::GetInstance().Exists(key));
    EXPECT_TRUE(NotificationClassificationMgr::GetInstance().Remove(key));
    EXPECT_FALSE(NotificationClassificationMgr::GetInstance().Exists(key));
}

/**
 * @tc.name: ClassificationMgr_Remove_RemoveAllByBundle_00001
 * @tc.desc: Test ClassificationMgr Remove in RemoveAllNotificationsByBundle.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, ClassificationMgr_Remove_RemoveAllByBundle_00001, Function | SmallTest | Level1)
{
    NotificationClassificationMgr::GetInstance().Clear();
    std::string key = "publish_remove_all_bundle_test_key";
    sptr<NotificationClassification> classification = new NotificationClassification();
    NotificationClassificationMgr::GetInstance().AddOrUpdate(key, classification);
    EXPECT_TRUE(NotificationClassificationMgr::GetInstance().Exists(key));
    EXPECT_TRUE(NotificationClassificationMgr::GetInstance().Remove(key));
    EXPECT_FALSE(NotificationClassificationMgr::GetInstance().Exists(key));
}

/**
 * @tc.name: SetVersionCodeToExtendInfo_EmptyBundleName_00001
 * @tc.desc: Test SetVersionCodeToExtendInfo with empty bundle name.
 * @tc.type: FUNC
 * @tc.require: issueI8WRQ2
 */
HWTEST_F(AnsPublishServiceTest, SetVersionCodeToExtendInfo_EmptyBundleName_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerBundleName("");
    request->SetCreatorBundleName("");
    advancedNotificationService_->SetVersionCodeToExtendInfo(nullptr);
    advancedNotificationService_->SetVersionCodeToExtendInfo(request);
    auto extendInfo = request->GetExtendInfo();
    EXPECT_EQ(extendInfo, nullptr);
}

/**
 * @tc.name: SetVersionCodeToExtendInfo_InvalidUid_00001
 * @tc.desc: Test SetVersionCodeToExtendInfo with invalid uid (uid <= 0).
 * @tc.type: FUNC
 * @tc.require: issueI8WRQ2
 */
HWTEST_F(AnsPublishServiceTest, SetVersionCodeToExtendInfo_InvalidUid_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerBundleName("com.test.bundle");
    request->SetOwnerUid(-1);
    request->SetCreatorBundleName("com.test.creator");
    request->SetCreatorUid(0);
    advancedNotificationService_->SetVersionCodeToExtendInfo(request);
    auto extendInfo = request->GetExtendInfo();
    EXPECT_EQ(extendInfo, nullptr);
}

/**
 * @tc.name: SetVersionCodeToExtendInfo_VersionCodeInExtendInfo_00001
 * @tc.desc: Test SetVersionCodeToExtendInfo stores versionCode in extendInfo as Long type.
 * @tc.type: FUNC
 * @tc.require: issueI8WRQ2
 */
HWTEST_F(AnsPublishServiceTest, SetVersionCodeToExtendInfo_VersionCodeInExtendInfo_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerBundleName("com.test.bundle");
    request->SetOwnerUid(1000);
    MockIsOsAccountExists(true);
    advancedNotificationService_->SetVersionCodeToExtendInfo(request);
    auto extendInfo = request->GetExtendInfo();
    EXPECT_NE(extendInfo, nullptr);
    EXPECT_TRUE(extendInfo->HasParam("versionCode"));
}

/**
 * @tc.name: SetVersionCodeToExtendInfo_CreateNewExtendInfo_00001
 * @tc.desc: Test SetVersionCodeToExtendInfo creates new extendInfo when it is null.
 * @tc.type: FUNC
 * @tc.require: issueI8WRQ2
 */
HWTEST_F(AnsPublishServiceTest, SetVersionCodeToExtendInfo_CreateNewExtendInfo_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerBundleName("com.test.bundle");
    request->SetOwnerUid(1000);
    request->SetExtendInfo(nullptr);
    MockIsOsAccountExists(true);
    advancedNotificationService_->SetVersionCodeToExtendInfo(request);
    auto extendInfo = request->GetExtendInfo();
    EXPECT_NE(extendInfo, nullptr);
}

/**
 * @tc.name: SetVersionCodeToExtendInfo_PreserveExistingExtendInfo_00001
 * @tc.desc: Test SetVersionCodeToExtendInfo preserves existing extendInfo params.
 * @tc.type: FUNC
 * @tc.require: issueI8WRQ2
 */
HWTEST_F(AnsPublishServiceTest, SetVersionCodeToExtendInfo_PreserveExistingExtendInfo_00001,
    Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerBundleName("com.test.bundle");
    request->SetOwnerUid(1000);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("existingParam", AAFwk::String::Box("value"));
    request->SetExtendInfo(extendInfo);
    MockIsOsAccountExists(true);
    advancedNotificationService_->SetVersionCodeToExtendInfo(request);
    auto newExtendInfo = request->GetExtendInfo();
    EXPECT_NE(newExtendInfo, nullptr);
    EXPECT_TRUE(newExtendInfo->HasParam("existingParam"));
    EXPECT_TRUE(newExtendInfo->HasParam("versionCode"));
}

/**
 * @tc.name: SetVersionCodeToExtendInfo_GetBundleVersionCodeFailed_00001
 * @tc.desc: Test SetVersionCodeToExtendInfo when GetBundleVersionCode fails.
 * @tc.type: FUNC
 * @tc.require: issueI8WRQ2
 */
HWTEST_F(AnsPublishServiceTest, SetVersionCodeToExtendInfo_GetBundleVersionCodeFailed_00001,
    Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerBundleName("invalid.bundle.name");
    request->SetOwnerUid(1000);
    MockQueryForgroundOsAccountId(false, 0);
    advancedNotificationService_->SetVersionCodeToExtendInfo(request);
    MockQueryForgroundOsAccountId(true, 0);
    auto extendInfo = request->GetExtendInfo();
    EXPECT_EQ(extendInfo, nullptr);
}

namespace {
ErrCode MockCheckLiveViewRightsFail(const sptr<NotificationRequest> &request)
{
    return ERR_ANS_INNER_CUSTOM_EXTENSION_RIGHTS_CHECK_FAILED;
}
}  // namespace

/**
 * @tc.name: CheckCommonLiveViewRights_CommonLiveView_Fail_001
 * @tc.desc: commonLiveView request with mock returning error, should return the error code.
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, CheckCommonLiveViewRights_CommonLiveView_Fail_001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);

    auto &wrapper = Infra::AllScenariosExtensionWrapper::GetInstance();
    wrapper.checkLiveViewRights_ = MockCheckLiveViewRightsFail;

    auto ret = advancedNotificationService_->CheckCommonLiveViewRights(request);
    EXPECT_EQ(ret, ERR_ANS_INNER_CUSTOM_EXTENSION_RIGHTS_CHECK_FAILED);

    wrapper.checkLiveViewRights_ = nullptr;
}

/**
 * @tc.name: CheckCommonLiveViewRights_CommonLiveView_SkipWhenNull_001
 * @tc.desc: commonLiveView request with checkLiveViewRights_ nullptr (symbol not loaded),
 *          should return ERR_OK (skip check).
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, CheckCommonLiveViewRights_CommonLiveView_SkipWhenNull_001,
    Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);

    auto &wrapper = Infra::AllScenariosExtensionWrapper::GetInstance();
    wrapper.checkLiveViewRights_ = nullptr;

    auto ret = advancedNotificationService_->CheckCommonLiveViewRights(request);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: CheckCommonLiveViewRights_NonCommonLiveView_Skip_001
 * @tc.desc: non-commonLiveView request, should return ERR_OK without calling checkLiveViewRights_.
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, CheckCommonLiveViewRights_NonCommonLiveView_Skip_001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);

    auto &wrapper = Infra::AllScenariosExtensionWrapper::GetInstance();
    wrapper.checkLiveViewRights_ = MockCheckLiveViewRightsFail;

    auto ret = advancedNotificationService_->CheckCommonLiveViewRights(request);
    EXPECT_EQ(ret, ERR_OK);

    wrapper.checkLiveViewRights_ = nullptr;
}

namespace {
constexpr char EVENT_CONTROL_PARAM[] = "eventControl";
int32_t g_liveViewRightsCheckCount = 0;
int32_t g_liveViewVoiceUpdateCount = 0;
std::vector<std::string> g_liveViewRightsCheckOrder;
std::string g_liveViewRightsSeenEventControl;
ErrCode g_liveViewRightsCheckResult = ERR_OK;

std::shared_ptr<AAFwk::WantParams> GetRequestLiveViewExtraInfo(const sptr<NotificationRequest> &request)
{
    if (request == nullptr || request->GetContent() == nullptr ||
        request->GetContent()->GetNotificationContent() == nullptr) {
        return nullptr;
    }
    auto liveViewContent = std::static_pointer_cast<NotificationLiveViewContent>(
        request->GetContent()->GetNotificationContent());
    if (liveViewContent == nullptr) {
        return nullptr;
    }
    return liveViewContent->GetExtraInfo();
}

ErrCode MockCountingCheckLiveViewRights(const sptr<NotificationRequest> &request)
{
    g_liveViewRightsCheckCount++;
    g_liveViewRightsCheckOrder.emplace_back("rights");
    auto extraInfo = GetRequestLiveViewExtraInfo(request);
    g_liveViewRightsSeenEventControl = (extraInfo != nullptr && extraInfo->HasParam(EVENT_CONTROL_PARAM)) ?
        extraInfo->GetStringParam(EVENT_CONTROL_PARAM) : "";
    return g_liveViewRightsCheckResult;
}

ErrCode MockCountingUpdateLiveviewVoiceContent(const sptr<NotificationRequest> &request)
{
    g_liveViewVoiceUpdateCount++;
    g_liveViewRightsCheckOrder.emplace_back("voice");
    return ERR_OK;
}

void ResetLiveViewRightsMock()
{
    g_liveViewRightsCheckCount = 0;
    g_liveViewVoiceUpdateCount = 0;
    g_liveViewRightsCheckOrder.clear();
    g_liveViewRightsSeenEventControl.clear();
    g_liveViewRightsCheckResult = ERR_OK;
    auto &wrapper = Infra::AllScenariosExtensionWrapper::GetInstance();
    wrapper.checkLiveViewRights_ = nullptr;
    wrapper.updateLiveviewVoiceContent_ = nullptr;
}

std::shared_ptr<NotificationRecord> MakeCommonLiveViewRecord(int32_t notificationId,
    NotificationLiveViewContent::LiveViewStatus status, const std::string &eventControl, bool withExtraInfo)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest(notificationId);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->SetCreatorBundleName(TEST_DEFUALT_BUNDLE);
    request->SetCreatorUid(NON_SYSTEM_APP_UID);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    liveViewContent->SetLiveViewStatus(status);
    if (withExtraInfo) {
        auto extraInfo = std::make_shared<AAFwk::WantParams>();
        if (!eventControl.empty()) {
            extraInfo->SetParam(EVENT_CONTROL_PARAM, AAFwk::String::Box(eventControl));
        }
        liveViewContent->SetExtraInfo(extraInfo);
    }
    request->SetContent(std::make_shared<NotificationContent>(liveViewContent));
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = new (std::nothrow) Notification(request);
    return record;
}
}  // namespace

/**
 * @tc.name: UpdateInNotificationList_IncrementalInheritTrustedEventControl_001
 * @tc.desc: An incremental update must inherit the trusted eventControl of the stored record, run the
 *           voice content refinement before the rights check, and run the rights check exactly once.
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, UpdateInNotificationList_IncrementalInheritTrustedEventControl_001,
    Function | SmallTest | Level1)
{
    ResetLiveViewRightsMock();
    auto &wrapper = Infra::AllScenariosExtensionWrapper::GetInstance();
    wrapper.checkLiveViewRights_ = MockCountingCheckLiveViewRights;
    wrapper.updateLiveviewVoiceContent_ = MockCountingUpdateLiveviewVoiceContent;

    auto oldRecord = MakeCommonLiveViewRecord(1, NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE,
        "trustedEventControl", true);
    auto newRecord = MakeCommonLiveViewRecord(1,
        NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_INCREMENTAL_UPDATE, "forgedEventControl", true);
    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->notificationList_.push_back(oldRecord);

    auto ret = advancedNotificationService_->UpdateInNotificationList(newRecord);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(g_liveViewRightsCheckCount, 1);
    EXPECT_EQ(g_liveViewVoiceUpdateCount, 1);
    ASSERT_EQ(g_liveViewRightsCheckOrder.size(), static_cast<size_t>(2));
    EXPECT_EQ(g_liveViewRightsCheckOrder[0], "voice");
    EXPECT_EQ(g_liveViewRightsCheckOrder[1], "rights");
    EXPECT_EQ(g_liveViewRightsSeenEventControl, "trustedEventControl");
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), static_cast<size_t>(1));
    EXPECT_EQ(advancedNotificationService_->notificationList_.front(), newRecord);
    advancedNotificationService_->notificationList_.clear();
    ResetLiveViewRightsMock();
}

/**
 * @tc.name: UpdateInNotificationList_FullInheritTrustedEventControl_001
 * @tc.desc: A full update without extraInfo must still inherit the trusted eventControl of the stored
 *           record and check the rights only once.
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, UpdateInNotificationList_FullInheritTrustedEventControl_001,
    Function | SmallTest | Level1)
{
    ResetLiveViewRightsMock();
    auto &wrapper = Infra::AllScenariosExtensionWrapper::GetInstance();
    wrapper.checkLiveViewRights_ = MockCountingCheckLiveViewRights;
    wrapper.updateLiveviewVoiceContent_ = MockCountingUpdateLiveviewVoiceContent;

    auto oldRecord = MakeCommonLiveViewRecord(2, NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE,
        "trustedEventControl", true);
    auto newRecord = MakeCommonLiveViewRecord(2, NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_FULL_UPDATE,
        "", false);
    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->notificationList_.push_back(oldRecord);

    auto ret = advancedNotificationService_->UpdateInNotificationList(newRecord);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(g_liveViewRightsCheckCount, 1);
    EXPECT_EQ(g_liveViewRightsSeenEventControl, "trustedEventControl");
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), static_cast<size_t>(1));
    EXPECT_EQ(advancedNotificationService_->notificationList_.front(), newRecord);
    advancedNotificationService_->notificationList_.clear();
    ResetLiveViewRightsMock();
}

/**
 * @tc.name: UpdateInNotificationList_FullDropForgedEventControl_001
 * @tc.desc: A full update must not keep the forged eventControl when the stored record has none, and the
 *           rights check must still be invoked without eventControl.
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, UpdateInNotificationList_FullDropForgedEventControl_001,
    Function | SmallTest | Level1)
{
    ResetLiveViewRightsMock();
    auto &wrapper = Infra::AllScenariosExtensionWrapper::GetInstance();
    wrapper.checkLiveViewRights_ = MockCountingCheckLiveViewRights;
    wrapper.updateLiveviewVoiceContent_ = MockCountingUpdateLiveviewVoiceContent;

    auto oldRecord = MakeCommonLiveViewRecord(3, NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE,
        "", false);
    auto newRecord = MakeCommonLiveViewRecord(3, NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_FULL_UPDATE,
        "forgedEventControl", true);
    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->notificationList_.push_back(oldRecord);

    auto ret = advancedNotificationService_->UpdateInNotificationList(newRecord);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(g_liveViewRightsCheckCount, 1);
    EXPECT_EQ(g_liveViewRightsSeenEventControl, "");
    advancedNotificationService_->notificationList_.clear();
    ResetLiveViewRightsMock();
}

/**
 * @tc.name: UpdateInNotificationList_NoEventControlStillChecked_001
 * @tc.desc: When neither the new request nor the stored record carries eventControl the underlying rights
 *           check is still invoked, so special attributes without rights are rejected.
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, UpdateInNotificationList_NoEventControlStillChecked_001,
    Function | SmallTest | Level1)
{
    ResetLiveViewRightsMock();
    auto &wrapper = Infra::AllScenariosExtensionWrapper::GetInstance();
    wrapper.checkLiveViewRights_ = MockCountingCheckLiveViewRights;
    wrapper.updateLiveviewVoiceContent_ = MockCountingUpdateLiveviewVoiceContent;
    g_liveViewRightsCheckResult = ERR_ANS_INNER_CUSTOM_EXTENSION_RIGHTS_CHECK_FAILED;

    auto oldRecord = MakeCommonLiveViewRecord(4, NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE,
        "", false);
    auto newRecord = MakeCommonLiveViewRecord(4,
        NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_INCREMENTAL_UPDATE, "", false);
    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->notificationList_.push_back(oldRecord);

    auto ret = advancedNotificationService_->UpdateInNotificationList(newRecord);
    EXPECT_EQ(ret, ERR_ANS_INNER_CUSTOM_EXTENSION_RIGHTS_CHECK_FAILED);
    EXPECT_EQ(g_liveViewRightsCheckCount, 1);
    EXPECT_EQ(g_liveViewRightsSeenEventControl, "");
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), static_cast<size_t>(1));
    EXPECT_EQ(advancedNotificationService_->notificationList_.front(), oldRecord);
    advancedNotificationService_->notificationList_.clear();
    ResetLiveViewRightsMock();
}

/**
 * @tc.name: Publish_LiveViewCreatePushCheckFailed_NoRightsCheck_001
 * @tc.desc: A create publish must run the rights check only after a successful PushCheck. With no push
 *           callback registered for a non privileged caller PushCheck fails and the rights check is never
 *           reached.
 * @tc.type: FUNC
 */
HWTEST_F(AnsPublishServiceTest, Publish_LiveViewCreatePushCheckFailed_NoRightsCheck_001,
    Function | SmallTest | Level1)
{
    ResetLiveViewRightsMock();
    auto &wrapper = Infra::AllScenariosExtensionWrapper::GetInstance();
    wrapper.checkLiveViewRights_ = MockCountingCheckLiveViewRights;
    wrapper.updateLiveviewVoiceContent_ = MockCountingUpdateLiveviewVoiceContent;

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(false);
    MockIsAtomicServiceByFullTokenID(false);
    advancedNotificationService_->pushCallBacks_.clear();
    advancedNotificationService_->checkRequests_.clear();

    auto createRecord = MakeCommonLiveViewRecord(9, NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE,
        "", true);
    auto ret = advancedNotificationService_->Publish("", createRecord->request);
#ifdef IS_EMULATOR
    EXPECT_NE(ret, (int)ERR_ANS_INNER_PUSH_CHECK_UNREGISTERED);
    EXPECT_EQ(g_liveViewRightsCheckCount, 1);
#else
    EXPECT_EQ(ret, (int)ERR_ANS_INNER_PUSH_CHECK_UNREGISTERED);
    EXPECT_EQ(g_liveViewRightsCheckCount, 0);
#endif
    advancedNotificationService_->pushCallBacks_.clear();
    advancedNotificationService_->checkRequests_.clear();
    ResetLiveViewRightsMock();
}

/**
 * @tc.name: SetLiveViewShareSwitchToExtendInfo_NullRequest_00001
 * @tc.desc: Test SetLiveViewShareSwitchToExtendInfo with null request, should return without crash.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetLiveViewShareSwitchToExtendInfo_NullRequest_00001,
    Function | SmallTest | Level1)
{
    advancedNotificationService_->SetLiveViewShareSwitchToExtendInfo(nullptr);
    EXPECT_EQ(ERR_OK, ERR_OK);
}

/**
 * @tc.name: SetLiveViewShareSwitchToExtendInfo_NotCommonLiveView_00001
 * @tc.desc: Test SetLiveViewShareSwitchToExtendInfo with non-live-view request, extendInfo should not be created.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetLiveViewShareSwitchToExtendInfo_NotCommonLiveView_00001,
    Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    advancedNotificationService_->SetLiveViewShareSwitchToExtendInfo(request);
    EXPECT_EQ(request->GetExtendInfo(), nullptr);
}

/**
 * @tc.name: SetLiveViewShareSwitchToExtendInfo_GetKvFailed_00001
 * @tc.desc: Test SetLiveViewShareSwitchToExtendInfo when GetKvFromDb fails, extendInfo should not be set.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetLiveViewShareSwitchToExtendInfo_GetKvFailed_00001,
    Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetExtendInfo(nullptr);

    MockQueryData(-1);
    advancedNotificationService_->SetLiveViewShareSwitchToExtendInfo(request);
    MockQueryData(0);

    auto extendInfo = request->GetExtendInfo();
    EXPECT_EQ(extendInfo, nullptr);
}

/**
 * @tc.name: SetLiveViewShareSwitchToExtendInfo_CreateNewExtendInfo_00001
 * @tc.desc: Test SetLiveViewShareSwitchToExtendInfo creates new extendInfo and stores switch value.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetLiveViewShareSwitchToExtendInfo_CreateNewExtendInfo_00001,
    Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetExtendInfo(nullptr);

    MockSetDataValue("on");
    advancedNotificationService_->SetLiveViewShareSwitchToExtendInfo(request);

    auto extendInfo = request->GetExtendInfo();
    EXPECT_NE(extendInfo, nullptr);
    EXPECT_TRUE(extendInfo->HasParam(LIVE_VIEW_SHARE_FUNC_SWITCH_KEY));
    auto value = extendInfo->GetParam(LIVE_VIEW_SHARE_FUNC_SWITCH_KEY);
    auto strValue = AAFwk::IString::Query(value);
    ASSERT_NE(strValue, nullptr);
    EXPECT_EQ(AAFwk::String::Unbox(strValue), "on");
}

/**
 * @tc.name: SetLiveViewShareSwitchToExtendInfo_PreserveExistingExtendInfo_00001
 * @tc.desc: Test SetLiveViewShareSwitchToExtendInfo preserves existing extendInfo params.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetLiveViewShareSwitchToExtendInfo_PreserveExistingExtendInfo_00001,
    Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("existingParam", AAFwk::String::Box("value"));
    request->SetExtendInfo(extendInfo);

    MockSetDataValue("off");
    advancedNotificationService_->SetLiveViewShareSwitchToExtendInfo(request);

    auto newExtendInfo = request->GetExtendInfo();
    EXPECT_NE(newExtendInfo, nullptr);
    EXPECT_TRUE(newExtendInfo->HasParam("existingParam"));
    EXPECT_TRUE(newExtendInfo->HasParam(LIVE_VIEW_SHARE_FUNC_SWITCH_KEY));
    auto value = newExtendInfo->GetParam(LIVE_VIEW_SHARE_FUNC_SWITCH_KEY);
    auto strValue = AAFwk::IString::Query(value);
    ASSERT_NE(strValue, nullptr);
    EXPECT_EQ(AAFwk::String::Unbox(strValue), "off");
}

/**
 * @tc.name: SetLiveViewShareSwitchToExtendInfo_EmptyValue_00001
 * @tc.desc: Test SetLiveViewShareSwitchToExtendInfo stores empty switch value when kv is empty.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, SetLiveViewShareSwitchToExtendInfo_EmptyValue_00001,
    Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetExtendInfo(nullptr);

    MockSetDataValue("");
    advancedNotificationService_->SetLiveViewShareSwitchToExtendInfo(request);

    auto extendInfo = request->GetExtendInfo();
    EXPECT_NE(extendInfo, nullptr);
    EXPECT_TRUE(extendInfo->HasParam(LIVE_VIEW_SHARE_FUNC_SWITCH_KEY));
    auto value = extendInfo->GetParam(LIVE_VIEW_SHARE_FUNC_SWITCH_KEY);
    auto strValue = AAFwk::IString::Query(value);
    ASSERT_NE(strValue, nullptr);
    EXPECT_EQ(AAFwk::String::Unbox(strValue), "");
}

/**
 * @tc.name: CheckNotificationRequest_PreserveIsShared_AgentLiveView_00001
 * @tc.desc: Test CheckNotificationRequest preserves isShared when agent controller + common live view + agent notif.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CheckNotificationRequest_PreserveIsShared_AgentLiveView_00001,
    Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetIsAgentNotification(true);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("isShared", AAFwk::Integer::Box(1));
    request->SetExtendInfo(extendInfo);
    ASSERT_TRUE(request->IsCommonLiveView());
    ASSERT_TRUE(request->IsAgentNotification());

    auto ret = advancedNotificationService_->CheckNotificationRequest(request);

    EXPECT_EQ(ret, ERR_OK);
    auto outExtendInfo = request->GetExtendInfo();
    EXPECT_NE(outExtendInfo, nullptr);
    EXPECT_TRUE(outExtendInfo->HasParam("isShared"));
}

/**
 * @tc.name: CheckNotificationRequest_RemoveIsShared_NotAgentNotification_00001
 * @tc.desc: Test CheckNotificationRequest removes isShared when request is not agent notification.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CheckNotificationRequest_RemoveIsShared_NotAgentNotification_00001,
    Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetIsAgentNotification(false);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("isShared", AAFwk::Integer::Box(1));
    extendInfo->SetParam("keepParam", AAFwk::String::Box("keep"));
    request->SetExtendInfo(extendInfo);
    ASSERT_TRUE(request->IsCommonLiveView());

    auto ret = advancedNotificationService_->CheckNotificationRequest(request);

    EXPECT_EQ(ret, ERR_OK);
    auto outExtendInfo = request->GetExtendInfo();
    EXPECT_NE(outExtendInfo, nullptr);
    EXPECT_FALSE(outExtendInfo->HasParam("isShared"));
    EXPECT_TRUE(outExtendInfo->HasParam("keepParam"));
}

/**
 * @tc.name: CheckNotificationRequest_RemoveIsShared_NotCommonLiveView_00001
 * @tc.desc: Test CheckNotificationRequest removes isShared when request is not a common live view.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CheckNotificationRequest_RemoveIsShared_NotCommonLiveView_00001,
    Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request->SetIsAgentNotification(true);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("isShared", AAFwk::Integer::Box(1));
    request->SetExtendInfo(extendInfo);
    ASSERT_FALSE(request->IsCommonLiveView());

    auto ret = advancedNotificationService_->CheckNotificationRequest(request);

    EXPECT_EQ(ret, ERR_OK);
    auto outExtendInfo = request->GetExtendInfo();
    EXPECT_NE(outExtendInfo, nullptr);
    EXPECT_FALSE(outExtendInfo->HasParam("isShared"));
}

/**
 * @tc.name: CheckNotificationRequest_NoIsSharedParam_00001
 * @tc.desc: Test CheckNotificationRequest does nothing when extendInfo has no isShared param.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CheckNotificationRequest_NoIsSharedParam_00001,
    Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetIsAgentNotification(false);
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("otherParam", AAFwk::String::Box("value"));
    request->SetExtendInfo(extendInfo);

    auto ret = advancedNotificationService_->CheckNotificationRequest(request);

    EXPECT_EQ(ret, ERR_OK);
    auto outExtendInfo = request->GetExtendInfo();
    EXPECT_NE(outExtendInfo, nullptr);
    EXPECT_TRUE(outExtendInfo->HasParam("otherParam"));
    EXPECT_FALSE(outExtendInfo->HasParam("isShared"));
}

namespace {
std::shared_ptr<NotificationLiveViewContent> GetLiveViewContent(const sptr<NotificationRequest> &request)
{
    if (request == nullptr || request->GetContent() == nullptr) {
        return nullptr;
    }
    return std::static_pointer_cast<NotificationLiveViewContent>(request->GetContent()->GetNotificationContent());
}

std::shared_ptr<NotificationActionButton> MakeReplyButtonForServiceTest(const std::string &title)
{
    return NotificationActionButton::Create(nullptr, title, nullptr);
}
}  // namespace

/**
 * @tc.name: CheckNotificationRequest_TooManyReplyButtons_00001
 * @tc.desc: A C++ publisher bypassing the SDK cap is rejected by the service-side bottom-line check.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CheckNotificationRequest_TooManyReplyButtons_00001,
    Function | SmallTest | Level1)
{
    auto record = MakeCommonLiveViewRecord(1, NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE,
        "", false);
    auto liveViewContent = GetLiveViewContent(record->request);
    ASSERT_NE(liveViewContent, nullptr);
    for (uint32_t i = 0; i < NotificationLiveViewContent::MAX_REPLY_BUTTONS + 1; ++i) {
        liveViewContent->replyButtons_.emplace_back(MakeReplyButtonForServiceTest("reply" + std::to_string(i)));
    }
    ASSERT_EQ(liveViewContent->GetReplyButtonCount(), NotificationLiveViewContent::MAX_REPLY_BUTTONS + 1);

    EXPECT_EQ(advancedNotificationService_->CheckNotificationRequest(record->request), ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: CheckNotificationRequest_ReplyButtonsAtLimit_00001
 * @tc.desc: Exactly MAX_REPLY_BUTTONS buttons is the accepted boundary: the publish-side check
 *           passes and the service-side count helper reports the same number the content carries.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsPublishServiceTest, CheckNotificationRequest_ReplyButtonsAtLimit_00001,
    Function | SmallTest | Level1)
{
    auto record = MakeCommonLiveViewRecord(1, NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE,
        "", false);
    auto liveViewContent = GetLiveViewContent(record->request);
    ASSERT_NE(liveViewContent, nullptr);
    for (uint32_t i = 0; i < NotificationLiveViewContent::MAX_REPLY_BUTTONS; ++i) {
        liveViewContent->replyButtons_.emplace_back(MakeReplyButtonForServiceTest("reply" + std::to_string(i)));
    }
    ASSERT_EQ(liveViewContent->GetReplyButtonCount(), NotificationLiveViewContent::MAX_REPLY_BUTTONS);
    EXPECT_EQ(LiveViewUserReply::GetReplyButtonCount(record->request),
        static_cast<size_t>(NotificationLiveViewContent::MAX_REPLY_BUTTONS));
    EXPECT_EQ(advancedNotificationService_->CheckNotificationRequest(record->request), ERR_OK);
}
}  // namespace Notification
}  // namespace OHOS
