/*
 * Copyright (c) 2021-2025 Huawei Device Co., Ltd.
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

#include "errors.h"
#include "notification_content.h"
#include "notification_record.h"
#include "notification_request.h"
#include <chrono>
#include <ctime>
#include <functional>
#include <memory>
#include <thread>

#include "gtest/gtest.h"
#include <vector>

#define private public

#include "advanced_notification_service.h"
#include "advanced_notification_reminder_flags_service.h"
#include "ans_const_define.h"
#include "ans_inner_errors.h"
#include "ans_service_errors.h"
#include "ans_log_wrapper.h"
#include "ans_notification.h"
#include "ans_ut_constant.h"
#include "common_event_manager.h"
#include "common_event_support.h"
#include "iremote_object.h"
#include "mock_ipc_skeleton.h"
#include "notification_mode_mgr.h"
#include "notification_preferences.h"
#include "notification_subscriber.h"
#include "notification_subscriber_manager.h"
#include "mock_push_callback_stub.h"
#include "os_account_manager_helper.h"
#include "os_account_manager.h"
#include "system_event_observer.h"
#include "want_agent_info.h"
#include "want_agent_helper.h"
#include "want_params.h"
#include "bundle_manager_helper.h"
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
#include "distributed_preferences.h"
#include "distributed_notification_manager.h"
#endif
#include "ans_dialog_host_client.h"
#include "mock_badgequery_callback_stub.h"
#include "nlohmann/json.hpp"
#include "advanced_notification_inline.h"
#include "int_wrapper.h"
#include "notification_classification_mgr.h"

extern void MockIsOsAccountExists(bool mockRet);

using namespace testing::ext;
using namespace OHOS::Media;

extern void MockQueryForgroundOsAccountId(bool mockRet, uint8_t mockCase);
extern void MockQueryAllCreatedOsAccounts(int32_t userId);
extern void MockGetOsAccountLocalIdFromUid(bool mockRet, uint8_t mockCase = 0);

namespace OHOS {
namespace Notification {
namespace {
constexpr int32_t TEST_RINGTONE_BUNDLE_OPTION_UID = 20010080;
}
extern void MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum mockRet);
extern void MockIsSystemApp(bool isSystemApp);
extern void MockIsNonBundleName(bool isNonBundleName);
extern void MockIsVerfyPermisson(bool isVerify);

class AdvancedNotificationServiceTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

private:
    void TestAddSlot(NotificationConstant::SlotType type);
    void TestAddLiveViewSlot(bool isForceControl);
    sptr<NotificationBundleOption> CreateValidBundleOption();
    sptr<NotificationRingtoneInfo> CreateValidRingtoneInfo();
    void MockSystemApp();

private:
    static sptr<AdvancedNotificationService> advancedNotificationService_;
};

sptr<AdvancedNotificationService> AdvancedNotificationServiceTest::advancedNotificationService_ = nullptr;

void AdvancedNotificationServiceTest::SetUpTestCase()
{
    MockIsOsAccountExists(true);
}

void AdvancedNotificationServiceTest::TearDownTestCase() {}

void AdvancedNotificationServiceTest::SetUp()
{
    GTEST_LOG_(INFO) << "SetUp start";

    NotificationPreferences::GetInstance()->ClearNotificationInRestoreFactorySettings();
    advancedNotificationService_ = new (std::nothrow) AdvancedNotificationService();
    IPCSkeleton::SetCallingTokenID(NATIVE_TOKEN);
    IPCSkeleton::SetCallingUid(SYSTEM_APP_UID);
    advancedNotificationService_->CancelAll("");
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    GTEST_LOG_(INFO) << "SetUp end";
}

void AdvancedNotificationServiceTest::TearDown()
{
    IPCSkeleton::SetCallingUid(SYSTEM_APP_UID);
    advancedNotificationService_->SelfClean();
    constexpr int sleepMs = 500;
    std::this_thread::sleep_for(std::chrono::milliseconds(sleepMs));
    NotificationSubscriberManager::DestroyInstance();
    advancedNotificationService_ = nullptr;
    GTEST_LOG_(INFO) << "TearDown";
}

inline void SleepForFC()
{
    // For ANS Flow Control
    std::this_thread::sleep_for(std::chrono::seconds(1));
}

sptr<NotificationBundleOption> AdvancedNotificationServiceTest::CreateValidBundleOption()
{
    return new NotificationBundleOption("test.bundle.name", TEST_RINGTONE_BUNDLE_OPTION_UID);
}

sptr<NotificationRingtoneInfo> AdvancedNotificationServiceTest::CreateValidRingtoneInfo()
{
    sptr<NotificationRingtoneInfo> ringtoneInfo = new NotificationRingtoneInfo();
    ringtoneInfo->SetRingtoneType(NotificationConstant::RingtoneType::RINGTONE_TYPE_SYSTEM);
    ringtoneInfo->SetRingtoneFileName("test_ringtone");
    ringtoneInfo->SetRingtoneUri("file:///data/test_ringtone");
    ringtoneInfo->SetRingtoneTitle("Test Ringtone");
    return ringtoneInfo;
}

class TestAnsSubscriber : public NotificationSubscriber {
public:
    void OnDoNotDisturbDateChange(const std::shared_ptr<NotificationDoNotDisturbDate> &date) override
    {}
    void OnConnected() override
    {}
    void OnDisconnected() override
    {}
    void OnDied() override
    {}
    void OnUpdate(const std::shared_ptr<NotificationSortingMap> &sortingMap) override
    {}
    void OnBadgeChanged(const std::shared_ptr<BadgeNumberCallbackData> &badgeData) override
    {}
    void OnBadgeEnabledChanged(
        const sptr<EnabledNotificationCallbackData> &callbackData) override
    {}
    void OnEnabledNotificationChanged(
        const std::shared_ptr<EnabledNotificationCallbackData> &callbackData) override
    {}
    void OnCanceled(const std::shared_ptr<Notification> &request,
        const std::shared_ptr<NotificationSortingMap> &sortingMap, int32_t deleteReason) override
    {}
    void OnConsumed(const std::shared_ptr<Notification> &request,
        const std::shared_ptr<NotificationSortingMap> &sortingMap) override
    {}
    void OnBatchCanceled(const std::vector<std::shared_ptr<Notification>>
        &requestList, const std::shared_ptr<NotificationSortingMap> &sortingMap, int32_t deleteReason) override
    {}
};

void AdvancedNotificationServiceTest::TestAddSlot(NotificationConstant::SlotType type)
{
    MockSystemApp();
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot = new NotificationSlot(type);
    slots.push_back(slot);
    ASSERT_EQ(advancedNotificationService_->AddSlots(slots), (int)ERR_OK);
}

void AdvancedNotificationServiceTest::MockSystemApp()
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
}

void AdvancedNotificationServiceTest::TestAddLiveViewSlot(bool isForceControl)
{
    MockSystemApp();
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::LIVE_VIEW);
    slot->SetForceControl(isForceControl);
    slots.push_back(slot);
    ASSERT_EQ(advancedNotificationService_->AddSlots(slots), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_01600
 * @tc.name      : ANS_GetSlot_0200
 * @tc.desc      : Test GetSlots function when add two identical data
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_01600, Function | SmallTest | Level1)
{
    MockSystemApp();
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot0 = new NotificationSlot(NotificationConstant::OTHER);
    sptr<NotificationSlot> slot1 = new NotificationSlot(NotificationConstant::OTHER);
    slots.push_back(slot0);
    slots.push_back(slot1);
    std::vector<sptr<NotificationSlot>> slotsResult;
    advancedNotificationService_->AddSlots(slots);
    advancedNotificationService_->GetSlots(slotsResult);
    ASSERT_EQ((int)slots.size(), 2);
    ASSERT_EQ((int)slotsResult.size(), 1);
}

/**
 * @tc.name: GetSlots_00002
 * @tc.desc: Test GetSlots
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceTest, GetSlots_00002, Function | SmallTest | Level1)
{
    MockSystemApp();
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption("bundle", 100);
    advancedNotificationService_->SetSilentReminderEnabled(bundleOption, true);
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::CUSTOMER_SERVICE;
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot = new NotificationSlot(slotType);
    slots.push_back(slot);
    std::vector<sptr<NotificationSlot>> slotRes;
    ASSERT_EQ(advancedNotificationService_->GetSlots(slotRes), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_01800
 * @tc.name      : ANS_SetNotificationBadgeNum_0100
 * @tc.desc      : Test SetNotificationBadgeNum function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_01800, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    ASSERT_EQ((int)advancedNotificationService_->SetNotificationBadgeNum(2), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_01900
 * @tc.name      : ANS_GetBundleImportance_0100
 * @tc.desc      : Test GetBundleImportance function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_01900, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    int importance;
    ASSERT_EQ((int)advancedNotificationService_->GetBundleImportance(importance), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_02200
 * @tc.name      : ANS_UpdateSlots_0100
 * @tc.desc      : Test UpdateSlots function when no slot
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_02200, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot0 = new NotificationSlot(NotificationConstant::OTHER);
    slots.push_back(slot0);
    ASSERT_EQ((int)advancedNotificationService_->UpdateSlots(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID), slots),
        (int)ERR_ANS_INNER_PREFERENCES_NOTIFICATION_SLOT_TYPE_NOT_EXIST);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_02300
 * @tc.name      : ANS_UpdateSlots_0200
 * @tc.desc      : Test UpdateSlots function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_02300, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot0 = new NotificationSlot(NotificationConstant::OTHER);
    slots.push_back(slot0);
    ASSERT_EQ((int)advancedNotificationService_->UpdateSlots(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID), slots),
        (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_02700
 * @tc.name      : ANS_SetShowBadgeEnabledForBundle_0100
 * @tc.desc      : Test the SetShowBadgeEnabledForBundle function when the parameter is wrong
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_02700, Function | SmallTest | Level1)
{
    ASSERT_EQ(advancedNotificationService_->SetShowBadgeEnabledForBundle(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID), true),
        (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_028001
 * @tc.name      : ANS_GetShowBadgeEnabledForBundle_0100
 * @tc.desc      : Test GetShowBadgeEnabledForBundle function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_028001, Function | SmallTest | Level1)
{
    ASSERT_EQ(advancedNotificationService_->SetShowBadgeEnabledForBundle(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID), true),
        (int)ERR_OK);
    bool allow = false;
    ASSERT_EQ((int)advancedNotificationService_->GetShowBadgeEnabledForBundle(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID), allow),
        (int)ERR_OK);
    EXPECT_TRUE(allow);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_029001
 * @tc.name      : ANS_GetActiveNotifications_0100
 * @tc.desc      : Test GetActiveNotifications function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_029001, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationRequest>> notifications;
    ASSERT_EQ((int)advancedNotificationService_->GetActiveNotifications(notifications, ""), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_03000
 * @tc.name      : ANS_SetTargetDeviceStatus_0100
 * @tc.desc      : Test SetTargetDeviceStatus function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_03000, Function | SmallTest | Level1)
{
    const std::string device = "current";
    const uint32_t status = 1;
    std::string deviceId = "";
    ASSERT_EQ((int)advancedNotificationService_->SetTargetDeviceStatus(device, status, deviceId),
              (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_03100
 * @tc.name      : ANS_ClearAllNotificationGroupInfo_0100
 * @tc.desc      : Test ClearAllNotificationGroupInfo function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_03100, Function | SmallTest | Level1)
{
    const std::string localSwitch = "current";
    advancedNotificationService_->ClearAllNotificationGroupInfo(localSwitch);
    EXPECT_TRUE(advancedNotificationService_ != nullptr);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_03200
 * @tc.name      : ANS_UpdateUnifiedGroupInfo_0100
 * @tc.desc      : Test UpdateUnifiedGroupInfo function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_03200, Function | SmallTest | Level1)
{
    const std::string key = "key";
    std::shared_ptr<NotificationUnifiedGroupInfo> groupInfo;
    advancedNotificationService_->UpdateUnifiedGroupInfo(key, groupInfo);
    EXPECT_TRUE(advancedNotificationService_ != nullptr);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_03300
 * @tc.name      : ANS_RemoveSystemLiveViewNotificationsOfSa_0100
 * @tc.desc      : Test RemoveSystemLiveViewNotificationsOfSa function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_03300, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    sptr<Notification> notification = new (std::nothrow) Notification(request);
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = notification;
    advancedNotificationService_->notificationList_.push_back(record);
    int32_t uid = 0;
    ASSERT_EQ((int)advancedNotificationService_->RemoveSystemLiveViewNotificationsOfSa(uid),
              (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_03400
 * @tc.name      : ANS_IsAllowedNotifyForBundle_0100
 * @tc.desc      : Test IsAllowedNotifyForBundle function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_03400, Function | SmallTest | Level1)
{
    bool allowed = false;
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption();
    auto ret = advancedNotificationService_->IsAllowedNotifyForBundle(bundleOption, allowed);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_03500
 * @tc.name      : ANS_CancelAsBundleWithAgent_0100
 * @tc.desc      : Test CancelAsBundleWithAgent function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_03500, Function | SmallTest | Level1)
{
    int32_t id = 0;
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption();
    InnerErrorCode result = ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
    auto ret = advancedNotificationService_->CancelAsBundleWithAgent(bundleOption, id);
    ASSERT_EQ(ret, result);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_03600
 * @tc.name      : ANS_AddDoNotDisturbProfiles_0100
 * @tc.desc      : Test AddDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_03600, Function | SmallTest | Level1)
{
    sptr<NotificationDoNotDisturbProfile> date = nullptr;
    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles = { date };
    auto ret = advancedNotificationService_->AddDoNotDisturbProfiles(profiles);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name      : ANS_AddDoNotDisturbProfiles_0200
 * @tc.desc      : Test AddDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, ANS_AddDoNotDisturbProfiles_0200, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(true);
    sptr<NotificationDoNotDisturbProfile> date = nullptr;
    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles = { date };
    int32_t userId = 100;
    auto ret = advancedNotificationService_->AddDoNotDisturbProfiles(profiles, userId);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name      : ANS_AddDoNotDisturbProfiles_0300
 * @tc.desc      : Test AddDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, ANS_AddDoNotDisturbProfiles_0300, Function | SmallTest | Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    sptr<NotificationDoNotDisturbProfile> date = nullptr;
    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles = { date };
    int32_t userId = 100;
    auto ret = advancedNotificationService_->AddDoNotDisturbProfiles(profiles, userId);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name      : ANS_AddDoNotDisturbProfiles_0400
 * @tc.desc      : Test AddDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, ANS_AddDoNotDisturbProfiles_0400, Function | SmallTest | Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    sptr<NotificationDoNotDisturbProfile> date = nullptr;
    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles = { date };
    int32_t userId = 100;
    auto ret = advancedNotificationService_->AddDoNotDisturbProfiles(profiles, userId);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name      : ANS_AddDoNotDisturbProfiles_0500
 * @tc.desc      : Test AddDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, ANS_AddDoNotDisturbProfiles_0500, Function | SmallTest | Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    advancedNotificationService_->notificationSvrQueue_.Reset();
    sptr<NotificationDoNotDisturbProfile> date = nullptr;
    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles = { date };
    int32_t userId = 100;
    auto ret = advancedNotificationService_->AddDoNotDisturbProfiles(profiles, userId);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name      : ANS_AddDoNotDisturbProfiles_0600
 * @tc.desc      : Test AddDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, ANS_AddDoNotDisturbProfiles_0600, Function | SmallTest | Level1)
{
    bool isOsAccountExists = false;
    OHOS::AccountSA::OsAccountManager::IsOsAccountExists(0, isOsAccountExists);
    MockIsOsAccountExists(false);
    int32_t userId = -99;
    sptr<NotificationDoNotDisturbProfile> date = nullptr;
    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles = { date };
    auto ret = advancedNotificationService_->AddDoNotDisturbProfiles(profiles, userId);
    EXPECT_EQ(ret, (int)ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
    MockIsOsAccountExists(isOsAccountExists);
}

/**
 * @tc.name      : ANS_AddDoNotDisturbProfiles_0700
 * @tc.desc      : Test AddDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, ANS_AddDoNotDisturbProfiles_0700, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(true, 100);
    sptr<NotificationDoNotDisturbProfile> date = nullptr;
    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles = { date };
    auto ret = advancedNotificationService_->AddDoNotDisturbProfiles(profiles);
    EXPECT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name      : ANS_AddDoNotDisturbProfiles_0800
 * @tc.desc      : Test AddDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, ANS_AddDoNotDisturbProfiles_0800, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(false, 0);
    sptr<NotificationDoNotDisturbProfile> date = nullptr;
    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles = { date };
    auto ret = advancedNotificationService_->AddDoNotDisturbProfiles(profiles);
    EXPECT_EQ(ret, (int)ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
    MockQueryForgroundOsAccountId(true, 0);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_03700
 * @tc.name      : ANS_Delete_0100
 * @tc.desc      : Test Delete function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_03700, Function | SmallTest | Level1)
{
    const std::string key = "key";
    ASSERT_EQ((int)advancedNotificationService_->Delete(key, NotificationConstant::CANCEL_REASON_DELETE),
              (int)ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_03800
 * @tc.name      : ANS_DeleteByBundle_0100
 * @tc.desc      : Test DeleteByBundle function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_03800, Function | SmallTest | Level1)
{
    ASSERT_EQ(advancedNotificationService_->DeleteByBundle(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID)),
        ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_03900
 * @tc.name      : ANS_DeleteAll_0100
 * @tc.desc      : Test DeleteAll function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_03900, Function | SmallTest | Level1)
{
    ASSERT_EQ(advancedNotificationService_->DeleteAll(), ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_04000
 * @tc.name      : ANS_GetSlotsByBundle_0100
 * @tc.desc      : Test GetSlotsByBundle function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_04000, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    std::vector<sptr<NotificationSlot>> slots;
    ASSERT_EQ(advancedNotificationService_->GetSlotsByBundle(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID), slots),
        ERR_OK);
    ASSERT_EQ(slots.size(), (size_t)1);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_04200
 * @tc.name      : ANS_AddDoNotDisturbProfiles_0100
 * @tc.desc      : Test AddDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_04200, Function | SmallTest | Level1)
{
    sptr<NotificationDoNotDisturbProfile> date = nullptr;
    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles = { date };
    auto ret = advancedNotificationService_->RemoveDoNotDisturbProfiles(profiles);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_04300
 * @tc.name      : ANS_AddDoNotDisturbProfiles_0100
 * @tc.desc      : Test AddDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_04300, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request(new NotificationRequest());
    std::string bundleName = "bundleName";
    advancedNotificationService_->SetAgentNotification(request, bundleName);
    EXPECT_TRUE(advancedNotificationService_ != nullptr);
}

/**
 * @tc.number    : SetAgentNotification_0200
 * @tc.name      : SetAgentNotification_0200
 * @tc.desc      : Test AddDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, SetAgentNotification_0200, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(false, 0);
    sptr<NotificationRequest> request(new NotificationRequest());
    std::string bundleName = "bundleName";
    advancedNotificationService_->SetAgentNotification(request, bundleName);
    ASSERT_NE(request->GetOwnerBundleName(), bundleName);
    MockQueryForgroundOsAccountId(true, 0);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_04400
 * @tc.name      : ANS_AddDoNotDisturbProfiles_0100
 * @tc.desc      : Test AddDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_04400, Function | SmallTest | Level1)
{
    std::string enable = "enable";
    auto ret = advancedNotificationService_->GetUnifiedGroupInfoFromDb(enable);
    ASSERT_EQ(ret, 0);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_05100
 * @tc.name      : ANS_AddSlots_0100
 * @tc.desc      : Test AddSlots function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_05100, Function | SmallTest | Level1)
{
    MockSystemApp();
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot0 = new NotificationSlot(NotificationConstant::OTHER);
    sptr<NotificationSlot> slot1 = new NotificationSlot(NotificationConstant::OTHER);
    slots.push_back(slot0);
    slots.push_back(slot1);
    ASSERT_EQ(advancedNotificationService_->AddSlots(slots), ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_05200
 * @tc.name      : ANS_RemoveSlotByType_0100
 * @tc.desc      : Test RemoveSlotByType function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_05200, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    ASSERT_EQ(advancedNotificationService_->RemoveSlotByType(NotificationConstant::OTHER), ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_05300
 * @tc.name      : ANS_RemoveSlotByType_0200
 * @tc.desc      : Test RemoveSlotByType function when no type
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_05300, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    ASSERT_EQ((int)advancedNotificationService_->RemoveSlotByType(NotificationConstant::CUSTOM), 0);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_05600
 * @tc.name      : ANS_GetSlot_0100
 * @tc.desc      : Test GetSlot function for data
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_05600, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::OTHER);
    sptr<NotificationSlot> slot0 = new NotificationSlot(NotificationConstant::OTHER);
    slots.push_back(slot0);
    advancedNotificationService_->AddSlots(slots);
    ASSERT_EQ((int)advancedNotificationService_->GetSlotByType(NotificationConstant::OTHER, slot), ERR_OK);
    ASSERT_EQ(slot->GetName(), slot0->GetName());
    ASSERT_EQ(slot->GetId(), slot0->GetId());
    ASSERT_EQ(slot->GetLevel(), slot0->GetLevel());
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_05900
 * @tc.name      : ANS_SetNotificationBadgeNum_0100
 * @tc.desc      : Test SetNotificationBadgeNum function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_05900, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    ASSERT_EQ((int)advancedNotificationService_->SetNotificationBadgeNum(2), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_06000
 * @tc.name      : ANS_GetBundleImportance_0100
 * @tc.desc      : Test GetBundleImportance function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_06000, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    int importance = 0;
    ASSERT_EQ((int)advancedNotificationService_->GetBundleImportance(importance), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_06300
 * @tc.name      : ANS_UpdateSlots_0100
 * @tc.desc      : Test UpdateSlots function when no slot
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_06300, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot0 = new NotificationSlot(NotificationConstant::OTHER);
    slots.push_back(slot0);
    ASSERT_EQ((int)advancedNotificationService_->UpdateSlots(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID), slots),
        (int)ERR_ANS_INNER_PREFERENCES_NOTIFICATION_SLOT_TYPE_NOT_EXIST);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_06400
 * @tc.name      : ANS_UpdateSlots_0200
 * @tc.desc      : Test UpdateSlots function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_06400, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationSlot>> slots;
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    sptr<NotificationSlot> slot0 = new NotificationSlot(NotificationConstant::OTHER);
    slots.push_back(slot0);
    ASSERT_EQ((int)advancedNotificationService_->UpdateSlots(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID), slots),
        (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_06800
 * @tc.name      : ANS_SetShowBadgeEnabledForBundle_0100
 * @tc.desc      : Test the SetShowBadgeEnabledForBundle function when the parameter is wrong
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_06800, Function | SmallTest | Level1)
{
    ASSERT_EQ(advancedNotificationService_->SetShowBadgeEnabledForBundle(
                  new NotificationBundleOption("", SYSTEM_APP_UID), true),
        (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_069001
 * @tc.name      : ANS_GetShowBadgeEnabledForBundle_0100
 * @tc.desc      : Test GetShowBadgeEnabledForBundle function when no bundle
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_069001, Function | SmallTest | Level1)
{
    bool allow = false;
    ASSERT_EQ((int)advancedNotificationService_->GetShowBadgeEnabledForBundle(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID), allow),
        (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_070001
 * @tc.name      : ANS_GetActiveNotifications_0100
 * @tc.desc      : Test GetActiveNotifications function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_070001, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationRequest>> notifications;
    ASSERT_EQ((int)advancedNotificationService_->GetActiveNotifications(notifications, ""), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_07800
 * @tc.name      : ANS_Delete_0100
 * @tc.desc      : Test Delete function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_07800, Function | SmallTest | Level1)
{
    const std::string key = "key";
    ASSERT_EQ((int)advancedNotificationService_->Delete(key, NotificationConstant::CANCEL_REASON_DELETE),
              (int)ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_07900
 * @tc.name      : ANS_DeleteByBundle_0100
 * @tc.desc      : Test DeleteByBundle function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_07900, Function | SmallTest | Level1)
{
    ASSERT_EQ(advancedNotificationService_->DeleteByBundle(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID)),
        ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_08000
 * @tc.name      : ANS_DeleteAll_0100
 * @tc.desc      : Test DeleteAll function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_08000, Function | SmallTest | Level1)
{
    ASSERT_EQ(advancedNotificationService_->DeleteAll(), ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_08300
 * @tc.name      : ANS_Subscribe_0100
 * @tc.desc      : Test Subscribe function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_08300, Function | SmallTest | Level1)
{
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    EXPECT_EQ((int)advancedNotificationService_->Subscribe(subscriber->GetImpl(), info, subscriber->subscribedFlags_),
        (int)ERR_OK);
    ASSERT_EQ((int)advancedNotificationService_->Subscribe(nullptr, info, subscriber->subscribedFlags_),
        (int)ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ((int)advancedNotificationService_->Unsubscribe(subscriber->GetImpl(), nullptr), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000010
 * @tc.name      : ANS_SubscribeNotification_0100
 * @tc.desc      : Test Subscribe function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000010, Function | SmallTest | Level1)
{
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    EXPECT_EQ((int)advancedNotificationService_->SubscribeNotification(subscriber->GetImpl(),
        subscriber->subscribedFlags_), (int)ERR_OK);
    ASSERT_EQ((int)advancedNotificationService_->SubscribeNotification(nullptr, info, subscriber->subscribedFlags_),
        (int)ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ((int)advancedNotificationService_->Unsubscribe(subscriber->GetImpl(), nullptr), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000020
 * @tc.name      : ANS_SubscribeNotification_0200
 * @tc.desc      : Test Subscribe function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000020, Function | SmallTest | Level1)
{
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    EXPECT_EQ((int)advancedNotificationService_->SubscribeNotification(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_OK);
    EXPECT_EQ((int)advancedNotificationService_->Unsubscribe(subscriber->GetImpl(), nullptr), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000030
 * @tc.name      : ANS_SubscribeNotification_0300
 * @tc.desc      : Test Subscribe function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000030, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    EXPECT_EQ((int)advancedNotificationService_->SubscribeNotification(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000040
 * @tc.name      : ANS_SubscribeNotification_0400
 * @tc.desc      : Test Subscribe function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000040, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    EXPECT_EQ((int)advancedNotificationService_->SubscribeNotification(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000050
 * @tc.name      : ANS_Subscribe_0500
 * @tc.desc      : Test Subscribe with userId 0 passes through without account existence check
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000050, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    constexpr int32_t systemUserId = 0;
    MockIsOsAccountExists(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(systemUserId);
    EXPECT_EQ((int)advancedNotificationService_->Subscribe(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_OK);
    EXPECT_EQ((int)advancedNotificationService_->Unsubscribe(subscriber->GetImpl(), info), (int)ERR_OK);
    MockIsOsAccountExists(true);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000060
 * @tc.name      : ANS_SubscribeNotification_0600
 * @tc.desc      : Test SubscribeNotification with userId 0 passes through without account check
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000060, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    constexpr int32_t systemUserId = 0;
    MockIsOsAccountExists(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(systemUserId);
    EXPECT_EQ((int)advancedNotificationService_->SubscribeNotification(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_OK);
    EXPECT_EQ((int)advancedNotificationService_->Unsubscribe(subscriber->GetImpl(), info), (int)ERR_OK);
    MockIsOsAccountExists(true);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000070
 * @tc.name      : ANS_Subscribe_0700
 * @tc.desc      : Test Subscribe with appUserId SUBSCRIBE_USER_ALL skips account existence check
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000070, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    MockIsOsAccountExists(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(SUBSCRIBE_USER_ALL);
    EXPECT_EQ((int)advancedNotificationService_->Subscribe(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_OK);
    EXPECT_EQ((int)advancedNotificationService_->Unsubscribe(subscriber->GetImpl(), info), (int)ERR_OK);
    MockIsOsAccountExists(true);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000080
 * @tc.name      : ANS_SubscribeNotification_0800
 * @tc.desc      : Test SubscribeNotification with appUserId SUBSCRIBE_USER_ALL skips account check
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000080, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    MockIsOsAccountExists(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(SUBSCRIBE_USER_ALL);
    EXPECT_EQ((int)advancedNotificationService_->SubscribeNotification(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_OK);
    EXPECT_EQ((int)advancedNotificationService_->Unsubscribe(subscriber->GetImpl(), info), (int)ERR_OK);
    MockIsOsAccountExists(true);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000090
 * @tc.name      : ANS_Subscribe_0900
 * @tc.desc      : Test Subscribe with appUserId SUBSCRIBE_USER_INIT skips account existence check
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000090, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    MockIsOsAccountExists(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(SUBSCRIBE_USER_INIT);
    EXPECT_EQ((int)advancedNotificationService_->Subscribe(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_OK);
    EXPECT_EQ((int)advancedNotificationService_->Unsubscribe(subscriber->GetImpl(), info), (int)ERR_OK);
    MockIsOsAccountExists(true);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000100
 * @tc.name      : ANS_SubscribeNotification_1000
 * @tc.desc      : Test SubscribeNotification with appUserId SUBSCRIBE_USER_INIT skips account check
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000100, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    MockIsOsAccountExists(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(SUBSCRIBE_USER_INIT);
    EXPECT_EQ((int)advancedNotificationService_->SubscribeNotification(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_OK);
    EXPECT_EQ((int)advancedNotificationService_->Unsubscribe(subscriber->GetImpl(), info), (int)ERR_OK);
    MockIsOsAccountExists(true);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000110
 * @tc.name      : ANS_Subscribe_1100
 * @tc.desc      : Test Subscribe with a nonexistent user still checks account existence
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000110, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    constexpr int32_t nonexistentUserId = 102;
    MockIsOsAccountExists(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(nonexistentUserId);
    EXPECT_EQ((int)advancedNotificationService_->Subscribe(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_ANS_INNER_USER_NOT_EXIST);
    MockIsOsAccountExists(true);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000120
 * @tc.name      : ANS_SubscribeNotification_1200
 * @tc.desc      : Test SubscribeNotification with a nonexistent user still checks account existence
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000120, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    constexpr int32_t nonexistentUserId = 102;
    MockIsOsAccountExists(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(nonexistentUserId);
    EXPECT_EQ((int)advancedNotificationService_->SubscribeNotification(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_ANS_INNER_USER_NOT_EXIST);
    MockIsOsAccountExists(true);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000130
 * @tc.name      : ANS_Subscribe_1300
 * @tc.desc      : Test Subscribe with an existing user passes account existence check
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000130, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    constexpr int32_t existingUserId = 100;
    MockIsOsAccountExists(true);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(existingUserId);
    EXPECT_EQ((int)advancedNotificationService_->Subscribe(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_OK);
    EXPECT_EQ((int)advancedNotificationService_->Unsubscribe(subscriber->GetImpl(), info), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000140
 * @tc.name      : ANS_SubscribeNotification_1400
 * @tc.desc      : Test SubscribeNotification with an existing user passes account existence check
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000140, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    constexpr int32_t existingUserId = 100;
    MockIsOsAccountExists(true);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(existingUserId);
    EXPECT_EQ((int)advancedNotificationService_->SubscribeNotification(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_OK);
    EXPECT_EQ((int)advancedNotificationService_->Unsubscribe(subscriber->GetImpl(), info), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000150
 * @tc.name      : ANS_Subscribe_1500
 * @tc.desc      : Test Subscribe with non-keyword system-range user 5 still checks account existence
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000150, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    constexpr int32_t systemRangeUserId = 5;
    MockIsOsAccountExists(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(systemRangeUserId);
    EXPECT_EQ((int)advancedNotificationService_->Subscribe(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_ANS_INNER_USER_NOT_EXIST);
    MockIsOsAccountExists(true);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000160
 * @tc.name      : ANS_SubscribeNotification_1600
 * @tc.desc      : Test SubscribeNotification with non-keyword system-range user 5 checks account
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000160, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    constexpr int32_t systemRangeUserId = 5;
    MockIsOsAccountExists(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(systemRangeUserId);
    EXPECT_EQ((int)advancedNotificationService_->SubscribeNotification(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_ANS_INNER_USER_NOT_EXIST);
    MockIsOsAccountExists(true);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000170
 * @tc.name      : ANS_Subscribe_1700
 * @tc.desc      : Test Subscribe with system-range user 5 passes when the account exists
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000170, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    constexpr int32_t systemRangeUserId = 5;
    MockIsOsAccountExists(true);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(systemRangeUserId);
    EXPECT_EQ((int)advancedNotificationService_->Subscribe(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_OK);
    EXPECT_EQ((int)advancedNotificationService_->Unsubscribe(subscriber->GetImpl(), info), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000180
 * @tc.name      : ANS_SubscribeNotification_1800
 * @tc.desc      : Test SubscribeNotification with system-range user 5 passes when the account exists
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000180, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    constexpr int32_t systemRangeUserId = 5;
    MockIsOsAccountExists(true);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(systemRangeUserId);
    EXPECT_EQ((int)advancedNotificationService_->SubscribeNotification(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_OK);
    EXPECT_EQ((int)advancedNotificationService_->Unsubscribe(subscriber->GetImpl(), info), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000190
 * @tc.name      : ANS_Subscribe_1900
 * @tc.desc      : Test Subscribe with invalid negative appUserId -3 still checks account existence
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000190, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    constexpr int32_t invalidUserId = -3;
    MockIsOsAccountExists(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(invalidUserId);
    EXPECT_EQ((int)advancedNotificationService_->Subscribe(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_ANS_INNER_USER_NOT_EXIST);
    MockIsOsAccountExists(true);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000200
 * @tc.name      : ANS_Subscribe_2000
 * @tc.desc      : Test Subscribe with null info skips appUserId validation
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000200, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    auto subscriber = new TestAnsSubscriber();
    EXPECT_EQ((int)advancedNotificationService_->Subscribe(subscriber->GetImpl(), nullptr,
        subscriber->subscribedFlags_), (int)ERR_OK);
    EXPECT_EQ((int)advancedNotificationService_->Unsubscribe(subscriber->GetImpl(), nullptr), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000210
 * @tc.name      : ANS_SubscribeNotification_2100
 * @tc.desc      : Test SubscribeNotification with null info skips appUserId validation
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000210, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    auto subscriber = new TestAnsSubscriber();
    EXPECT_EQ((int)advancedNotificationService_->SubscribeNotification(subscriber->GetImpl(), nullptr,
        subscriber->subscribedFlags_), (int)ERR_OK);
    EXPECT_EQ((int)advancedNotificationService_->Unsubscribe(subscriber->GetImpl(), nullptr), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000220
 * @tc.name      : ANS_Subscribe_2200
 * @tc.desc      : Test Subscribe from a non-system app returns non-system app error
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000220, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    EXPECT_EQ((int)advancedNotificationService_->Subscribe(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_ANS_INNER_NON_SYSTEM_APP);
    MockIsSystemApp(true);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000230
 * @tc.name      : ANS_Subscribe_2300
 * @tc.desc      : Test Subscribe without notification controller permission returns permission denied
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000230, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    EXPECT_EQ((int)advancedNotificationService_->Subscribe(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_ANS_INNER_PERMISSION_DENIED);
    MockIsVerfyPermisson(true);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000240
 * @tc.name      : ANS_Subscribe_2400
 * @tc.desc      : Test Subscribe returns invalid param when resolving current user fails in AddSubscriber
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000240, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    MockGetOsAccountLocalIdFromUid(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(SUBSCRIBE_USER_INIT);
    EXPECT_EQ((int)advancedNotificationService_->Subscribe(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_ANS_INNER_INVALID_PARAM);
    MockGetOsAccountLocalIdFromUid(true);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_000250
 * @tc.name      : ANS_SubscribeNotification_2500
 * @tc.desc      : Test SubscribeNotification returns invalid param when resolving current user fails
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_000250, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(true);
    MockGetOsAccountLocalIdFromUid(false);
    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    info->AddAppUserId(SUBSCRIBE_USER_INIT);
    EXPECT_EQ((int)advancedNotificationService_->SubscribeNotification(subscriber->GetImpl(), info,
        subscriber->subscribedFlags_), (int)ERR_ANS_INNER_INVALID_PARAM);
    MockGetOsAccountLocalIdFromUid(true);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_086001
 * @tc.name      : ANS_GetShowBadgeEnabledForBundle_0200
 * @tc.desc      : Test GetShowBadgeEnabledForBundle function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_086001, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    ASSERT_EQ((int)advancedNotificationService_->SetShowBadgeEnabledForBundle(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID), true),
        (int)ERR_OK);
    bool allow = false;
    ASSERT_EQ((int)advancedNotificationService_->GetShowBadgeEnabledForBundle(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID), allow),
        (int)ERR_OK);
    EXPECT_TRUE(allow);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_08700
 * @tc.name      : ANS_GetSlotByType_0100
 * @tc.desc      : Test GetSlotByType function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_08700, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::OTHER);
    ASSERT_EQ((int)advancedNotificationService_->GetSlotByType(NotificationConstant::OTHER, slot), (int)ERR_OK);
    ASSERT_EQ(slot->GetType(), NotificationConstant::SlotType::OTHER);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_090001
 * @tc.name      : ANS_GetAllActiveNotifications_0100
 * @tc.desc      : Test GetAllActiveNotifications function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_090001, Function | SmallTest | Level1)
{
    std::vector<sptr<Notification>> notifications;
    ASSERT_EQ(advancedNotificationService_->GetAllActiveNotifications(notifications), ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_09200
 * @tc.name      : ANS_SetNotificationsEnabledForAllBundles_0200
 * @tc.desc      : Test SetNotificationsEnabledForAllBundles function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_09200, Function | SmallTest | Level1)
{
    ASSERT_EQ(
        (int)advancedNotificationService_->SetNotificationsEnabledForAllBundles(std::string(), true), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_09300
 * @tc.name      : ANS_SetNotificationsEnabledForSpecialBundle_0100
 * @tc.desc      : Test SetNotificationsEnabledForSpecialBundle function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_09300, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    std::vector<sptr<Notification>> notifications;
    ASSERT_EQ((int)advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(
                  std::string(), new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID), true),
        (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_09500
 * @tc.name      : ANS_IsAllowedNotify_0100
 * @tc.desc      : Test IsAllowedNotify function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_09500, Function | SmallTest | Level1)
{
    ASSERT_EQ(
        (int)advancedNotificationService_->SetNotificationsEnabledForAllBundles(std::string(), true), (int)ERR_OK);
    bool allowed = false;
    ASSERT_EQ((int)advancedNotificationService_->IsAllowedNotify(allowed), (int)ERR_OK);
    EXPECT_TRUE(allowed);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_09600
 * @tc.name      : ANS_IsAllowedNotifySelf_0100
 * @tc.desc      : Test IsAllowedNotifySelf function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_09600, Function | SmallTest | Level1)
{
    MockSystemApp();
    ASSERT_EQ(
        (int)advancedNotificationService_->SetNotificationsEnabledForAllBundles(std::string(), true), (int)ERR_OK);
    bool allowed = false;
    ASSERT_EQ((int)advancedNotificationService_->IsAllowedNotifySelf(allowed), (int)ERR_OK);
#ifdef ANS_DISABLE_FA_MODEL
    EXPECT_FALSE(allowed);
#else
    EXPECT_TRUE(allowed);
#endif
}

/**
 * @tc.name      : ANS_IsAllowedNotifySelf_0200
 * @tc.desc      : Test IsAllowedNotifySelf function
 */
HWTEST_F(AdvancedNotificationServiceTest, IsAllowedNotifySelf_0200, Function | SmallTest | Level1)
{
    MockSystemApp();
    bool allowed = false;
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    ASSERT_EQ((int)NotificationPreferences::GetInstance()->SetNotificationsEnabled(100, true), (int)ERR_OK);
    ASSERT_EQ((int)NotificationPreferences::GetInstance()->SetNotificationsEnabledForBundle(bundleOption,
        static_cast<NotificationConstant::SWITCH_STATE>(0)), (int)ERR_OK);
    ASSERT_EQ((int)advancedNotificationService_->IsAllowedNotifySelf(bundleOption, allowed), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_09700
 * @tc.name      : ANS_IsSpecialBundleAllowedNotify_0100
 * @tc.desc      : Test IsSpecialBundleAllowedNotify function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_09700, Function | SmallTest | Level1)
{
    ASSERT_EQ(
        (int)advancedNotificationService_->SetNotificationsEnabledForAllBundles(std::string(), true), (int)ERR_OK);
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    bool allowed = true;
    ASSERT_EQ((int)advancedNotificationService_->IsSpecialBundleAllowedNotify(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID), allowed),
        (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_09800
 * @tc.name      : ANS_IsSpecialBundleAllowedNotify_0200
 * @tc.desc      : Test IsSpecialBundleAllowedNotify function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_09800, Function | SmallTest | Level1)
{
    ASSERT_EQ(
        (int)advancedNotificationService_->SetNotificationsEnabledForAllBundles(std::string(), true), (int)ERR_OK);
    std::vector<sptr<Notification>> notifications;
    bool allowed = true;
    ASSERT_EQ((int)advancedNotificationService_->IsSpecialBundleAllowedNotify(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID), allowed),
        (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_09900
 * @tc.name      : ANS_GetSlotsByBundle_0200
 * @tc.desc      : Test GetSlotsByBundle function when no bundle
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_09900, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationSlot>> slots;
    ASSERT_EQ((int)advancedNotificationService_->GetSlotsByBundle(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID), slots),
        (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_10500
 * @tc.name      : ANS_SetDisturbMode_10500
 * @tc.desc      : Test SetDisturbMode function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_10500, Function | SmallTest | Level1)
{
    sptr<NotificationDoNotDisturbDate> date =
        new NotificationDoNotDisturbDate(NotificationConstant::DoNotDisturbType::NONE, 0, 0);
    ASSERT_EQ((int)advancedNotificationService_->SetDoNotDisturbDate(date), (int)ERR_OK);

    std::chrono::system_clock::time_point timePoint = std::chrono::system_clock::now();
    auto beginDuration = std::chrono::duration_cast<std::chrono::milliseconds>(timePoint.time_since_epoch());
    int64_t beginDate = beginDuration.count();
    timePoint += std::chrono::hours(1);
    auto endDuration = std::chrono::duration_cast<std::chrono::milliseconds>(timePoint.time_since_epoch());
    int64_t endDate = endDuration.count();
    date = new NotificationDoNotDisturbDate(NotificationConstant::DoNotDisturbType::ONCE, beginDate, endDate);
    ASSERT_EQ((int)advancedNotificationService_->SetDoNotDisturbDate(date), (int)ERR_OK);

    timePoint = std::chrono::system_clock::now();
    beginDuration = std::chrono::duration_cast<std::chrono::milliseconds>(timePoint.time_since_epoch());
    beginDate = beginDuration.count();
    timePoint += std::chrono::hours(1);
    endDuration = std::chrono::duration_cast<std::chrono::milliseconds>(timePoint.time_since_epoch());
    endDate = endDuration.count();
    date = new NotificationDoNotDisturbDate(NotificationConstant::DoNotDisturbType::DAILY, beginDate, endDate);
    ASSERT_EQ((int)advancedNotificationService_->SetDoNotDisturbDate(date), (int)ERR_OK);

    timePoint = std::chrono::system_clock::now();
    beginDuration = std::chrono::duration_cast<std::chrono::milliseconds>(timePoint.time_since_epoch());
    beginDate = beginDuration.count();
    timePoint += std::chrono::hours(1);
    endDuration = std::chrono::duration_cast<std::chrono::milliseconds>(timePoint.time_since_epoch());
    endDate = endDuration.count();
    date = new NotificationDoNotDisturbDate(NotificationConstant::DoNotDisturbType::CLEARLY, beginDate, endDate);
    ASSERT_EQ((int)advancedNotificationService_->SetDoNotDisturbDate(date), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_10600
 * @tc.name      : ANS_GetDisturbMode_10600
 * @tc.desc      : Test GetDisturbMode function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_10600, Function | SmallTest | Level1)
{
    sptr<NotificationDoNotDisturbDate> date =
        new NotificationDoNotDisturbDate(NotificationConstant::DoNotDisturbType::NONE, 0, 0);

    ASSERT_EQ((int)advancedNotificationService_->SetDoNotDisturbDate(date), (int)ERR_OK);

    sptr<NotificationDoNotDisturbDate> result = nullptr;
    ASSERT_EQ((int)advancedNotificationService_->GetDoNotDisturbDate(result), (int)ERR_OK);
    ASSERT_NE(result, nullptr);
    ASSERT_EQ(result->GetDoNotDisturbType(), NotificationConstant::DoNotDisturbType::NONE);
    ASSERT_EQ(result->GetBeginDate(), 0);
    ASSERT_EQ(result->GetEndDate(), 0);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_10800
 * @tc.name      : ANS_GetDisturbMode_10800
 * @tc.desc      : Test GetDisturbMode function
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_10800, Function | SmallTest | Level1)
{
    std::chrono::system_clock::time_point timePoint = std::chrono::system_clock::now();
    timePoint = std::chrono::time_point_cast<std::chrono::minutes>(timePoint);
    timePoint += std::chrono::hours(1);
    auto beginDuration = std::chrono::duration_cast<std::chrono::milliseconds>(timePoint.time_since_epoch());
    int64_t beginDate = beginDuration.count();
    timePoint += std::chrono::hours(1);
    auto endDuration = std::chrono::duration_cast<std::chrono::milliseconds>(timePoint.time_since_epoch());
    int64_t endDate = endDuration.count();

    sptr<NotificationDoNotDisturbDate> date =
        new NotificationDoNotDisturbDate(NotificationConstant::DoNotDisturbType::DAILY, beginDate, endDate);

    ASSERT_EQ((int)advancedNotificationService_->SetDoNotDisturbDate(date), (int)ERR_OK);
    sptr<NotificationDoNotDisturbDate> result = nullptr;
    ASSERT_EQ((int)advancedNotificationService_->GetDoNotDisturbDate(result), (int)ERR_OK);
    ASSERT_NE(result, nullptr);
    ASSERT_EQ(result->GetDoNotDisturbType(), NotificationConstant::DoNotDisturbType::DAILY);
    ASSERT_EQ(result->GetBeginDate(), beginDate);
    ASSERT_EQ(result->GetEndDate(), endDate);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_12900
 * @tc.name      : ANS_HasNotificationPolicyAccessPermission_0100
 * @tc.desc      : Test HasNotificationPolicyAccessPermission function when the result is ERR_OK
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_12900, Function | SmallTest | Level1)
{
    bool granted = true;
    ASSERT_EQ(advancedNotificationService_->HasNotificationPolicyAccessPermission(granted), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_130001
 * @tc.name      : ANS_GetShowBadgeEnabled_0100
 * @tc.desc      : Test GetShowBadgeEnabled function when the result is ERR_OK
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_130001, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    sptr<NotificationRequest> req = new NotificationRequest();
    EXPECT_NE(req, nullptr);
    bool enabled = false;
    ASSERT_EQ(advancedNotificationService_->GetShowBadgeEnabled(enabled), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_13100
 * @tc.name      : ANS_RequestEnableNotification_0100
 * @tc.desc      : Test whether to pop dialog
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_13100, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    sptr<NotificationRequest> req = new NotificationRequest();
    EXPECT_NE(req, nullptr);
    std::string deviceId = "DeviceId";
    sptr<IAnsDialogCallback> callback = nullptr;
    sptr<IRemoteObject> callerToken = nullptr;
    ASSERT_EQ(advancedNotificationService_->RequestEnableNotification(deviceId, callback, callerToken),
        (int)ERR_ANS_INNER_INVALID_PARAM);
}
#ifdef ANM_SUPPORT_DUMP
/**
 * @tc.number    : AdvancedNotificationServiceTest_13600
 * @tc.name      : ANS_ActiveNotificationDump_0100
 * @tc.desc      : Test ActiveNotificationDump function when the result is ERR_OK
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_13600, Function | SmallTest | Level1)
{
    std::string bundle = "Bundle";
    int32_t userId = 2;
    std::vector<std::string> dumpInfo;
    ASSERT_EQ(advancedNotificationService_->ActiveNotificationDump(bundle, userId, 0, dumpInfo), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_13700
 * @tc.name      : ANS_RecentNotificationDump_0100
 * @tc.desc      : Test RecentNotificationDump function when the result is ERR_OK
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_13700, Function | SmallTest | Level1)
{
    std::string bundle = "Bundle";
    int32_t userId = 3;
    std::vector<std::string> dumpInfo;
    ASSERT_EQ(advancedNotificationService_->RecentNotificationDump(bundle, userId, 0, dumpInfo), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_13800
 * @tc.name      : ANS_SetRecentNotificationCount_0100
 * @tc.desc      : Test SetRecentNotificationCount function when the result is ERR_OK
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_13800, Function | SmallTest | Level1)
{
    std::string arg = "Arg";
    ASSERT_EQ(advancedNotificationService_->SetRecentNotificationCount(arg), (int)ERR_OK);
}
#endif

/**
 * @tc.number    : AdvancedNotificationServiceTest_13900
 * @tc.name      : ANS_RemoveAllSlots_0100
 * @tc.desc      : Test RemoveAllSlots function when the result is ERR_OK
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_13900, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    sptr<NotificationRequest> req = new NotificationRequest();
    EXPECT_NE(req, nullptr);
    ASSERT_EQ(advancedNotificationService_->RemoveAllSlots(), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_14200
 * @tc.name      : ANS_DoesSupportDoNotDisturbMode_0100
 * @tc.desc      : Test DoesSupportDoNotDisturbMode function when the result is ERR_OK
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_14200, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    sptr<NotificationRequest> req = new NotificationRequest();
    EXPECT_NE(req, nullptr);
    bool doesSupport = true;
    ASSERT_EQ(advancedNotificationService_->DoesSupportDoNotDisturbMode(doesSupport), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_14300
 * @tc.name      : ANS_IsDistributedEnabled_0100
 * @tc.desc      : Test IsDistributedEnabled function when the result is ERR_OK
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_14300, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    sptr<NotificationRequest> req = new NotificationRequest();
    EXPECT_NE(req, nullptr);
    bool enabled = true;
    int32_t ret = advancedNotificationService_->IsDistributedEnabled(enabled);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    ASSERT_EQ(ret, ERR_OK);
#else
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_OPERATION);
#endif
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_14400
 * @tc.name      : ANS_EnableDistributed_0100
 * @tc.desc      : Test EnableDistributed function when the result is ERR_OK
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_14400, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    sptr<NotificationRequest> req = new NotificationRequest();
    EXPECT_NE(req, nullptr);
    bool enabled = true;
    int32_t ret = advancedNotificationService_->EnableDistributed(enabled);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    ASSERT_EQ(ret, ERR_OK);
#else
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_OPERATION);
#endif
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_14600
 * @tc.name      : ANS_EnableDistributedSelf_0100
 * @tc.desc      : Test EnableDistributedSelf function when the result is ERR_OK
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_14600, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    sptr<NotificationRequest> req = new NotificationRequest();
    EXPECT_NE(req, nullptr);
    bool enabled = true;
    int32_t ret = advancedNotificationService_->EnableDistributedSelf(enabled);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    ASSERT_EQ(ret, ERR_OK);
#else
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_OPERATION);
#endif
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_14800
 * @tc.name      : ANS_IsSpecialUserAllowedNotify_0100
 * @tc.desc      : Test IsSpecialUserAllowedNotify function when the result is ERR_ANS_INNER_INVALID_PARAM
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_14800, Function | SmallTest | Level1)
{
    int32_t userId = 3;
    bool allowed = true;
    ASSERT_EQ(advancedNotificationService_->IsSpecialUserAllowedNotify(userId, allowed),
        (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_14900
 * @tc.name      : ANS_SetNotificationsEnabledByUser_0100
 * @tc.desc      : Test SetNotificationsEnabledByUser function when the result is ERR_OK
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_14900, Function | SmallTest | Level1)
{
    int32_t userId = 3;
    bool enabled = true;
    ASSERT_EQ(advancedNotificationService_->SetNotificationsEnabledByUser(userId, enabled), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_15000
 * @tc.name      : ANS_GetDoNotDisturbDate_0100
 * @tc.desc      : Test GetDoNotDisturbDate function when the result is ERR_OK
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_15000, Function | SmallTest | Level1)
{
    int32_t userId = 3;
    sptr<NotificationDoNotDisturbDate> date = nullptr;
    ASSERT_EQ(advancedNotificationService_->GetDoNotDisturbDate(userId, date), (int)ERR_OK);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_15200
 * @tc.name      : ANS_GetHasPoppedDialog_0100
 * @tc.desc      : Test GetHasPoppedDialog function when the result is ERR_ANS_INNER_INVALID_PARAM
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_15200, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundleOption = nullptr;
    bool hasPopped = true;
    ASSERT_EQ(advancedNotificationService_->GetHasPoppedDialog(bundleOption, hasPopped),
        (int)ERR_ANS_INNER_INVALID_PARAM);
}
#ifdef ANM_SUPPORT_DUMP
/**
 * @tc.number    : AdvancedNotificationServiceTest_15300
 * @tc.name      : ANS_ShellDump_0100
 * @tc.desc      : Test ShellDump function when the result is ERR_ANS_INNER_INVALID_PARAM
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_15300, Function | SmallTest | Level1)
{
    std::string cmd = "CMD";
    std::string bundle = "Bundle";
    int32_t userId = 4;
    std::vector<std::string> dumpInfo;
    ASSERT_EQ(advancedNotificationService_->ShellDump(cmd, bundle, userId, 0, dumpInfo),
        (int)ERR_ANS_INNER_INVALID_PARAM);
    ASSERT_EQ(advancedNotificationService_->ShellDump("active", bundle, userId, 0, dumpInfo), (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->ShellDump("recent", bundle, userId, 0, dumpInfo), (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->ShellDump("setRecentCount 2", bundle, userId, 0, dumpInfo), (int)ERR_OK);
}

/**
 * @tc.number    : ANS_ShellDump_0200
 * @tc.name      : ANS_ShellDump
 * @tc.desc      : Test ShellDump function when the result is ERR_ANS_INNER_INVALID_PARAM
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, ANS_ShellDump_0200, Function | SmallTest | Level1)
{
    std::string cmd = "CMD";
    std::string bundle = "Bundle";
    int32_t userId = 4;
    std::vector<std::string> dumpInfo;
    AdvancedNotificationService ans;
    ans.notificationSvrQueue_ = nullptr;
    ASSERT_EQ(ans.ShellDump(cmd, bundle, userId, 0, dumpInfo), (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_15400
 * @tc.name      : ANS_Dump_0100
 * @tc.desc      : Test Dump function when the result is ERR_OK
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_15400, Function | SmallTest | Level1)
{
    int fd = 1;
    std::vector<std::u16string> args;
    ASSERT_EQ(advancedNotificationService_->Dump(fd, args), (int)ERR_OK);
}
#endif
/**
 * @tc.number    : AdvancedNotificationServiceTest_15700
 * @tc.name      : PrepareNotificationRequest_0100
 * @tc.desc      : Test PrepareNotificationRequest function when notification is agent.
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_15700, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "PrepareNotificationRequest_0100 test start";
    sptr<NotificationRequest> req = new NotificationRequest();
    EXPECT_NE(req, nullptr);

    req->SetSlotType(NotificationConstant::SlotType::OTHER);
    req->SetLabel("req's label");
    std::string label = "publish's label";
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    EXPECT_NE(normalContent, nullptr);

    normalContent->SetText("normalContent's text");
    normalContent->SetTitle("normalContent's title");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    EXPECT_NE(content, nullptr);

    req->SetContent(content);
    req->SetIsAgentNotification(true);
    ASSERT_EQ(advancedNotificationService_->PrepareNotificationRequest(req).GetErrCode(), ERR_OK);
    GTEST_LOG_(INFO) << "PrepareNotificationRequest_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_15800
 * @tc.name      : GenerateBundleOption_0100
 * @tc.desc      : Test GenerateBundleOption function when bundle name is null.
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_15800, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "GenerateBundleOption_0100 test start";
    MockSystemApp();
    MockIsNonBundleName(true);
    ASSERT_EQ(advancedNotificationService_->GenerateBundleOption(), nullptr);
    MockIsNonBundleName(false);
    GTEST_LOG_(INFO) << "GenerateBundleOption_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_16000
 * @tc.name      : CancelPreparedNotification_1000
 * @tc.desc      : Test CancelPreparedNotification function.
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_16000, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "CancelPreparedNotification_1000 test start";

    int32_t notificationId = 0;
    std::string label = "testLabel";
    sptr<NotificationBundleOption> bundleOption = nullptr;
    InnerErrorCode result = ERR_ANS_INNER_INVALID_BUNDLE;
    auto ret = advancedNotificationService_->CancelPreparedNotification(notificationId, label, bundleOption, 8).GetErrCode();
    ASSERT_EQ(ret, result);
    GTEST_LOG_(INFO) << "CancelPreparedNotification_1000 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_116000
 * @tc.name      : CancelPreparedNotification_1000
 * @tc.desc      : Test CancelPreparedNotification function.
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_116000, Function | SmallTest | Level1)
{
    int32_t notificationId = 0;
    std::string label = "testLabel";
    sptr<NotificationBundleOption> bundleOption = nullptr;
    ASSERT_EQ(advancedNotificationService_->CancelPreparedNotification(
        notificationId, label, bundleOption, 8).GetErrCode(),
        ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_16200
 * @tc.name      : ANS_CancelAsBundle_0200
 * @tc.desc      : Test CancelAsBundle function
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_16200, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "ANS_CancelAsBundle_0200 test start";

    TestAddSlot(NotificationConstant::SlotType::OTHER);
    int32_t notificationId = 1;
    std::string representativeBundle = "RepresentativeBundle";
    int32_t userId = 1;
    InnerErrorCode result = ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
    auto ret = advancedNotificationService_->CancelAsBundle(notificationId, representativeBundle, userId);
    ASSERT_EQ(ret, result);
    GTEST_LOG_(INFO) << "ANS_CancelAsBundle_0200 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_116200
 * @tc.name      : ANS_CancelAsBundle_0200
 * @tc.desc      : Test CancelAsBundle function
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_116200, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    int32_t notificationId = 1;
    std::string representativeBundle = "RepresentativeBundle";
    int32_t userId = 1;
    InnerErrorCode result = ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
    ASSERT_EQ(advancedNotificationService_->CancelAsBundle(notificationId, representativeBundle, userId), result);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_16300
 * @tc.name      : ANS_CancelAsBundle_0300
 * @tc.desc      : Test CancelAsBundle function when uid is less than 0.
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_16300, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "ANS_CancelAsBundle_0300 test start";

    TestAddSlot(NotificationConstant::SlotType::OTHER);
    int32_t notificationId = 1;
    std::string representativeBundle = "RepresentativeBundle";
    int32_t userId = 0;
    InnerErrorCode result = ERR_ANS_INNER_INVALID_UID;
    auto ret = advancedNotificationService_->CancelAsBundle(notificationId, representativeBundle, userId);
    ASSERT_EQ(ret, result);
    GTEST_LOG_(INFO) << "ANS_CancelAsBundle_0300 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_116300
 * @tc.name      : ANS_CancelAsBundle_0300
 * @tc.desc      : Test CancelAsBundle function when uid is less than 0.
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_116300, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    int32_t notificationId = 1;
    std::string representativeBundle = "RepresentativeBundle";
    int32_t userId = 0;
    InnerErrorCode result = ERR_ANS_INNER_INVALID_UID;
    ASSERT_EQ(advancedNotificationService_->CancelAsBundle(notificationId, representativeBundle, userId), result);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_16500
 * @tc.name      : ANS_CancelAsBundle_0400
 * @tc.desc      : Test CancelAsBundle function
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_16500, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "ANS_CancelAsBundle_0400 test start";

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    int32_t notificationId = 1;

    InnerErrorCode result = ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
    auto ret = advancedNotificationService_->CancelAsBundle(bundleOption, notificationId);
    ASSERT_EQ(ret, result);
    GTEST_LOG_(INFO) << "ANS_CancelAsBundle_0400 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_116500
 * @tc.name      : ANS_CancelAsBundle_0400
 * @tc.desc      : Test CancelAsBundle function
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_116500, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    int32_t notificationId = 1;

    InnerErrorCode result = ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
    ASSERT_EQ(advancedNotificationService_->CancelAsBundle(bundleOption, notificationId), result);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_16400
 * @tc.name      : ANS_AddSlots_0100
 * @tc.desc      : Test AddSlots function whith not system app
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_16400, Function | SmallTest | Level1)
{
    MockSystemApp();
    GTEST_LOG_(INFO) << "ANS_AddSlots_0100 test start";
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::OTHER);
    slots.push_back(slot);
    ASSERT_EQ(advancedNotificationService_->AddSlots(slots), ERR_OK);

    GTEST_LOG_(INFO) << "ANS_AddSlots_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_16600
 * @tc.name      : ANS_AddSlots_0300
 * @tc.desc      : Test AddSlots function with bundle option is null
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_16600, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "ANS_AddSlots_0300 test start";
    MockIsNonBundleName(true);
    MockSystemApp();
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::OTHER);
    slots.push_back(slot);
    ASSERT_EQ(advancedNotificationService_->AddSlots(slots), ERR_ANS_INNER_INVALID_BUNDLE);
    MockIsNonBundleName(false);
    GTEST_LOG_(INFO) << "ANS_AddSlots_0300 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_16700
 * @tc.name      : ANS_AddSlots_0400
 * @tc.desc      : Test AddSlots function with invalid bundle option
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_16700, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "ANS_AddSlots_0400 test start";

    std::vector<sptr<NotificationSlot>> slots;
    ASSERT_EQ(advancedNotificationService_->AddSlots(slots), ERR_ANS_INNER_INVALID_PARAM);

    GTEST_LOG_(INFO) << "ANS_AddSlots_0400 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_16800
 * @tc.name      : ANS_GetSlots_0100
 * @tc.desc      : Test GetSlots function with bundle option is null
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_16800, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "ANS_GetSlots_0100 test start";
    MockIsNonBundleName(true);
    MockSystemApp();
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::OTHER);
    slots.push_back(slot);
    ASSERT_EQ(advancedNotificationService_->GetSlots(slots), ERR_ANS_INNER_INVALID_BUNDLE);
    MockIsNonBundleName(false);
    GTEST_LOG_(INFO) << "ANS_GetSlots_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_16900
 * @tc.name      : ANS_GetActiveNotifications_0100
 * @tc.desc      : Test function with bundle option is null
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_16900, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "ANS_GetActiveNotifications_0100 test start";

    MockIsNonBundleName(true);
    MockSystemApp();

    InnerErrorCode result = ERR_ANS_INNER_INVALID_BUNDLE;
    std::vector<sptr<NotificationRequest>> requests;
    auto ret = advancedNotificationService_->GetActiveNotifications(requests, "");
    ASSERT_EQ(ret, result);

    uint64_t num = 1;
    ASSERT_EQ(advancedNotificationService_->GetActiveNotificationNums(num), ERR_ANS_INNER_INVALID_BUNDLE);
    ASSERT_EQ(advancedNotificationService_->SetNotificationBadgeNum(num), ERR_ANS_INNER_INVALID_BUNDLE);
    int32_t importance = 2;
    ASSERT_EQ(advancedNotificationService_->GetBundleImportance(importance), ERR_ANS_INNER_INVALID_BUNDLE);

    result = ERR_ANS_INNER_INVALID_BUNDLE;
    bool allow = false;
    ret = advancedNotificationService_->GetShowBadgeEnabled(allow);
    ASSERT_EQ(ret, result);

    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::OTHER);
    ASSERT_EQ(advancedNotificationService_->GetSlotByType(NotificationConstant::OTHER, slot),
        ERR_ANS_INNER_INVALID_BUNDLE);
    ASSERT_EQ(advancedNotificationService_->RemoveSlotByType(NotificationConstant::OTHER),
        ERR_ANS_INNER_INVALID_BUNDLE);

    std::string deviceId = "DeviceId";
    bool needPop = false;
    ASSERT_EQ(advancedNotificationService_->IsAllowedNotifySelf(needPop), ERR_ANS_INNER_INVALID_BUNDLE);
    sptr<NotificationBundleOption> bundleOption;
    ASSERT_EQ(advancedNotificationService_->IsAllowedNotifySelf(bundleOption, needPop), ERR_ANS_INNER_INVALID_BUNDLE);

    ASSERT_EQ(advancedNotificationService_->GetAppTargetBundle(bundleOption, bundleOption),
        ERR_ANS_INNER_INVALID_BUNDLE);

    ASSERT_EQ(advancedNotificationService_->RemoveAllSlots(), ERR_ANS_INNER_INVALID_BUNDLE);

    ASSERT_EQ(advancedNotificationService_->AddSlotByType(NotificationConstant::SlotType::OTHER),
        ERR_ANS_INNER_INVALID_BUNDLE);

    std::string groupName = "name";
    ASSERT_EQ(advancedNotificationService_->CancelGroup(groupName, ""), ERR_ANS_INNER_INVALID_BUNDLE);

    bool enabled = true;
    ret = advancedNotificationService_->EnableDistributedSelf(enabled);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_BUNDLE);
#else
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_OPERATION);
#endif
    MockIsNonBundleName(false);
    GTEST_LOG_(INFO) << "ANS_GetActiveNotifications_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_169001
 * @tc.name      : ANS_GetActiveNotifications_0100
 * @tc.desc      : Test function with bundle option is null
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_169001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "ANS_GetActiveNotifications_0100 test start";

    MockIsNonBundleName(true);
    MockSystemApp();
    std::vector<sptr<NotificationRequest>> notifications;
    ASSERT_EQ(advancedNotificationService_->GetActiveNotifications(notifications, ""), ERR_ANS_INNER_INVALID_BUNDLE);
    uint64_t num = 1;
    ASSERT_EQ(advancedNotificationService_->GetActiveNotificationNums(num), ERR_ANS_INNER_INVALID_BUNDLE);
    ASSERT_EQ(advancedNotificationService_->SetNotificationBadgeNum(num), ERR_ANS_INNER_INVALID_BUNDLE);
    int32_t importance = 2;
    ASSERT_EQ(advancedNotificationService_->GetBundleImportance(importance), ERR_ANS_INNER_INVALID_BUNDLE);
    bool allow = true;
    ASSERT_EQ(advancedNotificationService_->GetShowBadgeEnabled(allow), ERR_ANS_INNER_INVALID_BUNDLE);
    MockIsNonBundleName(false);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_17100
 * @tc.name      : ANS_GetSetActiveNotifications_0100
 * @tc.desc      : Test function with NON_SYSTEM_APP_UID
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_17100, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "ANS_GetActiveNotifications_0100 test start";

    std::string key = "key";
    int32_t removeReason = 0;
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    ASSERT_EQ(advancedNotificationService_->Delete(key, removeReason), ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);

    ASSERT_EQ(advancedNotificationService_->DeleteByBundle(bundleOption), ERR_OK);

    ASSERT_EQ(advancedNotificationService_->DeleteAll(), ERR_OK);

    bool enable = true;
    bool isForceControl = false;
    ASSERT_EQ(advancedNotificationService_->SetShowBadgeEnabledForBundle(bundleOption, enable), ERR_OK);

    int32_t result = ERR_OK;
    enable = false;
    auto ret = advancedNotificationService_->GetShowBadgeEnabledForBundle(bundleOption, enable);
    ASSERT_EQ(ret, result);

    result = ERR_OK;
    std::vector<sptr<Notification>> allNotifications;
    ret = advancedNotificationService_->GetAllActiveNotifications(allNotifications);
    ASSERT_EQ(ret, result);

    std::vector<std::string> keys;
    std::vector<sptr<Notification>> notifications;
    ASSERT_EQ(advancedNotificationService_->GetSpecialActiveNotifications(keys, notifications),
        ERR_OK);

    ASSERT_EQ(advancedNotificationService_->SetNotificationsEnabledForAllBundles(key, enable),
        ERR_OK);

    ASSERT_EQ(advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(
        std::string(), bundleOption, enable), ERR_OK);

    ASSERT_EQ(advancedNotificationService_->IsAllowedNotify(enable), ERR_ANS_INNER_INVALID_PARAM);

    int32_t notificationId = 1;
    ASSERT_EQ(advancedNotificationService_->RemoveNotification(bundleOption, notificationId,
        key, removeReason), ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);

    ASSERT_EQ(advancedNotificationService_->RemoveAllNotifications(bundleOption), ERR_OK);

    uint64_t num = 1;
    ASSERT_EQ(advancedNotificationService_->GetSlotNumAsBundle(bundleOption, num), ERR_OK);

    std::string groupName = "group";
    ASSERT_EQ(advancedNotificationService_->RemoveGroupByBundle(bundleOption, groupName), ERR_OK);

    sptr<NotificationDoNotDisturbDate> date = nullptr;
    ASSERT_EQ(advancedNotificationService_->SetDoNotDisturbDate(date), ERR_ANS_INNER_INVALID_PARAM);
    ASSERT_EQ(advancedNotificationService_->GetDoNotDisturbDate(date), ERR_OK);

    ASSERT_EQ(advancedNotificationService_->DoesSupportDoNotDisturbMode(enable), ERR_OK);

    int32_t remindType = -1;
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    ASSERT_EQ(advancedNotificationService_->GetDeviceRemindType(remindType), ERR_OK);
#else
    EXPECT_EQ(advancedNotificationService_->GetDeviceRemindType(remindType), ERR_ANS_INNER_INVALID_OPERATION);
#endif

    int32_t userId = 1;
    ASSERT_EQ(advancedNotificationService_->IsSpecialUserAllowedNotify(userId, enable), ERR_ANS_INNER_INVALID_PARAM);

    ASSERT_EQ(advancedNotificationService_->SetNotificationsEnabledByUser(userId, enable), ERR_OK);

    ASSERT_EQ(advancedNotificationService_->DeleteAllByUser(userId), ERR_OK);
    ASSERT_EQ(advancedNotificationService_->SetDoNotDisturbDate(userId, date), ERR_ANS_INNER_INVALID_PARAM);
    ASSERT_EQ(advancedNotificationService_->GetDoNotDisturbDate(userId, date), ERR_OK);

    ASSERT_EQ(advancedNotificationService_->SetEnabledForBundleSlot(bundleOption,
        NotificationConstant::SlotType::OTHER, enable, false), ERR_OK);

    ASSERT_EQ(advancedNotificationService_->GetEnabledForBundleSlot(bundleOption,
        NotificationConstant::SlotType::OTHER, enable), ERR_OK);

    std::string phoneNumber = "11111111111";
    int32_t callerType = 0;
    ASSERT_EQ(advancedNotificationService_->IsNeedSilentInDoNotDisturbMode(phoneNumber, callerType), -1);

    GTEST_LOG_(INFO) << "ANS_GetActiveNotifications_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_171001
 * @tc.name      : ANS_GetSetActiveNotifications_0100
 * @tc.desc      : Test function with NON_SYSTEM_APP_UID
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_171001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "ANS_GetActiveNotifications_0100 test start";

    std::string key = "key";
    int32_t removeReason = 0;
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    ASSERT_EQ(advancedNotificationService_->Delete(key, removeReason), ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);

    ASSERT_EQ(advancedNotificationService_->DeleteByBundle(bundleOption), ERR_OK);

    ASSERT_EQ(advancedNotificationService_->DeleteAll(), ERR_OK);

    bool enable = true;
    bool isForceControl = false;
    ASSERT_EQ(advancedNotificationService_->SetShowBadgeEnabledForBundle(bundleOption, enable), ERR_OK);
    ASSERT_EQ(advancedNotificationService_->GetShowBadgeEnabledForBundle(bundleOption, enable), ERR_OK);
    std::vector<sptr<Notification>> notifications;
    ASSERT_EQ(advancedNotificationService_->GetAllActiveNotifications(notifications), ERR_OK);
}
/**
 * @tc.number    : AdvancedNotificationServiceTest_17300
 * @tc.name      : ANS_GetSlotsByBundle_0100
 * @tc.desc      : Test GetSlotsByBundle function
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_17300, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "ANS_GetSlotsByBundle_0100 test start";
    std::vector<sptr<NotificationSlot>> slots;
    ASSERT_EQ(advancedNotificationService_->GetSlotsByBundle(
                  new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID), slots),
        ERR_OK);

    ASSERT_EQ(advancedNotificationService_->UpdateSlots(
                new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID), slots),
        ERR_ANS_INNER_INVALID_PARAM);

    GTEST_LOG_(INFO) << "ANS_GetSlotsByBundle_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_17400
 * @tc.name      : Subscribe_1000
 * @tc.desc      : Test Subscribe function.
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_17400, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "Subscribe_1000 test start";

    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    EXPECT_EQ(advancedNotificationService_->Subscribe(subscriber->GetImpl(), info, subscriber->subscribedFlags_),
        ERR_OK);
    EXPECT_EQ(advancedNotificationService_->Unsubscribe(subscriber->GetImpl(), info), ERR_OK);

    GTEST_LOG_(INFO) << "Subscribe_1000 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_17500
 * @tc.name      : Unsubscribe_1000
 * @tc.desc      : Test Subscribe function.
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_17500, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "Unsubscribe_1000 test start";

    auto subscriber = new TestAnsSubscriber();
    sptr<NotificationSubscribeInfo> info = new NotificationSubscribeInfo();
    EXPECT_EQ(advancedNotificationService_->Subscribe(subscriber->GetImpl(), info, subscriber->subscribedFlags_),
        ERR_OK);
    ASSERT_EQ(advancedNotificationService_->Unsubscribe(nullptr, info), ERR_ANS_INNER_INVALID_PARAM);

    GTEST_LOG_(INFO) << "Unsubscribe_1000 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_17600
 * @tc.name      : GetAppTargetBundle_1000
 * @tc.desc      : Test GetAppTargetBundle function.
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_17600, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "GetAppTargetBundle_1000 test start";

    sptr<NotificationBundleOption> bundleOption = nullptr;

    ASSERT_EQ(advancedNotificationService_->GetAppTargetBundle(bundleOption, bundleOption), ERR_OK);

    GTEST_LOG_(INFO) << "GetAppTargetBundle_1000 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_17700
 * @tc.name      : GetAppTargetBundle_2000
 * @tc.desc      : Test GetAppTargetBundle function.
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_17700, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "GetAppTargetBundle_2000 test start";
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    sptr<NotificationBundleOption> targetBundle = nullptr;
    bundleOption->SetBundleName("test");
    ASSERT_EQ(advancedNotificationService_->GetAppTargetBundle(bundleOption, targetBundle), ERR_OK);

    GTEST_LOG_(INFO) << "GetAppTargetBundle_2000 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_17800
 * @tc.name      : GetAppTargetBundle_3000
 * @tc.desc      : Test GetAppTargetBundle function.
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_17800, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "GetAppTargetBundle_3000 test start";
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationBundleOption> targetBundle = nullptr;
    bundleOption->SetBundleName("test");
    ASSERT_EQ(advancedNotificationService_->GetAppTargetBundle(bundleOption, targetBundle),
        ERR_ANS_INNER_NON_SYSTEM_APP);

    GTEST_LOG_(INFO) << "GetAppTargetBundle_3000 test end";
}

/**
 * @tc.number    : GetAppTargetBundle_4000
 * @tc.name      : GetAppTargetBundle
 * @tc.desc      : Test GetAppTargetBundle function.
 * @tc.require   : #I60KYN
 */
HWTEST_F(AdvancedNotificationServiceTest, GetAppTargetBundle_4000, Function | SmallTest | Level1)

{
    GTEST_LOG_(INFO) << "GetAppTargetBundle_3000 test start";

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationBundleOption> targetBundle = nullptr;
    bundleOption->SetBundleName("test");
    ASSERT_EQ(advancedNotificationService_->GetAppTargetBundle(bundleOption, targetBundle), ERR_OK);

    GTEST_LOG_(INFO) << "GetAppTargetBundle_3000 test end";
}
#ifdef ANM_SUPPORT_DUMP
/**
 * @tc.number    : AdvancedNotificationServiceTest_18100
 * @tc.name      : ActiveNotificationDump_1000
 * @tc.desc      : Test ActiveNotificationDump function.
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_18100, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "ActiveNotificationDump_1000 test start";

    std::string bundle = "Bundle";
    int32_t userId = -1;
    std::vector<std::string> dumpInfo;

    ASSERT_EQ(advancedNotificationService_->ActiveNotificationDump(bundle, userId, userId, dumpInfo), ERR_OK);

    GTEST_LOG_(INFO) << "ActiveNotificationDump_1000 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_18200
 * @tc.name      : RecentNotificationDump_1000
 * @tc.desc      : Test RecentNotificationDump function.
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_18200, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RecentNotificationDump_1000 test start";

    std::string bundle = "Bundle";
    int32_t userId = -1;
    std::vector<std::string> dumpInfo;

    ASSERT_EQ(advancedNotificationService_->RecentNotificationDump(bundle, userId, userId, dumpInfo), ERR_OK);

    GTEST_LOG_(INFO) << "RecentNotificationDump_1000 test end";
}

#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
/**
 * @tc.number    : AdvancedNotificationServiceTest_18300
 * @tc.name      : DistributedNotificationDump_1000
 * @tc.desc      : Test DistributedNotificationDump function.
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_18300, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "DistributedNotificationDump_1000 test start";

    std::string bundle = "Bundle";
    int32_t userId = -1;
    std::vector<std::string> dumpInfo;

    ASSERT_EQ(advancedNotificationService_->DistributedNotificationDump(bundle, userId, userId, dumpInfo), ERR_OK);

    GTEST_LOG_(INFO) << "DistributedNotificationDump_1000 test end";
}
#endif

/**
 * @tc.number    : AdvancedNotificationServiceTest_18400
 * @tc.name      : SetRecentNotificationCount_1000
 * @tc.desc      : Test SetRecentNotificationCount function.
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_18400, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "SetRecentNotificationCount_1000 test start";

    std::string arg = "1100";
    ASSERT_EQ(advancedNotificationService_->SetRecentNotificationCount(arg), ERR_ANS_INNER_INVALID_PARAM);

    GTEST_LOG_(INFO) << "SetRecentNotificationCount_1000 test end";
}
#endif

/**
 * @tc.number    : AdvancedNotificationServiceTest_18500
 * @tc.name      : OnBundleRemoved_1000
 * @tc.desc      : Test OnBundleRemoved function.
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_18500, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "OnBundleRemoved_1000 test start";

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    ASSERT_NE(nullptr, advancedNotificationService_);
    advancedNotificationService_->OnBundleRemoved(bundleOption);

    GTEST_LOG_(INFO) << "OnBundleRemoved_1000 test end";
}

#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
/**
 * @tc.number    : AdvancedNotificationServiceTest_18600
 * @tc.name      : OnScreenOn_1000
 * @tc.desc      : Test OnScreenOn function.
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_18600, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "OnScreenOn_1000 test start";

    ASSERT_NE(nullptr, advancedNotificationService_);
    advancedNotificationService_->OnScreenOn();
    advancedNotificationService_->OnScreenOff();

    GTEST_LOG_(INFO) << "OnScreenOn_1000 test end";
}
#endif

/**
 * @tc.number    : AdvancedNotificationServiceTest_18700
 * @tc.name      : AddSlotByType_1000
 * @tc.desc      : Test AddSlotByType function.
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_18700, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AddSlotByType_1000 test start";
    MockSystemApp();
    ASSERT_EQ(advancedNotificationService_->AddSlotByType(NotificationConstant::SlotType::SERVICE_REMINDER),
        ERR_OK);

    GTEST_LOG_(INFO) << "AddSlotByType_1000 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_18800
 * @tc.name      : GetSlotNumAsBundle_1000
 * @tc.desc      : Test GetSlotNumAsBundle function.
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_18800, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "GetSlotNumAsBundle_1000 test start";

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    uint64_t num = 1;
    ASSERT_EQ(advancedNotificationService_->GetSlotNumAsBundle(bundleOption, num), ERR_OK);

    GTEST_LOG_(INFO) << "GetSlotNumAsBundle_1000 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_18900
 * @tc.name      : CancelGroup_1000
 * @tc.desc      : Test CancelGroup function.
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_18900, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "CancelGroup_1000 test start";

    std::string groupName = "";
    ASSERT_EQ(advancedNotificationService_->CancelGroup(groupName, ""), ERR_ANS_INNER_INVALID_PARAM);

    GTEST_LOG_(INFO) << "CancelGroup_1000 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_19000
 * @tc.name      : RemoveGroupByBundle_1000
 * @tc.desc      : Test RemoveGroupByBundle function.
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_19000, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RemoveGroupByBundle_1000 test start";

    std::string groupName = "group";
    sptr<NotificationBundleOption> bundleOption = nullptr;
    ASSERT_EQ(advancedNotificationService_->RemoveGroupByBundle(bundleOption, groupName), ERR_ANS_INNER_INVALID_PARAM);

    GTEST_LOG_(INFO) << "RemoveGroupByBundle_1000 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_19200
 * @tc.name      : EnableDistributedByBundle_0100
 * @tc.desc      : Test EnableDistributedByBundle function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_19200, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "EnableDistributedByBundle_0100 test start";

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    bool enabled = false;
    int32_t ret = advancedNotificationService_->EnableDistributedByBundle(bundleOption, enabled);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    ASSERT_EQ(ret, ERR_OK);
#else
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_OPERATION);
#endif

    GTEST_LOG_(INFO) << "EnableDistributedByBundle_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_19300
 * @tc.name      : IsDistributedEnableByBundle_0100
 * @tc.desc      : Test IsDistributedEnableByBundle function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_19300, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsDistributedEnableByBundle_0100 test start";

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    bool enabled = true;
    int32_t ret = advancedNotificationService_->IsDistributedEnableByBundle(bundleOption, enabled);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    ASSERT_EQ(ret, ERR_OK);
#else
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_OPERATION);
#endif
    GTEST_LOG_(INFO) << "IsDistributedEnableByBundle_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_19400
 * @tc.name      : IsDistributedEnableByBundle_0200
 * @tc.desc      : Test IsDistributedEnableByBundle function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_19400, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsDistributedEnableByBundle_0200 test start";

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    bool enabled = false;
    int32_t ret = advancedNotificationService_->IsDistributedEnableByBundle(bundleOption, enabled);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    ASSERT_EQ(ret, ERR_OK);
#else
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_OPERATION);
#endif

    GTEST_LOG_(INFO) << "IsDistributedEnableByBundle_0200 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_19500
 * @tc.name      : GetDeviceRemindType_0100
 * @tc.desc      : Test GetDeviceRemindType function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_19500, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "GetDeviceRemindType_0100 test start";

    int32_t remindType = -1;
    int32_t ret = advancedNotificationService_->GetDeviceRemindType(remindType);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    ASSERT_EQ(ret, ERR_OK);
#else
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_OPERATION);
#endif

    GTEST_LOG_(INFO) << "GetDeviceRemindType_0100 test end";
}

#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
/**
 * @tc.number    : AdvancedNotificationServiceTest_19600
 * @tc.name      : GetLocalNotificationKeys_0100
 * @tc.desc      : Test GetLocalNotificationKeys function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_19600, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "GetLocalNotificationKeys_0100 test start";

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    ASSERT_NE(nullptr, advancedNotificationService_);
    advancedNotificationService_->GetLocalNotificationKeys(bundleOption);

    GTEST_LOG_(INFO) << "GetLocalNotificationKeys_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_19700
 * @tc.name      : CheckDistributedNotificationType_0100
 * @tc.desc      : Test CheckDistributedNotificationType function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_19700, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "CheckDistributedNotificationType_0100 test start";

    sptr<NotificationRequest> req = new NotificationRequest();
    ASSERT_EQ(advancedNotificationService_->CheckDistributedNotificationType(req), true);

    GTEST_LOG_(INFO) << "CheckDistributedNotificationType_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_19800
 * @tc.name      : CheckDistributedNotificationType_0200
 * @tc.desc      : Test CheckDistributedNotificationType function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_19800, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "CheckDistributedNotificationType_0200 test start";

    sptr<NotificationRequest> req = new NotificationRequest(19800);
    std::vector<std::string> devices;
    devices.push_back("123");
    devices.push_back("124");
    devices.push_back("125");
    req->SetDevicesSupportDisplay(devices);
    ASSERT_EQ(advancedNotificationService_->CheckDistributedNotificationType(req), false);

    GTEST_LOG_(INFO) << "CheckDistributedNotificationType_0200 test end";
}

/**
 * @tc.number    : CheckDistributedNotificationType_0300
 * @tc.name      : CheckDistributedNotificationType
 * @tc.desc      : Test CheckDistributedNotificationType function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, CheckDistributedNotificationType_0300, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "CheckDistributedNotificationType_0300 test start";
    DistributedDatabase::DeviceInfo localDeviceInfo;
    std::string deviceId = "300";
    sptr<NotificationRequest> req = new NotificationRequest(19800);
    std::vector<std::string> devices;
    devices.push_back(deviceId);
    req->SetDevicesSupportDisplay(devices);
    ASSERT_EQ(advancedNotificationService_->CheckDistributedNotificationType(req), false);
    GTEST_LOG_(INFO) << "CheckDistributedNotificationType_0300 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_19900
 * @tc.name      : OnDistributedPublish_0100
 * @tc.desc      : Test OnDistributedPublish function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_19900, Function | SmallTest | Level1)
{
    AdvancedNotificationService advancedNotificationService;

    ASSERT_EQ(advancedNotificationService.SetNotificationsEnabledForSpecialBundle(std::string(),
        new NotificationBundleOption("test", 1000), true), (int)ERR_OK);
    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new NotificationRequest();

    request->SetSlotType(slotType);
    request->SetOwnerBundleName("test");
    advancedNotificationService.OnDistributedPublish(deviceId, bundleName, request);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService.notificationList_.size(), 1);

    sptr<NotificationRequest> request1 = new NotificationRequest();
    advancedNotificationService.notificationSvrQueue_.Reset();
    advancedNotificationService.OnDistributedPublish(deviceId, bundleName, request);
    ASSERT_EQ(advancedNotificationService.notificationList_.size(), 1);
}

/**
 * @tc.number    : OnDistributedPublish_0200
 * @tc.name      : OnDistributedPublish_0200
 * @tc.desc      : Test OnDistributedPublish function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnDistributedPublish_0200, Function | SmallTest | Level1)
{
    AdvancedNotificationService advancedNotificationService;
    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new NotificationRequest(19800);
    request->SetSlotType(slotType);
    request->SetOwnerBundleName("test");
    std::vector<std::string> devices;
    devices.push_back("123");
    request->SetDevicesSupportDisplay(devices);
    advancedNotificationService.OnDistributedPublish(deviceId, bundleName, request);
    SleepForFC();
    advancedNotificationService.OnDistributedUpdate(deviceId, bundleName, request);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService.notificationList_.size(), 0);
}

/**
 * @tc.number    : OnDistributedPublish_0300
 * @tc.name      : OnDistributedPublish_0300
 * @tc.desc      : Test OnDistributedPublish function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnDistributedPublish_0300, Function | SmallTest | Level1)
{
    AdvancedNotificationService advancedNotificationService;
    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new NotificationRequest(19800);
    request->SetSlotType(slotType);
    request->SetOwnerBundleName("test");
    std::vector<std::string> devices;
    devices.push_back("123");
    request->SetDevicesSupportDisplay(devices);
    advancedNotificationService.OnDistributedPublish(deviceId, bundleName, request);
    advancedNotificationService.OnDistributedUpdate(deviceId, bundleName, request);
    ASSERT_EQ(advancedNotificationService.notificationList_.size(), 0);
}

/**
 * @tc.number    : OnDistributedPublish_0300
 * @tc.name      : OnDistributedPublish_0300
 * @tc.desc      : Test OnDistributedPublish function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnDistributedPublish_0400, Function | SmallTest | Level1)
{
    AdvancedNotificationService advancedNotificationService;
    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new NotificationRequest(19800);
    request->SetSlotType(slotType);
    request->SetOwnerBundleName("test");
    std::vector<std::string> devices;
    devices.push_back("123");
    request->SetDevicesSupportDisplay(devices);
    advancedNotificationService.OnDistributedPublish(deviceId, bundleName, request);
    advancedNotificationService.OnDistributedUpdate(deviceId, bundleName, request);
    ASSERT_EQ(advancedNotificationService.notificationList_.size(), 0);
}

/**
 * @tc.number    : OnDistributedPublish_0500
 * @tc.name      : OnDistributedPublish_0500
 * @tc.desc      : Test OnDistributedPublish function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnDistributedPublish_0500, Function | SmallTest | Level1)
{
    std::string deviceId = "101";
    std::string bundleName = "BundleName";
    sptr<NotificationRequest> request = new NotificationRequest();
    ASSERT_NE(nullptr, advancedNotificationService_);
    advancedNotificationService_->OnDistributedPublish(deviceId, bundleName, request);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
}

/**
 * @tc.number    : OnDistributedPublish_0600
 * @tc.name      : OnDistributedPublish_0600
 * @tc.desc      : Test OnDistributedPublish function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnDistributedPublish_0600, Function | SmallTest | Level1)
{
    AdvancedNotificationService advancedNotificationService;
    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new NotificationRequest(19800);
    request->SetSlotType(slotType);
    request->SetOwnerBundleName("test");
    request->SetUpdateOnly(true);
    advancedNotificationService.OnDistributedPublish(deviceId, bundleName, request);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService.notificationList_.size(), 1);
}

/**
 * @tc.number    : OnDistributedPublish_0700
 * @tc.name      : OnDistributedPublish_0700
 * @tc.desc      : Test OnDistributedPublish function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnDistributedPublish_0700, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(false, 0);
    AdvancedNotificationService advancedNotificationService;
    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";
    sptr<NotificationRequest> request = new NotificationRequest(19800);
    advancedNotificationService.OnDistributedPublish(deviceId, bundleName, request);
    ASSERT_EQ(advancedNotificationService.notificationList_.size(), 0);
}

/**
 * @tc.number    : OnDistributedPublish_0800
 * @tc.name      : OnDistributedPublish_0800
 * @tc.desc      : Test OnDistributedPublish function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnDistributedPublish_0800, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(true, 3);
    AdvancedNotificationService advancedNotificationService;
    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";
    sptr<NotificationRequest> request = new NotificationRequest(19800);
    std::vector<std::string> devices;
    devices.push_back("DeviceId");
    request->SetDevicesSupportDisplay(devices);
    advancedNotificationService.OnDistributedPublish(deviceId, bundleName, request);
    SleepForFC();
    MockQueryForgroundOsAccountId(true, 0);
    ASSERT_EQ(advancedNotificationService.notificationList_.size(), 0);
}

/**
 * @tc.number    : OnDistributedPublish_0900
 * @tc.name      : OnDistributedPublish_0900
 * @tc.desc      : Test OnDistributedPublish function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnDistributedPublish_0900, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(true, 3);
    AdvancedNotificationService advancedNotificationService;
    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(slotType);
    request->SetOwnerBundleName("test");
    advancedNotificationService.OnDistributedPublish(deviceId, bundleName, request);
    SleepForFC();
    MockQueryForgroundOsAccountId(true, 0);
    ASSERT_EQ(advancedNotificationService.notificationList_.size(), 0);
}

/**
 * @tc.number    : OnDistributedPublish_1000
 * @tc.name      : OnDistributedPublish_1000
 * @tc.desc      : Test OnDistributedPublish function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnDistributedPublish_1000, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(true, 3);
    AdvancedNotificationService advancedNotificationService;
    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(slotType);
    request->SetOwnerBundleName("test");
    advancedNotificationService.permissonFilter_ = nullptr;
    advancedNotificationService.OnDistributedPublish(deviceId, bundleName, request);
    SleepForFC();
    MockQueryForgroundOsAccountId(true, 0);
    ASSERT_EQ(advancedNotificationService.notificationList_.size(), 0);
}

/**
 * @tc.number    : OnDistributedPublish_1100
 * @tc.name      : OnDistributedPublish_1100
 * @tc.desc      : Test OnDistributedPublish function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnDistributedPublish_1100, Function | SmallTest | Level1)
{
    AdvancedNotificationService advancedNotificationService;
    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(slotType);
    advancedNotificationService.OnDistributedPublish(deviceId, bundleName, request);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService.notificationList_.size(), 0);
}

/**
 * @tc.number    : OnDistributedUpdate_0300
 * @tc.name      : OnDistributedUpdate_0300
 * @tc.desc      : Test OnDistributedUpdate function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnDistributedUpdate_0300, Function | SmallTest | Level1)
{
    ASSERT_EQ(advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(std::string(),
        new NotificationBundleOption("test", 1000), true), (int)ERR_OK);

    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    normalContent->SetTitle("title 1");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new NotificationRequest(101);
    request->SetSlotType(slotType);
    request->SetOwnerBundleName("test");
    request->SetContent(content);
    advancedNotificationService_->OnDistributedPublish(deviceId, bundleName, request);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
    MockQueryForgroundOsAccountId(false, 0);

    sptr<NotificationRequest> request1 = new NotificationRequest(101);
    request1->SetSlotType(slotType);
    request1->SetOwnerBundleName("test");
    std::shared_ptr<NotificationNormalContent> normalContent1 = std::make_shared<NotificationNormalContent>();
    normalContent1->SetTitle("title 2");
    std::shared_ptr<NotificationContent> content1 = std::make_shared<NotificationContent>(normalContent1);
    request1->SetContent(content1);
    advancedNotificationService_->OnDistributedUpdate(deviceId, bundleName, request1);
    SleepForFC();

    MockQueryForgroundOsAccountId(true, 3);
    advancedNotificationService_->OnDistributedUpdate(deviceId, bundleName, request1);
    SleepForFC();
    MockQueryForgroundOsAccountId(true, 0);

    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
    for (auto record : advancedNotificationService_->notificationList_) {
        std::shared_ptr<NotificationNormalContent> ct = std::static_pointer_cast<NotificationNormalContent>(
            record->request->GetContent()->GetNotificationContent());
        ASSERT_EQ(ct->GetTitle(), "title 1");
    }
}

/**
 * @tc.number    : OnDistributedUpdate_0400
 * @tc.name      : OnDistributedUpdate_0400
 * @tc.desc      : Test OnDistributedUpdate function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnDistributedUpdate_0400, Function | SmallTest | Level1)
{
    AdvancedNotificationService advancedNotificationService;

    ASSERT_EQ(advancedNotificationService.SetNotificationsEnabledForSpecialBundle(std::string(),
        new NotificationBundleOption("test", 1000), true), (int)ERR_OK);
    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    normalContent->SetTitle("title 1");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new NotificationRequest(101);
    request->SetSlotType(slotType);
    request->SetOwnerBundleName("test");
    request->SetContent(content);
    advancedNotificationService.OnDistributedPublish(deviceId, bundleName, request);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService.notificationList_.size(), 1);

    sptr<NotificationRequest> request1 = new NotificationRequest(101);
    request1->SetSlotType(slotType);
    std::shared_ptr<NotificationNormalContent> normalContent1 = std::make_shared<NotificationNormalContent>();
    normalContent1->SetTitle("title 2");
    std::shared_ptr<NotificationContent> content1 = std::make_shared<NotificationContent>(normalContent1);
    request1->SetContent(content1);
    advancedNotificationService.OnDistributedUpdate(deviceId, bundleName, request1);
    SleepForFC();

    request1->SetOwnerBundleName("test");
    advancedNotificationService.permissonFilter_ = nullptr;
    advancedNotificationService.OnDistributedUpdate(deviceId, bundleName, request1);
    SleepForFC();

    ASSERT_EQ(advancedNotificationService.notificationList_.size(), 1);
    for (auto record : advancedNotificationService.notificationList_) {
        std::shared_ptr<NotificationNormalContent> ct = std::static_pointer_cast<NotificationNormalContent>(
            record->request->GetContent()->GetNotificationContent());
        ASSERT_EQ(ct->GetTitle(), "title 1");
    }
}

/**
 * @tc.number    : OnDistributedUpdate_0500
 * @tc.name      : OnDistributedUpdate_0500
 * @tc.desc      : Test OnDistributedUpdate function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnDistributedUpdate_0500, Function | SmallTest | Level1)
{
    ASSERT_EQ(advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(std::string(),
        new NotificationBundleOption("test", 1000), true), (int)ERR_OK);

    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    normalContent->SetTitle("title 1");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new NotificationRequest(101);
    request->SetSlotType(slotType);
    request->SetOwnerBundleName("test");
    request->SetContent(content);
    advancedNotificationService_->OnDistributedPublish(deviceId, bundleName, request);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    sptr<NotificationRequest> request1 = new NotificationRequest(101);
    request1->SetSlotType(slotType);
    request1->SetOwnerBundleName("test");
    std::shared_ptr<NotificationNormalContent> normalContent1 = std::make_shared<NotificationNormalContent>();
    normalContent1->SetTitle("title 2");
    std::shared_ptr<NotificationContent> content1 = std::make_shared<NotificationContent>(normalContent1);
    request1->SetContent(content1);
    std::vector<std::string> devices;
    devices.push_back("DeviceId");
    request1->SetDevicesSupportDisplay(devices);
    advancedNotificationService_->OnDistributedUpdate(deviceId, bundleName, request1);
    SleepForFC();

    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
    for (auto record : advancedNotificationService_->notificationList_) {
        std::shared_ptr<NotificationNormalContent> ct = std::static_pointer_cast<NotificationNormalContent>(
            record->request->GetContent()->GetNotificationContent());
        ASSERT_EQ(ct->GetTitle(), "title 2");
    }
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_20000
 * @tc.name      : OnDistributedUpdate_0100
 * @tc.desc      : Test OnDistributedUpdate function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_20000, Function | SmallTest | Level1)
{
    AdvancedNotificationService advancedNotificationService;
    ASSERT_EQ(advancedNotificationService.SetNotificationsEnabledForSpecialBundle(std::string(),
        new NotificationBundleOption("test", 1000), true), (int)ERR_OK);

    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    normalContent->SetTitle("title 1");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new NotificationRequest(101);
    request->SetSlotType(slotType);
    request->SetOwnerBundleName("test");
    request->SetContent(content);
    advancedNotificationService.OnDistributedPublish(deviceId, bundleName, request);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService.notificationList_.size(), 1);

    advancedNotificationService.notificationSvrQueue_.Reset();
    sptr<NotificationRequest> request2 = new NotificationRequest(101);
    request2->SetSlotType(slotType);
    request2->SetOwnerBundleName("test");
    request2->SetContent(content);
    std::shared_ptr<NotificationNormalContent> normalContent2 = std::make_shared<NotificationNormalContent>();
    normalContent2->SetTitle("title 3");
    std::shared_ptr<NotificationContent> content2 = std::make_shared<NotificationContent>(normalContent2);
    request2->SetContent(content2);
    advancedNotificationService.OnDistributedUpdate(deviceId, bundleName, request2);

    ASSERT_EQ(advancedNotificationService.notificationList_.size(), 1);
    for (auto record : advancedNotificationService.notificationList_) {
        std::shared_ptr<NotificationNormalContent> ct = std::static_pointer_cast<NotificationNormalContent>(
            record->request->GetContent()->GetNotificationContent());
        ASSERT_EQ(ct->GetTitle(), "title 1");
    }
}

/**
 * @tc.number    : OnDistributedUpdate_0200
 * @tc.name      : OnDistributedUpdate_0200
 * @tc.desc      : Test OnDistributedUpdate function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnDistributedUpdate_0200, Function | SmallTest | Level1)
{
    ASSERT_EQ(advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(std::string(),
        new NotificationBundleOption("test", 1000), true), (int)ERR_OK);

    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    normalContent->SetTitle("title 1");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new NotificationRequest(101);
    request->SetSlotType(slotType);
    request->SetOwnerBundleName("test");
    request->SetContent(content);
    advancedNotificationService_->OnDistributedPublish(deviceId, bundleName, request);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    sptr<NotificationRequest> request1 = new NotificationRequest(101);
    request1->SetSlotType(slotType);
    request1->SetOwnerBundleName("test");
    std::shared_ptr<NotificationNormalContent> normalContent1 = std::make_shared<NotificationNormalContent>();
    normalContent1->SetTitle("title 2");
    std::shared_ptr<NotificationContent> content1 = std::make_shared<NotificationContent>(normalContent1);
    request1->SetContent(content1);
    advancedNotificationService_->OnDistributedUpdate(deviceId, bundleName, request1);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
    for (auto record : advancedNotificationService_->notificationList_) {
        std::shared_ptr<NotificationNormalContent> ct = std::static_pointer_cast<NotificationNormalContent>(
            record->request->GetContent()->GetNotificationContent());
        ASSERT_EQ(ct->GetTitle(), "title 2");
    }
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_20100
 * @tc.name      : OnDistributedDelete_0100
 * @tc.desc      : Test OnDistributedDelete function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_20100, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "OnDistributedDelete_0100 test start";

    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";

    std::string label = "";
    int32_t id = 101;
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new NotificationRequest(id);
    request->SetSlotType(slotType);
    request->SetOwnerBundleName("BundleName");
    advancedNotificationService_->OnDistributedPublish(deviceId, bundleName, request);
    SleepForFC();
    advancedNotificationService_->OnDistributedDelete(deviceId, bundleName, label, id);
    SleepForFC();

    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);

    GTEST_LOG_(INFO) << "OnDistributedDelete_0100 test end";
}

/**
 * @tc.number    : OnDistributedDelete_0200
 * @tc.name      : OnDistributedDelete
 * @tc.desc      : Test OnDistributedDelete function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnDistributedDelete_0200, Function | SmallTest | Level1)
{
    AdvancedNotificationService advancedNotificationService;

    ASSERT_EQ(advancedNotificationService.SetNotificationsEnabledForSpecialBundle(std::string(),
        new NotificationBundleOption("BundleName", 1000), true), (int)ERR_OK);

    std::string deviceId = "DeviceId";
    std::string bundleName = "BundleName";
    std::string label = "";
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new NotificationRequest(101);
    request->SetSlotType(slotType);
    request->SetOwnerBundleName("BundleName");
    advancedNotificationService.OnDistributedPublish(deviceId, bundleName, request);
    SleepForFC();

    int32_t id = 101;
    MockQueryForgroundOsAccountId(false, 0);
    advancedNotificationService.OnDistributedDelete(deviceId, bundleName, label, id);
    SleepForFC();
    MockQueryForgroundOsAccountId(true, 100);
    advancedNotificationService.notificationSvrQueue_.Reset();
    advancedNotificationService.OnDistributedDelete(deviceId, bundleName, label, id);

    ASSERT_EQ(advancedNotificationService.notificationList_.size(), 1);
}

/**
 * @tc.number    : OnDistributedDelete_0300
 * @tc.name      : OnDistributedDelete
 * @tc.desc      : Test OnDistributedDelete function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnDistributedDelete_0300, Function | SmallTest | Level1)
{
    ASSERT_EQ(advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(std::string(),
        new NotificationBundleOption("BundleName", 1000), true), (int)ERR_OK);

    DistributedDatabase::DeviceInfo localDeviceInfo;
    std::string deviceId = "";
    if (DistributedNotificationManager::GetInstance()->GetLocalDeviceInfo(localDeviceInfo) == ERR_OK) {
        deviceId = localDeviceInfo.deviceId;
    }
    std::string bundleName = "BundleName";
    std::string label = "";
    int32_t id = 101;
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new NotificationRequest(id);
    request->SetSlotType(slotType);
    request->SetOwnerBundleName("BundleName");
    advancedNotificationService_->OnDistributedPublish(deviceId, bundleName, request);
    SleepForFC();

    advancedNotificationService_->OnDistributedDelete(deviceId, bundleName, label, id);
    SleepForFC();

    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);

    GTEST_LOG_(INFO) << "OnDistributedDelete_0300 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_20200
 * @tc.name      : CheckPublishWithoutApp_0100
 * @tc.desc      : Test CheckPublishWithoutApp function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_20200, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "CheckPublishWithoutApp_0100 test start";

    int32_t userId = 1;
    sptr<NotificationRequest> request = new NotificationRequest();
    ASSERT_EQ(advancedNotificationService_->CheckPublishWithoutApp(userId, request), false);

    GTEST_LOG_(INFO) << "CheckPublishWithoutApp_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_20300
 * @tc.name      : CheckPublishWithoutApp_0200
 * @tc.desc      : Test CheckPublishWithoutApp function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_20300, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "CheckPublishWithoutApp_0200 test start";

    int32_t userId = SYSTEM_APP_UID;
    sptr<NotificationRequest> request = new NotificationRequest();
    ASSERT_EQ(advancedNotificationService_->CheckPublishWithoutApp(userId, request), false);

    GTEST_LOG_(INFO) << "CheckPublishWithoutApp_0200 test end";
}

/**
 * @tc.number    : CheckPublishWithoutApp_0300
 * @tc.name      : CheckPublishWithoutApp_0300
 * @tc.desc      : Test CheckPublishWithoutApp function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, CheckPublishWithoutApp_0300, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "CheckPublishWithoutApp_0300 test start";

    int32_t userId = SYSTEM_APP_UID;
    sptr<NotificationRequest> request = new NotificationRequest();
    advancedNotificationService_->SetSyncNotificationEnabledWithoutApp(userId, true);
    ASSERT_EQ(advancedNotificationService_->CheckPublishWithoutApp(userId, request), false);
    std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> agent =
        std::make_shared<AbilityRuntime::WantAgent::WantAgent>();
    request->SetWantAgent(agent);
    ASSERT_EQ(advancedNotificationService_->CheckPublishWithoutApp(userId, request), false);
    GTEST_LOG_(INFO) << "CheckPublishWithoutApp_0300 test end";
}
#endif

/**
 * @tc.number    : AdvancedNotificationServiceTest_20400
 * @tc.name      : TriggerRemoveWantAgent_0100
 * @tc.desc      : Test TriggerRemoveWantAgent function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_20400, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "TriggerRemoveWantAgent_0100 test start";

    sptr<NotificationRequest> request = new NotificationRequest();
    std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> agent =
        std::make_shared<AbilityRuntime::WantAgent::WantAgent>();
    request->SetRemovalWantAgent(agent);
    ASSERT_NE(nullptr, advancedNotificationService_);
    advancedNotificationService_->TriggerRemoveWantAgent(request, 0, false);

    GTEST_LOG_(INFO) << "TriggerRemoveWantAgent_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_20500
 * @tc.name      : DeleteAllByUser_0100
 * @tc.desc      : Test DeleteAllByUser function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_20500, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "DeleteAllByUser_0100 test start";

    int32_t userId = -2;
    ASSERT_EQ(advancedNotificationService_->DeleteAllByUser(userId), ERR_ANS_INNER_INVALID_PARAM);

    sptr<NotificationDoNotDisturbDate> date = nullptr;
    ASSERT_EQ(advancedNotificationService_->SetDoNotDisturbDate(userId, date), ERR_ANS_INNER_INVALID_PARAM);
    ASSERT_EQ(advancedNotificationService_->GetDoNotDisturbDate(userId, date), ERR_ANS_INNER_INVALID_PARAM);
    ASSERT_EQ(advancedNotificationService_->SetDoNotDisturbDateByUser(userId, date), ERR_ANS_INNER_INVALID_PARAM);
    GTEST_LOG_(INFO) << "DeleteAllByUser_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_20600
 * @tc.name      : OnResourceRemove_0100
 * @tc.desc      : Test OnResourceRemove function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_20600, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "OnResourceRemove_0100 test start";
    int32_t userId = 2;
    advancedNotificationService_->SetNotificationsEnabledByUser(userId, true);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetCreatorUserId(userId);
    sptr<Notification> notification = new (std::nothrow) Notification(request);
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = notification;
    advancedNotificationService_->PublishInNotificationList(record);

    MockIsSystemApp(false);
    bool enable = false;
    advancedNotificationService_->IsSpecialUserAllowedNotify(userId, enable);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
    ASSERT_EQ(enable, true);

    GTEST_LOG_(INFO) << "OnResourceRemove_0100 test end";
}

/**
 * @tc.number    : OnUserStopped_0100
 * @tc.name      : OnUserStopped_0100
 * @tc.desc      : Test OnUserStopped function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, OnUserStopped_0100, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "OnResourceRemove_0100 test start";
    int32_t userId = 2;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetCreatorUserId(userId);
    sptr<Notification> notification = new (std::nothrow) Notification(request);
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = notification;
    advancedNotificationService_->PublishInNotificationList(record);

    MockIsSystemApp(true);
    advancedNotificationService_->OnUserStopped(userId);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);

    GTEST_LOG_(INFO) << "OnResourceRemove_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_20700
 * @tc.name      : OnBundleDataCleared_0100
 * @tc.desc      : Test OnBundleDataCleared function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_20700, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "OnBundleDataCleared_0100 test start";

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    ASSERT_NE(nullptr, advancedNotificationService_);
    advancedNotificationService_->OnBundleDataCleared(bundleOption);

    GTEST_LOG_(INFO) << "OnBundleDataCleared_0100 test end";
}
#ifdef ANM_SUPPORT_DUMP
/**
 * @tc.number    : AdvancedNotificationServiceTest_20900
 * @tc.name      : GetDumpInfo_0100
 * @tc.desc      : Test GetDumpInfo function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_20900, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "GetDumpInfo_0100 test start";

    std::vector<std::u16string> args;
    args.push_back(Str8ToStr16("args"));
    std::string result = "result";
    ASSERT_NE(nullptr, advancedNotificationService_);
    advancedNotificationService_->GetDumpInfo(args, result);

    std::vector<std::u16string> args2;
    args2.push_back(Str8ToStr16("-r"));
        auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto notification = new (std::nothrow) Notification(request);
    auto recentNotification = std::make_shared<AdvancedNotificationService::RecentNotification>();
    recentNotification->isActive = true;
    recentNotification->notification = notification;
    advancedNotificationService_->recentInfo_->list.emplace_front(recentNotification);
    advancedNotificationService_->GetDumpInfo(args2, result);
    std::string resMsg = "error: unknown option.\n"
        "The arguments are illegal and you can enter '-h' for help.notification list:\n"
        "No.1\n"
        "\tUserId: -1\n"
        "\tCreatePid: 0\n"
        "\tBundleName: \n"
        "\tOwnerUid: 0\n"
        "\tReceiverUserId: -1\n"
        "\tDeliveryTime = 1970-01-01, 08:00:00\n"
        "\tNotification:\n"
        "\t\tId: 1\n"
        "\t\tLabel: \n"
        "\t\tSlotType = 5\n";
    ASSERT_EQ(result, resMsg);

    GTEST_LOG_(INFO) << "GetDumpInfo_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_21000
 * @tc.name      : GetDumpInfo_0200
 * @tc.desc      : Test GetDumpInfo function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_21000, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "GetDumpInfo_0200 test start";

    std::vector<std::u16string> args;
    args.push_back(Str8ToStr16("-h"));
    std::string result = "result";
    ASSERT_NE(nullptr, advancedNotificationService_);
    advancedNotificationService_->GetDumpInfo(args, result);

    GTEST_LOG_(INFO) << "GetDumpInfo_0200 test end";
}
#endif

/**
 * @tc.number    : AdvancedNotificationServiceTest_21100
 * @tc.name      : SendFlowControlOccurHiSysEvent_0100
 * @tc.desc      : Test SendFlowControlOccurHiSysEvent function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_21100, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "SendFlowControlOccurHiSysEvent_0100 test start";

    std::shared_ptr<NotificationRecord> record = nullptr;
    ASSERT_NE(nullptr, advancedNotificationService_);
    advancedNotificationService_->SendFlowControlOccurHiSysEvent(record);

    GTEST_LOG_(INFO) << "SendFlowControlOccurHiSysEvent_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_21200
 * @tc.name      : SendFlowControlOccurHiSysEvent_0200
 * @tc.desc      : Test SendFlowControlOccurHiSysEvent function
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_21200, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "SendFlowControlOccurHiSysEvent_0200 test start";

    std::shared_ptr<NotificationRecord> record = std::make_shared<NotificationRecord>();
    record->request = new NotificationRequest();
    record->bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    ASSERT_NE(nullptr, advancedNotificationService_);
    advancedNotificationService_->SendFlowControlOccurHiSysEvent(record);

    GTEST_LOG_(INFO) << "SendFlowControlOccurHiSysEvent_0200 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_21300
 * @tc.name      : PrepareNotificationRequest_0200
 * @tc.desc      : Test PrepareNotificationRequest function when uid < 0.
 * @tc.require   : issueI62D8C
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_21300, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "PrepareNotificationRequest_0200 test start";
    sptr<NotificationRequest> req = new NotificationRequest();
    int32_t myNotificationId = 10;
    bool isAgentTrue = true;
    NotificationRequest notificationRequest(myNotificationId);
    notificationRequest.SetIsAgentNotification(isAgentTrue);

    std::shared_ptr<BundleManagerHelper> bundleManager = nullptr;

    ASSERT_EQ(advancedNotificationService_->PrepareNotificationRequest(req).GetErrCode(), ERR_OK);
    GTEST_LOG_(INFO) << "PrepareNotificationRequest_0200 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_21600
 * @tc.name      : RegisterPushCallback_0100
 * @tc.desc      : Test RegisterPushCallback function.
 * @tc.require   : #I6Z5OV
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_21600, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RegisterPushCallback_0100 test start";

    auto pushCallbackProxy = new (std::nothrow)MockPushCallBackStub();
    EXPECT_NE(pushCallbackProxy, nullptr);
    sptr<IRemoteObject> pushCallback = pushCallbackProxy->AsObject();
    sptr<NotificationCheckRequest> checkRequest = new (std::nothrow) NotificationCheckRequest();
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    ASSERT_EQ(advancedNotificationService_->RegisterPushCallback(pushCallback, checkRequest), ERR_OK);

    advancedNotificationService_->UnregisterPushCallback();

    GTEST_LOG_(INFO) << "RegisterPushCallback_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_21700
 * @tc.name      : RegisterPushCallback_0200
 * @tc.desc      : Test RegisterPushCallback function.
 * @tc.require   : #I6Z5OV
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_21700, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RegisterPushCallback_0200 test start";

    auto pushCallbackProxy = new (std::nothrow)MockPushCallBackStub();
    EXPECT_NE(pushCallbackProxy, nullptr);
    sptr<IRemoteObject> pushCallback = pushCallbackProxy->AsObject();
    sptr<NotificationCheckRequest> checkRequest = new (std::nothrow) NotificationCheckRequest();
    ASSERT_EQ(advancedNotificationService_->RegisterPushCallback(pushCallback, checkRequest),
        (int)ERR_OK);
    advancedNotificationService_->UnregisterPushCallback();

    GTEST_LOG_(INFO) << "RegisterPushCallback_0200 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_21800
 * @tc.name      : RegisterPushCallback_0200
 * @tc.desc      : Test RegisterPushCallback function.
 * @tc.require   : #I6Z5OV
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_21800, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RegisterPushCallback_0300 test start";

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    auto pushCallbackProxy = new (std::nothrow)MockPushCallBackStub();
    EXPECT_NE(pushCallbackProxy, nullptr);
    sptr<IRemoteObject> pushCallback = pushCallbackProxy->AsObject();
    sptr<IPushCallBack> pushCallBack = iface_cast<IPushCallBack>(pushCallback);
    sptr<NotificationCheckRequest> checkRequest = new (std::nothrow) NotificationCheckRequest();

    advancedNotificationService_->pushCallBacks_.insert_or_assign(checkRequest->GetSlotType(), pushCallBack);

    ASSERT_EQ(advancedNotificationService_->RegisterPushCallback(pushCallback, checkRequest), (int)ERR_OK);

    advancedNotificationService_->UnregisterPushCallback();

    GTEST_LOG_(INFO) << "RegisterPushCallback_0200 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_21900
 * @tc.name      : UnregisterPushCallback_0100
 * @tc.desc      : Test UnregisterPushCallback function.
 * @tc.require   : #I6Z5OV
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_21900, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "UnregisterPushCallback_0100 test start";

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    auto pushCallbackProxy = new (std::nothrow)MockPushCallBackStub();
    EXPECT_NE(pushCallbackProxy, nullptr);
    sptr<IRemoteObject> pushCallback = pushCallbackProxy->AsObject();
    sptr<IPushCallBack> pushCallBack = iface_cast<IPushCallBack>(pushCallback);
    sptr<NotificationCheckRequest> checkRequest = new (std::nothrow) NotificationCheckRequest();

    advancedNotificationService_->pushCallBacks_.insert_or_assign(checkRequest->GetSlotType(), pushCallBack);

    ASSERT_EQ(advancedNotificationService_->UnregisterPushCallback(), ERR_OK);

    GTEST_LOG_(INFO) << "UnregisterPushCallback_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_22000
 * @tc.name      : UnregisterPushCallback_0200
 * @tc.desc      : Test UnregisterPushCallback function.
 * @tc.require   : #I6Z5OV
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_22000, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "UnregisterPushCallback_0200 test start";
    ASSERT_EQ(advancedNotificationService_->UnregisterPushCallback(), (int)ERR_ANS_INNER_NON_SYSTEM_APP);

    GTEST_LOG_(INFO) << "UnregisterPushCallback_0200 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_22100
 * @tc.name      : UnregisterPushCallback_0300
 * @tc.desc      : Test UnregisterPushCallback function.
 * @tc.require   : #I6Z5OV
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_22100, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "UnregisterPushCallback_0300 test start";

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    ASSERT_EQ(advancedNotificationService_->UnregisterPushCallback(), (int)ERR_ANS_INNER_INVALID_OPERATION);

    GTEST_LOG_(INFO) << "UnregisterPushCallback_0300 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_22500
 * @tc.name      : PushCheck_0100
 * @tc.desc      : Test PushCheck function.
 * @tc.require   : #I6Z5OV
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_22500, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "PushCheck_0100 test start";
    MockIsVerfyPermisson(false);
    sptr<NotificationRequest> req = new (std::nothrow) NotificationRequest();
    ASSERT_EQ(advancedNotificationService_->PushCheck(req).GetErrCode(), (int)ERR_ANS_INNER_PUSH_CHECK_UNREGISTERED);

    GTEST_LOG_(INFO) << "PushCheck_0100 test end";
}
#ifdef ANM_SUPPORT_DUMP
/**
 * @tc.number    : AdvancedNotificationServiceTest_220000
 * @tc.name      : TimeToString_1000
 * @tc.desc      : Test TimeToString function.
 * @tc.require   : #I61RF2
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_220000, Function | SmallTest | Level1)
{
    int64_t time = 60;
    int64_t ret = 20;
    std::string result = advancedNotificationService_->TimeToString(time);
    ASSERT_EQ(result.size(), ret);
}
#endif

/**
 * @tc.number    : AdvancedNotificationServiceTest_22600
 * @tc.name      : ANS_IsNeedSilentInDoNotDisturbMode_0100
 * @tc.desc      : Test IsNeedSilentInDoNotDisturbMode function when the result is ERR_OK
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_22600, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    sptr<NotificationRequest> req = new NotificationRequest();
    EXPECT_NE(req, nullptr);
    std::string phoneNumber = "11111111111";
    int32_t callerType = 0;
    auto ret = advancedNotificationService_->IsNeedSilentInDoNotDisturbMode(phoneNumber, callerType);
    ASSERT_EQ(ret, -1);
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00001
 * @tc.name      : PrepareNotificationRequest
 * @tc.desc      : Test PrepareNotificationRequest function.
 * @tc.require   : #I6Z5I4
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00001 test start";
    ASSERT_EQ(advancedNotificationService_->PrepareNotificationRequest(nullptr).GetErrCode(),
        (int)ERR_ANS_INNER_INVALID_PARAM);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00001 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00002
 * @tc.name      : IsNotificationExists
 * @tc.desc      : Test IsNotificationExists function.
 * @tc.require   : #I6Z5I4
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00002, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00002 test start";
    std::string key = "aa";
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    EXPECT_NE(request, nullptr);
    sptr<Notification> notification = new (std::nothrow) Notification(request);
    EXPECT_NE(notification, nullptr);
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = notification;
    advancedNotificationService_->notificationList_.push_back(record);
    ASSERT_EQ(advancedNotificationService_->IsNotificationExists(key), false);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00002 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00003
 * @tc.name      : UpdateInNotificationList
 * @tc.desc      : Test UpdateInNotificationList function and notificationList_ is not empty.
 * @tc.require   : #I6Z5I4
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00003, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00003 test start";
    std::string key = "aa";
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    EXPECT_NE(request, nullptr);
    sptr<Notification> notification = new (std::nothrow) Notification(request);
    EXPECT_NE(notification, nullptr);
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = notification;
    advancedNotificationService_->notificationList_.push_back(record);
    advancedNotificationService_->UpdateInNotificationList(record);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00003 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00004
 * @tc.name      : SetBadgeNumber
 * @tc.desc      : Test SetBadgeNumber function and handler_ is nullptr.
 * @tc.require   : #I6Z5I4
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00004, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00004 test start";
    int32_t badgeNumber = 1;
    ASSERT_EQ(advancedNotificationService_->SetBadgeNumber(badgeNumber, ""), ERR_OK);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00004 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00005
 * @tc.name      : SetBadgeNumber
 * @tc.desc      : Test SetBadgeNumber function and handler_ is not nullptr.
 * @tc.require   : #I6Z5I4
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00005, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00005 test start";
    int32_t badgeNumber = 1;
    advancedNotificationService_->runner_ = OHOS::AppExecFwk::EventRunner::Create("NotificationSvrMain");
    advancedNotificationService_->handler_ =
        std::make_shared<OHOS::AppExecFwk::EventHandler>(advancedNotificationService_->runner_);
    ASSERT_EQ(advancedNotificationService_->SetBadgeNumber(badgeNumber, ""), ERR_OK);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00005 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00006
 * @tc.name      : ResetPushCallbackProxy
 * @tc.desc      : Test ResetPushCallbackProxy function and pushCallBack_ is nullptr.
 * @tc.require   : #I6Z5I4
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00006, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00006 test start";
    EXPECT_NE(advancedNotificationService_, nullptr);
    advancedNotificationService_->ResetPushCallbackProxy(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    ASSERT_EQ(advancedNotificationService_->pushCallBacks_.empty(), true);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00006 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00007
 * @tc.name      : ResetPushCallbackProxy
 * @tc.desc      : Test ResetPushCallbackProxy function and pushCallBack_ is not nullptr.
 * @tc.require   : #I6Z5I4
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00007, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00007 test start";
    EXPECT_NE(advancedNotificationService_, nullptr);
    auto pushCallbackProxy = new (std::nothrow)MockPushCallBackStub();
    EXPECT_NE(pushCallbackProxy, nullptr);
    sptr<IRemoteObject> pushCallback = pushCallbackProxy->AsObject();
    sptr<IPushCallBack> pushCallBack = iface_cast<IPushCallBack>(pushCallback);
    sptr<NotificationCheckRequest> checkRequest = new (std::nothrow) NotificationCheckRequest();

    advancedNotificationService_->pushCallBacks_.insert_or_assign(checkRequest->GetSlotType(), pushCallBack);
    advancedNotificationService_->ResetPushCallbackProxy(checkRequest->GetSlotType());
    ASSERT_TRUE(advancedNotificationService_->pushCallBacks_.empty());
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00007 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00008
 * @tc.name      : SendEnableNotificationSlotHiSysEvent
 * @tc.desc      : Test SendEnableNotificationSlotHiSysEvent function and bundleOption is nullptr.
 * @tc.require   : #I6Z5I4
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00008, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00008 test start";
    sptr<NotificationBundleOption> bundleOption = nullptr;
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::CONTENT_INFORMATION;
    bool enabled = false;
    ErrCode errCode = ERR_OK;
    EXPECT_NE(advancedNotificationService_, nullptr);
    advancedNotificationService_->SendEnableNotificationSlotHiSysEvent(bundleOption, slotType, enabled, errCode);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00008 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00009
 * @tc.name      : SendEnableNotificationSlotHiSysEvent
 * @tc.desc      : Test SendEnableNotificationSlotHiSysEvent function and errCode != ERR_OK.
 * @tc.require   : #I6Z5I4
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00009, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00009 test start";
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::CONTENT_INFORMATION;
    bool enabled = false;
    ErrCode errCode = ERR_ANS_INNER_TASK_ERR;
    EXPECT_NE(advancedNotificationService_, nullptr);
    advancedNotificationService_->SendEnableNotificationSlotHiSysEvent(bundleOption, slotType, enabled,
        static_cast<ErrCode>(errCode));
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00009 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00010
 * @tc.name      : SendRemoveHiSysEvent
 * @tc.desc      : Test SendRemoveHiSysEvent function and errCode is ERR_OK bundleOption is not nullptr.
 * @tc.require   : #I6Z5I4
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00010, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00010 test start";
    int32_t notificationId = 1;
    std::string label = "aa";
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    ErrCode errCode = ERR_OK;
    EXPECT_NE(advancedNotificationService_, nullptr);
    advancedNotificationService_->SendRemoveHiSysEvent(notificationId, label, bundleOption, errCode);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00010 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00011
 * @tc.name      : SendEnableNotificationHiSysEvent
 * @tc.desc      : Test SendEnableNotificationHiSysEvent function andbundleOption is nullptr.
 * @tc.require   : #I6Z5I4
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00011, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00011 test start";
    sptr<NotificationBundleOption> bundleOption = nullptr;
    bool enabled = false;
    ErrCode errCode = ERR_ANS_INNER_TASK_ERR;
    EXPECT_NE(advancedNotificationService_, nullptr);
    advancedNotificationService_->SendEnableNotificationHiSysEvent(bundleOption, enabled,
        static_cast<ErrCode>(errCode));
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00011 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00012
 * @tc.name      : SendCancelHiSysEvent
 * @tc.desc      : Test SendCancelHiSysEvent function and errCode is ERR_OK bundleOption is not nullptr.
 * @tc.require   : #I6Z5I4
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00012, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00012 test start";
    int32_t notificationId = 1;
    std::string label = "aa";
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    ErrCode errCode = ERR_OK;
    EXPECT_NE(advancedNotificationService_, nullptr);
    advancedNotificationService_->SendCancelHiSysEvent(notificationId, label, bundleOption, errCode);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00012 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00013
 * @tc.name      : SendPublishHiSysEvent
 * @tc.desc      : Test SendPublishHiSysEvent function and request is nullptr.
 * @tc.require   : #I6Z5I4
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00013, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00013 test start";
    sptr<NotificationRequest> request = nullptr;
    ErrCode errCode = ERR_OK;
    EXPECT_NE(advancedNotificationService_, nullptr);
    advancedNotificationService_->SendPublishHiSysEvent(request, errCode);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00013 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00014
 * @tc.name      : GetTargetRecordList
 * @tc.desc      : Test GetTargetRecordList function and get empty.
 * @tc.require   : #I8B8PI
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00014, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00014 test start";
    std::shared_ptr<NotificationRecord> record = std::make_shared<NotificationRecord>();
    record->request = new NotificationRequest();
    record->bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    const int32_t uid = 0;
    const int32_t pid = 0;
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    auto contentType = NotificationContent::Type::LOCAL_LIVE_VIEW;
    advancedNotificationService_->notificationList_.clear();
    std::vector<std::shared_ptr<NotificationRecord>> recordList;
    ASSERT_EQ(advancedNotificationService_->GetTargetRecordList(uid, pid, slotType, contentType, recordList),
        ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00014 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00015
 * @tc.name      : GetTargetRecordList
 * @tc.desc      : Test GetTargetRecordList function and get success.
 * @tc.require   : #I8B8PI
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00015, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00015 test start";
    std::string bundleName = "testBundle";
    const int32_t uid = 0;
    const int32_t pid = 0;
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    auto contentType = NotificationContent::Type::LOCAL_LIVE_VIEW;

    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    EXPECT_NE(request, nullptr);
    request->SetSlotType(slotType);
    auto liveContent = std::make_shared<NotificationLocalLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    request->SetCreatorUid(uid);
    request->SetCreatorPid(pid);
    sptr<Notification> notification = new (std::nothrow) Notification(request);
    EXPECT_NE(notification, nullptr);
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = notification;
    advancedNotificationService_->notificationList_.push_back(record);
    std::vector<std::shared_ptr<NotificationRecord>> recordList;
    ASSERT_EQ(advancedNotificationService_->GetTargetRecordList(uid, pid, slotType, contentType, recordList),
        ERR_OK);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00015 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00016
 * @tc.name      : RemoveNotificationFromRecordList
 * @tc.desc      : Test RemoveNotificationFromRecordList function and remove success.
 * @tc.require   : #I8B8PI
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00016, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00016 test start";
    std::string bundleName = "testBundle";
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    auto contentType = NotificationContent::Type::LOCAL_LIVE_VIEW;

    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    EXPECT_NE(request, nullptr);
    request->SetSlotType(slotType);
    auto liveContent = std::make_shared<NotificationLocalLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    request->SetOwnerBundleName(bundleName);
    sptr<Notification> notification = new (std::nothrow) Notification(request);
    EXPECT_NE(notification, nullptr);
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = notification;
    advancedNotificationService_->notificationList_.push_back(record);
    std::vector<std::shared_ptr<NotificationRecord>> recordList;
    recordList.push_back(record);
    ASSERT_EQ(advancedNotificationService_->RemoveNotificationFromRecordList(recordList), ERR_OK);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00016 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00017
 * @tc.name      : RemoveSystemLiveViewNotifications
 * @tc.desc      : Test RemoveNotificationFromRecordList function and remove success.
 * @tc.require   : #I8B8PI
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00017, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00016 test start";
    std::string bundleName = "testBundle";
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    EXPECT_NE(request, nullptr);
    request->SetSlotType(slotType);
    auto liveContent = std::make_shared<NotificationLocalLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    request->SetOwnerBundleName(bundleName);
    sptr<Notification> notification = new (std::nothrow) Notification(request);
    EXPECT_NE(notification, nullptr);
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = notification;
    advancedNotificationService_->notificationList_.push_back(record);
    int32_t uid = 0;
    int32_t pid = 0;
    ASSERT_EQ(advancedNotificationService_->RemoveSystemLiveViewNotifications(bundleName, uid, pid), ERR_OK);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00017 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00018
 * @tc.name      : RemoveSystemLiveViewNotifications
 * @tc.desc      : Test RemoveNotificationFromRecordList function and remove success.
 * @tc.require   : #I8B8PI
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00018, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00018 test start";
    std::string bundleName = "testBundle";
    int32_t uid = 0;
    int32_t pid = 0;
    ASSERT_EQ(advancedNotificationService_->RemoveSystemLiveViewNotifications(bundleName, uid, pid),
        ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00018 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00019
 * @tc.name      : RemoveSystemLiveViewNotifications
 * @tc.desc      : Test RemoveNotificationFromRecordList function and remove success.
 * @tc.require   : #I8B8PI
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00019, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00019 test start";
    std::string bundleName = "testBundle";
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    EXPECT_NE(request, nullptr);
    request->SetSlotType(slotType);
    auto liveContent = std::make_shared<NotificationLocalLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    request->SetOwnerBundleName(bundleName);
    sptr<Notification> notification = new (std::nothrow) Notification(request);
    EXPECT_NE(notification, nullptr);
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = notification;
    advancedNotificationService_->notificationList_.push_back(record);
    advancedNotificationService_->notificationSvrQueue_.Reset();
    int32_t uid = 0;
    int32_t pid = 0;
    ASSERT_EQ(advancedNotificationService_->RemoveSystemLiveViewNotifications(bundleName, uid, pid),
        ERR_ANS_INNER_INVALID_PARAM);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00019 test end";
}
/**
 * @tc.number    : AdvancedNotificationServiceTest_00020
 * @tc.name      : GetTargetRecordList
 * @tc.desc      : Test GetTargetRecordList function skips null records and records with null request.
 * @tc.require   : #I8B8PI
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00020, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00020 test start";
    const int32_t uid = 0;
    const int32_t pid = 0;
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    auto contentType = NotificationContent::Type::LOCAL_LIVE_VIEW;
    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->notificationList_.push_back(nullptr);
    auto nullRequestRecord = std::make_shared<NotificationRecord>();
    advancedNotificationService_->notificationList_.push_back(nullRequestRecord);
    std::vector<std::shared_ptr<NotificationRecord>> recordList;
    ASSERT_EQ(advancedNotificationService_->GetTargetRecordList(uid, pid, slotType, contentType, recordList),
        ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
    EXPECT_TRUE(recordList.empty());
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00020 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_00021
 * @tc.name      : RemoveNotificationFromRecordList
 * @tc.desc      : Test RemoveNotificationFromRecordList function skips null records and
 *                 records with null notification.
 * @tc.require   : #I8B8PI
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_00021, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00021 test start";
    std::string bundleName = "testBundle";
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    EXPECT_NE(request, nullptr);
    request->SetSlotType(slotType);
    auto liveContent = std::make_shared<NotificationLocalLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    request->SetOwnerBundleName(bundleName);
    sptr<Notification> notification = new (std::nothrow) Notification(request);
    EXPECT_NE(notification, nullptr);
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = notification;
    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->notificationList_.push_back(record);

    auto nullNotificationRecord = std::make_shared<NotificationRecord>();
    nullNotificationRecord->request = request;
    nullNotificationRecord->notification = nullptr;
    std::vector<std::shared_ptr<NotificationRecord>> recordList;
    recordList.push_back(nullptr);
    recordList.push_back(nullNotificationRecord);
    recordList.push_back(record);
    ASSERT_EQ(advancedNotificationService_->RemoveNotificationFromRecordList(recordList), ERR_OK);
    EXPECT_EQ(advancedNotificationService_->notificationList_.size(), 0);
    GTEST_LOG_(INFO) << "AdvancedNotificationServiceTest_00021 test end";
}
/**
 * @tc.number    : IsLiveViewCanRecoverTest_0001
 * @tc.name      : IsLiveViewCanRecover
 * @tc.desc      : Test IsLiveViewCanRecover and liveview is nullptr.
 */
HWTEST_F(AdvancedNotificationServiceTest, IsLiveViewCanRecoverTest_0001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsLiveViewCanRecoverTest_0001 test start";
    ASSERT_EQ(advancedNotificationService_->IsLiveViewCanRecover(nullptr), false);
    GTEST_LOG_(INFO) << "IsLiveViewCanRecoverTest_0001 test end";
}

/**
 * @tc.number    : IsLiveViewCanRecoverTest_0002
 * @tc.name      : IsLiveViewCanRecover
 * @tc.desc      : Test IsLiveViewCanRecover and liveview status is invalid.
 */
HWTEST_F(AdvancedNotificationServiceTest, IsLiveViewCanRecoverTest_0002, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsLiveViewCanRecoverTest_0002 test start";
    sptr<NotificationRequest> request = new NotificationRequest();
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_END);
    request->SetContent(content);

    ASSERT_EQ(advancedNotificationService_->IsLiveViewCanRecover(request), false);
    GTEST_LOG_(INFO) << "IsLiveViewCanRecoverTest_0002 test end";
}

/**
 * @tc.number    : IsLiveViewCanRecoverTest_0003
 * @tc.name      : IsLiveViewCanRecover
 * @tc.desc      : Test IsLiveViewCanRecover and liveview is expired.
 */
HWTEST_F(AdvancedNotificationServiceTest, IsLiveViewCanRecoverTest_0003, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsLiveViewCanRecoverTest_0003 test start";
    sptr<NotificationRequest> request = new NotificationRequest();
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    request->SetContent(content);
    request->SetFinishDeadLine(0);

    ASSERT_EQ(advancedNotificationService_->IsLiveViewCanRecover(request), false);
    GTEST_LOG_(INFO) << "IsLiveViewCanRecoverTest_0003 test end";
}

/**
 * @tc.number    : IsLiveViewCanRecoverTest_0004
 * @tc.name      : IsLiveViewCanRecover
 * @tc.desc      : Test IsLiveViewCanRecover and liveview status is create and not expired.
 */
HWTEST_F(AdvancedNotificationServiceTest, IsLiveViewCanRecoverTest_0004, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsLiveViewCanRecoverTest_0004 test start";
    sptr<NotificationRequest> request = new NotificationRequest();
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    request->SetContent(content);

    auto now = std::chrono::system_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch());
    request->SetFinishDeadLine(duration.count() + NotificationConstant::MAX_FINISH_TIME);
    request->SetUpdateDeadLine(duration.count() + NotificationConstant::MAX_UPDATE_TIME);

    ASSERT_EQ(advancedNotificationService_->IsLiveViewCanRecover(request), true);
    GTEST_LOG_(INFO) << "IsLiveViewCanRecoverTest_0004 test end";
}

/**
 * @tc.number    : FillNotificationRecordTest_0001
 * @tc.name      : FillNotificationRecord
 * @tc.desc      : Test FillNotificationRecord and request is nullptr.
 */
HWTEST_F(AdvancedNotificationServiceTest, FillNotificationRecordTest_0001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "FillNotificationRecordTest_0001 test start";
    AdvancedNotificationService::NotificationRequestDb requestDbObj = { .request = nullptr, .bundleOption = nullptr};
    auto record = std::make_shared<NotificationRecord>();

    EXPECT_NE(advancedNotificationService_->FillNotificationRecord(requestDbObj, record).GetErrCode(), ERR_OK);
    GTEST_LOG_(INFO) << "FillNotificationRecordTest_0001 test end";
}

/**
 * @tc.number    : FillNotificationRecordTest_0002
 * @tc.name      : FillNotificationRecord
 * @tc.desc      : Test FillNotificationRecord and request/bundleOption is valid.
 */
HWTEST_F(AdvancedNotificationServiceTest, FillNotificationRecordTest_0002, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "FillNotificationRecordTest_0002 test start";
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    std::string bundleName = "BundleName";
    int32_t uid = 10;
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(bundleName, uid);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto record = std::make_shared<NotificationRecord>();

    ASSERT_EQ(advancedNotificationService_->FillNotificationRecord(requestDbObj, record).GetErrCode(), ERR_OK);
    GTEST_LOG_(INFO) << "FillNotificationRecordTest_0002 test end";
}

/**
 * @tc.number    : RecoverLiveViewFromDb_0002
 * @tc.name      : RecoverLiveViewFromDb
 * @tc.desc      : Test RecoverLiveViewFromDb and liveView can't recover from db.
 */
HWTEST_F(AdvancedNotificationServiceTest, RecoverLiveViewFromDb_0002, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RecoverLiveViewFromDb_0002 test start";

    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_END);
    request->SetContent(content);
    request->SetCreatorUid(1);
    request->SetCreatorUserId(2);
    request->SetLabel("test_2");

    std::string bundleName = "BundleName_02";
    int32_t uid = 11;
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(bundleName, uid);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDb(requestDbObj);
    ASSERT_EQ(result, ERR_OK);

    advancedNotificationService_->RecoverLiveViewFromDb();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);

    result =
        advancedNotificationService_->DoubleDeleteNotificationFromDb(request->GetKey(), request->GetSecureKey(), 0);
    ASSERT_EQ(result, ERR_OK);

    GTEST_LOG_(INFO) << "RecoverLiveViewFromDb_0002 test end";
}

/**
 * @tc.number    : RecoverLiveViewFromDb_0003
 * @tc.name      : RecoverLiveViewFromDb
 * @tc.desc      : Test RecoverLiveViewFromDb and is LiveView.
 */
HWTEST_F(AdvancedNotificationServiceTest, RecoverLiveViewFromDb_0003, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RecoverLiveViewFromDb_0003 test start";

    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetContentType(7);
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetCreatorUid(1);
    request->SetCreatorUserId(3);
    request->SetLabel("test_3");
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t time = curTime + 3600 *1000;
    request->SetUpdateDeadLine(time);
    request->SetFinishDeadLine(time);
    request->SetGeofenceTriggerDeadLine(time);

    auto flags = std::make_shared<NotificationFlags>();
    request->SetFlags(flags);

    std::shared_ptr<AAFwk::WantParams> extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam("autoServiceInstallStatus", AAFwk::Integer::Box(0));
    request->SetExtendInfo(extendInfo);
    request->SetIsAgentNotification(true);

    std::string bundleName = "BundleName_03";
    int32_t uid = 11;
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(bundleName, uid);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDbCommon(requestDbObj);
    ASSERT_EQ(result, ERR_OK);
    advancedNotificationService_->RecoverLiveViewFromDb(3);

    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
    result =
        advancedNotificationService_->DoubleDeleteNotificationFromDb(request->GetKey(), request->GetSecureKey(), 3);
    ASSERT_EQ(result, ERR_OK);

    GTEST_LOG_(INFO) << "RecoverLiveViewFromDb_0003 test end";
}

/**
 * @tc.number    : RecoverLiveViewFromDb_0004
 * @tc.name      : RecoverLiveViewFromDb
 * @tc.desc      : Test RecoverLiveViewFromDb and is Normal Content
 */
HWTEST_F(AdvancedNotificationServiceTest, RecoverLiveViewFromDb_0004, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RecoverLiveViewFromDb_0004 test start";

    advancedNotificationService_->notificationList_.clear();
    int32_t uid = 100;
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    normalContent->SetContentType(1);
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    request->SetContent(content);
    request->SetCreatorUid(uid);
    request->SetCreatorUserId(uid);
    request->SetLabel("test_4");
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t time = curTime + 3600 * 1000;
    request->SetAutoDeletedTime(time);
    std::shared_ptr<NotificationFlags> flags = std::make_shared<NotificationFlags>();
    flags->SetSoundEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetVibrationEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetLockScreenEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetBannerEnabled(NotificationConstant::FlagStatus::OPEN);
    request->SetFlags(flags);

    std::string bundleName = "BundleName_04";

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(bundleName, uid);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDbCommon(requestDbObj);
    ASSERT_EQ(result, ERR_OK);
    advancedNotificationService_->RecoverLiveViewFromDb(uid);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
    SleepForFC();
    result =
        advancedNotificationService_->DoubleDeleteNotificationFromDb(request->GetKey(), request->GetSecureKey(), uid);
    ASSERT_EQ(result, ERR_OK);

    GTEST_LOG_(INFO) << "RecoverLiveViewFromDb_0004 test end";
}

/**
 * @tc.number    : RecoverLiveViewFromDb_0005
 * @tc.name      : RecoverLiveViewFromDb
 * @tc.desc      : Test RecoverLiveViewFromDb and isLiveView.
 */
HWTEST_F(AdvancedNotificationServiceTest, RecoverLiveViewFromDb_0005, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RecoverLiveViewFromDb_0005 test start";

    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    liveViewContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetCreatorUid(100);
    request->SetCreatorUserId(100);
    request->SetLabel("test_5");
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t time = curTime + 3600 *1000;
    request->SetUpdateDeadLine(time);
    request->SetFinishDeadLine(time);
    request->SetGeofenceTriggerDeadLine(time);
    std::shared_ptr<NotificationFlags> flags = std::make_shared<NotificationFlags>();
    flags->SetSoundEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetVibrationEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetLockScreenEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetBannerEnabled(NotificationConstant::FlagStatus::OPEN);
    request->SetFlags(flags);
    std::string bundleName = "BundleName_05";
    int32_t uid = 100;
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(bundleName, uid);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDb(requestDbObj);
    ASSERT_EQ(result, ERR_OK);

    advancedNotificationService_->RecoverLiveViewFromDb(100);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
    result =
        advancedNotificationService_->DoubleDeleteNotificationFromDb(request->GetKey(), request->GetSecureKey(), 100);
    ASSERT_EQ(result, ERR_OK);

    GTEST_LOG_(INFO) << "RecoverLiveViewFromDb_0005 test end";
}

/**
 * @tc.number    : RecoverLiveViewFromDb_0006
 * @tc.name      : RecoverLiveViewFromDb
 * @tc.desc      : Test RecoverLiveViewFromDb and isSystemLiveView.
 */
HWTEST_F(AdvancedNotificationServiceTest, RecoverLiveViewFromDb_0006, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    liveViewContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetCreatorUid(100);
    request->SetCreatorUserId(100);
    request->SetLabel("test_4");
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t time = curTime + 3600 *1000;
    request->SetUpdateDeadLine(time);
    request->SetFinishDeadLine(time);
    request->SetGeofenceTriggerDeadLine(NotificationConstant::INVALID_DISPLAY_TIME);
    std::shared_ptr<NotificationFlags> flags = std::make_shared<NotificationFlags>();
    flags->SetSoundEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetVibrationEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetLockScreenEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetBannerEnabled(NotificationConstant::FlagStatus::OPEN);
    request->SetFlags(flags);
    std::string bundleName = "BundleName_04";
    int32_t uid = 100;
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(bundleName, uid);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDb(requestDbObj);
    ASSERT_EQ(result, ERR_OK);

    advancedNotificationService_->RecoverLiveViewFromDb();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
    SleepForFC();
    result = advancedNotificationService_->DoubleDeleteNotificationFromDb(
        request->GetKey(), request->GetSecureKey(), 100);
    ASSERT_EQ(result, ERR_OK);
}

/**
 * @tc.number    : RecoverLiveViewFromDb_0007
 * @tc.name      : RecoverLiveViewFromDb
 * @tc.desc      : Test RecoverLiveViewFromDb and bundleName is empty.
 */
HWTEST_F(AdvancedNotificationServiceTest, RecoverLiveViewFromDb_0007, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RecoverLiveViewFromDb_0007 test start";

    advancedNotificationService_->notificationList_.clear();
    int32_t uid = 100;
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    normalContent->SetContentType(1);
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);
    request->SetContent(content);
    request->SetCreatorUid(uid);
    request->SetCreatorUserId(uid);
    request->SetLabel("test_7");
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t time = curTime + 3600 * 1000;
    request->SetAutoDeletedTime(time);
    std::shared_ptr<NotificationFlags> flags = std::make_shared<NotificationFlags>();
    flags->SetSoundEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetVibrationEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetLockScreenEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetBannerEnabled(NotificationConstant::FlagStatus::OPEN);
    request->SetFlags(flags);

    std::string bundleName;

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(bundleName, uid);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDbCommon(requestDbObj);
    ASSERT_EQ(result, ERR_OK);
    advancedNotificationService_->RecoverLiveViewFromDb(uid);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
    SleepForFC();
    result =
        advancedNotificationService_->DoubleDeleteNotificationFromDb(request->GetKey(), request->GetSecureKey(), uid);
    ASSERT_EQ(result, ERR_OK);

    GTEST_LOG_(INFO) << "RecoverLiveViewFromDb_0007 test end";
}

/**
 * @tc.number    : SetNotificationRequestToDb_0001
 * @tc.name      : SetNotificationRequestToDb
 * @tc.desc      : Test SetNotificationRequestToDb and isLocalLiveView.
 */
HWTEST_F(AdvancedNotificationServiceTest, SetNotificationRequestToDb_0001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    int32_t uid = 100;
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationLocalLiveViewContent> liveViewContent =
        std::make_shared<NotificationLocalLiveViewContent>();
    liveViewContent->SetContentType(8);
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetCreatorUid(uid);
    request->SetCreatorUserId(uid);
    request->SetLabel("test_001");

    auto flags = std::make_shared<NotificationFlags>();
    request->SetFlags(flags);

    std::string bundleName = "BundleName_001";
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(bundleName, uid);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDbCommon(requestDbObj);
    ASSERT_EQ(result, ERR_OK);
}

/**
 * @tc.number    : SetNotificationRequestToDb_0002
 * @tc.name      : SetNotificationRequestToDb
 * @tc.desc      : Test SetNotificationRequestToDb and isLocalLiveView.
 */
HWTEST_F(AdvancedNotificationServiceTest, SetNotificationRequestToDb_0002, Function | SmallTest | Level1)
{
    int32_t uid = 100;
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationLocalLiveViewContent> liveViewContent =
        std::make_shared<NotificationLocalLiveViewContent>();
    liveViewContent->SetContentType(8);
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetCreatorUid(uid);
    request->SetCreatorUserId(uid);
    request->SetLabel("test_001");
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);

    auto flags = std::make_shared<NotificationFlags>();
    request->SetFlags(flags);

    std::string bundleName = "BundleName_001";
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(bundleName, uid);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDbCommon(requestDbObj);
    ASSERT_EQ(result, ERR_OK);
}

/**
 * @tc.number    : IsCanRecoverCommonTest_001
 * @tc.name      : IsCanRecoverCommon
 * @tc.desc      : Test IsCanRecoverCommon and request is nullptr
 */
HWTEST_F(AdvancedNotificationServiceTest, IsCanRecoverCommonTest_001, Function | SmallTest | Level0)
{
    GTEST_LOG_(INFO) << "IsCanRecoverCommonTest_001 test start";
    sptr<NotificationRequest> request = nullptr;
    ASSERT_EQ(advancedNotificationService_->IsCanRecoverCommon(request), false);
    GTEST_LOG_(INFO) << "IsCanRecoverCommonTest_001 test end";
}

/**
 * @tc.number    : IsCanRecoverCommonTest_003
 * @tc.name      : IsCanRecoverCommon
 * @tc.desc      : Test IsCanRecoverCommon and request is curTime > AutoDeletedTime
 */
HWTEST_F(AdvancedNotificationServiceTest, IsCanRecoverCommonTest_003, Function | SmallTest | Level0)
{
    GTEST_LOG_(INFO) << "IsCanRecoverCommonTest_003 test start";
    sptr<NotificationRequest> request = new NotificationRequest(1);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t time = curTime - 1000;
    request->SetAutoDeletedTime(time);
    ASSERT_EQ(advancedNotificationService_->IsCanRecoverCommon(request), false);
    GTEST_LOG_(INFO) << "IsCanRecoverCommonTest_003 test end";
}

/**
 * @tc.number    : IsCanRecoverCommonTest_004
 * @tc.name      : IsCanRecoverCommon
 * @tc.desc      : Test IsCanRecoverCommon for a system live view: recoverable by default,
 *                 not recoverable once its auto-delete time has passed.
 */
HWTEST_F(AdvancedNotificationServiceTest, IsCanRecoverCommonTest_004, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationLocalLiveViewContent> liveViewContent =
        std::make_shared<NotificationLocalLiveViewContent>();
    liveViewContent->SetContentType(8);
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetCreatorUid(100);
    request->SetCreatorUserId(100);
    request->SetLabel("test_001");
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    ASSERT_TRUE(request->IsSystemLiveView());
    // Default auto-delete time (invalid) means the system live view is recoverable.
    ASSERT_EQ(advancedNotificationService_->IsCanRecoverCommon(request), true);

    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    request->SetAutoDeletedTime(curTime - 1000);
    ASSERT_EQ(advancedNotificationService_->IsCanRecoverCommon(request), false);
}

/**
 * @tc.number    : IsCanRecoverCommonTest_005
 * @tc.name      : IsCanRecoverCommon
 * @tc.desc      : Test IsCanRecoverCommon for non-LiveView notification when macro is off
 */
HWTEST_F(AdvancedNotificationServiceTest, IsCanRecoverCommonTest_005, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsCanRecoverCommonTest_005 test start";
    sptr<NotificationRequest> request = new NotificationRequest(1);
#ifdef ANS_FEATURE_DIST_NOTIFICATION_PERSIST
    ASSERT_EQ(advancedNotificationService_->IsCanRecoverCommon(request), true);
#else
    ASSERT_EQ(advancedNotificationService_->IsCanRecoverCommon(request), false);
#endif
    GTEST_LOG_(INFO) << "IsCanRecoverCommonTest_005 test end";
}

/**
 * @tc.number    : ProcForDeleteNotificationFromDb_0001
 * @tc.name      : ProcForDeleteNotificationFromDb
 * @tc.desc      : Test RecoverLiveViewFromDb and isSystemLiveView.
 */
HWTEST_F(AdvancedNotificationServiceTest, ProcForDeleteNotificationFromDb_0001, Function | SmallTest | Level1)
{
    std::string bundleName = "BundleName_04";
    int32_t uid = 100;
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(bundleName, uid);
    auto record = std::make_shared<NotificationRecord>();
    record->request = nullptr;
    record->bundleOption = bundleOption;
    advancedNotificationService_->ProcForDeleteNotificationFromDb(record);
    ASSERT_NE(record, nullptr);
}

/**
 * @tc.number    : IsNeedPushCheckTest_0001
 * @tc.name      : IsNeedPushCheckTest
 * @tc.desc      : Test live view notification need pushCheck.
 * @tc.require   : #I6Z5OV
 */
HWTEST_F(AdvancedNotificationServiceTest, IsNeedPushCheckTest_0001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsNeedPushCheckTest_0001 test start";
    sptr<NotificationRequest> request = new NotificationRequest();
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto status = NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE;
    liveViewContent->SetLiveViewStatus(status);
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    ASSERT_EQ(advancedNotificationService_->IsNeedPushCheck(request), true);

    GTEST_LOG_(INFO) << "IsNeedPushCheckTest_0001 test end";
}

/**
 * @tc.number    : IsNeedPushCheckTest_0002
 * @tc.name      : IsNeedPushCheckTest
 * @tc.desc      : Test notification except live view registered need push check.
 * @tc.require   : #I6Z5OV
 */
HWTEST_F(AdvancedNotificationServiceTest, IsNeedPushCheckTest_0002, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsNeedPushCheckTest_0002 test start";

    auto pushCallbackProxy = new (std::nothrow)MockPushCallBackStub();
    EXPECT_NE(pushCallbackProxy, nullptr);
    sptr<IRemoteObject> pushCallback = pushCallbackProxy->AsObject();
    sptr<IPushCallBack> pushCallBack = iface_cast<IPushCallBack>(pushCallback);

    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    EXPECT_NE(normalContent, nullptr);
    normalContent->SetText("normalContent's text");
    normalContent->SetTitle("normalContent's title");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);

    advancedNotificationService_->pushCallBacks_.clear();
    advancedNotificationService_->checkRequests_.clear();
    sptr<NotificationCheckRequest> notificationCheckRequest = new (std::nothrow)NotificationCheckRequest();
    notificationCheckRequest->SetSlotType(NotificationConstant::SlotType::CUSTOM);
    notificationCheckRequest->SetContentType(NotificationContent::Type::BASIC_TEXT);
    advancedNotificationService_->pushCallBacks_.insert_or_assign(
        notificationCheckRequest->GetSlotType(), pushCallBack);
    advancedNotificationService_->checkRequests_.insert_or_assign(
        notificationCheckRequest->GetSlotType(), notificationCheckRequest);

    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetContent(content);
    request->SetSlotType(NotificationConstant::SlotType::CUSTOM);
    ASSERT_EQ(advancedNotificationService_->IsNeedPushCheck(request), true);
    advancedNotificationService_->pushCallBacks_.clear();
    advancedNotificationService_->checkRequests_.clear();

    GTEST_LOG_(INFO) << "IsNeedPushCheckTest_0002 test end";
}

/**
 * @tc.number    : IsNeedPushCheckTest_0003
 * @tc.name      : IsNeedPushCheckTest
 * @tc.desc      : Test notification except live view unregistered don't need push check.
 * @tc.require   : #I6Z5OV
 */
HWTEST_F(AdvancedNotificationServiceTest, IsNeedPushCheckTest_0003, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsNeedPushCheckTest_0003 test start";
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::CUSTOM);
    ASSERT_EQ(advancedNotificationService_->IsNeedPushCheck(request), false);

    GTEST_LOG_(INFO) << "IsNeedPushCheckTest_0003 test end";
}

/**
 * @tc.number    : IsNeedPushCheckTest_0004
 * @tc.name      : IsNeedPushCheckTest
 * @tc.desc      : Test notification published by system app don't need push check.
 * @tc.require   : #I6Z5OV
 */
HWTEST_F(AdvancedNotificationServiceTest, IsNeedPushCheckTest_0004, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsNeedPushCheckTest_0004 test start";

    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::CUSTOM);
    ASSERT_EQ(advancedNotificationService_->IsNeedPushCheck(request), false);

    GTEST_LOG_(INFO) << "IsNeedPushCheckTest_0004 test end";
}

/**
 * @tc.number    : IsNeedPushCheckTest_0005
 * @tc.name      : IsNeedPushCheckTest
 * @tc.desc      : Test live view notification except create status don't need pushCheck.
 * @tc.require   : #I6Z5OV
 */
HWTEST_F(AdvancedNotificationServiceTest, IsNeedPushCheckTest_0005, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsNeedPushCheckTest_0005 test start";
    sptr<NotificationRequest> request = new NotificationRequest();
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto status = NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_INCREMENTAL_UPDATE;
    liveViewContent->SetLiveViewStatus(status);
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    ASSERT_EQ(advancedNotificationService_->IsNeedPushCheck(request), false);

    GTEST_LOG_(INFO) << "IsNeedPushCheckTest_0005 test end";
}

/**
 * @tc.number    : IsNeedPushCheckTest_0006
 * @tc.name      : IsNeedPushCheckTest
 * @tc.desc      : Test notification except live view registered but has inconsistent contentType
 * dont't need push check.
 * @tc.require   : #I6Z5OV
 */
HWTEST_F(AdvancedNotificationServiceTest, IsNeedPushCheckTest_0006, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsNeedPushCheckTest_0006 test start";

    auto pushCallbackProxy = new (std::nothrow)MockPushCallBackStub();
    EXPECT_NE(pushCallbackProxy, nullptr);
    sptr<IRemoteObject> pushCallback = pushCallbackProxy->AsObject();
    sptr<IPushCallBack> pushCallBack = iface_cast<IPushCallBack>(pushCallback);

    std::shared_ptr<NotificationNormalContent> normalContent = std::make_shared<NotificationNormalContent>();
    EXPECT_NE(normalContent, nullptr);
    normalContent->SetText("normalContent's text");
    normalContent->SetTitle("normalContent's title");
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(normalContent);

    sptr<NotificationCheckRequest> notificationCheckRequest = new (std::nothrow)NotificationCheckRequest();
    notificationCheckRequest->SetSlotType(NotificationConstant::SlotType::CUSTOM);
    notificationCheckRequest->SetContentType(NotificationContent::Type::PICTURE);
    advancedNotificationService_->pushCallBacks_.insert_or_assign(
        notificationCheckRequest->GetSlotType(), pushCallBack);
    advancedNotificationService_->checkRequests_.insert_or_assign(
        notificationCheckRequest->GetSlotType(), notificationCheckRequest);

    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetContent(content);
    request->SetSlotType(NotificationConstant::SlotType::CUSTOM);
    ASSERT_EQ(advancedNotificationService_->IsNeedPushCheck(request), false);
    advancedNotificationService_->pushCallBacks_.clear();
    advancedNotificationService_->checkRequests_.clear();

    GTEST_LOG_(INFO) << "IsNeedPushCheckTest_0006 test end";
}
/**
 * @tc.number    : PushCheckTest_0001
 * @tc.name      : PushCheckTest
 * @tc.desc      : Test registerer of push check is allowed.
 * @tc.require   : #I6Z5OV
 */
HWTEST_F(AdvancedNotificationServiceTest, PushCheckTest_0001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "PushCheckTest_0001 test start";

    auto pushCallbackProxy = new (std::nothrow)MockPushCallBackStub();
    EXPECT_NE(pushCallbackProxy, nullptr);
    sptr<IRemoteObject> pushCallback = pushCallbackProxy->AsObject();
    sptr<NotificationCheckRequest> notificationCheckRequest = new (std::nothrow)NotificationCheckRequest();
    notificationCheckRequest->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    sptr<IPushCallBack> pushCallBack = iface_cast<IPushCallBack>(pushCallback);
    advancedNotificationService_->pushCallBacks_.insert_or_assign(
        notificationCheckRequest->GetSlotType(), pushCallBack);
    advancedNotificationService_->checkRequests_.insert_or_assign(
        notificationCheckRequest->GetSlotType(), notificationCheckRequest);

    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);

    ASSERT_EQ(advancedNotificationService_->PushCheck(request).GetErrCode(), ERR_OK);

    advancedNotificationService_->pushCallBacks_.clear();
    advancedNotificationService_->checkRequests_.clear();

    GTEST_LOG_(INFO) << "PushCheckTest_0001 test end";
}

/**
 * @tc.number    : GetActiveNotificationByFilter_0001
 * @tc.name      : GetActiveNotificationByFilter
 * @tc.desc      : Test get non-existent live view notification request by filter.
 * @tc.require   : #I6Z5OV
 */
HWTEST_F(AdvancedNotificationServiceTest, GetActiveNotificationByFilter_0001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "GetActiveNotificationByFilter_0001 test start";

    TestAddSlot(NotificationConstant::SlotType::LIVE_VIEW);
    sptr<NotificationRequest> req;

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    int32_t notificationId = 1;
    std::string label = "GetActiveNotificationByFilter's label";
    std::vector<std::string> extraInfoKeys;
    int32_t userId = -1;

    ASSERT_EQ(advancedNotificationService_->GetActiveNotificationByFilter(bundleOption, notificationId, label, userId,
        extraInfoKeys, req), (int)ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);

    GTEST_LOG_(INFO) << "GetActiveNotificationByFilter_0001 test end";
}

/**
 * @tc.number    : GetNotificationParameters_100
 * @tc.desc      : Test GetNotificationParameters.
 */
HWTEST_F(AdvancedNotificationServiceTest, GetNotificationParameters_100, Function | SmallTest | Level1)
{
    int32_t notificationId = 1;
    std::string label = "GetNotificationParameters's label";
    sptr<NotificationParameters> parameters = nullptr;
    ASSERT_EQ(advancedNotificationService_->GetNotificationParameters(notificationId, label, parameters),
        (int)ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
}

/**
 * @tc.number    : GetNotificationParameters_200
 * @tc.desc      : Test GetNotificationParameters.
 */
HWTEST_F(AdvancedNotificationServiceTest, GetNotificationParameters_200, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    ASSERT_EQ(advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(std::string(),
        new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID), true), (int)ERR_OK);
    int32_t notificationId = 2;
    std::string label = "testLabel";
    sptr<NotificationRequest> req = new NotificationRequest(notificationId);
    req->SetSlotType(NotificationConstant::OTHER);
    req->SetLabel(label);
    req->SetUnremovable(true);
    req->SetCreatorUid(1);
    std::shared_ptr<AAFwk::Want> want = std::make_shared<AAFwk::Want>();
    want->SetUri("testUri");
    want->SetAction("testAction");
    want->SetParam("testParam", false);
    std::shared_ptr<AbilityRuntime::WantAgent::LocalPendingWant> localPendingWant =
        std::make_shared<AbilityRuntime::WantAgent::LocalPendingWant>("TestBundleName", want, 0);
    std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> wantAgent =
        std::make_shared<AbilityRuntime::WantAgent::WantAgent>(localPendingWant);
    EXPECT_NE(wantAgent, nullptr);
    req->SetWantAgent(wantAgent);
    EXPECT_EQ(advancedNotificationService_->Publish(label, req), (int)ERR_OK);
    sptr<NotificationParameters> parameters = nullptr;
    EXPECT_EQ(advancedNotificationService_->GetNotificationParameters(notificationId, label, parameters),
        (int)ERR_OK);
    EXPECT_EQ(parameters->GetWantAction(), "testAction");
}

/**
 * @tc.number    : Publish_SafeMode_0001
 * @tc.name      : PublishWithSafeMode
 * @tc.desc      : Test Publish in safe mode resolves third-party by notification owner uid.
 * @tc.require   : issue
 */
HWTEST_F(AdvancedNotificationServiceTest, Publish_SafeMode_0001, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::OTHER);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    ASSERT_EQ(advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(std::string(),
        new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID), true), (int)ERR_OK);
    std::string label = "PublishWithSafeMode's label";
    NotificationModeMgr::GetInstance()->safeMode_ = true;

    sptr<NotificationRequest> req = new NotificationRequest(3);
    req->SetSlotType(NotificationConstant::OTHER);
    req->SetLabel(label);
    req->SetIsAgentNotification(true);
    req->SetOwnerBundleName("testOwner");
    req->SetOwnerUserId(1);
    EXPECT_EQ(advancedNotificationService_->Publish(label, req),
        (int)ERR_ANS_INNER_REJECTED_WITH_DISABLE_NOTIFICATION);

    sptr<NotificationRequest> sysReq = new NotificationRequest(4);
    sysReq->SetSlotType(NotificationConstant::OTHER);
    sysReq->SetLabel(label);
    sysReq->SetIsAgentNotification(true);
    sysReq->SetOwnerBundleName("testOwner");
    sysReq->SetOwnerUid(SYSTEM_APP_UID);
    EXPECT_NE(advancedNotificationService_->Publish(label, sysReq),
        (int)ERR_ANS_INNER_REJECTED_WITH_DISABLE_NOTIFICATION);

    NotificationModeMgr::GetInstance()->safeMode_ = false;
}

/**
 * @tc.number    : IsAllowedRemoveSlot_0001
 * @tc.name      : IsAllowedRemoveSlot
 * @tc.desc      : Test IsAllowedRemoveSlot and slotType is not liveView.
 */
HWTEST_F(AdvancedNotificationServiceTest, IsAllowedRemoveSlot_0001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsAllowedRemoveSlot_0001 test start";
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption();
    ASSERT_EQ(advancedNotificationService_->IsAllowedRemoveSlot(bundleOption, NotificationConstant::SlotType::OTHER),
        (int)ERR_OK);
    GTEST_LOG_(INFO) << "IsAllowedRemoveSlot_0001 test end";
}

/**
 * @tc.number    : IsAllowedRemoveSlot_0002
 * @tc.name      : IsAllowedRemoveSlot
 * @tc.desc      : Test IsAllowedRemoveSlot and slot is not exist.
 */
HWTEST_F(AdvancedNotificationServiceTest, IsAllowedRemoveSlot_0002, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsAllowedRemoveSlot_0002 test start";
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption();
    ASSERT_EQ(advancedNotificationService_->IsAllowedRemoveSlot(bundleOption,
        NotificationConstant::SlotType::LIVE_VIEW), (int)ERR_OK);
    GTEST_LOG_(INFO) << "IsAllowedRemoveSlot_0002 test end";
}

/**
 * @tc.number    : IsAllowedRemoveSlot_0003
 * @tc.name      : IsAllowedRemoveSlot
 * @tc.desc      : Test IsAllowedRemoveSlot and slot is forcecontrol is false
 */
HWTEST_F(AdvancedNotificationServiceTest, IsAllowedRemoveSlot_0003, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsAllowedRemoveSlot_0003 test start";
    TestAddLiveViewSlot(false);
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    ASSERT_EQ(advancedNotificationService_->IsAllowedRemoveSlot(bundleOption,
        NotificationConstant::SlotType::LIVE_VIEW), (int)ERR_OK);
    GTEST_LOG_(INFO) << "IsAllowedRemoveSlot_0003 test end";
}

/**
 * @tc.number    : IsAllowedRemoveSlot_0004
 * @tc.name      : IsAllowedRemoveSlot
 * @tc.desc      : Test IsAllowedRemoveSlot and caller not sa or systemapp
 */
HWTEST_F(AdvancedNotificationServiceTest, IsAllowedRemoveSlot_0004, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsAllowedRemoveSlot_0004 test start";
    TestAddLiveViewSlot(true);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    ASSERT_EQ(advancedNotificationService_->IsAllowedRemoveSlot(bundleOption,
        NotificationConstant::SlotType::LIVE_VIEW), (int)ERR_ANS_INNER_NON_SYSTEM_APP);
    GTEST_LOG_(INFO) << "IsAllowedRemoveSlot_0004 test end";
}

/**
 * @tc.number    : IsAllowedRemoveSlot_0005
 * @tc.name      : IsAllowedRemoveSlot
 * @tc.desc      : Test IsAllowedRemoveSlot and caller is systemapp
 */
HWTEST_F(AdvancedNotificationServiceTest, IsAllowedRemoveSlot_0005, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsAllowedRemoveSlot_0005 test start";
    TestAddLiveViewSlot(true);
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    ASSERT_EQ(advancedNotificationService_->IsAllowedRemoveSlot(bundleOption,
        NotificationConstant::SlotType::LIVE_VIEW), (int)ERR_OK);
    GTEST_LOG_(INFO) << "IsAllowedRemoveSlot_0005 test end";
}

/**
 * @tc.name: NotificationSvrQueue_00001
 * @tc.desc: Test notificationSvrQueue is nullptr
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, NotificationSvrQueue_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationSvrQueue_.Reset();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto request = new (std::nothrow) NotificationRequest();

    InnerErrorCode result = ERR_ANS_INNER_INVALID_PARAM;
    auto ret = advancedNotificationService_->CancelPreparedNotification(1, "label", bundle, 8).GetErrCode();
    ASSERT_EQ(ret, result);

    result = ERR_ANS_INNER_INVALID_PARAM;
    std::vector<sptr<NotificationRequest>> requests;
    ret = advancedNotificationService_->GetActiveNotifications(requests, "");
    ASSERT_EQ(ret, result);

    uint64_t num = 0;
    ret = advancedNotificationService_->GetActiveNotificationNums(num);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    int importance = 0;
    ret = advancedNotificationService_->GetBundleImportance(importance);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    result = ERR_ANS_INNER_INVALID_PARAM;
    std::vector<sptr<Notification>> notifications;
    ret = advancedNotificationService_->GetAllActiveNotifications(notifications);
    ASSERT_EQ(ret, result);

    std::vector<std::string> keys;
    ret = advancedNotificationService_->GetSpecialActiveNotifications(keys, notifications);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    bool enabled = false;
    ret = advancedNotificationService_->IsDistributedEnabled(enabled);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);
#else
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_OPERATION);
#endif

    ret = advancedNotificationService_->EnableDistributed(enabled);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);
#else
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_OPERATION);
#endif
}

/**
 * @tc.name: NotificationSvrQueue_100001
 * @tc.desc: Test notificationSvrQueue is nullptr
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, NotificationSvrQueue_100001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationSvrQueue_.Reset();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto request = new (std::nothrow) NotificationRequest();

    auto ret = advancedNotificationService_->CancelPreparedNotification(1, "label", bundle, 8).GetErrCode();
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
    std::vector<sptr<NotificationRequest>> requests;
    ret = advancedNotificationService_->GetActiveNotifications(requests, "");
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    uint64_t num = 0;
    ret = advancedNotificationService_->GetActiveNotificationNums(num);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    int importance = 0;
    ret = advancedNotificationService_->GetBundleImportance(importance);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    std::vector<sptr<Notification>> notifications;
    ret = advancedNotificationService_->GetAllActiveNotifications(notifications);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: NotificationSvrQueue_00002
 * @tc.desc: Test notificationSvrQueue is nullptr
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, NotificationSvrQueue_00002, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationSvrQueue_.Reset();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    sptr<NotificationBundleOption> bundle1 = nullptr;
    auto request = new (std::nothrow) NotificationRequest();

    auto ret = advancedNotificationService_->EnableDistributedSelf(true);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);
#else
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_OPERATION);
#endif

    bool enable = false;
    ret = advancedNotificationService_->IsDistributedEnableByBundle(bundle, enable);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);
#else
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_OPERATION);
#endif

    ret = advancedNotificationService_->GetHasPoppedDialog(bundle1, enable);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    ret = advancedNotificationService_->SetSyncNotificationEnabledWithoutApp(1, enable);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);
#else
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_OPERATION);
#endif

    ret = advancedNotificationService_->GetSyncNotificationEnabledWithoutApp(1, enable);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);
#else
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_OPERATION);
#endif

    request->SetIsCoverActionButtons(true);
    advancedNotificationService_->FillActionButtons(request);
}

/**
 * @tc.name: StartArchiveTimer_00001
 * @tc.desc: Test StartArchiveTimer
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, StartArchiveTimer_00001, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetAutoDeletedTime(NotificationConstant::NO_DELAY_DELETE_TIME);
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->StartArchiveTimer(record);
    ASSERT_EQ(request->GetAutoDeletedTime(), 0);
}

/**
 * @tc.name: Filter_00001
 * @tc.desc: Test Filter
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, Filter_00001, Function | SmallTest | Level1)
{
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto request = new (std::nothrow) NotificationRequest();
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    advancedNotificationService_->notificationSlotFilter_ = nullptr;
    auto ret = advancedNotificationService_->Filter(record, true);
    ASSERT_EQ(ret.GetErrCode(), (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: ChangeNotificationByControlFlags_00001
 * @tc.desc: Test ChangeNotificationByControlFlags
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, ChangeNotificationByControlFlags_00001, Function | SmallTest | Level1)
{
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto request = new (std::nothrow) NotificationRequest();
    uint32_t notificationControlFlags = 0;
    notificationControlFlags |= NotificationConstant::ReminderFlag::SOUND_FLAG;
    notificationControlFlags |= NotificationConstant::ReminderFlag::LOCKSCREEN_FLAG;
    notificationControlFlags |= NotificationConstant::ReminderFlag::BANNER_FLAG;
    notificationControlFlags |= NotificationConstant::ReminderFlag::LIGHTSCREEN_FLAG;
    notificationControlFlags |= NotificationConstant::ReminderFlag::VIBRATION_FLAG;
    notificationControlFlags |= NotificationConstant::ReminderFlag::STATUSBAR_ICON_FLAG;
    request->SetNotificationControlFlags(notificationControlFlags);

    std::shared_ptr<NotificationFlags> flags = std::make_shared<NotificationFlags>();
    flags->SetSoundEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetVibrationEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetLockScreenEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetBannerEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetLightScreenEnabled(true);
    flags->SetStatusIconEnabled(true);
    request->SetFlags(flags);

    bool isAgentController = true;
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    AdvancedNotificationReminderFlagsService::GetInstance()->ChangeNotificationByControlFlags(record,
        isAgentController);

    u_int32_t reminderFlags = flags->GetReminderFlags();
    ASSERT_EQ(reminderFlags, 0);
}

/**
 * @tc.name: SetControlFlagsByFlags_00001
 * @tc.desc: Test SetControlFlagsByFlags
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest,
    SetControlFlagsByFlags_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = nullptr;
    advancedNotificationService_->SetControlFlagsByFlags(request);
    ASSERT_EQ(request, nullptr);
}

/**
 * @tc.name: SetControlFlagsByFlags_00002
 * @tc.desc: Test SetControlFlagsByFlags
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest,
    SetControlFlagsByFlags_00002, Function | SmallTest | Level1)
{
    auto request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->SetControlFlagsByFlags(request);
    ASSERT_EQ(request->GetFlags(), nullptr);
}

/**
 * @tc.name: SetControlFlagsByFlags_00003
 * @tc.desc: Test SetControlFlagsByFlags
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest,
    SetControlFlagsByFlags_00003, Function | SmallTest | Level1)
{
    auto request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    std::shared_ptr<NotificationFlags> flags = std::make_shared<NotificationFlags>();
    flags->SetSoundEnabled(NotificationConstant::FlagStatus::OPEN);
    request->SetFlags(flags);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    advancedNotificationService_->SetControlFlagsByFlags(request);
    ASSERT_NE(request->GetFlags(), nullptr);
}

/**
 * @tc.name: SetControlFlagsByFlags_00004
 * @tc.desc: Test SetControlFlagsByFlags
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest,
    SetControlFlagsByFlags_00004, Function | SmallTest | Level1)
{
    auto request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    uint32_t notificationControlFlags = 1;
    request->SetNotificationControlFlags(notificationControlFlags);
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);

    std::shared_ptr<NotificationFlags> flags = std::make_shared<NotificationFlags>();
    flags->SetSoundEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetVibrationEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetLockScreenEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetBannerEnabled(NotificationConstant::FlagStatus::OPEN);
    request->SetFlags(flags);

    advancedNotificationService_->SetControlFlagsByFlags(request);

    uint32_t resultFlags = request->GetNotificationControlFlags();
    ASSERT_EQ(resultFlags, notificationControlFlags);
}

/**
 * @tc.name: SetControlFlagsByFlags_00005
 * @tc.desc: Test SetControlFlagsByFlags
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest,
    SetControlFlagsByFlags_00005, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(false);
    auto request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    uint32_t notificationControlFlags = 104;
    request->SetNotificationControlFlags(notificationControlFlags);
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);

    std::shared_ptr<NotificationFlags> flags = std::make_shared<NotificationFlags>();
    flags->SetSoundEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetVibrationEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetLockScreenEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetBannerEnabled(NotificationConstant::FlagStatus::OPEN);
    request->SetFlags(flags);

    advancedNotificationService_->SetControlFlagsByFlags(request);
    uint32_t resultFlags = record->request->GetNotificationControlFlags();
    ASSERT_EQ(resultFlags, notificationControlFlags);
}

/**
 * @tc.name: SetControlFlagsByFlags_00006
 * @tc.desc: Test SetControlFlagsByFlags
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest,
    SetControlFlagsByFlags_00006, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(false);
    auto request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    uint32_t notificationControlFlags = 23;
    request->SetNotificationControlFlags(notificationControlFlags);
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);

    std::shared_ptr<NotificationFlags> flags = std::make_shared<NotificationFlags>();
    flags->SetSoundEnabled(NotificationConstant::FlagStatus::CLOSE);
    flags->SetVibrationEnabled(NotificationConstant::FlagStatus::CLOSE);
    flags->SetLockScreenEnabled(NotificationConstant::FlagStatus::CLOSE);
    flags->SetBannerEnabled(NotificationConstant::FlagStatus::CLOSE);
    request->SetFlags(flags);

    advancedNotificationService_->SetControlFlagsByFlags(request);
    uint32_t resultFlags = record->request->GetNotificationControlFlags();
    ASSERT_EQ(resultFlags, notificationControlFlags);
}

/**
 * @tc.name: SetControlFlagsByFlags_00007
 * @tc.desc: Test SetControlFlagsByFlags
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest,
    SetControlFlagsByFlags_00007, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(false);
    auto request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, NON_SYSTEM_APP_UID);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    uint32_t notificationControlFlags = 104;
    request->SetNotificationControlFlags(notificationControlFlags);
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);

    std::shared_ptr<NotificationFlags> flags = std::make_shared<NotificationFlags>();
    flags->SetSoundEnabled(NotificationConstant::FlagStatus::CLOSE);
    flags->SetVibrationEnabled(NotificationConstant::FlagStatus::CLOSE);
    flags->SetLockScreenEnabled(NotificationConstant::FlagStatus::CLOSE);
    flags->SetBannerEnabled(NotificationConstant::FlagStatus::CLOSE);
    request->SetFlags(flags);

    advancedNotificationService_->SetControlFlagsByFlags(request);
    uint32_t resultFlags = record->request->GetNotificationControlFlags();
    ASSERT_EQ((resultFlags & NotificationConstant::ReminderFlag::SOUND_FLAG) > 0, true);
    ASSERT_EQ((resultFlags & NotificationConstant::ReminderFlag::LOCKSCREEN_FLAG) > 0, true);
    ASSERT_EQ((resultFlags & NotificationConstant::ReminderFlag::VIBRATION_FLAG) > 0, true);
    ASSERT_EQ((resultFlags & NotificationConstant::ReminderFlag::BANNER_FLAG) > 0, true);
}

/**
 * @tc.name: CheckPublishPreparedNotification_00001
 * @tc.desc: Test CheckPublishPreparedNotification
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, CheckPublishPreparedNotification_00001, Function | SmallTest | Level1)
{
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto request = new (std::nothrow) NotificationRequest();
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    auto ret = advancedNotificationService_->CheckPublishPreparedNotification(record, true);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: GetRecordFromNotificationList_00001
 * @tc.desc: Test GetRecordFromNotificationList
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetRecordFromNotificationList_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    request->SetLabel("label");
    request->SetNotificationId(1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    auto ret = advancedNotificationService_->AssignToNotificationList(record);

    auto res = advancedNotificationService_->GetRecordFromNotificationList(
        1, SYSTEM_APP_UID, "label", TEST_DEFUALT_BUNDLE, -1);
    EXPECT_NE(res, nullptr);
}

/**
 * @tc.name: RegisterPushCallback_00001
 * @tc.desc: Test RegisterPushCallback
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, RegisterPushCallback_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);

    sptr<IRemoteObject> pushCallback = nullptr;
    sptr<NotificationCheckRequest> request = nullptr;

    auto ret = advancedNotificationService_->RegisterPushCallback(pushCallback, request);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);

    MockIsVerfyPermisson(true);
    ret = advancedNotificationService_->RegisterPushCallback(pushCallback, request);
    ASSERT_EQ(ret, (int)ERR_INVALID_VALUE);

    auto pushCallbackProxy = new (std::nothrow)MockPushCallBackStub();
    EXPECT_NE(pushCallbackProxy, nullptr);
    pushCallback = pushCallbackProxy->AsObject();
    ret = advancedNotificationService_->RegisterPushCallback(pushCallback, request);
    ASSERT_EQ(ret, (int)ERR_INVALID_VALUE);
}

/**
 * @tc.name: UnregisterPushCallback_00001
 * @tc.desc: Test UnregisterPushCallback
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, UnregisterPushCallback_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);

    auto ret = advancedNotificationService_->UnregisterPushCallback();
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: CreateDialogManager_00001
 * @tc.desc: Test CreateDialogManager
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, CreateDialogManager_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->dialogManager_ = nullptr;
    bool ret = advancedNotificationService_->CreateDialogManager();
    ASSERT_EQ(ret, true);

    ret = advancedNotificationService_->CreateDialogManager();
    ASSERT_EQ(ret, true);
}

/**
 * @tc.number    : IsNeedNotifyConsumed_00001
 * @tc.name      : IsNeedNotifyConsumed
 * @tc.desc      : Test IsNeedNotifyConsumed function.
 */
HWTEST_F(AdvancedNotificationServiceTest, IsNeedNotifyConsumed_00001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsNeedNotifyConsumed_00001 test start";
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    ASSERT_EQ(advancedNotificationService_->IsNeedNotifyConsumed(request), true);
    GTEST_LOG_(INFO) << "IsNeedNotifyConsumed_00001 test end";
}

/**
 * @tc.number    : IsNeedNotifyConsumed_00002
 * @tc.name      : IsNeedNotifyConsumed
 * @tc.desc      : Test IsNeedNotifyConsumed function.
 */
HWTEST_F(AdvancedNotificationServiceTest, IsNeedNotifyConsumed_00002, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsNeedNotifyConsumed_00002 test start";
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    ASSERT_EQ(advancedNotificationService_->IsNeedNotifyConsumed(request), true);
    GTEST_LOG_(INFO) << "IsNeedNotifyConsumed_00002 test end";
}

/**
 * @tc.number    : GetAllNotificationEnabledBundles_0001
 * @tc.name      : GetAllNotificationEnabledBundles
 * @tc.desc      : Test GetAllNotificationEnabledBundles function if not systemapp.
 * @tc.require   : #I92VGR
 */
HWTEST_F(AdvancedNotificationServiceTest, GetAllNotificationEnabledBundles_0001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "GetAllNotificationEnabledBundles_0001 test start";

    std::vector<NotificationBundleOption> vec;
    ASSERT_EQ(advancedNotificationService_->GetAllNotificationEnabledBundles(vec), ERR_ANS_INNER_NON_SYSTEM_APP);

    GTEST_LOG_(INFO) << "GetAllNotificationEnabledBundles_0001 test end";
}

/**
 * @tc.number    : GetAllNotificationEnabledBundles_0002
 * @tc.name      : GetAllNotificationEnabledBundles
 * @tc.desc      : Test GetAllNotificationEnabledBundles function.
 */
HWTEST_F(AdvancedNotificationServiceTest, GetAllNotificationEnabledBundles_0002, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "GetAllNotificationEnabledBundles_0002 test start";

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    advancedNotificationService_->notificationSvrQueue_ = Infra::FfrtQueueImpl("NotificationSvrMain");
    std::vector<NotificationBundleOption> vec;
    int32_t userId = 100;
    ASSERT_EQ(advancedNotificationService_->GetAllNotificationEnabledBundles(vec, userId),
        ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED);

    GTEST_LOG_(INFO) << "GetAllNotificationEnabledBundles_0002 test end";
}

/**
 * @tc.number    : GetAllNotificationEnabledBundles_0003
 * @tc.name      : GetAllNotificationEnabledBundles
 * @tc.desc      : Test GetAllNotificationEnabledBundles function.
 */
HWTEST_F(AdvancedNotificationServiceTest, GetAllNotificationEnabledBundles_0003, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "GetAllNotificationEnabledBundles_0003 test start";

    MockIsSystemApp(false);
    MockIsVerfyPermisson(true);
    std::vector<NotificationBundleOption> vec;
    int32_t userId = 100;
    ASSERT_EQ(advancedNotificationService_->GetAllNotificationEnabledBundles(vec, userId),
        ERR_ANS_INNER_NON_SYSTEM_APP);

    GTEST_LOG_(INFO) << "GetAllNotificationEnabledBundles_0003 test end";
}

/**
 * @tc.number    : GetAllNotificationEnabledBundles_0004
 * @tc.name      : GetAllNotificationEnabledBundles
 * @tc.desc      : Test GetAllNotificationEnabledBundles function.
 */
HWTEST_F(AdvancedNotificationServiceTest, GetAllNotificationEnabledBundles_0004, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "GetAllNotificationEnabledBundles_0004 test start";

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    advancedNotificationService_->notificationSvrQueue_ = Infra::FfrtQueueImpl("NotificationSvrMain");
    std::vector<NotificationBundleOption> vec;
    int32_t userId = 100;
    ASSERT_EQ(advancedNotificationService_->GetAllNotificationEnabledBundles(vec, userId),
        ERR_ANS_INNER_PERMISSION_DENIED);

    GTEST_LOG_(INFO) << "GetAllNotificationEnabledBundles_0004 test end";
}

/**
 * @tc.number    : GetAllNotificationEnabledBundles_0005
 * @tc.name      : GetAllNotificationEnabledBundles
 * @tc.desc      : Test GetAllNotificationEnabledBundles function.
 */
HWTEST_F(AdvancedNotificationServiceTest, GetAllNotificationEnabledBundles_0005, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "GetAllNotificationEnabledBundles_0005 test start";

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    advancedNotificationService_->notificationSvrQueue_.Reset();
    std::vector<NotificationBundleOption> vec;
    int32_t userId = 100;
    ASSERT_EQ(advancedNotificationService_->GetAllNotificationEnabledBundles(vec, userId), ERR_ANS_INNER_INVALID_PARAM);

    GTEST_LOG_(INFO) << "GetAllNotificationEnabledBundles_0005 test end";
}

/**
 * @tc.number    : GetAllNotificationEnabledBundles_0006
 * @tc.name      : GetAllNotificationEnabledBundles
 * @tc.desc      : Test GetAllNotificationEnabledBundles function.
 */
HWTEST_F(AdvancedNotificationServiceTest, GetAllNotificationEnabledBundles_0006, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "GetAllNotificationEnabledBundles_0006 test start";

    bool isOsAccountExists = false;
    OHOS::AccountSA::OsAccountManager::IsOsAccountExists(0, isOsAccountExists);
    MockIsOsAccountExists(false);
    int32_t userId = -99;
    std::vector<NotificationBundleOption> vec;
    EXPECT_EQ(advancedNotificationService_->GetAllNotificationEnabledBundles(vec, userId),
        ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
    MockIsOsAccountExists(isOsAccountExists);

    GTEST_LOG_(INFO) << "GetAllNotificationEnabledBundles_0006 test end";
}

/**
 * @tc.number    : IsNeedNotifyConsumed_00003
 * @tc.name      : IsNeedNotifyConsumed
 * @tc.desc      : Test IsNeedNotifyConsumed function.
 */
HWTEST_F(AdvancedNotificationServiceTest, IsNeedNotifyConsumed_00003, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsNeedNotifyConsumed_00003 test start";
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_END);
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetAutoDeletedTime(0);
    ASSERT_EQ(advancedNotificationService_->IsNeedNotifyConsumed(request), false);
    GTEST_LOG_(INFO) << "IsNeedNotifyConsumed_00003 test end";
}

/**
 * @tc.number    : SetBadgeNumberByBundle_00001
 * @tc.name      : SetBadgeNumberByBundle
 * @tc.desc      : Test SetBadgeNumberByBundle with valid parameters, expect error code ERR_OK.
 */
HWTEST_F(AdvancedNotificationServiceTest, SetBadgeNumberByBundle_00001, Function | SmallTest | Level1)
{
    ASSERT_NE(advancedNotificationService_, nullptr);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption();
    ASSERT_NE(bundleOption, nullptr);
    std::string bundleName = "invalidBundleName";
    bundleOption->SetBundleName(bundleName);
    int32_t badgeNumber = 1;
    ASSERT_EQ(advancedNotificationService_->SetBadgeNumberByBundle(bundleOption, badgeNumber), ERR_OK);
}

/**
 * @tc.number    : SetBadgeNumberByBundle_00002
 * @tc.name      : SetBadgeNumberByBundle
 * @tc.desc      : Test SetBadgeNumberByBundle with nullptr bundle option, expect error code
 * @tc.desc      : ERR_ANS_INNER_INVALID_PARAM.
 */
HWTEST_F(AdvancedNotificationServiceTest, SetBadgeNumberByBundle_00002, Function | SmallTest | Level1)
{
    ASSERT_NE(advancedNotificationService_, nullptr);
    MockIsSystemApp(true);
    sptr<NotificationBundleOption> bundleOption = nullptr;
    int32_t badgeNumber = 1;
    ASSERT_EQ(advancedNotificationService_->SetBadgeNumberByBundle(bundleOption, badgeNumber),
        ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.number    : SetBadgeNumberByBundle_00003
 * @tc.name      : SetBadgeNumberByBundle
 * @tc.desc      : Test SetBadgeNumberByBundle with empty client bundle name, expect error code
 * @tc.desc      : ERR_ANS_INNER_INVALID_PARAM.
 */
HWTEST_F(AdvancedNotificationServiceTest, SetBadgeNumberByBundle_00003, Function | SmallTest | Level1)
{
    ASSERT_NE(advancedNotificationService_, nullptr);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    MockIsNonBundleName(true);
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption();
    ASSERT_NE(bundleOption, nullptr);
    bundleOption->SetBundleName("invalidBundleName");
    int32_t badgeNumber = 1;
    ASSERT_EQ(advancedNotificationService_->SetBadgeNumberByBundle(bundleOption, badgeNumber),
        ERR_ANS_INNER_INVALID_PARAM);
    MockIsNonBundleName(false);
    MockIsVerfyPermisson(true);
}

/**
 * @tc.name: DoNotDisturbUpdataReminderFlags_0100
 * @tc.desc: test DoNotDisturbUpdataReminderFlags can turn off all reminders.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, DoNotDisturbUpdataReminderFlags_0100, TestSize.Level1)
{
    auto bundle = new NotificationBundleOption(TEST_DEFUALT_BUNDLE, SYSTEM_APP_UID);
    auto request = new (std::nothrow) NotificationRequest();
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    std::shared_ptr<NotificationFlags> flagsSet = std::make_shared<NotificationFlags>();
    record->request->SetFlags(flagsSet);
    sptr<Notification> notification = new (std::nothrow) Notification(request);
    record->request = request;
    record->notification = notification;
    AdvancedNotificationReminderFlagsService::GetInstance()->DoNotDisturbUpdataReminderFlags(record);
    auto flags = record->request->GetFlags();
    EXPECT_NE(flags, nullptr);
    auto res = flags->IsStatusIconEnabled();
    ASSERT_EQ(res, false);
}

#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
/**
 * @tc.name: RegisterSwingCallback_00001
 * @tc.desc: Test RegisterSwingCallback
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, RegisterSwingCallback_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    sptr<IRemoteObject> swingCallback = nullptr;
    auto ret = advancedNotificationService_->RegisterSwingCallback(swingCallback);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: RegisterSwingCallback_00002
 * @tc.desc: Test RegisterSwingCallback
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, RegisterSwingCallback_00002, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(true);
    sptr<IRemoteObject> swingCallback = nullptr;
    auto ret = advancedNotificationService_->RegisterSwingCallback(swingCallback);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}
#endif

/**
 * @tc.number    : PublishInNotificationList_00001
 * @tc.name      : Test PublishInNotificationList
 * @tc.desc      : Test PublishInNotificationList function when the record->slot is nullptr
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, PublishInNotificationList_00001, Function | SmallTest | Level1)
{
    for (int i = 0; i < 100; i++) {
        sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
        sptr<Notification> notification = new (std::nothrow) Notification(request);
        auto record = std::make_shared<NotificationRecord>();
        record->request = request;
        record->notification = notification;
        advancedNotificationService_->notificationList_.push_back(record);
    }
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 100);
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    sptr<Notification> notification = new (std::nothrow) Notification(request);
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = notification;
    advancedNotificationService_->PublishInNotificationList(record);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 100);
}

/**
 * @tc.number    : DisableNotificationFeature_00001
 * @tc.name      : Test DisableNotificationFeature
 * @tc.desc      : Test DisableNotificationFeature
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, DisableNotificationFeature_00001, Function | SmallTest | Level1)
{
    sptr<NotificationDisable> notificationDisable = nullptr;
    ErrCode ret = advancedNotificationService_->DisableNotificationFeature(notificationDisable);
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);

    notificationDisable = new (std::nothrow) NotificationDisable();
    ret = advancedNotificationService_->DisableNotificationFeature(notificationDisable);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetAndPublishSubscriberExistFlag_0100
 * @tc.desc: test SetAndPublishSubscriberExistFlag.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, SetAndPublishSubscriberExistFlag_0100, TestSize.Level1)
{
    advancedNotificationService_->SetAndPublishSubscriberExistFlag("", false);
    std::string deviceType = "deviceTypeA";
    advancedNotificationService_->SetAndPublishSubscriberExistFlag(deviceType, false);
    advancedNotificationService_->PublishSubscriberExistFlagEvent(false, false);
    bool isExist = true;
    NotificationPreferences::GetInstance()->GetSubscriberExistFlag(deviceType, isExist);
    EXPECT_FALSE(isExist);
}

/**
 * @tc.name: OnBundleRemoved_0100
 * @tc.desc: test OnBundleRemoved.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, OnBundleRemoved_0100, Function | SmallTest | Level1)
{
    std::string bundleName = "testBundleName01";
    advancedNotificationService_->notificationSvrQueue_ = Infra::FfrtQueueImpl("NotificationSvrMain");
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(bundleName, SYSTEM_APP_UID);
    advancedNotificationService_->OnBundleRemoved(bundleOption);
    bool isExist = true;
    NotificationPreferences::GetInstance()->GetSubscriberExistFlag("deviceTypeB", isExist);
    EXPECT_FALSE(isExist);
    advancedNotificationService_->isCachedAppAndDeviceRelationMap_ = true;
    std::string deviceType = "deviceTypeC";
    advancedNotificationService_->appAndDeviceRelationMap_.insert(std::make_pair(bundleName, deviceType));
    advancedNotificationService_->OnBundleRemoved(bundleOption);
    NotificationPreferences::GetInstance()->GetSubscriberExistFlag(deviceType, isExist);
    EXPECT_FALSE(isExist);
}

/**
 * @tc.name: Dialog_00001
 * @tc.desc: Test Dialog
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceTest, Dialog_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->CreateDialogManager();
    MockSystemApp();
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption("test", 1);
    std::string deviceId = "deviceId";
    sptr<AnsDialogHostClient> client = nullptr;
    AnsDialogHostClient::CreateIfNullptr(client);
    client = AnsDialogHostClient::GetInstance();

    ASSERT_EQ(advancedNotificationService_->dialogManager_->OnBundleEnabledStatusChanged(DialogStatus::ALLOW_CLICKED,
        "test", 1), (int)ERR_ANS_INNER_TASK_ERR);

    auto ret = advancedNotificationService_->dialogManager_
        ->RequestEnableNotificationDailog(bundleOption, nullptr, client, true, false);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_BUNDLE);

    ASSERT_EQ(advancedNotificationService_->dialogManager_->OnBundleEnabledStatusChanged(DialogStatus::ALLOW_CLICKED,
        "test", 1), (int)ERR_ANS_INNER_TASK_ERR);

    ASSERT_EQ(advancedNotificationService_->dialogManager_->AddDialogInfoIfNotExist(bundleOption, nullptr), true);

    ASSERT_EQ(advancedNotificationService_->dialogManager_->AddDialogInfoIfNotExist(bundleOption, nullptr), false);

    ret = advancedNotificationService_->dialogManager_
        ->RequestEnableNotificationDailog(bundleOption, nullptr, client, true, false);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_DIALOG_IS_POPPING);

    ASSERT_EQ(advancedNotificationService_->dialogManager_->OnBundleEnabledStatusChanged(DialogStatus::ALLOW_CLICKED,
        "test", 1), (int)ERR_OK);
}

/**
 * @tc.name: Dialog_00002
 * @tc.desc: Test Dialog
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceTest, Dialog_00002, Function | SmallTest | Level1)
{
    advancedNotificationService_->CreateDialogManager();
    MockSystemApp();
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption("test", 1);
    std::string deviceId = "deviceId";
    ASSERT_EQ(advancedNotificationService_->dialogManager_->OnBundleEnabledStatusChanged(DialogStatus::DENY_CLICKED,
        "test", 1), (int)ERR_ANS_INNER_TASK_ERR);
    ASSERT_EQ(advancedNotificationService_->dialogManager_->AddDialogInfoIfNotExist(bundleOption, nullptr), true);
    ASSERT_EQ(advancedNotificationService_->dialogManager_->OnBundleEnabledStatusChanged(DialogStatus::DENY_CLICKED,
        "test", 1), (int)ERR_OK);
}

/**
 * @tc.name: Dialog_00003
 * @tc.desc: Test Dialog
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceTest, Dialog_00003, Function | SmallTest | Level1)
{
    advancedNotificationService_->CreateDialogManager();
    MockSystemApp();
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption("test", 1);
    std::string deviceId = "deviceId";
    sptr<AnsDialogHostClient> client = nullptr;
    AnsDialogHostClient::CreateIfNullptr(client);
    client = AnsDialogHostClient::GetInstance();
    ASSERT_EQ(advancedNotificationService_->dialogManager_->OnBundleEnabledStatusChanged(DialogStatus::DIALOG_CRASHED,
        "test", 1), (int)ERR_ANS_INNER_TASK_ERR);
    ASSERT_EQ(advancedNotificationService_->dialogManager_->AddDialogInfoIfNotExist(bundleOption, client), true);
    ASSERT_EQ(advancedNotificationService_->dialogManager_->OnBundleEnabledStatusChanged(DialogStatus::DIALOG_CRASHED,
        "test", 1), (int)ERR_OK);
}

/**
 * @tc.name: Dialog_00004
 * @tc.desc: Test Dialog
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceTest, Dialog_00004, Function | SmallTest | Level1)
{
    advancedNotificationService_->CreateDialogManager();
    MockSystemApp();
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption("test", 1);
    std::string deviceId = "deviceId";
    ASSERT_EQ(advancedNotificationService_->dialogManager_->AddDialogInfoIfNotExist(bundleOption, nullptr), true);
    ASSERT_EQ(advancedNotificationService_->dialogManager_->OnBundleEnabledStatusChanged(
        DialogStatus::DIALOG_SERVICE_DESTROYED, "test", 1), (int)ERR_OK);
}

/**
 * @tc.name: Dialog_00005
 * @tc.desc: Test Dialog
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceTest, Dialog_00005, Function | SmallTest | Level1)
{
    advancedNotificationService_->CreateDialogManager();
    MockSystemApp();
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption("test", 1);
    std::string deviceId = "deviceId";
    ASSERT_EQ(advancedNotificationService_->dialogManager_->OnBundleEnabledStatusChanged(
        DialogStatus::REMOVE_BUNDLE, "test", 1), (int)ERR_ANS_INNER_TASK_ERR);
    ASSERT_EQ(advancedNotificationService_->dialogManager_->AddDialogInfo(bundleOption, nullptr), (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->dialogManager_->AddDialogInfo(
        bundleOption, nullptr), (int)ERR_ANS_INNER_DIALOG_IS_POPPING);
    ASSERT_EQ(advancedNotificationService_->dialogManager_->OnBundleEnabledStatusChanged(
        DialogStatus::REMOVE_BUNDLE, "test", 1), (int)ERR_OK);
}

/**
 * @tc.name      : Dialog_00006
 * @tc.number    :
 * @tc.desc      : test dialogEventSubscriber.OnReceiveEvent
 */
HWTEST_F(AdvancedNotificationServiceTest, Dialog_00006, Function | SmallTest | Level1)
{
    advancedNotificationService_->CreateDialogManager();
    MockSystemApp();
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption("test", 1);
    std::string deviceId = "deviceId";

    ASSERT_EQ(advancedNotificationService_->dialogManager_->AddDialogInfoIfNotExist(bundleOption, nullptr), true);
    EventFwk::Want want;
    EventFwk::CommonEventData data;
    want.SetParam("bundleName", bundleOption->GetBundleName());
    want.SetParam("bundleUid", 0);
    data.SetWant(want);
    data.SetCode(0);
    advancedNotificationService_->dialogManager_->dialogEventSubscriber->OnReceiveEvent(data);
    std::this_thread::sleep_for(std::chrono::seconds(1));
    NotificationConstant::SWITCH_STATE state = NotificationConstant::SWITCH_STATE::USER_MODIFIED_OFF;
    NotificationPreferences::GetInstance()->GetNotificationsEnabledForBundle(bundleOption, state);
    ASSERT_EQ(static_cast<int32_t>(state), 0);
}

/**
 * @tc.name      : Dialog_00007
 * @tc.number    :
 * @tc.desc      : test dialogEventSubscriber.SetHasPoppedDialog
 */
HWTEST_F(AdvancedNotificationServiceTest, Dialog_00007, Function | SmallTest | Level1)
{
    advancedNotificationService_->CreateDialogManager();
    sptr<NotificationBundleOption> bundleOption = nullptr;
    ASSERT_EQ(advancedNotificationService_->dialogManager_->SetHasPoppedDialog(bundleOption, true), false);
}

/**
 * @tc.name      : Dialog_00008
 * @tc.number    :
 * @tc.desc      : test dialogEventSubscriber.SetHasPoppedDialog
 */
HWTEST_F(AdvancedNotificationServiceTest, Dialog_00008, Function | SmallTest | Level1)
{
    advancedNotificationService_->CreateDialogManager();
    sptr<NotificationBundleOption> bundleOption = nullptr;
    ASSERT_EQ(advancedNotificationService_->dialogManager_->HandleOneDialogClosed(
        bundleOption, EnabledDialogStatus::ALLOW_CLICKED), false);
}

/**
 * @tc.name : Dialog_00009
 * @tc.number : Dialog_00009
 * @tc.desc : test dialogEventSubscriber.RemoveDialogInfoByUserId
*/
HWTEST_F(AdvancedNotificationServiceTest, Dialog_00009, Function | SmallTest | Level1)
{
    advancedNotificationService_->CreateDialogManager();
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption("test", 2002000);
    auto size = advancedNotificationService_->dialogManager_->dialogsOpening_.size();
    ASSERT_EQ(advancedNotificationService_->dialogManager_->AddDialogInfoIfNotExist(bundleOption, nullptr), true);
    advancedNotificationService_->dialogManager_->RemoveDialogInfoByUserId(100);
    ASSERT_EQ(advancedNotificationService_->dialogManager_->dialogsOpening_.size(), size);
}

/**
 * @tc.name: SetRingtoneInfoByBundle_0100
 * @tc.desc: Test SetRingtoneInfoByBundle with valid parameters from not system app.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, SetRingtoneInfoByBundle_0100, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    sptr<NotificationBundleOption> bundleOption = CreateValidBundleOption();
    sptr<NotificationRingtoneInfo> ringtoneInfo = CreateValidRingtoneInfo();
    ErrCode result = advancedNotificationService_->SetRingtoneInfoByBundle(bundleOption, ringtoneInfo);
    EXPECT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: SetRingtoneInfoByBundle_0200
 * @tc.desc: Test SetRingtoneInfoByBundle without permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, SetRingtoneInfoByBundle_0200, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);

    sptr<NotificationBundleOption> bundleOption = CreateValidBundleOption();
    sptr<NotificationRingtoneInfo> ringtoneInfo = CreateValidRingtoneInfo();

    ErrCode result = advancedNotificationService_->SetRingtoneInfoByBundle(bundleOption, ringtoneInfo);
    EXPECT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: SetRingtoneInfoByBundle_0300
 * @tc.desc: Test SetRingtoneInfoByBundle with null ringtone info.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, SetRingtoneInfoByBundle_0300, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    sptr<NotificationBundleOption> bundleOption = CreateValidBundleOption();
    sptr<NotificationRingtoneInfo> ringtoneInfo = nullptr;

    ErrCode result = advancedNotificationService_->SetRingtoneInfoByBundle(bundleOption, ringtoneInfo);
    EXPECT_EQ(result, ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: SetRingtoneInfoByBundle_0400
 * @tc.desc: Test SetRingtoneInfoByBundle with invalid ringtone type.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, SetRingtoneInfoByBundle_0400, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    sptr<NotificationBundleOption> bundleOption = CreateValidBundleOption();
    sptr<NotificationRingtoneInfo> ringtoneInfo = new NotificationRingtoneInfo();
    ringtoneInfo->SetRingtoneType(NotificationConstant::RingtoneType::RINGTONE_TYPE_BUTT);

    ErrCode result = advancedNotificationService_->SetRingtoneInfoByBundle(bundleOption, ringtoneInfo);
    EXPECT_EQ(result, ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: SetRingtoneInfoByBundle_0500
 * @tc.desc: Test SetRingtoneInfoByBundle with empty bundle name.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, SetRingtoneInfoByBundle_0500, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption("", 1000);
    sptr<NotificationRingtoneInfo> ringtoneInfo = CreateValidRingtoneInfo();

    ErrCode result = advancedNotificationService_->SetRingtoneInfoByBundle(bundleOption, ringtoneInfo);
    EXPECT_EQ(result, ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetRingtoneInfoByBundle_0100
 * @tc.desc: Test GetRingtoneInfoByBundle with non-system app.
 */
HWTEST_F(AdvancedNotificationServiceTest, GetRingtoneInfoByBundle_0100, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);

    sptr<NotificationBundleOption> bundleOption = CreateValidBundleOption();
    sptr<NotificationRingtoneInfo> ringtoneInfo = nullptr;

    ErrCode result = advancedNotificationService_->GetRingtoneInfoByBundle(bundleOption, ringtoneInfo);
    EXPECT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: GetRingtoneInfoByBundle_0200
 * @tc.desc: Test GetRingtoneInfoByBundle without permission.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetRingtoneInfoByBundle_0200, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);

    sptr<NotificationBundleOption> bundleOption = CreateValidBundleOption();
    sptr<NotificationRingtoneInfo> ringtoneInfo = nullptr;

    ErrCode result = advancedNotificationService_->GetRingtoneInfoByBundle(bundleOption, ringtoneInfo);
    EXPECT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: GetRingtoneInfoByBundle_0300
 * @tc.desc: Test GetRingtoneInfoByBundle with empty bundle name.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetRingtoneInfoByBundle_0300, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption("", 1000);
    sptr<NotificationRingtoneInfo> ringtoneInfo = nullptr;

    ErrCode result = advancedNotificationService_->GetRingtoneInfoByBundle(bundleOption, ringtoneInfo);
    EXPECT_EQ(result, ERR_ANS_INNER_INVALID_PARAM);
}

#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
/**
 * @tc.name      : SetNotificationRemindType_00001
 * @tc.number    :
 * @tc.desc      : test SetNotificationRemindType
 */
HWTEST_F(AdvancedNotificationServiceTest, SetNotificationRemindType_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->distributedReminderPolicy_ = NotificationConstant::DistributedReminderPolicy::DEFAULT;
    advancedNotificationService_->localScreenOn_ = false;
    auto reminderType = advancedNotificationService_->GetRemindType();
    ASSERT_EQ(reminderType, NotificationConstant::RemindType::DEVICE_IDLE_REMIND);
}

/**
 * @tc.name      : SetNotificationRemindType_00002
 * @tc.number    :
 * @tc.desc      : test SetNotificationRemindType
 */
HWTEST_F(AdvancedNotificationServiceTest, SetNotificationRemindType_00002, Function | SmallTest | Level1)
{
    advancedNotificationService_->localScreenOn_ = true;
    advancedNotificationService_->distributedReminderPolicy_ = NotificationConstant::DistributedReminderPolicy::DEFAULT;
    auto reminderType = advancedNotificationService_->GetRemindType();
    ASSERT_EQ(reminderType, NotificationConstant::RemindType::DEVICE_ACTIVE_REMIND);
}

/**
 * @tc.name      : SetNotificationRemindType_00003
 * @tc.number    :
 * @tc.desc      : test SetNotificationRemindType
 */
HWTEST_F(AdvancedNotificationServiceTest, SetNotificationRemindType_00003, Function | SmallTest | Level1)
{
    advancedNotificationService_->localScreenOn_ = true;
    advancedNotificationService_->distributedReminderPolicy_ =
        NotificationConstant::DistributedReminderPolicy::ALWAYS_REMIND;
    auto reminderType = advancedNotificationService_->GetRemindType();
    ASSERT_EQ(reminderType, NotificationConstant::RemindType::DEVICE_ACTIVE_REMIND);
}

/**
 * @tc.name      : SetNotificationRemindType_00004
 * @tc.number    :
 * @tc.desc      : test SetNotificationRemindType
 */
HWTEST_F(AdvancedNotificationServiceTest, SetNotificationRemindType_00004, Function | SmallTest | Level1)
{
    advancedNotificationService_->localScreenOn_ = false;
    advancedNotificationService_->distributedReminderPolicy_ =
        NotificationConstant::DistributedReminderPolicy::DO_NOT_REMIND;
    auto reminderType = advancedNotificationService_->GetRemindType();
    ASSERT_EQ(reminderType, NotificationConstant::RemindType::DEVICE_IDLE_DONOT_REMIND);
}

/**
 * @tc.name      : SetNotificationRemindType_00005
 * @tc.number    :
 * @tc.desc      : test SetNotificationRemindType
 */
HWTEST_F(AdvancedNotificationServiceTest, SetNotificationRemindType_00005, Function | SmallTest | Level1)
{
    advancedNotificationService_->localScreenOn_ = true;
    advancedNotificationService_->distributedReminderPolicy_ =
        NotificationConstant::DistributedReminderPolicy::DO_NOT_REMIND;
    auto reminderType = advancedNotificationService_->GetRemindType();
    ASSERT_EQ(reminderType, NotificationConstant::RemindType::DEVICE_ACTIVE_DONOT_REMIND);
}
#endif

/**
 * @tc.number    : DisableNotificationFeature_00002
 * @tc.name      : Test DisableNotificationFeature
 * @tc.desc      : Test DisableNotificationFeature
 * @tc.require   : issueI5S4VP
 */
HWTEST_F(AdvancedNotificationServiceTest, DisableNotificationFeature_00002, Function | SmallTest | Level1)
{
    sptr<NotificationDisable> notificationDisable = new (std::nothrow) NotificationDisable();
    int32_t userId = 100;
    MockQueryAllCreatedOsAccounts(userId);
    notificationDisable->SetDisabled(true);
    notificationDisable->SetUserId(userId);
    auto ret = advancedNotificationService_->DisableNotificationFeature(notificationDisable);
    EXPECT_EQ(ret, ERR_OK);
    userId = MAX_USER_ID;
    notificationDisable->SetUserId(userId);
    ret = advancedNotificationService_->DisableNotificationFeature(notificationDisable);
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name      : SetSilentReminderEnabled_00001
 * @tc.number    :
 * @tc.desc      : test SetSilentReminderEnabled
 */
HWTEST_F(AdvancedNotificationServiceTest, SetSilentReminderEnabled_00001, Function | SmallTest | Level1)
{
    AdvancedNotificationService advancedNotificationService;
    ErrCode  ret = advancedNotificationService.SetSilentReminderEnabled(nullptr, true);
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_BUNDLE);
    std::string bundleName = "test11";
    int32_t uid = -1;
    sptr<NotificationBundleOption> bo(new (std::nothrow) NotificationBundleOption(bundleName, uid));

    MockIsSystemApp(false);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    ret = advancedNotificationService.SetSilentReminderEnabled(bo, true);
    ASSERT_EQ(ret, ERR_ANS_INNER_NON_SYSTEM_APP);

    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    ret = advancedNotificationService.SetSilentReminderEnabled(bo, true);
    ASSERT_EQ(ret, ERR_ANS_INNER_PERMISSION_DENIED);

    MockIsVerfyPermisson(true);
    MockQueryForgroundOsAccountId(false, 0);
    ret = advancedNotificationService.SetSilentReminderEnabled(bo, true);
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_BUNDLE);

    MockQueryForgroundOsAccountId(true, 100);
    advancedNotificationService.notificationSvrQueue_.Reset();
    ret = advancedNotificationService.SetSilentReminderEnabled(bo, true);
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name      : SetSilentReminderEnabled_00001
 * @tc.number    :
 * @tc.desc      : test SetSilentReminderEnabled
 */
HWTEST_F(AdvancedNotificationServiceTest, SetSilentReminderEnabled_00002, Function | SmallTest | Level1)
{
    AdvancedNotificationService advancedNotificationService;
    std::string bundleName = "test11";
    int32_t uid = 1;
    sptr<NotificationBundleOption> bo(new (std::nothrow) NotificationBundleOption(bundleName, uid));
    int32_t enableStatusInt;

    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    MockQueryForgroundOsAccountId(true, 100);

    advancedNotificationService.OnBundleRemoved(bo);

    ErrCode ret = advancedNotificationService.IsSilentReminderEnabled(bo, enableStatusInt);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(enableStatusInt, 2);

    ret = advancedNotificationService.SetSilentReminderEnabled(bo, true);
    ASSERT_EQ(ret, ERR_OK);

    ret = advancedNotificationService.IsSilentReminderEnabled(bo, enableStatusInt);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(enableStatusInt, 1);
}

/**
 * @tc.name      : SetSilentReminderEnabled_00001
 * @tc.number    :
 * @tc.desc      : test SetSilentReminderEnabled
 */
HWTEST_F(AdvancedNotificationServiceTest, IsSilentReminderEnabled_00001, Function | SmallTest | Level1)
{
    AdvancedNotificationService advancedNotificationService;
    int32_t enableStatusInt;

    ErrCode  ret = advancedNotificationService.IsSilentReminderEnabled(nullptr, enableStatusInt);
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_BUNDLE);

    std::string bundleName = "test11";
    int32_t uid = -1;
    sptr<NotificationBundleOption> bo(new (std::nothrow) NotificationBundleOption(bundleName, uid));

    MockIsSystemApp(false);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    ret = advancedNotificationService.IsSilentReminderEnabled(bo, enableStatusInt);
    ASSERT_EQ(ret, ERR_ANS_INNER_NON_SYSTEM_APP);

    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    ret = advancedNotificationService.IsSilentReminderEnabled(bo, enableStatusInt);
    ASSERT_EQ(ret, ERR_ANS_INNER_PERMISSION_DENIED);

    MockIsVerfyPermisson(true);
    MockQueryForgroundOsAccountId(false, 0);
    ret = advancedNotificationService.IsSilentReminderEnabled(bo, enableStatusInt);
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_BUNDLE);

    MockQueryForgroundOsAccountId(true, 100);
    advancedNotificationService.notificationSvrQueue_.Reset();
    ret = advancedNotificationService.IsSilentReminderEnabled(bo, enableStatusInt);
    ASSERT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name      : SetSilentReminderEnabledInner_00001
 * @tc.number    :
 * @tc.desc      : test SetSilentReminderEnabledInner with enabled=true
 */
HWTEST_F(AdvancedNotificationServiceTest, SetSilentReminderEnabledInner_00001, Function | SmallTest | Level1)
{
    AdvancedNotificationService advancedNotificationService;
    std::string bundleName = "com.example.test";
    int32_t uid = 101;
    sptr<NotificationBundleOption> bo(new (std::nothrow) NotificationBundleOption(bundleName, uid));

    // First set to false to establish initial state
    NotificationPreferences::GetInstance()->SetSilentReminderEnabled(bo, false);

    // Then call SetSilentReminderEnabledInner with true
    ErrCode ret = advancedNotificationService.SetSilentReminderEnabledInner(bo, true);
    ASSERT_EQ(ret, ERR_OK);

    // Verify the state was changed
    NotificationConstant::SWITCH_STATE state;
    ret = NotificationPreferences::GetInstance()->IsSilentReminderEnabled(bo, state);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(state, NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON);
}

/**
 * @tc.name      : SetSilentReminderEnabledInner_00002
 * @tc.number    :
 * @tc.desc      : test SetSilentReminderEnabledInner with enabled=false
 */
HWTEST_F(AdvancedNotificationServiceTest, SetSilentReminderEnabledInner_00002, Function | SmallTest | Level1)
{
    AdvancedNotificationService advancedNotificationService;
    std::string bundleName = "com.example.test2";
    int32_t uid = 102;
    sptr<NotificationBundleOption> bo(new (std::nothrow) NotificationBundleOption(bundleName, uid));

    // First set to true to establish initial state
    NotificationPreferences::GetInstance()->SetSilentReminderEnabled(bo, true);

    // Then call SetSilentReminderEnabledInner with false
    ErrCode ret = advancedNotificationService.SetSilentReminderEnabledInner(bo, false);
    ASSERT_EQ(ret, ERR_OK);

    // Verify the state was changed
    NotificationConstant::SWITCH_STATE state;
    ret = NotificationPreferences::GetInstance()->IsSilentReminderEnabled(bo, state);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(state, NotificationConstant::SWITCH_STATE::USER_MODIFIED_OFF);
}

/**
 * @tc.name      : SetSilentReminderEnabledInner_00003
 * @tc.number    :
 * @tc.desc      : test SetSilentReminderEnabledInner when state doesn't change
 */
HWTEST_F(AdvancedNotificationServiceTest, SetSilentReminderEnabledInner_00003, Function | SmallTest | Level1)
{
    AdvancedNotificationService advancedNotificationService;
    std::string bundleName = "com.example.test3";
    int32_t uid = 103;
    sptr<NotificationBundleOption> bo(new (std::nothrow) NotificationBundleOption(bundleName, uid));

    // Set to true first
    NotificationPreferences::GetInstance()->SetSilentReminderEnabled(bo, true);

    // Call SetSilentReminderEnabledInner with true again (no change)
    ErrCode ret = advancedNotificationService.SetSilentReminderEnabledInner(bo, true);
    ASSERT_EQ(ret, ERR_OK);

    // Verify the state is still true but may not trigger callback
    NotificationConstant::SWITCH_STATE state;
    ret = NotificationPreferences::GetInstance()->IsSilentReminderEnabled(bo, state);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.number    : SetShowBadgeEnabledForBundles_00001
 * @tc.name      : Test SetShowBadgeEnabledForBundles
 * @tc.desc      : Test SetShowBadgeEnabledForBundles
 */
HWTEST_F(AdvancedNotificationServiceTest, SetShowBadgeEnabledForBundles_00001, Function | SmallTest | Level1)
{
    std::map<sptr<NotificationBundleOption>, bool> bundleOptions;
    auto ret = advancedNotificationService_->SetShowBadgeEnabledForBundles(bundleOptions);
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.number    : SetShowBadgeEnabledForBundles_00002
 * @tc.name      : Test SetShowBadgeEnabledForBundles
 * @tc.desc      : Test SetShowBadgeEnabledForBundles
 */
HWTEST_F(AdvancedNotificationServiceTest, SetShowBadgeEnabledForBundles_00002, Function | SmallTest | Level1)
{
    std::map<sptr<NotificationBundleOption>, bool> bundleOptions;
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption("bundle", 100);
    bundleOptions[bundleOption] = true;
    auto ret = advancedNotificationService_->SetShowBadgeEnabledForBundles(bundleOptions);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: GetShowBadgeEnabledForBundles_100
 * @tc.desc: test GetShowBadgeEnabledForBundles when notificationSvrQueue_ is null.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetShowBadgeEnabledForBundles_100, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    std::map<sptr<NotificationBundleOption>, bool> bundleEnable;
    auto ret = advancedNotificationService_->GetShowBadgeEnabledForBundles(bundleOptions, bundleEnable);
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name      : GetShowBadgeEnabledForBundles_00001
 * @tc.desc      : Test GetShowBadgeEnabledForBundles normal scenario: permission OK + batch query
 *                 returns the persisted show badge values.
 * @tc.type      : FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetShowBadgeEnabledForBundles_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    MockGetOsAccountLocalIdFromUid(true);
    sptr<NotificationBundleOption> bundleOn =
        new NotificationBundleOption("BadgeEnabledBundle_00001", 21001);
    sptr<NotificationBundleOption> bundleOff =
        new NotificationBundleOption("BadgeDisabledBundle_00001", 21002);
    std::map<sptr<NotificationBundleOption>, bool> setOptions;
    setOptions[bundleOn] = true;
    setOptions[bundleOff] = false;
    ASSERT_EQ(advancedNotificationService_->SetShowBadgeEnabledForBundles(setOptions), (int)ERR_OK);
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    bundleOptions.push_back(bundleOn);
    bundleOptions.push_back(bundleOff);
    std::map<sptr<NotificationBundleOption>, bool> bundleEnable;
    auto ret = advancedNotificationService_->GetShowBadgeEnabledForBundles(bundleOptions, bundleEnable);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(bundleEnable.size(), 2u);
    EXPECT_NE(bundleEnable.end(), bundleEnable.find(bundleOn));
    EXPECT_TRUE(bundleEnable[bundleOn]);
    EXPECT_NE(bundleEnable.end(), bundleEnable.find(bundleOff));
    EXPECT_FALSE(bundleEnable[bundleOff]);
}

/**
 * @tc.name      : GetShowBadgeEnabledForBundles_00002
 * @tc.desc      : Test GetShowBadgeEnabledForBundles permission denied: non-system app returns
 *                 ERR_ANS_INNER_NON_SYSTEM_APP.
 * @tc.type      : FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetShowBadgeEnabledForBundles_00002, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(true);
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    bundleOptions.push_back(new NotificationBundleOption("BadgeNonSystemApp_00002", 22001));
    std::map<sptr<NotificationBundleOption>, bool> bundleEnable;
    auto ret = advancedNotificationService_->GetShowBadgeEnabledForBundles(bundleOptions, bundleEnable);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);
    EXPECT_EQ(bundleEnable.size(), 0u);
}

/**
 * @tc.name      : GetShowBadgeEnabledForBundles_00003
 * @tc.desc      : Test GetShowBadgeEnabledForBundles permission denied: missing
 *                 NOTIFICATION_CONTROLLER returns ERR_ANS_INNER_PERMISSION_DENIED.
 * @tc.type      : FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetShowBadgeEnabledForBundles_00003, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    bundleOptions.push_back(new NotificationBundleOption("BadgeNoPermission_00003", 23001));
    std::map<sptr<NotificationBundleOption>, bool> bundleEnable;
    auto ret = advancedNotificationService_->GetShowBadgeEnabledForBundles(bundleOptions, bundleEnable);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);
    EXPECT_EQ(bundleEnable.size(), 0u);
}

/**
 * @tc.name      : GetShowBadgeEnabledForBundles_00004
 * @tc.desc      : Test GetShowBadgeEnabledForBundles invalid param: empty bundleOptions returns
 *                 ERR_ANS_INNER_INVALID_PARAM.
 * @tc.type      : FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetShowBadgeEnabledForBundles_00004, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    std::map<sptr<NotificationBundleOption>, bool> bundleEnable;
    auto ret = advancedNotificationService_->GetShowBadgeEnabledForBundles(bundleOptions, bundleEnable);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ(bundleEnable.size(), 0u);
}

/**
 * @tc.name      : GetShowBadgeEnabledForBundles_00005
 * @tc.desc      : Test GetShowBadgeEnabledForBundles with all null bundle options: uid resolution
 *                 skips them, returns ERR_OK with empty map.
 * @tc.type      : FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetShowBadgeEnabledForBundles_00005, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    bundleOptions.push_back(nullptr);
    bundleOptions.push_back(nullptr);
    std::map<sptr<NotificationBundleOption>, bool> bundleEnable;
    auto ret = advancedNotificationService_->GetShowBadgeEnabledForBundles(bundleOptions, bundleEnable);
    ASSERT_EQ(ret, (int)ERR_OK);
    EXPECT_EQ(bundleEnable.size(), 0u);
}

/**
 * @tc.name      : GetShowBadgeEnabledForBundles_00006
 * @tc.desc      : Test GetShowBadgeEnabledForBundles with bundle option whose uid is not filled
 *                 (uid<=0). The bundle is resolved to NON_SYSTEM_APP_UID by mock bundle manager,
 *                 and the no-record bundle is filled with default enabled true.
 * @tc.type      : FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetShowBadgeEnabledForBundles_00006, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    MockQueryForgroundOsAccountId(true, 0);
    MockGetOsAccountLocalIdFromUid(true);
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    bundleOptions.push_back(new NotificationBundleOption("BadgeUidNotFilled_00006", 0));
    std::map<sptr<NotificationBundleOption>, bool> bundleEnable;
    auto ret = advancedNotificationService_->GetShowBadgeEnabledForBundles(bundleOptions, bundleEnable);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(bundleEnable.size(), 1u);
    const auto &entry = *bundleEnable.begin();
    EXPECT_EQ(entry.first->GetBundleName(), "BadgeUidNotFilled_00006");
    EXPECT_EQ(entry.first->GetUid(), 1000); // NON_SYSTEM_APP_UID returned by mock_bundle_manager_helper
    EXPECT_TRUE(entry.second);
}

/**
 * @tc.name      : GetShowBadgeEnabledForBundles_00007
 * @tc.desc      : Test GetShowBadgeEnabledForBundles with recorded bundle + uid-not-filled bundle +
 *                 null: recorded value returned, resolved bundle filled with default true, null skipped.
 * @tc.type      : FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetShowBadgeEnabledForBundles_00007, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    MockQueryForgroundOsAccountId(true, 0);
    MockGetOsAccountLocalIdFromUid(true);
    sptr<NotificationBundleOption> bundleRecorded =
        new NotificationBundleOption("BadgeMixedRecorded_00007", 24001);
    std::map<sptr<NotificationBundleOption>, bool> setOptions;
    setOptions[bundleRecorded] = false;
    ASSERT_EQ(advancedNotificationService_->SetShowBadgeEnabledForBundles(setOptions), (int)ERR_OK);
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    bundleOptions.push_back(bundleRecorded);
    bundleOptions.push_back(new NotificationBundleOption("BadgeMixedUidNotFilled_00007", 0));
    bundleOptions.push_back(nullptr);
    std::map<sptr<NotificationBundleOption>, bool> bundleEnable;
    auto ret = advancedNotificationService_->GetShowBadgeEnabledForBundles(bundleOptions, bundleEnable);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(bundleEnable.size(), 2u);
    EXPECT_NE(bundleEnable.end(), bundleEnable.find(bundleRecorded));
    EXPECT_FALSE(bundleEnable[bundleRecorded]);
    bool foundResolved = false;
    for (const auto &entry : bundleEnable) {
        if (entry.first != nullptr && entry.first->GetBundleName() == "BadgeMixedUidNotFilled_00007") {
            EXPECT_EQ(entry.first->GetUid(), 1000); // resolved uid from mock_bundle_manager_helper
            EXPECT_TRUE(entry.second);
            foundResolved = true;
        }
    }
    EXPECT_TRUE(foundResolved);
}

/**
 * @tc.name      : GetShowBadgeEnabledForBundles_00008
 * @tc.desc      : Test GetShowBadgeEnabledForBundles when preferences database is null, returns
 *                 ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED.
 * @tc.type      : FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetShowBadgeEnabledForBundles_00008, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    auto preferences = NotificationPreferences::GetInstance();
    auto originalDB = preferences->preferncesDB_;
    preferences->preferncesDB_ = nullptr;
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    bundleOptions.push_back(new NotificationBundleOption("BadgeNullDB_00008", 25001));
    std::map<sptr<NotificationBundleOption>, bool> bundleEnable;
    auto ret = advancedNotificationService_->GetShowBadgeEnabledForBundles(bundleOptions, bundleEnable);
    preferences->preferncesDB_ = originalDB;
    EXPECT_EQ(ret, (int)ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED);
    EXPECT_EQ(bundleEnable.size(), 0u);
}

/**
 * @tc.name      : GetShowBadgeEnabledForBundles_00009
 * @tc.desc      : Test GetShowBadgeEnabledForBundles with valid bundle options when
 *                 notificationSvrQueue_ submit fails, returns ERR_ANS_INNER_INVALID_PARAM.
 * @tc.type      : FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetShowBadgeEnabledForBundles_00009, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    bundleOptions.push_back(new NotificationBundleOption("BadgeQueueReset_00009", 26001));
    std::map<sptr<NotificationBundleOption>, bool> bundleEnable;
    advancedNotificationService_->notificationSvrQueue_.Reset();
    auto ret = advancedNotificationService_->GetShowBadgeEnabledForBundles(bundleOptions, bundleEnable);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ(bundleEnable.size(), 0u);
}

/**
 * @tc.name      : GetShowBadgeEnabledForBundles_00010
 * @tc.desc      : Test GetShowBadgeEnabledForBundles when GetCurrentCallingUserId fails:
 *                 userId is invalid, only the shared table is queried: the shared-table
 *                 record is returned, the user-table record is invisible and the
 *                 missing bundle is filled with the default enabled true.
 * @tc.type      : FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetShowBadgeEnabledForBundles_00010, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    MockGetOsAccountLocalIdFromUid(true, 0);
    MockGetOsAccountLocalIdFromUid(true, 2);
    sptr<NotificationBundleOption> bundleShared =
        new NotificationBundleOption("BadgeSharedTable_00010", 27001);
    std::map<sptr<NotificationBundleOption>, bool> setShared;
    setShared[bundleShared] = false;
    ASSERT_EQ(advancedNotificationService_->SetShowBadgeEnabledForBundles(setShared), (int)ERR_OK);
    MockGetOsAccountLocalIdFromUid(true, 0);
    sptr<NotificationBundleOption> bundleUserTable =
        new NotificationBundleOption("BadgeUserTable_00010", 27002);
    std::map<sptr<NotificationBundleOption>, bool> setUserTable;
    setUserTable[bundleUserTable] = false;
    ASSERT_EQ(advancedNotificationService_->SetShowBadgeEnabledForBundles(setUserTable), (int)ERR_OK);
    MockGetOsAccountLocalIdFromUid(false, 1);
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    bundleOptions.push_back(bundleShared);
    bundleOptions.push_back(bundleUserTable);
    std::map<sptr<NotificationBundleOption>, bool> bundleEnable;
    auto ret = advancedNotificationService_->GetShowBadgeEnabledForBundles(bundleOptions, bundleEnable);
    MockGetOsAccountLocalIdFromUid(true, 0);
    EXPECT_EQ(ret, (int)ERR_OK);
    EXPECT_EQ(bundleEnable.size(), 2u);
    EXPECT_NE(bundleEnable.end(), bundleEnable.find(bundleShared));
    EXPECT_FALSE(bundleEnable[bundleShared]);
    EXPECT_NE(bundleEnable.end(), bundleEnable.find(bundleUserTable));
    EXPECT_TRUE(bundleEnable[bundleUserTable]);
}

/**
 * @tc.number    : RegisterBadgeQueryCallbackTest_0100
 * @tc.name      : RegisterBadgeQueryCallback_0100
 * @tc.desc      : Test RegisterBadgeQueryCallback function.
 */
HWTEST_F(AdvancedNotificationServiceTest, RegisterBadgeQueryCallbackTest_0100, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RegisterBadgeQueryCallbackTest_0100 test start";

    sptr<MockBadgeQueryCallBackStub> badgeQueryCallbackStub = new (std::nothrow)MockBadgeQueryCallBackStub();
    EXPECT_NE(badgeQueryCallbackStub, nullptr);
    ASSERT_EQ(advancedNotificationService_->RegisterBadgeQueryCallback(badgeQueryCallbackStub), (int)ERR_OK);
    advancedNotificationService_->UnRegisterBadgeQueryCallback();
}

/**
 * @tc.number    : RegisterBadgeQueryCallbackTest_0200
 * @tc.name      : RegisterBadgeQueryCallback_0200
 * @tc.desc      : Test RegisterBadgeQueryCallback function.
 */
HWTEST_F(AdvancedNotificationServiceTest, RegisterBadgeQueryCallbackTest_0200, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RegisterBadgeQueryCallbackTest_0200 test start";

    sptr<MockBadgeQueryCallBackStub> badgeQueryCallbackStub = new (std::nothrow)MockBadgeQueryCallBackStub();
    EXPECT_NE(badgeQueryCallbackStub, nullptr);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    ASSERT_EQ(advancedNotificationService_->RegisterBadgeQueryCallback(badgeQueryCallbackStub), (int)ERR_OK);
    advancedNotificationService_->UnRegisterBadgeQueryCallback();
}

/**
 * @tc.number    : RegisterBadgeQueryCallbackTest_0300
 * @tc.name      : RegisterBadgeQueryCallback_0300
 * @tc.desc      : Test RegisterBadgeQueryCallback function.
 */
HWTEST_F(AdvancedNotificationServiceTest, RegisterBadgeQueryCallbackTest_0300, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RegisterBadgeQueryCallbackTest_0300 test start";

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    ASSERT_EQ(advancedNotificationService_->RegisterBadgeQueryCallback(nullptr), (int)ERR_ANS_INNER_INVALID_PARAM);
    ASSERT_EQ(advancedNotificationService_->UnRegisterBadgeQueryCallback(), (int)ERR_OK);
}

/**
 * @tc.number    : RegisterBadgeQueryCallbackTest_0400
 * @tc.name      : RegisterBadgeQueryCallback_0400
 * @tc.desc      : Test RegisterBadgeQueryCallback function.
 */
HWTEST_F(AdvancedNotificationServiceTest, RegisterBadgeQueryCallbackTest_0400, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RegisterBadgeQueryCallbackTest_0400 test start";
    int32_t badgeNumber = 0;
    ASSERT_EQ(advancedNotificationService_->GetBadgeNumber(badgeNumber), (int)ERR_ANS_INNER_TASK_ERR);
    sptr<MockBadgeQueryCallBackStub> badgeQueryCallbackStub = new (std::nothrow)MockBadgeQueryCallBackStub();
    EXPECT_NE(badgeQueryCallbackStub, nullptr);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    ASSERT_EQ(advancedNotificationService_->RegisterBadgeQueryCallback(badgeQueryCallbackStub), (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->GetBadgeNumber(badgeNumber), (int)ERR_OK);
    ASSERT_EQ(badgeNumber, 1);
    ASSERT_EQ(advancedNotificationService_->UnRegisterBadgeQueryCallback(), (int)ERR_OK);
}

/**
 * @tc.number    : RegisterBadgeQueryCallbackTest_0500
 * @tc.name      : RegisterBadgeQueryCallback_0400
 * @tc.desc      : Test RegisterBadgeQueryCallback function.
 */
HWTEST_F(AdvancedNotificationServiceTest, RegisterBadgeQueryCallbackTest_0500, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RegisterBadgeQueryCallbackTest_0500 test start";
    sptr<MockBadgeQueryCallBackStub> badgeQueryCallbackStub = new (std::nothrow)MockBadgeQueryCallBackStub();
    EXPECT_NE(badgeQueryCallbackStub, nullptr);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    ASSERT_EQ(advancedNotificationService_->RegisterBadgeQueryCallback(badgeQueryCallbackStub),
        (int)ERR_ANS_INNER_NON_SYSTEM_APP);
    ASSERT_EQ(advancedNotificationService_->UnRegisterBadgeQueryCallback(), (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: CheckOverLayIcon_001
 * @tc.desc: test CheckOverLayIcon.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, CheckOverLayIcon_001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    std::shared_ptr<Media::PixelMap> overlayIcon = std::make_shared<Media::PixelMap>();
    request->SetOverlayIcon(overlayIcon);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(true);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    std::vector<std::string> devices;
    devices.push_back("n1");
    devices.push_back("n2");
    devices.push_back("n3");
    request->SetDevicesSupportDisplay(devices);
    AnsStatus ansStatus = CheckPictureSize(request);
    EXPECT_EQ(ansStatus.GetErrCode(), ERR_OK);
}

/**
 * @tc.name: CheckOverLayIcon_002
 * @tc.desc: test CheckOverLayIcon.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, CheckOverLayIcon_002, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::CUSTOMER_SERVICE);
    std::shared_ptr<Media::PixelMap> overlayIcon = nullptr;
    request->SetOverlayIcon(overlayIcon);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(true);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    request->SetAutoDeletedTime(0);
    AnsStatus ansStatus = CheckPictureSize(request);
    EXPECT_EQ(ansStatus.GetErrCode(), ERR_OK);
}

/**
 * @tc.name: CheckOverLayIcon_003
 * @tc.desc: test CheckOverLayIcon.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, CheckOverLayIcon_003, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    std::shared_ptr<Media::PixelMap> overlayIcon = std::make_shared<Media::PixelMap>();
    request->SetOverlayIcon(overlayIcon);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(false);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_END);
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    AnsStatus ansStatus = CheckPictureSize(request);
    EXPECT_EQ(ansStatus.GetErrCode(), ERR_OK);
}

/**
 * @tc.name: CheckOverLayIcon_004
 * @tc.desc: test CheckOverLayIcon.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, CheckOverLayIcon_004, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    std::shared_ptr<Media::PixelMap> overlayIcon = std::make_shared<Media::PixelMap>();
    request->SetOverlayIcon(overlayIcon);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(true);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    AnsStatus ansStatus = CheckPictureSize(request);
    EXPECT_EQ(ansStatus.GetErrCode(), ERR_OK);
}

/**
 * @tc.name: CheckOverLayIcon_005
 * @tc.desc: test CheckOverLayIcon.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, CheckOverLayIcon_005, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    std::vector<std::string> devices;
    devices.push_back("t1");
    devices.push_back("t2");
    devices.push_back("t3");
    request->SetDevicesSupportDisplay(devices);
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    std::shared_ptr<Media::PixelMap> overlayIcon = std::make_shared<Media::PixelMap>();
    request->SetOverlayIcon(overlayIcon);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(false);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    AnsStatus ansStatus = CheckPictureSize(request);
    EXPECT_EQ(ansStatus.GetErrCode(), ERR_OK);
}

/**
 * @tc.name      : ANS_RemoveDoNotDisturbProfiles_0100
 * @tc.desc      : Test RemoveDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, ANS_RemoveDoNotDisturbProfiles_0100, Function | SmallTest | Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    sptr<NotificationDoNotDisturbProfile> date = nullptr;
    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles = { date };
    int32_t userId = 100;
    auto ret = advancedNotificationService_->RemoveDoNotDisturbProfiles(profiles, userId);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name      : ANS_RemoveDoNotDisturbProfiles_0200
 * @tc.desc      : Test RemoveDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, ANS_RemoveDoNotDisturbProfiles_0200, Function | SmallTest | Level1)
{
    MockIsSystemApp(false);
    MockIsVerfyPermisson(true);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    sptr<NotificationDoNotDisturbProfile> date = nullptr;
    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles = { date };
    int32_t userId = 100;
    auto ret = advancedNotificationService_->RemoveDoNotDisturbProfiles(profiles, userId);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name      : ANS_RemoveDoNotDisturbProfiles_0300
 * @tc.desc      : Test RemoveDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, ANS_RemoveDoNotDisturbProfiles_0300, Function | SmallTest | Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    sptr<NotificationDoNotDisturbProfile> date = nullptr;
    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles = { date };
    int32_t userId = 100;
    auto ret = advancedNotificationService_->RemoveDoNotDisturbProfiles(profiles, userId);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name      : ANS_RemoveDoNotDisturbProfiles_0400
 * @tc.desc      : Test RemoveDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, ANS_RemoveDoNotDisturbProfiles_0400, Function | SmallTest | Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    advancedNotificationService_->notificationSvrQueue_.Reset();
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    sptr<NotificationDoNotDisturbProfile> date = nullptr;
    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles = { date };
    int32_t userId = 100;
    auto ret = advancedNotificationService_->RemoveDoNotDisturbProfiles(profiles, userId);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name      : ANS_RemoveDoNotDisturbProfiles_0500
 * @tc.desc      : Test RemoveDoNotDisturbProfiles function
 */
HWTEST_F(AdvancedNotificationServiceTest, ANS_RemoveDoNotDisturbProfiles_0500, Function | SmallTest | Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    bool isOsAccountExists = false;
    OHOS::AccountSA::OsAccountManager::IsOsAccountExists(0, isOsAccountExists);
    MockIsOsAccountExists(false);
    advancedNotificationService_->notificationSvrQueue_.Reset();
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    sptr<NotificationDoNotDisturbProfile> date = nullptr;
    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles = { date };
    int32_t userId = -99;
    auto ret = advancedNotificationService_->RemoveDoNotDisturbProfiles(profiles, userId);
    EXPECT_EQ(ret, (int)ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
    MockIsOsAccountExists(isOsAccountExists);
}

/**
 * @tc.name: GetDoNotDisturbProfile_0100
 * @tc.desc: Test GetDoNotDisturbProfile function.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetDoNotDisturbProfile_0100, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    int64_t id = 101;
    sptr<NotificationDoNotDisturbProfile> profile = new (std::nothrow) NotificationDoNotDisturbProfile();
    EXPECT_NE(profile, nullptr);
    int32_t userId = 100;
    ErrCode result = advancedNotificationService_->GetDoNotDisturbProfile(id, profile, userId);
    EXPECT_EQ(result, ERR_ANS_INNER_NO_PROFILE_TEMPLATE);
}

/**
 * @tc.name: GetDoNotDisturbProfile_0200
 * @tc.desc: Test GetDoNotDisturbProfile function.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetDoNotDisturbProfile_0200, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(true);
    int64_t id = 101;
    sptr<NotificationDoNotDisturbProfile> profile = new (std::nothrow) NotificationDoNotDisturbProfile();
    EXPECT_NE(profile, nullptr);
    int32_t userId = 100;
    ErrCode result = advancedNotificationService_->GetDoNotDisturbProfile(id, profile, userId);
    EXPECT_EQ(result, ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: GetDoNotDisturbProfile_0300
 * @tc.desc: Test GetDoNotDisturbProfile function.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetDoNotDisturbProfile_0300, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    int64_t id = 101;
    sptr<NotificationDoNotDisturbProfile> profile = new (std::nothrow) NotificationDoNotDisturbProfile();
    EXPECT_NE(profile, nullptr);
    int32_t userId = 100;
    ErrCode result = advancedNotificationService_->GetDoNotDisturbProfile(id, profile, userId);
    EXPECT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: GetDoNotDisturbProfile_0400
 * @tc.desc: Test GetDoNotDisturbProfile function.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetDoNotDisturbProfile_0400, Function | SmallTest | Level1)
{
    bool isOsAccountExists = false;
    OHOS::AccountSA::OsAccountManager::IsOsAccountExists(0, isOsAccountExists);
    MockIsOsAccountExists(false);
    int32_t userId = -99;
    int64_t id = 101;
    sptr<NotificationDoNotDisturbProfile> profile = new (std::nothrow) NotificationDoNotDisturbProfile();
    EXPECT_NE(profile, nullptr);
    ErrCode result = advancedNotificationService_->GetDoNotDisturbProfile(id, profile, userId);
    EXPECT_EQ(result, ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
    MockIsOsAccountExists(isOsAccountExists);
}

/**
 * @tc.name: GetDoNotDisturbProfile_0500
 * @tc.desc: Test GetDoNotDisturbProfile function.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetDoNotDisturbProfile_0500, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    int64_t id = 101;
    int32_t userId = 100;
    sptr<NotificationDoNotDisturbProfile> savedProfile = new (std::nothrow) NotificationDoNotDisturbProfile();
    ASSERT_NE(savedProfile, nullptr);
    savedProfile->SetProfileId(id);
    auto& preferencesInfo = NotificationPreferences::GetInstance()->preferencesInfo_;
    std::string key = std::to_string(userId) + "_" + std::to_string(id);
    preferencesInfo.doNotDisturbProfiles_[key] = savedProfile;
    sptr<NotificationDoNotDisturbProfile> profile = nullptr;
    ErrCode result = advancedNotificationService_->GetDoNotDisturbProfile(id, profile, userId);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.name: GetNotificationSwitch_0100
 * @tc.desc: Test GetNotificationSwitch function.
 * @tc.type: FUNC
 */
HWTEST_F(AdvancedNotificationServiceTest, GetNotificationSwitch_0100, Function | SmallTest | Level1)
{
    MockIsVerfyPermisson(false);

    std::string bundlleName = "switchTestBundle";
    int32_t uid = 1000;
    int32_t state;

    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption(bundlleName, uid);
    ErrCode result = advancedNotificationService_->GetNotificationSwitch(bundleOption, state);
    EXPECT_EQ(result, ERR_ANS_INNER_PERMISSION_DENIED);

    MockIsVerfyPermisson(true);
    result = advancedNotificationService_->GetNotificationSwitch(nullptr, state);
    EXPECT_EQ(result, ERR_ANS_INNER_INVALID_PARAM);

    bundleOption = new (std::nothrow) NotificationBundleOption("", uid);
    result = advancedNotificationService_->GetNotificationSwitch(bundleOption, state);
    EXPECT_EQ(result, ERR_ANS_INNER_INVALID_PARAM);

    bundleOption = new (std::nothrow) NotificationBundleOption(bundlleName, uid);
    MockSystemApp();
    ASSERT_EQ((int)NotificationPreferences::GetInstance()->SetNotificationsEnabled(100, true), (int)ERR_OK);
    ASSERT_EQ((int)NotificationPreferences::GetInstance()->SetNotificationsEnabledForBundle(bundleOption,
        static_cast<NotificationConstant::SWITCH_STATE>(0)), (int)ERR_OK);
    result = advancedNotificationService_->GetNotificationSwitch(bundleOption, state);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.name: Constructor_RegisterOnSubscriberAddCallback_0100
 * @tc.desc: Test constructor registers OnSubscriberAddWithSilentReplay callback.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceTest, Constructor_RegisterOnSubscriberAddCallback_0100,
    Function | SmallTest | Level1)
{
    auto service = new (std::nothrow) AdvancedNotificationService();
    ASSERT_NE(service, nullptr);
    auto callback = NotificationSubscriberManager::GetInstance()->onSubscriberAddCallback_;
    EXPECT_NE(callback, nullptr);
    delete service;
}

/**
 * @tc.name: ClassificationMgr_Remove_0100
 * @tc.desc: Test ClassificationMgr Remove when notification is removed from list.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceTest, ClassificationMgr_Remove_0100, Function | SmallTest | Level1)
{
    NotificationClassificationMgr::GetInstance().Clear();
    std::string key = "test_key_0100";
    sptr<NotificationClassification> classification = new (std::nothrow) NotificationClassification();
    NotificationClassificationMgr::GetInstance().AddOrUpdate(key, classification);
    EXPECT_EQ(NotificationClassificationMgr::GetInstance().Size(), 1);
    EXPECT_TRUE(NotificationClassificationMgr::GetInstance().Remove(key));
    EXPECT_EQ(NotificationClassificationMgr::GetInstance().Size(), 0);
}

/**
 * @tc.name: ClassificationMgr_Remove_0200
 * @tc.desc: Test ClassificationMgr Remove with non-existent key.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceTest, ClassificationMgr_Remove_0200, Function | SmallTest | Level1)
{
    NotificationClassificationMgr::GetInstance().Clear();
    std::string key = "non_existent_key";
    EXPECT_FALSE(NotificationClassificationMgr::GetInstance().Remove(key));
    EXPECT_EQ(NotificationClassificationMgr::GetInstance().Size(), 0);
}

/**
 * @tc.name: ClassificationMgr_Remove_0300
 * @tc.desc: Test ClassificationMgr Remove with RemoveNotificationList.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AdvancedNotificationServiceTest, ClassificationMgr_Remove_0300, Function | SmallTest | Level1)
{
    NotificationClassificationMgr::GetInstance().Clear();
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto content = std::make_shared<NotificationContent>(
        std::make_shared<NotificationNormalContent>());
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);
    std::string key = record->notification->GetKey();
    sptr<NotificationClassification> classification = new (std::nothrow) NotificationClassification();
    NotificationClassificationMgr::GetInstance().AddOrUpdate(key, classification);
    EXPECT_EQ(NotificationClassificationMgr::GetInstance().Size(), 1);
    advancedNotificationService_->RemoveNotificationList(record);
    EXPECT_FALSE(NotificationClassificationMgr::GetInstance().Exists(key));
}

/**
 * @tc.number    : ResetPushCallbackProxy_OnlyRemoveSpecifiedSlotType_001
 * @tc.name      : ResetPushCallbackProxy_OnlyRemoveSpecifiedSlotType
 * @tc.desc      : Test ResetPushCallbackProxy only removes the specified slotType, not all entries.
 */
HWTEST_F(AdvancedNotificationServiceTest, ResetPushCallbackProxy_OnlyRemoveSpecifiedSlotType_001,
    Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "ResetPushCallbackProxy_OnlyRemoveSpecifiedSlotType_001 test start";
    EXPECT_NE(advancedNotificationService_, nullptr);
    auto pushCallbackProxy = new (std::nothrow) MockPushCallBackStub();
    EXPECT_NE(pushCallbackProxy, nullptr);
    sptr<IRemoteObject> pushCallback = pushCallbackProxy->AsObject();
    sptr<IPushCallBack> pushCallBack = iface_cast<IPushCallBack>(pushCallback);

    advancedNotificationService_->pushCallBacks_.insert_or_assign(
        NotificationConstant::SlotType::SOCIAL_COMMUNICATION, pushCallBack);
    advancedNotificationService_->pushCallBacks_.insert_or_assign(
        NotificationConstant::SlotType::SERVICE_REMINDER, pushCallBack);
    EXPECT_EQ(advancedNotificationService_->pushCallBacks_.size(), 2);

    advancedNotificationService_->ResetPushCallbackProxy(
        NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    EXPECT_EQ(advancedNotificationService_->pushCallBacks_.size(), 1);
    EXPECT_EQ(advancedNotificationService_->pushCallBacks_.count(
        NotificationConstant::SlotType::SERVICE_REMINDER), 1);
    GTEST_LOG_(INFO) << "ResetPushCallbackProxy_OnlyRemoveSpecifiedSlotType_001 test end";
}

/**
 * @tc.number    : IsNeedPushCheck_LiveViewNullContent_0001
 * @tc.name      : IsNeedPushCheck with IsCommonLiveView true but GetContent null
 * @tc.desc      : Test IsNeedPushCheck returns false when content is nullptr for live view.
 */
HWTEST_F(AdvancedNotificationServiceTest, IsNeedPushCheck_LiveViewNullContent_0001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsNeedPushCheck_LiveViewNullContent_0001 test start";
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    ASSERT_EQ(advancedNotificationService_->IsNeedPushCheck(request), false);
    GTEST_LOG_(INFO) << "IsNeedPushCheck_LiveViewNullContent_0001 test end";
}

/**
 * @tc.number    : IsNeedPushCheck_CheckRequestsMissing_0001
 * @tc.name      : IsNeedPushCheck with pushCallBacks registered but checkRequests missing
 * @tc.desc      : Test IsNeedPushCheck returns false when checkRequests_ does not have the slotType.
 */
HWTEST_F(AdvancedNotificationServiceTest, IsNeedPushCheck_CheckRequestsMissing_0001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "IsNeedPushCheck_CheckRequestsMissing_0001 test start";
    auto pushCallbackProxy = new (std::nothrow)MockPushCallBackStub();
    ASSERT_NE(pushCallbackProxy, nullptr);
    sptr<IRemoteObject> pushCallback = pushCallbackProxy->AsObject();
    sptr<IPushCallBack> pushCallBack = iface_cast<IPushCallBack>(pushCallback);

    advancedNotificationService_->pushCallBacks_.clear();
    advancedNotificationService_->checkRequests_.clear();
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::CUSTOM;
    advancedNotificationService_->pushCallBacks_.insert_or_assign(slotType, pushCallBack);

    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(slotType);
    ASSERT_EQ(advancedNotificationService_->IsNeedPushCheck(request), false);
    advancedNotificationService_->pushCallBacks_.clear();
    advancedNotificationService_->checkRequests_.clear();
    GTEST_LOG_(INFO) << "IsNeedPushCheck_CheckRequestsMissing_0001 test end";
}

/**
 * @tc.number    : PushCheck_NullCheckRequest_0001
 * @tc.name      : PushCheck with pushCallBacks registered but checkRequests missing
 * @tc.desc      : Test PushCheck returns ERR_ANS_INNER_PUSH_CHECK_UNREGISTERED when checkRequest is null.
 */
HWTEST_F(AdvancedNotificationServiceTest, PushCheck_NullCheckRequest_0001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "PushCheck_NullCheckRequest_0001 test start";
    auto pushCallbackProxy = new (std::nothrow)MockPushCallBackStub();
    ASSERT_NE(pushCallbackProxy, nullptr);
    sptr<IRemoteObject> pushCallback = pushCallbackProxy->AsObject();
    sptr<IPushCallBack> pushCallBack = iface_cast<IPushCallBack>(pushCallback);

    advancedNotificationService_->pushCallBacks_.clear();
    advancedNotificationService_->checkRequests_.clear();
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::CUSTOM;
    advancedNotificationService_->pushCallBacks_.insert_or_assign(slotType, pushCallBack);
    advancedNotificationService_->checkRequests_.insert_or_assign(slotType, nullptr);

    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(slotType);
    ASSERT_EQ(advancedNotificationService_->PushCheck(request).GetErrCode(),
        (int)ERR_ANS_INNER_PUSH_CHECK_UNREGISTERED);
    advancedNotificationService_->pushCallBacks_.clear();
    advancedNotificationService_->checkRequests_.clear();
    GTEST_LOG_(INFO) << "PushCheck_NullCheckRequest_0001 test end";
}

/**
 * @tc.number    : RegisterPushCallback_CheckRequestsMissing_0001
 * @tc.name      : RegisterPushCallback with pushCallBacks registered but checkRequests missing
 * @tc.desc      : Test RegisterPushCallback returns ERR_ANS_INNER_TASK_ERR when checkRequests_ is inconsistent.
 */
HWTEST_F(AdvancedNotificationServiceTest, RegisterPushCallback_CheckRequestsMissing_0001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RegisterPushCallback_CheckRequestsMissing_0001 test start";
    MockIsVerfyPermisson(true);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);

    auto pushCallbackProxy = new (std::nothrow)MockPushCallBackStub();
    ASSERT_NE(pushCallbackProxy, nullptr);
    sptr<IRemoteObject> pushCallback = pushCallbackProxy->AsObject();
    sptr<NotificationCheckRequest> checkRequest = new (std::nothrow)NotificationCheckRequest();
    ASSERT_NE(checkRequest, nullptr);
    checkRequest->SetSlotType(NotificationConstant::SlotType::CUSTOM);
    checkRequest->SetContentType(NotificationContent::Type::BASIC_TEXT);

    advancedNotificationService_->pushCallBacks_.clear();
    advancedNotificationService_->checkRequests_.clear();
    sptr<IPushCallBack> pushCallBack = iface_cast<IPushCallBack>(pushCallback);
    advancedNotificationService_->pushCallBacks_.insert_or_assign(checkRequest->GetSlotType(), pushCallBack);

    ASSERT_EQ(advancedNotificationService_->RegisterPushCallback(pushCallback, checkRequest),
        (int)ERR_ANS_INNER_TASK_ERR);
    advancedNotificationService_->pushCallBacks_.clear();
    advancedNotificationService_->checkRequests_.clear();
    GTEST_LOG_(INFO) << "RegisterPushCallback_CheckRequestsMissing_0001 test end";
}

/**
 * @tc.number    : FillExtraInfoToJson_NullContent_0001
 * @tc.name      : FillExtraInfoToJson with null content
 * @tc.desc      : Test FillExtraInfoToJson returns early when request content is nullptr.
 */
HWTEST_F(AdvancedNotificationServiceTest, FillExtraInfoToJson_NullContent_0001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "FillExtraInfoToJson_NullContent_0001 test start";
    sptr<NotificationRequest> request = new NotificationRequest();
    sptr<NotificationCheckRequest> checkRequest = new (std::nothrow)NotificationCheckRequest();
    nlohmann::json jsonObject;
    advancedNotificationService_->FillExtraInfoToJson(request, checkRequest, jsonObject);
    ASSERT_TRUE(jsonObject.empty());
    GTEST_LOG_(INFO) << "FillExtraInfoToJson_NullContent_0001 test end";
}

/**
 * @tc.number    : FillExtraInfoToJson_NullInnerContent_0001
 * @tc.name      : FillExtraInfoToJson with content but null inner content
 * @tc.desc      : Test FillExtraInfoToJson returns early when inner content is nullptr.
 */
HWTEST_F(AdvancedNotificationServiceTest, FillExtraInfoToJson_NullInnerContent_0001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "FillExtraInfoToJson_NullInnerContent_0001 test start";
    sptr<NotificationRequest> request = new NotificationRequest();
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    sptr<NotificationCheckRequest> checkRequest = new (std::nothrow)NotificationCheckRequest();
    nlohmann::json jsonObject;
    advancedNotificationService_->FillExtraInfoToJson(request, checkRequest, jsonObject);
    EXPECT_TRUE(jsonObject.empty());
    GTEST_LOG_(INFO) << "FillExtraInfoToJson_NullInnerContent_0001 test end";
}

/**
 * @tc.number    : FillNotificationRecord_NullBundleOption_0001
 * @tc.name      : FillNotificationRecord with null bundleOption
 * @tc.desc      : Test FillNotificationRecord does not crash when bundleOption is nullptr.
 */
HWTEST_F(AdvancedNotificationServiceTest, FillNotificationRecord_NullBundleOption_0001, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "FillNotificationRecord_NullBundleOption_0001 test start";
    AdvancedNotificationService::NotificationRequestDb requestDb;
    requestDb.request = new NotificationRequest();
    requestDb.bundleOption = nullptr;
    auto record = std::make_shared<NotificationRecord>();
    ASSERT_NE(record, nullptr);
    auto ansStatus = advancedNotificationService_->FillNotificationRecord(requestDb, record);
    ASSERT_FALSE(ansStatus.Ok());
    GTEST_LOG_(INFO) << "FillNotificationRecord_NullBundleOption_0001 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_21003
 * @tc.name      : RemoveNotificationAsAdmin_0100
 * @tc.desc      : Test RemoveNotificationAsAdmin permission and not-exists branch
 * @tc.require   : issue#4424
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_21003, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RemoveNotificationAsAdmin_0100 test start";

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsVerfyPermisson(true);
    ASSERT_EQ((int)advancedNotificationService_->RemoveNotificationAsAdmin(
        ""), (int)ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ((int)advancedNotificationService_->RemoveNotificationAsAdmin(
        "notExistHashCode"), (int)ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);

    MockIsVerfyPermisson(false);
    EXPECT_EQ((int)advancedNotificationService_->RemoveNotificationAsAdmin(
        "notExistHashCode"), (int)ERR_ANS_INNER_PERMISSION_DENIED);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsVerfyPermisson(true);
    EXPECT_EQ((int)advancedNotificationService_->RemoveNotificationAsAdmin(
        "notExistHashCode"), (int)ERR_ANS_INNER_NOT_SYSTEM_SERVICE);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsVerfyPermisson(true);
    GTEST_LOG_(INFO) << "RemoveNotificationAsAdmin_0100 test end";
}

/**
 * @tc.number    : AdvancedNotificationServiceTest_21004
 * @tc.name      : RemoveAllNotificationsAsAdmin_0100
 * @tc.desc      : Test RemoveAllNotificationsAsAdmin permission, userId check and empty list
 * @tc.require   : issue#4424
 */
HWTEST_F(AdvancedNotificationServiceTest, AdvancedNotificationServiceTest_21004, Function | SmallTest | Level1)
{
    GTEST_LOG_(INFO) << "RemoveAllNotificationsAsAdmin_0100 test start";

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsVerfyPermisson(true);
    EXPECT_EQ((int)advancedNotificationService_->RemoveAllNotificationsAsAdmin(100), (int)ERR_OK);

    MockIsOsAccountExists(false);
    EXPECT_EQ((int)advancedNotificationService_->RemoveAllNotificationsAsAdmin(100),
        (int)ERR_ANS_INNER_USER_NOT_EXIST);
    MockIsOsAccountExists(true);

    MockIsVerfyPermisson(false);
    EXPECT_EQ((int)advancedNotificationService_->RemoveAllNotificationsAsAdmin(100),
        (int)ERR_ANS_INNER_PERMISSION_DENIED);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsVerfyPermisson(true);
    EXPECT_EQ((int)advancedNotificationService_->RemoveAllNotificationsAsAdmin(100),
        (int)ERR_ANS_INNER_NOT_SYSTEM_SERVICE);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsVerfyPermisson(true);
    GTEST_LOG_(INFO) << "RemoveAllNotificationsAsAdmin_0100 test end";
}

}  // namespace Notification
}  // namespace OHOS
