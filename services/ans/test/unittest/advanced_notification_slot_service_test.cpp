/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "gtest/gtest.h"
#include "nlohmann/json.hpp"

#define private public
#include "advanced_notification_service.h"
#include "advanced_notification_reminder_flags_service.h"
#include "ans_inner_errors.h"
#include "ans_service_errors.h"
#include "ans_log_wrapper.h"
#include "accesstoken_kit.h"
#include "notification_preferences.h"
#include "notification_constant.h"
#include "notification_config_parse.h"
#include "ipc_skeleton.h"
#include "os_account_manager.h"
#include "notification_record.h"

using namespace testing::ext;
using namespace OHOS::Security::AccessToken;

extern void MockIsOsAccountExists(bool mockRet);
extern void MockQueryForgroundOsAccountId(bool mockRet, uint8_t mockCase = 0);
extern void MockGetOsAccountLocalIdFromUid(bool mockRet, uint8_t mockCase = 0);

namespace OHOS {
namespace Notification {
extern void MockIsVerfyPermisson(bool isVerify);
extern void MockGetTokenTypeFlag(ATokenTypeEnum mockRet);
extern void MockIsSystemApp(bool isSystemApp);
extern void MockIsNonBundleName(bool isNonBundleName);

class AnsSlotServiceTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

private:
    void TestAddSlot(NotificationConstant::SlotType type);

private:
    static sptr<AdvancedNotificationService> advancedNotificationService_;
};

sptr<AdvancedNotificationService> AnsSlotServiceTest::advancedNotificationService_ = nullptr;

void AnsSlotServiceTest::SetUpTestCase() {}

void AnsSlotServiceTest::TearDownTestCase() {}

void AnsSlotServiceTest::SetUp()
{
    GTEST_LOG_(INFO) << "SetUp start";

    advancedNotificationService_ = new (std::nothrow) AdvancedNotificationService();
    advancedNotificationService_->CancelAll("");
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    GTEST_LOG_(INFO) << "SetUp end";
}

void AnsSlotServiceTest::TearDown()
{
    NotificationPreferences::GetInstance()->ClearNotificationInRestoreFactorySettings();
    delete advancedNotificationService_;
    advancedNotificationService_ = nullptr;
    GTEST_LOG_(INFO) << "TearDown";
}

void AnsSlotServiceTest::TestAddSlot(NotificationConstant::SlotType type)
{
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot = new NotificationSlot(type);
    slot->SetEnable(true);
    slots.push_back(slot);
    ASSERT_EQ(advancedNotificationService_->AddSlots(slots), (int)ERR_OK);
}

/**
 * @tc.name: AddSlots_00001
 * @tc.desc: Test AddSlots
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, AddSlots_00001, Function | SmallTest | Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::CUSTOMER_SERVICE;
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot = new NotificationSlot(slotType);
    slots.push_back(slot);
    advancedNotificationService_->notificationSvrQueue_.Reset();
    ASSERT_EQ(advancedNotificationService_->AddSlots(slots), (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetSlots_00001
 * @tc.desc: Test GetSlots
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlots_00001, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationSlot>> slots;
    advancedNotificationService_->notificationSvrQueue_.Reset();
    ASSERT_EQ(advancedNotificationService_->GetSlots(slots), (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetSlotsByBundle_00001
 * @tc.desc: Test GetSlotsByBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotsByBundle_00001, Function | SmallTest | Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationBundleOption> bundle = nullptr;
    ASSERT_EQ(advancedNotificationService_->GetSlotsByBundle(bundle, slots), (int)ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.name: GetSlotsByBundle_00002
 * @tc.desc: Test GetSlotsByBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotsByBundle_00002, Function | SmallTest | Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    advancedNotificationService_->notificationSvrQueue_.Reset();
    ASSERT_EQ(advancedNotificationService_->GetSlotsByBundle(bundle, slots), (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetSlotsByBundle_00003
 * @tc.desc: Test GetSlotsByBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotsByBundle_00003, Function | SmallTest | Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption("bundle", 100);
    advancedNotificationService_->SetSilentReminderEnabled(bundleOption, true);
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::CUSTOMER_SERVICE;
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot = new NotificationSlot(slotType);
    slots.push_back(slot);
    std::vector<sptr<NotificationSlot>> slotRes;
    ASSERT_EQ(advancedNotificationService_->GetSlotsByBundle(bundleOption, slotRes), (int)ERR_OK);
}

/**
 * @tc.name: UpdateSlots_00001
 * @tc.desc: Test UpdateSlots
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, UpdateSlots_00001, Function | SmallTest | Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationBundleOption> bundle = nullptr;
    ASSERT_EQ(advancedNotificationService_->UpdateSlots(bundle, slots), (int)ERR_ANS_INNER_INVALID_BUNDLE);

    bundle = new NotificationBundleOption("test", 1);
    advancedNotificationService_->notificationSvrQueue_.Reset();
    ASSERT_EQ(advancedNotificationService_->UpdateSlots(bundle, slots), (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: UpdateSlots_00002
 * @tc.desc: Test UpdateSlots
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, UpdateSlots_00002, Function | SmallTest | Level1)
{
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::LIVE_VIEW);
    slot->SetEnable(true);
    slots.push_back(slot);

    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto ret = advancedNotificationService_->UpdateSlots(bundle, slots);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PREFERENCES_NOTIFICATION_SLOT_TYPE_NOT_EXIST);
}

/**
 * @tc.name: RemoveAllSlots_00001
 * @tc.desc: Test RemoveAllSlots
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, RemoveAllSlots_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationSvrQueue_.Reset();
    auto ret = advancedNotificationService_->RemoveAllSlots();
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: RemoveAllSlots_00002
 * @tc.desc: Test RemoveAllSlots
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, RemoveAllSlots_00002, Function | SmallTest | Level1)
{
    TestAddSlot(NotificationConstant::SlotType::LIVE_VIEW);
    auto ret = advancedNotificationService_->RemoveAllSlots();
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: GetEnabledForBundleSlotSelf_00001
 * @tc.desc: Test GetEnabledForBundleSlotSelf
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetEnabledForBundleSlotSelf_00001, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::CONTENT_INFORMATION;
    TestAddSlot(slotType);

    bool enable = false;
    auto res = advancedNotificationService_->GetEnabledForBundleSlotSelf(slotType, enable);
    ASSERT_EQ(res, (int)ERR_OK);
    ASSERT_TRUE(enable);

    advancedNotificationService_->notificationSvrQueue_.Reset();
    enable = false;
    res = advancedNotificationService_->GetEnabledForBundleSlotSelf(slotType, enable);
    ASSERT_EQ(res, (int)ERR_ANS_INNER_INVALID_PARAM);
    ASSERT_FALSE(enable);
}

/**
 * @tc.name: SetAdditionConfig_00001
 * @tc.desc: Test SetAdditionConfig_00001
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, SetAdditionConfig_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(false);
    std::string key = RING_TRUST_PKG_KEY;
    std::string value = "";
    auto ret = advancedNotificationService_->SetAdditionConfig(key, value);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);

    MockIsSystemApp(true);
    ret = advancedNotificationService_->SetAdditionConfig(key, value);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);

    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    ret = advancedNotificationService_->SetAdditionConfig(key, value);
    ASSERT_EQ(ret, (int)ERR_OK);

    advancedNotificationService_->notificationSvrQueue_.Reset();
    ret = advancedNotificationService_->SetAdditionConfig(key, value);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: SetAdditionConfig_00007
 * @tc.desc: Test SetAdditionConfig kiosk trust list payloads
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, SetAdditionConfig_00007, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::string key = KIOSK_APP_TRUST_LIST_KEY;
    auto ret = advancedNotificationService_->SetAdditionConfig(key, "[\"com.test.example\"]");
    ASSERT_EQ(ret, (int)ERR_OK);

    ret = advancedNotificationService_->SetAdditionConfig(key, "not-json");
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    ret = advancedNotificationService_->SetAdditionConfig(key, "");
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: SetAdditionConfig_00002
 * @tc.desc: Test SetAdditionConfig_00002
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, SetAdditionConfig_00002, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::string key = CTRL_LIST_KEY;
    std::string value = "";

    auto ret = advancedNotificationService_->SetAdditionConfig(key, value);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: SetAdditionConfig_00003
 * @tc.desc: Test SetAdditionConfig with invalid key
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, SetAdditionConfig_00003, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::string key = "";
    std::string value = "";

    auto ret = advancedNotificationService_->SetAdditionConfig(key, value);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: SetAdditionConfig_00004
 * @tc.desc: Test SetAdditionConfig with PRIORITY_RULE_CONFIG_KEY
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, SetAdditionConfig_00004, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::string key = PRIORITY_RULE_CONFIG_KEY;
    std::string value = "{\"rules\":[{\"appAllowList\":[\"com.ohos.sceneboard\"],\"id\":34,"
        "\"messageCategoryList\":[\"1\"],\"messageSource\":1,\"ruleLabelList\":[\"KEY_PROGRESS\"],"
        "\"ruleName\":\"功能升级\",\"ruleType\":0,\"textCondition\":[],"
        "\"titleCondition\":[[\"优先通知\"]]}]}";
    auto ret = advancedNotificationService_->SetAdditionConfig(key, value);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: SetAdditionConfig_00005
 * @tc.desc: Test SetAdditionConfig with RESTRICTED_MODE_TRUST_LIST_KEY
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, SetAdditionConfig_00005, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::string key = RESTRICTED_MODE_TRUST_LIST_KEY;
    std::string value = R"([{"userId":100,"trustList":["bundle1","bundle2"]}])";
    auto ret = advancedNotificationService_->SetAdditionConfig(key, value);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: SetAdditionConfig_00006
 * @tc.desc: Test SetAdditionConfig with RESTRICTED_MODE_TRUST_LIST_KEY
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, SetAdditionConfig_00006, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::string key = RESTRICTED_MODE_TRUST_LIST_KEY;
    std::string value = R"([{}])";
    auto ret = advancedNotificationService_->SetAdditionConfig(key, value);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetAllLiveViewEnabledBundles_00001
 * @tc.desc: Test GetAllLiveViewEnabledBundles_00001
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, GetAllLiveViewEnabledBundles_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(false);
    std::vector<NotificationBundleOption> bundleOptions;
    NotificationBundleOption bundleOption("GetAllLiveViewEnabledBundles_00001", 999);
    bundleOptions.push_back(bundleOption);
    auto ret = advancedNotificationService_->GetAllLiveViewEnabledBundles(bundleOptions);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);

    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    ret = advancedNotificationService_->GetAllLiveViewEnabledBundles(bundleOptions);
    ASSERT_EQ(ret, (int)ERR_OK);

    advancedNotificationService_->notificationSvrQueue_.Reset();
    ret = advancedNotificationService_->GetAllLiveViewEnabledBundles(bundleOptions);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetAllLiveViewEnabledBundles_00003
 * @tc.desc: Test GetAllLiveViewEnabledBundles when GetCurrentActiveUserId fails
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, GetAllLiveViewEnabledBundles_00003, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::vector<NotificationBundleOption> bundleOptions;
    NotificationBundleOption bundleOption("GetAllLiveViewEnabledBundles_00003", 999);
    bundleOptions.push_back(bundleOption);

    MockQueryForgroundOsAccountId(false, 0);
    auto ret = advancedNotificationService_->GetAllLiveViewEnabledBundles(bundleOptions);
    EXPECT_EQ(ret, (int)ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
    MockQueryForgroundOsAccountId(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: GetAllLiveViewEnabledBundles_00004
 * @tc.desc: Test GetAllLiveViewEnabledBundles when active user id is invalid (< 0)
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, GetAllLiveViewEnabledBundles_00004, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    std::vector<NotificationBundleOption> bundleOptions;
    NotificationBundleOption bundleOption("GetAllLiveViewEnabledBundles_00004", 999);
    bundleOptions.push_back(bundleOption);

    MockQueryForgroundOsAccountId(true, 3); // mock invalid id (-1)
    auto ret = advancedNotificationService_->GetAllLiveViewEnabledBundles(bundleOptions);
    EXPECT_EQ(ret, (int)ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
    MockQueryForgroundOsAccountId(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: GetAllLiveViewEnabledBundles_00002
 * @tc.desc: Test GetAllLiveViewEnabledBundles_00002
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, GetAllLiveViewEnabledBundles_00002, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(false);
    std::vector<NotificationBundleOption> bundleOptions;
    NotificationBundleOption bundleOption("GetAllLiveViewEnabledBundles_00002", 999);
    bundleOptions.push_back(bundleOption);
    int32_t userId = 100;
    auto ret = advancedNotificationService_->GetAllLiveViewEnabledBundles(bundleOptions, userId);
    EXPECT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);

    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    ret = advancedNotificationService_->GetAllLiveViewEnabledBundles(bundleOptions, userId);
    EXPECT_EQ(ret, (int)ERR_OK);

    advancedNotificationService_->notificationSvrQueue_.Reset();
    ret = advancedNotificationService_->GetAllLiveViewEnabledBundles(bundleOptions, userId);
    EXPECT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    bool isOsAccountExists = false;
    OHOS::AccountSA::OsAccountManager::IsOsAccountExists(0, isOsAccountExists);
    MockIsOsAccountExists(false);
    ret = advancedNotificationService_->GetAllLiveViewEnabledBundles(bundleOptions, -99);
    EXPECT_EQ(ret, (int)ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
    MockIsOsAccountExists(isOsAccountExists);
}

/**
 * @tc.name: GetEnabledForBundleSlot_00001
 * @tc.desc: Test UpdateSlots
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetEnabledForBundleSlot_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    sptr<NotificationBundleOption> bundleOption(
        new NotificationBundleOption("GetEnabledForBundleSlot_00001", 777));
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    bool enanle = true;
    advancedNotificationService_->notificationSvrQueue_.Reset();
    auto ret = advancedNotificationService_->GetEnabledForBundleSlot(
        bundleOption, slotType, enanle);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}


/**
 * @tc.name: GetSlotFlagsAsBundle_00001
 * @tc.desc: Test GetSlotFlagsAsBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotFlagsAsBundle_00001, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    auto ret = advancedNotificationService_->SetSlotFlagsAsBundle(bundle, 1, 0);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);

    uint32_t flag = 0;
    ret = advancedNotificationService_->GetSlotFlagsAsBundle(bundle, flag, 0);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: GetSlotFlagsAsBundle_00002
 * @tc.desc: Test GetSlotFlagsAsBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotFlagsAsBundle_00002, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    auto ret = advancedNotificationService_->SetSlotFlagsAsBundle(bundle, 1, 0);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);

    uint32_t flag = 0;
    ret = advancedNotificationService_->GetSlotFlagsAsBundle(bundle, flag, 0);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: GetSlotFlagsAsBundle_00003
 * @tc.desc: Test GetSlotFlagsAsBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotFlagsAsBundle_00003, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = nullptr;
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    auto ret = advancedNotificationService_->SetSlotFlagsAsBundle(bundle, 1, 0);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_BUNDLE);

    uint32_t flag = 0;
    ret = advancedNotificationService_->GetSlotFlagsAsBundle(bundle, flag, 0);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.name: GetSlotFlagsAsBundle_00004
 * @tc.desc: Test GetSlotFlagsAsBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotFlagsAsBundle_00004, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    advancedNotificationService_->notificationSvrQueue_.Reset();
    auto ret = advancedNotificationService_->SetSlotFlagsAsBundle(bundle, 1, 0);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    uint32_t flag = 0;
    ret = advancedNotificationService_->GetSlotFlagsAsBundle(bundle, flag, 0);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: AddSlotByType_00001
 * @tc.desc: Test AddSlotByType
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, AddSlotByType_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(false);

    auto ret = advancedNotificationService_->AddSlotByType(
        NotificationConstant::SlotType::EMERGENCY_INFORMATION);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    ret = advancedNotificationService_->AddSlotByType(
        NotificationConstant::SlotType::LIVE_VIEW);
    ASSERT_EQ(ret, (int)ERR_OK);

    ret = advancedNotificationService_->AddSlotByType(
        NotificationConstant::SlotType::LIVE_VIEW);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: GetSlotFlagsAsBundle_00005
 * @tc.desc: Test GetSlotFlagsAsBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotFlagsAsBundle_00005, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    auto ret = advancedNotificationService_->SetSlotFlagsAsBundle(bundle, 40, 0);
    ASSERT_EQ(ret, (int)ERR_OK);

    uint32_t flag = 0;
    ret = advancedNotificationService_->GetSlotFlagsAsBundle(bundle, flag, 0);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(flag, 40);
}

/**
 * @tc.name: GetAndGetSlotFlagsAsBundle_00001
 * @tc.desc: Test GetAndGetSlotFlagsAsBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetAndGetSlotFlagsAsBundle_00001, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    ASSERT_EQ(advancedNotificationService_->SetSlotFlagsAsBundle(bundle, 63, 0), (int)ERR_OK);

    uint32_t flag = 0;
    ASSERT_EQ(advancedNotificationService_->GetSlotFlagsAsBundle(bundle, flag, 0), (int)ERR_OK);
    ASSERT_EQ(flag, 63);

    ASSERT_EQ(advancedNotificationService_->SetSlotFlagsAsBundle(bundle, 1, 0), (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->GetSlotFlagsAsBundle(bundle, flag, 0), (int)ERR_OK);
    // light screen and status bar not support modify.
    ASSERT_EQ(flag, 41);
}

/**
 * @tc.name: GetSlotFlagsAsBundle_00004
 * @tc.desc: Test GetSlotFlagsAsBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotFlagsAsBundle_00006, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test888", 888);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    uint32_t flag = 0;
    auto ret = advancedNotificationService_->GetSlotFlagsAsBundle(bundle, flag, 0);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(flag, DEFAULT_SLOT_FLAGS);
}

#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
/**
 * @tc.name: GetSlotFlagsAsBundle_00007
 * @tc.desc: Test Set/GetSlotFlagsAsBundle with priority notification type
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotFlagsAsBundle_00007, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("testPrio", 700);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    const int32_t priorityType =
        static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::PRIORITY_NOTIFICATION);
    auto ret = advancedNotificationService_->SetSlotFlagsAsBundle(bundle, 40, priorityType);
    ASSERT_EQ(ret, (int)ERR_OK);
    uint32_t flag = 0;
    ret = advancedNotificationService_->GetSlotFlagsAsBundle(bundle, flag, priorityType);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(flag, 40);
}

/**
 * @tc.name: GetSlotFlagsAsBundle_00008
 * @tc.desc: Test Set/GetSlotFlagsAsBundle with invalid notification type
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotFlagsAsBundle_00008, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("testPrio", 701);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    auto ret = advancedNotificationService_->SetSlotFlagsAsBundle(bundle, 40, -1);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
    uint32_t flag = 0;
    const int32_t invalidType =
        static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::PRIORITY_NOTIFICATION) + 1;
    ret = advancedNotificationService_->GetSlotFlagsAsBundle(bundle, flag, invalidType);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetSlotFlagsAsBundle_00009
 * @tc.desc: Test normal and priority slot flags are stored and queried independently
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotFlagsAsBundle_00009, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("testPrio", 702);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    const int32_t normalType =
        static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::NOTIFICATION);
    const int32_t priorityType =
        static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::PRIORITY_NOTIFICATION);
    ASSERT_EQ(advancedNotificationService_->SetSlotFlagsAsBundle(bundle, 1, normalType), (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->SetSlotFlagsAsBundle(bundle, 40, priorityType), (int)ERR_OK);

    uint32_t normalFlag = 0;
    uint32_t priorityFlag = 0;
    ASSERT_EQ(advancedNotificationService_->GetSlotFlagsAsBundle(bundle, normalFlag, normalType), (int)ERR_OK);
    ASSERT_EQ(advancedNotificationService_->GetSlotFlagsAsBundle(bundle, priorityFlag, priorityType), (int)ERR_OK);
    // normal type: 1 with light screen and status bar auto-enabled; priority type keeps 40
    ASSERT_EQ(normalFlag, 41);
    ASSERT_EQ(priorityFlag, 40);
}
#endif

/**
 * @tc.name: SetRequestBySlotType_00001
 * @tc.desc: Test SetRequestBySlotType
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, SetRequestBySlotType_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::CUSTOMER_SERVICE);
    sptr<NotificationBundleOption> bundle = nullptr;
    sptr<NotificationSlot> slot = advancedNotificationService_->PrepareNotificationSlot(request, bundle);
    AdvancedNotificationReminderFlagsService::GetInstance()->SetRequestBySlotType(request, bundle, slot);
    EXPECT_NE(request->GetFlags(), nullptr);
}

/**
 * @tc.name: SetRequestBySlotType_00004
 * @tc.desc: Test SetRequestBySlotType returns early when GetOsAccountLocalIdFromUid fails
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, SetRequestBySlotType_00004, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::CUSTOMER_SERVICE);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("testBundle", 100);

    MockGetOsAccountLocalIdFromUid(false, 0);
    sptr<NotificationSlot> slot = advancedNotificationService_->PrepareNotificationSlot(request, bundle);
    AdvancedNotificationReminderFlagsService::GetInstance()->SetRequestBySlotType(request, bundle, slot);
    // early return at line 768: sound flag keeps the default NONE (never opened)
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::NONE);
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: SetRequestBySlotType_00005
 * @tc.desc: Test SetRequestBySlotType returns early when resolved userId is invalid (< 0)
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, SetRequestBySlotType_00005, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::CUSTOMER_SERVICE);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("testBundle", 100);

    MockGetOsAccountLocalIdFromUid(true, 1); // mock invalid userId (-2)
    sptr<NotificationSlot> slot = advancedNotificationService_->PrepareNotificationSlot(request, bundle);
    AdvancedNotificationReminderFlagsService::GetInstance()->SetRequestBySlotType(request, bundle, slot);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::NONE);
    MockGetOsAccountLocalIdFromUid(true, 0); // reset to default for subsequent tests
}

/**
 * @tc.name: SetRequestBySlotType_00002
 * @tc.desc: Test SetRequestBySlotType
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, SetRequestBySlotType_00002, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle(new NotificationBundleOption("test009", 9));
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SERVICE_REMINDER;
    sptr<NotificationSlot> slot(new (std::nothrow) NotificationSlot(slotType));
    slot->SetReminderMode(63);
    std::vector<sptr<NotificationSlot>> slots;
    slots.push_back(slot);
    auto ret = NotificationPreferences::GetInstance()->AddNotificationSlots(bundle, slots);
    ASSERT_EQ(ret, (int)ERR_OK);

    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::SERVICE_REMINDER);
    sptr<NotificationSlot> preparedSlot = advancedNotificationService_->PrepareNotificationSlot(request, bundle);
    AdvancedNotificationReminderFlagsService::GetInstance()->SetRequestBySlotType(request, bundle, preparedSlot);

    auto flagSptr = request->GetFlags();
    ASSERT_NE(flagSptr, nullptr);
    ASSERT_EQ(flagSptr->GetReminderFlags(), 63);
}


/**
 * @tc.name: GetSlotByType_00001
 * @tc.desc: Test GetSlotByType
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotByType_00001, Function | SmallTest | Level1)
{
    sptr<NotificationSlot> slot;
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::CUSTOMER_SERVICE;
    advancedNotificationService_->notificationSvrQueue_.Reset();
    auto ret = advancedNotificationService_->AddSlotByType(slotType);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    ret = advancedNotificationService_->GetSlotByType(slotType, slot);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: RemoveSlotByType_00001
 * @tc.desc: Test RemoveSlotByType
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, RemoveSlotByType_00001, Function | SmallTest | Level1)
{
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::CUSTOMER_SERVICE;
    advancedNotificationService_->notificationSvrQueue_.Reset();
    auto ret = advancedNotificationService_->RemoveSlotByType(slotType);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: RemoveSlotByType_00002
 * @tc.desc: Test RemoveSlotByType
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, RemoveSlotByType_00002, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::LIVE_VIEW;
    std::vector<sptr<NotificationSlot>> slots;
    sptr<NotificationSlot> slot = new NotificationSlot(slotType);
    slot->SetForceControl(true);
    slots.push_back(slot);
    ASSERT_EQ(advancedNotificationService_->AddSlots(slots), (int)ERR_OK);

    MockIsSystemApp(false);
    auto ret = advancedNotificationService_->RemoveSlotByType(slotType);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: GetSlotNumAsBundle_00001
 * @tc.desc: Test GetSlotNumAsBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotNumAsBundle_00001, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    advancedNotificationService_->notificationSvrQueue_.Reset();
    uint64_t num = 0;
    auto ret = advancedNotificationService_->GetSlotNumAsBundle(bundle, num);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetSlotByBundle_00001
 * @tc.desc: Test GetSlotByBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotByBundle_00001, Function | SmallTest | Level1)
{
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::CUSTOMER_SERVICE;
    sptr<NotificationBundleOption> bundle = nullptr;
    sptr<NotificationSlot> slot = nullptr;
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    auto ret = advancedNotificationService_->GetSlotByBundle(bundle, slotType, slot);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: GetSlotByBundle_00002
 * @tc.desc: Test GetSlotByBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotByBundle_00002, Function | SmallTest | Level1)
{
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::CUSTOMER_SERVICE;
    sptr<NotificationBundleOption> bundle = nullptr;
    sptr<NotificationSlot> slot = nullptr;
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);

    auto ret = advancedNotificationService_->GetSlotByBundle(bundle, slotType, slot);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);

    MockIsVerfyPermisson(true);
    ret = advancedNotificationService_->GetSlotByBundle(bundle, slotType, slot);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_BUNDLE);

    bundle = new NotificationBundleOption("test", 1);
    ret = advancedNotificationService_->GetSlotByBundle(bundle, slotType, slot);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PREFERENCES_NOTIFICATION_SLOT_TYPE_NOT_EXIST);
}

/**
 * @tc.name: GetSlotByBundle_00003
 * @tc.desc: Test GetSlotByBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetSlotByBundle_00003, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    sptr<NotificationBundleOption> bundle(new NotificationBundleOption("test99", 999));
    sptr<NotificationSlot> slot(
        new (std::nothrow) NotificationSlot(NotificationConstant::SlotType::CUSTOMER_SERVICE));
    std::vector<sptr<NotificationSlot>> slots;
    slots.push_back(slot);
    auto ret = NotificationPreferences::GetInstance()->AddNotificationSlots(bundle, slots);
    ASSERT_EQ(ret, (int)ERR_OK);

    sptr<NotificationSlot> slotOut;
    NotificationConstant::SlotType slotTypeTemp = NotificationConstant::SlotType::ILLEGAL_TYPE;
    ret = advancedNotificationService_->GetSlotByBundle(bundle, slotTypeTemp, slotOut);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
    ASSERT_EQ(slotOut, nullptr);

    advancedNotificationService_->notificationSvrQueue_.Reset();
    ret = advancedNotificationService_->GetSlotByBundle(bundle, slotTypeTemp, slot);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}


/**
 * @tc.name: UpdateSlotReminderModeBySlotFlags_00001
 * @tc.desc: Test UpdateSlotReminderModeBySlotFlags
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, UpdateSlotReminderModeBySlotFlags_00001, Function | SmallTest | Level1)
{
    uint32_t slotFlags = 0b111011;
    sptr<NotificationBundleOption> bundle = nullptr;
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    auto ret = advancedNotificationService_->UpdateSlotReminderModeBySlotFlags(bundle, slotFlags);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: UpdateSlotReminderModeBySlotFlags_00002
 * @tc.desc: Test UpdateSlotReminderModeBySlotFlags
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, UpdateSlotReminderModeBySlotFlags_00002, Function | SmallTest | Level1)
{
    uint32_t slotFlags = 0b000011;
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    sptr<NotificationSlot> slot = new (std::nothrow) NotificationSlot(NotificationConstant::SlotType::CUSTOMER_SERVICE);
    advancedNotificationService_->GenerateSlotReminderMode(slot, bundle);
    std::vector<sptr<NotificationSlot>> slots;
    slots.push_back(slot);
    NotificationPreferences::GetInstance()->AddNotificationSlots(bundle, slots);

    auto ret = advancedNotificationService_->UpdateSlotReminderModeBySlotFlags(bundle, slotFlags);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: UpdateSlotReminderModeBySlotFlags_00003
 * @tc.desc: Test UpdateSlotReminderModeBySlotFlags
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, UpdateSlotReminderModeBySlotFlags_00003, Function | SmallTest | Level1)
{
    uint32_t slotFlags = 0b000011;
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test555", 555);

    auto ret = advancedNotificationService_->UpdateSlotReminderModeBySlotFlags(bundle, slotFlags);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST);
}

/**
 * @tc.name: GetDefaultSlotFlags_00001
 * @tc.desc: Test GetDefaultSlotFlags_00001
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetDefaultSlotFlags_00001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request(new NotificationRequest(1));
    uint32_t notificationControlFlags = NotificationConstant::ReminderFlag::SA_SELF_BANNER_FLAG;
    request->SetNotificationControlFlags(notificationControlFlags);
    request->SetCreatorUid(IPCSkeleton::GetCallingAppUid());
    auto ret = advancedNotificationService_->GetDefaultSlotFlags(request);
    ASSERT_EQ(ret, 63);
}

/**
 * @tc.name: GenerateSlotReminderMode_00001
 * @tc.desc: Test GenerateSlotReminderMode
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GenerateSlotReminderMode_00001, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = nullptr;
    sptr<NotificationSlot> slot = new (std::nothrow) NotificationSlot(NotificationConstant::SlotType::SERVICE_REMINDER);
    advancedNotificationService_->GenerateSlotReminderMode(slot, bundle);
    ASSERT_EQ(slot->GetReminderMode(), (int)0b111011);
}

/**
 * @tc.name: GenerateSlotReminderMode_00002
 * @tc.desc: Test GenerateSlotReminderMode
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GenerateSlotReminderMode_00002, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = nullptr;
    sptr<NotificationSlot> slot = new (std::nothrow) NotificationSlot(NotificationConstant::SlotType::SERVICE_REMINDER);
    advancedNotificationService_->GenerateSlotReminderMode(slot, bundle, true);
    ASSERT_EQ(slot->GetReminderMode(), (int)0b111011);
}

/**
 * @tc.name: GetConfigSlotReminderModeByType_00001
 * @tc.desc: Test GenerateSlotReminderMode
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetConfigSlotReminderModeByType_00001, Function | SmallTest | Level1)
{
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SERVICE_REMINDER;
    auto reminderMode =
        DelayedSingleton<NotificationConfigParse>::GetInstance()->GetConfigSlotReminderModeByType(slotType);
    ASSERT_EQ(reminderMode, (int)0b111111);
}

/**
 * @tc.name: GetNotificationSettings_00001
 * @tc.desc: Verify that bits except for the 0th and 4th are 0
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetNotificationSettings_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);

    uint32_t flag = 0xff;
    auto ret = advancedNotificationService_->GetNotificationSettings(flag);
    ASSERT_EQ(ret, ERR_OK);
    // invalid outside of the 0th and 4th position
    uint32_t result = flag & 0x28;
    EXPECT_EQ(result, 0);
}

/**
 * @tc.name: GetNotificationSettings_00002
 * @tc.desc: Test GetNotificationSettings
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, GetNotificationSettings_00002, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    sptr<NotificationBundleOption> bundleOption = advancedNotificationService_->GenerateBundleOption();
    ASSERT_NE(bundleOption, nullptr);

    uint32_t flag = 0xff;
    auto ret = advancedNotificationService_->SetSlotFlagsAsBundle(bundleOption, flag, 0);
    ASSERT_EQ(ret, ERR_OK);
    ret = advancedNotificationService_->SetShowBadgeEnabledForBundle(bundleOption, false);
    ASSERT_EQ(ret, ERR_OK);
    ret = advancedNotificationService_->GetNotificationSettings(flag);
    ASSERT_EQ(ret, ERR_OK);
    uint32_t result = flag & 0x28;
    EXPECT_EQ(result, 0);
}

/**
 * @tc.name: GetNotificationSettings_00003
 * @tc.desc: Test GetNotificationSettings when notificationSvrQueue is nullptr
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, GetNotificationSettings_00003, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(false);
    auto advancedNotificationService = std::make_shared<AdvancedNotificationService>();
    ASSERT_NE(advancedNotificationService, nullptr);
    advancedNotificationService->notificationSvrQueue_.Reset();
    uint32_t flag;
    auto ret = advancedNotificationService->GetNotificationSettings(flag);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetNotificationSettings_00004
 * @tc.desc: Test GetNotificationSettings when bundleName is empty
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, GetNotificationSettings_00004, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_INVALID);
    MockIsNonBundleName(true);
    uint32_t flag;
    auto ret = advancedNotificationService_->GetNotificationSettings(flag);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsNonBundleName(false);
    EXPECT_EQ(ret, ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.name: GetNotificationSettings_00005
 * @tc.desc: Test GetNotificationSettings
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, GetNotificationSettings_00005, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    sptr<NotificationBundleOption> bundleOption = advancedNotificationService_->GenerateBundleOption();
    ASSERT_NE(bundleOption, nullptr);

    std::string deviceId = "";
    uint32_t flag = 0xff;
    auto ret = advancedNotificationService_->SetSlotFlagsAsBundle(bundleOption, flag, 0);
    ASSERT_EQ(ret, ERR_OK);
    ret = advancedNotificationService_->SetShowBadgeEnabledForBundle(bundleOption, true);
    ASSERT_EQ(ret, ERR_OK);
    ret =  advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(deviceId, bundleOption, false);
    ASSERT_EQ(ret, ERR_OK);
    ret = advancedNotificationService_->GetNotificationSettings(flag);
    ASSERT_EQ(ret, ERR_OK);
    uint32_t result = flag & 0x1A8;
    EXPECT_EQ(result, 0);
}

/**
 * @tc.name: GetNotificationSettings_00006
 * @tc.desc: Test GetNotificationSettings
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, GetNotificationSettings_00006, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    sptr<NotificationBundleOption> bundleOption = advancedNotificationService_->GenerateBundleOption();
    ASSERT_NE(bundleOption, nullptr);

    std::string deviceId = "";
    uint32_t flag = 0xff;
    auto ret = advancedNotificationService_->SetSlotFlagsAsBundle(bundleOption, flag, 0);
    ASSERT_EQ(ret, ERR_OK);
    ret = advancedNotificationService_->SetShowBadgeEnabledForBundle(bundleOption, true);
    ASSERT_EQ(ret, ERR_OK);
    ret =  advancedNotificationService_->SetNotificationsEnabledForSpecialBundle(deviceId, bundleOption, true);
    ASSERT_EQ(ret, ERR_OK);
    ret = advancedNotificationService_->GetNotificationSettings(flag);
    ASSERT_EQ(ret, ERR_OK);
    uint32_t result = flag & 0x128;
    EXPECT_EQ(result, 0);
}

/**
 * @tc.name: AssignValidNotificationSlot_00001
 * @tc.desc: Test AssignValidNotificationSlot_00001
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, AssignValidNotificationSlot_00001, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundleOption(new NotificationBundleOption("test666", 666));
    std::shared_ptr<NotificationRecord> record = std::make_shared<NotificationRecord>();
    sptr<NotificationRequest> request(new NotificationRequest(1));
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveViewContent = std::make_shared<NotificationLocalLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    record->request = request;

    uint32_t flag;
    auto ret = advancedNotificationService_->AssignValidNotificationSlot(record, bundleOption);
    ASSERT_EQ(ret.GetErrCode(), ERR_OK);
}

/**
 * @tc.name: SetEnabledForBundleSlotInner_00001
 * @tc.desc: Test SetEnabledForBundleSlotInner_00001
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, SetEnabledForBundleSlotInner_00001, Function | SmallTest | Level1)
{
    sptr<NotificationSlot> slot(new NotificationSlot());
    slot->SetEnable(true);
    slot->SetForceControl(true);
    sptr<NotificationBundleOption> bundleOption(new NotificationBundleOption("test6666", 6666));
    sptr<NotificationBundleOption> bundle(new NotificationBundleOption("test7777", 7777));
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SERVICE_REMINDER;

    NotificationSlot slotInfo = NotificationSlot(slotType);
    slotInfo.SetEnable(true);
    slotInfo.SetForceControl(true);
    auto ret = advancedNotificationService_->SetEnabledForBundleSlotInner(
        bundleOption, bundle, slotType, slotInfo);
    ASSERT_EQ(ret, ERR_OK);

    ret = advancedNotificationService_->SetEnabledForBundleSlotInner(
        bundleOption, bundle, slotType, slotInfo);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetEnabledForBundleSlotInner_00002
 * @tc.desc: Test SetEnabledForBundleSlotInner_00002
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, SetEnabledForBundleSlotInner_00002, Function | SmallTest | Level1)
{
    sptr<NotificationSlot> slot(new NotificationSlot());
    slot->SetEnable(true);
    slot->SetForceControl(true);
    sptr<NotificationBundleOption> bundleOption(new NotificationBundleOption("test6666", 6666));
    sptr<NotificationBundleOption> bundle(new NotificationBundleOption("test7777", 7777));
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::LIVE_VIEW;

    NotificationSlot slotInfo = NotificationSlot(slotType);
    slotInfo.SetEnable(true);
    slotInfo.SetForceControl(true);
    slotInfo.SetAuthorizedStatus(NotificationSlot::AuthorizedStatus::AUTHORIZED);
    auto ret = advancedNotificationService_->SetEnabledForBundleSlotInner(
        bundleOption, bundle, slotType, slotInfo);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: PublishSlotChangeCommonEvent_00001
 * @tc.desc: Test PublishSlotChangeCommonEvent_00001
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, PublishSlotChangeCommonEvent_00001, Function | SmallTest | Level1)
{
    auto ret = advancedNotificationService_->PublishSlotChangeCommonEvent(nullptr);
    ASSERT_FALSE(ret);
}

/**
 * @tc.name: GetReminderInfoByBundles_0100
 * @tc.desc: Test GetReminderInfoByBundles
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetReminderInfoByBundles_0100, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationBundleOption>> bundles;
    std::vector<NotificationReminderInfo> reminders;
    std::vector<sptr<NotificationReminderInfo>> reminderInfo;
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    bundles.emplace_back(bundle);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    auto ret = advancedNotificationService_->GetReminderInfoByBundles(bundles, reminders);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);

    ret = advancedNotificationService_->SetReminderInfoByBundles(reminderInfo);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);
}

/**
 * @tc.name: GetReminderInfoByBundles_0200
 * @tc.desc: Test GetReminderInfoByBundles
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetReminderInfoByBundles_0200, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationBundleOption>> bundles;
    std::vector<NotificationReminderInfo> reminders;
    std::vector<sptr<NotificationReminderInfo>> reminderInfo;
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    bundles.emplace_back(bundle);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);

    auto ret = advancedNotificationService_->GetReminderInfoByBundles(bundles, reminders);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);

    ret = advancedNotificationService_->SetReminderInfoByBundles(reminderInfo);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);
}

/**
 * @tc.name: GetReminderInfoByBundles_0300
 * @tc.desc: Test GetReminderInfoByBundles
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetReminderInfoByBundles_0300, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationBundleOption>> bundles;
    std::vector<NotificationReminderInfo> reminders;
    std::vector<sptr<NotificationReminderInfo>> reminderInfo;
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    bundles.emplace_back(bundle);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    advancedNotificationService_->notificationSvrQueue_.Reset();

    auto ret = advancedNotificationService_->GetReminderInfoByBundles(bundles, reminders);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    ret = advancedNotificationService_->SetReminderInfoByBundles(reminderInfo);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetReminderInfoByBundles_0400
 * @tc.desc: Test GetReminderInfoByBundles
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetReminderInfoByBundles_0400, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationBundleOption>> bundles;
    std::vector<NotificationReminderInfo> reminders;
    std::vector<sptr<NotificationReminderInfo>> reminderInfo;
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    bundles.emplace_back(bundle);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    auto ret = advancedNotificationService_->GetReminderInfoByBundles(bundles, reminders);
    ASSERT_EQ(ret, (int)ERR_OK);

    ret = advancedNotificationService_->SetReminderInfoByBundles(reminderInfo);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: UpdateInnerConfig_00001
 * @tc.desc: Test UpdateInnerConfig permission and param check
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, UpdateInnerConfig_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(false);

    std::string configKey = "add_voice_summary_count";
    std::string configValue = "";
    auto ret = advancedNotificationService_->UpdateInnerConfig(configKey, configValue);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);

    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);
    ret = advancedNotificationService_->UpdateInnerConfig(configKey, configValue);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);

    MockIsVerfyPermisson(true);
    ret = advancedNotificationService_->UpdateInnerConfig("", configValue);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);

    configKey = "invalid_key";
    ret = advancedNotificationService_->UpdateInnerConfig(configKey, configValue);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: UpdateInnerConfig_00002
 * @tc.desc: Test UpdateInnerConfig normal call flow
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, UpdateInnerConfig_00002, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    NotificationPreferences::GetInstance()->SetKvToDb(
        "notification_voice_summary_count", "", 100);

    std::string configKey = "add_voice_summary_count";
    std::string configValue = "";
    auto ret = advancedNotificationService_->UpdateInnerConfig(configKey, configValue);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: UpdateVoiceUpdate_00001
 * @tc.desc: Test UpdateVoiceUpdate param check and abnormal data handling
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, UpdateVoiceUpdate_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    std::string configKey = "add_voice_summary_count";
    NotificationPreferences::GetInstance()->SetKvToDb(
        "notification_voice_summary_count", "", 100);
    auto ret = advancedNotificationService_->UpdateVoiceUpdate(configKey);
    ASSERT_EQ(ret, (int)ERR_OK);

    std::string invalidJson = "invalid_json";
    NotificationPreferences::GetInstance()->SetKvToDb(
        "notification_voice_summary_count", invalidJson, 100);
    ret = advancedNotificationService_->UpdateVoiceUpdate(configKey);
    ASSERT_EQ(ret, (int)ERR_OK);

    nlohmann::json jsonData;
    jsonData["invalid_field"] = "test";
    NotificationPreferences::GetInstance()->SetKvToDb(
        "notification_voice_summary_count", jsonData.dump(), 100);
    ret = advancedNotificationService_->UpdateVoiceUpdate(configKey);
    ASSERT_EQ(ret, (int)ERR_OK);

    jsonData.clear();
    jsonData["date"] = "string_value";
    jsonData["count"] = "string_value";
    NotificationPreferences::GetInstance()->SetKvToDb(
        "notification_voice_summary_count", jsonData.dump(), 100);
    ret = advancedNotificationService_->UpdateVoiceUpdate(configKey);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: UpdateVoiceUpdate_00002
 * @tc.desc: Test UpdateVoiceUpdate normal count increment
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, UpdateVoiceUpdate_00002, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    std::string configKey = "add_voice_summary_count";
    auto now = std::chrono::system_clock::now();
    time_t nowTime = std::chrono::system_clock::to_time_t(now);
    struct tm localTime = {0};
    localtime_r(&nowTime, &localTime);
    int64_t currentDate = (localTime.tm_year + 1900) * 10000 + (localTime.tm_mon + 1) * 100 + localTime.tm_mday;

    nlohmann::json jsonData;
    jsonData["date"] = currentDate;
    jsonData["count"] = 10;

    NotificationPreferences::GetInstance()->SetKvToDb(
        "notification_voice_summary_count", jsonData.dump(), 100);

    auto ret = advancedNotificationService_->UpdateVoiceUpdate(configKey);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: UpdateVoiceUpdate_00003
 * @tc.desc: Test UpdateVoiceUpdate exceed limit and cross-day reset
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, UpdateVoiceUpdate_00003, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    std::string configKey = "add_voice_summary_count";
    auto now = std::chrono::system_clock::now();
    time_t nowTime = std::chrono::system_clock::to_time_t(now);
    struct tm localTime = {0};
    localtime_r(&nowTime, &localTime);
    int64_t currentDate = (localTime.tm_year + 1900) * 10000 + (localTime.tm_mon + 1) * 100 + localTime.tm_mday;

    nlohmann::json jsonData;
    jsonData["date"] = currentDate;
    jsonData["count"] = 30;

    NotificationPreferences::GetInstance()->SetKvToDb(
        "notification_voice_summary_count", jsonData.dump(), 100);

    auto ret = advancedNotificationService_->UpdateVoiceUpdate(configKey);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_VOICE_SUMMARY_COUNT_EXCEEDED);

    int64_t oldDate = 20200101;
    jsonData["date"] = oldDate;
    jsonData["count"] = 30;

    NotificationPreferences::GetInstance()->SetKvToDb(
        "notification_voice_summary_count", jsonData.dump(), 100);

    ret = advancedNotificationService_->UpdateVoiceUpdate(configKey);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: GetEnabledForBundleSlots_00001
 * @tc.desc: Test GetEnabledForBundleSlots normal scenario: permission OK + batch query returns correct results.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetEnabledForBundleSlots_00001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    const std::string bundleNameEnabled = "SlotsEnabledBundle_00001";
    const int32_t bundleUidEnabled = 10001;
    const std::string bundleNameDisabled = "SlotsDisabledBundle_00001";
    const int32_t bundleUidDisabled = 10002;
    const NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SERVICE_REMINDER;
    const int32_t slotTypeInt = static_cast<int32_t>(slotType);

    sptr<NotificationBundleOption> bundleEnabled =
        new NotificationBundleOption(bundleNameEnabled, bundleUidEnabled);
    sptr<NotificationSlot> slotEnabled = new NotificationSlot(slotType);
    slotEnabled->SetEnable(true);
    std::vector<sptr<NotificationSlot>> slotsEnabled;
    slotsEnabled.push_back(slotEnabled);
    ASSERT_EQ(NotificationPreferences::GetInstance()->AddNotificationSlots(bundleEnabled, slotsEnabled),
        (int)ERR_OK);

    sptr<NotificationBundleOption> bundleDisabled =
        new NotificationBundleOption(bundleNameDisabled, bundleUidDisabled);
    sptr<NotificationSlot> slotDisabled = new NotificationSlot(slotType);
    slotDisabled->SetEnable(false);
    std::vector<sptr<NotificationSlot>> slotsDisabled;
    slotsDisabled.push_back(slotDisabled);
    ASSERT_EQ(NotificationPreferences::GetInstance()->AddNotificationSlots(bundleDisabled, slotsDisabled),
        (int)ERR_OK);

    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    bundleOptions.push_back(bundleEnabled);
    bundleOptions.push_back(bundleDisabled);
    std::map<sptr<NotificationBundleOption>, bool> slotEnabledMap;
    auto ret = advancedNotificationService_->GetEnabledForBundleSlots(
        bundleOptions, slotTypeInt, slotEnabledMap);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(slotEnabledMap.size(), 2u);

    bool foundEnabled = false;
    bool foundDisabled = false;
    for (const auto &entry : slotEnabledMap) {
        const NotificationBundleOption &opt = *entry.first;
        int32_t entrySlotType = slotTypeInt;
        if (opt.GetBundleName() == bundleNameEnabled && opt.GetUid() == bundleUidEnabled &&
            entrySlotType == slotTypeInt) {
            EXPECT_TRUE(entry.second);
            foundEnabled = true;
        } else if (opt.GetBundleName() == bundleNameDisabled && opt.GetUid() == bundleUidDisabled &&
            entrySlotType == slotTypeInt) {
            EXPECT_FALSE(entry.second);
            foundDisabled = true;
        }
    }
    EXPECT_TRUE(foundEnabled);
    EXPECT_TRUE(foundDisabled);
}

/**
 * @tc.name: GetEnabledForBundleSlots_00002
 * @tc.desc: Test GetEnabledForBundleSlots permission denied: non-system app returns ERR_ANS_NON_SYSTEM_APP.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetEnabledForBundleSlots_00002, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(false);
    MockIsVerfyPermisson(false);

    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    bundleOptions.push_back(new NotificationBundleOption("SlotsNonSystemApp_00002", 20001));
    int32_t slotType = static_cast<int32_t>(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    std::map<sptr<NotificationBundleOption>, bool> slotEnabled;
    auto ret = advancedNotificationService_->GetEnabledForBundleSlots(
        bundleOptions, slotType, slotEnabled);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NON_SYSTEM_APP);
    EXPECT_EQ(slotEnabled.size(), 0u);
}

/**
 * @tc.name: GetEnabledForBundleSlots_00003
 * @tc.desc: Test GetEnabledForBundleSlots permission denied: missing NOTIFICATION_CONTROLLER
 *           returns ERR_ANS_PERMISSION_DENIED.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetEnabledForBundleSlots_00003, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(false);

    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    bundleOptions.push_back(new NotificationBundleOption("SlotsNoPermission_00003", 30001));
    int32_t slotType = static_cast<int32_t>(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    std::map<sptr<NotificationBundleOption>, bool> slotEnabled;
    auto ret = advancedNotificationService_->GetEnabledForBundleSlots(
        bundleOptions, slotType, slotEnabled);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_PERMISSION_DENIED);
    EXPECT_EQ(slotEnabled.size(), 0u);
}

/**
 * @tc.name: GetEnabledForBundleSlots_00004
 * @tc.desc: Test GetEnabledForBundleSlots invalid param: empty bundleOptions returns ERR_ANS_INVALID_PARAM.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetEnabledForBundleSlots_00004, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    int32_t slotType = static_cast<int32_t>(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    std::map<sptr<NotificationBundleOption>, bool> slotEnabled;
    auto ret = advancedNotificationService_->GetEnabledForBundleSlots(
        bundleOptions, slotType, slotEnabled);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
    EXPECT_EQ(slotEnabled.size(), 0u);
}

/**
 * @tc.name: GetEnabledForBundleSlots_00005
 * @tc.desc: Test GetEnabledForBundleSlots with null bundle option in vector, skipped and returns ERR_OK.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetEnabledForBundleSlots_00005, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    bundleOptions.push_back(nullptr);
    int32_t slotType = static_cast<int32_t>(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    std::map<sptr<NotificationBundleOption>, bool> slotEnabled;
    auto ret = advancedNotificationService_->GetEnabledForBundleSlots(
        bundleOptions, slotType, slotEnabled);
    ASSERT_EQ(ret, (int)ERR_OK);
    EXPECT_EQ(slotEnabled.size(), 0u);
}

/**
 * @tc.name: GetEnabledForBundleSlots_00006
 * @tc.desc: Test GetEnabledForBundleSlots with bundle option whose uid is not filled (uid<=0).
 *           The unresolvable bundle is skipped and returns ERR_OK with empty map.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetEnabledForBundleSlots_00006, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    bundleOptions.push_back(new NotificationBundleOption("SlotsUidNotFilled_00006", 0));
    int32_t slotType = static_cast<int32_t>(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    std::map<sptr<NotificationBundleOption>, bool> slotEnabled;
    auto ret = advancedNotificationService_->GetEnabledForBundleSlots(
        bundleOptions, slotType, slotEnabled);
    ASSERT_EQ(ret, (int)ERR_OK);
    EXPECT_EQ(slotEnabled.size(), 0u);
}

/**
 * @tc.name: GetEnabledForBundleSlots_00007
 * @tc.desc: Test GetEnabledForBundleSlots with a valid-uid bundle and a uid-not-filled bundle.
 *           The valid bundle is queried and returned; the unresolvable one is skipped.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsSlotServiceTest, GetEnabledForBundleSlots_00007, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);

    const std::string bundleNameValid = "SlotsValidBundle_00007";
    const int32_t bundleUidValid = 10007;
    const NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SERVICE_REMINDER;
    const int32_t slotTypeInt = static_cast<int32_t>(slotType);

    sptr<NotificationBundleOption> bundleValid =
        new NotificationBundleOption(bundleNameValid, bundleUidValid);
    sptr<NotificationSlot> slot = new NotificationSlot(slotType);
    slot->SetEnable(true);
    std::vector<sptr<NotificationSlot>> slots;
    slots.push_back(slot);
    ASSERT_EQ(NotificationPreferences::GetInstance()->AddNotificationSlots(bundleValid, slots),
        (int)ERR_OK);

    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    bundleOptions.push_back(bundleValid);
    bundleOptions.push_back(new NotificationBundleOption("SlotsUidNotFilled_00007", 0));
    std::map<sptr<NotificationBundleOption>, bool> slotEnabled;
    auto ret = advancedNotificationService_->GetEnabledForBundleSlots(
        bundleOptions, slotTypeInt, slotEnabled);
    ASSERT_EQ(ret, (int)ERR_OK);
    ASSERT_EQ(slotEnabled.size(), 1u);

    bool foundValid = false;
    for (const auto &entry : slotEnabled) {
        if (entry.first != nullptr && entry.first->GetBundleName() == bundleNameValid &&
            entry.first->GetUid() == bundleUidValid) {
            EXPECT_TRUE(entry.second);
            foundValid = true;
        }
    }
    EXPECT_TRUE(foundValid);
}

/**
 * @tc.name: AddSlotByType_InvalidSlotType_001
 * @tc.desc: Test AddSlotByType with invalid slotTypeInt (-1) returns ERR_ANS_INVALID_PARAM.
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, AddSlotByType_InvalidSlotType_001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    auto ret = advancedNotificationService_->AddSlotByType(-1);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: AddSlotByType_InvalidSlotType_002
 * @tc.desc: Test AddSlotByType with ILLEGAL_TYPE returns ERR_ANS_INVALID_PARAM.
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, AddSlotByType_InvalidSlotType_002, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    auto ret = advancedNotificationService_->AddSlotByType(
        static_cast<int32_t>(NotificationConstant::SlotType::ILLEGAL_TYPE));
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetEnabledForBundleSlotSelf_InvalidSlotType_001
 * @tc.desc: Test GetEnabledForBundleSlotSelf with invalid slotTypeInt (-1) returns ERR_ANS_INVALID_PARAM.
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, GetEnabledForBundleSlotSelf_InvalidSlotType_001, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    bool enabled = false;
    auto ret = advancedNotificationService_->GetEnabledForBundleSlotSelf(-1, enabled);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: GetEnabledForBundleSlotSelf_InvalidSlotType_002
 * @tc.desc: Test GetEnabledForBundleSlotSelf with ILLEGAL_TYPE returns ERR_ANS_INVALID_PARAM.
 * @tc.type: FUNC
 */
HWTEST_F(AnsSlotServiceTest, GetEnabledForBundleSlotSelf_InvalidSlotType_002, Function | SmallTest | Level1)
{
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    MockIsSystemApp(true);
    MockIsVerfyPermisson(true);
    bool enabled = false;
    auto ret = advancedNotificationService_->GetEnabledForBundleSlotSelf(
        static_cast<int32_t>(NotificationConstant::SlotType::ILLEGAL_TYPE), enabled);
    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: AssignValidNotificationSlot_NullBundleOption_00001
 * @tc.desc: Test AssignValidNotificationSlot with nullptr bundleOption
 * @tc.type: FUNC
 * @tc.require: issue4281
 */
HWTEST_F(AnsSlotServiceTest, AssignValidNotificationSlot_NullBundleOption_00001, Function | SmallTest | Level1)
{
    auto record = std::make_shared<NotificationRecord>();
    ASSERT_NE(record, nullptr);
    record->request = new NotificationRequest();
    sptr<NotificationBundleOption> bundleOption = nullptr;
    auto ansStatus = advancedNotificationService_->AssignValidNotificationSlot(record, bundleOption);
    ASSERT_EQ(ansStatus.GetErrCode(), (int)ERR_ANS_INNER_INVALID_BUNDLE);
}

/**
 * @tc.name: GenerateSlotReminderMode_NullSlot_00001
 * @tc.desc: Test GenerateSlotReminderMode with nullptr slot
 * @tc.type: FUNC
 * @tc.require: issue4281
 */
HWTEST_F(AnsSlotServiceTest, GenerateSlotReminderMode_NullSlot_00001, Function | SmallTest | Level1)
{
    sptr<NotificationSlot> slot = nullptr;
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("testBundle", 100);
    advancedNotificationService_->GenerateSlotReminderMode(slot, bundle, false, 0);
    EXPECT_EQ(slot, nullptr);
}

/**
 * @tc.name: GenerateSlotReminderMode_NullSlot_Specified_00001
 * @tc.desc: Test GenerateSlotReminderMode with nullptr slot and isSpecifiedSlot true
 * @tc.type: FUNC
 * @tc.require: issue4281
 */
HWTEST_F(AnsSlotServiceTest, GenerateSlotReminderMode_NullSlot_Specified_00001, Function | SmallTest | Level1)
{
    sptr<NotificationSlot> slot = nullptr;
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("testBundle", 100);
    advancedNotificationService_->GenerateSlotReminderMode(slot, bundle, true, 1);
    EXPECT_EQ(slot, nullptr);
}

}  // namespace Notification
}  // namespace OHOS
