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

#include <map>
#include <memory>
#include <set>

#include "gtest/gtest.h"

#define private public
#include "advanced_notification_service.h"
#include "advanced_notification_reminder_flags_service.h"
#include "ans_inner_errors.h"
#include "ans_service_errors.h"
#include "ans_log_wrapper.h"
#include "notification.h"
#include "notification_bundle_option.h"
#include "notification_constant.h"
#include "notification_content.h"
#include "notification_flags.h"
#include "notification_live_view_content.h"
#include "notification_local_live_view_content.h"
#include "notification_normal_content.h"
#include "notification_preferences.h"
#include "notification_record.h"
#include "notification_request.h"
#include "notification_slot.h"

#include "mock_bundle_manager_helper.h"

using namespace testing::ext;

extern void MockQueryForgroundOsAccountId(bool mockRet, uint8_t mockCase = 0);
extern void MockGetOsAccountLocalIdFromUid(bool mockRet, uint8_t mockCase = 0);

namespace OHOS {
namespace Notification {

namespace {
const std::string TEST_BUNDLE = "AnsReminderFlagsTestBundle";
constexpr int32_t TEST_UID = 100;
constexpr uint32_t ALL_REMINDER_BITS = NotificationConstant::ReminderFlag::SOUND_FLAG |
    NotificationConstant::ReminderFlag::LOCKSCREEN_FLAG |
    NotificationConstant::ReminderFlag::BANNER_FLAG |
    NotificationConstant::ReminderFlag::LIGHTSCREEN_FLAG |
    NotificationConstant::ReminderFlag::VIBRATION_FLAG |
    NotificationConstant::ReminderFlag::STATUSBAR_ICON_FLAG;

sptr<NotificationBundleOption> MakeBundle()
{
    return new NotificationBundleOption(TEST_BUNDLE, TEST_UID);
}

std::shared_ptr<NotificationFlags> MakeAllOpenFlags()
{
    auto flags = std::make_shared<NotificationFlags>();
    flags->SetSoundEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetVibrationEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetLockScreenEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetBannerEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetLightScreenEnabled(true);
    flags->SetStatusIconEnabled(true);
    return flags;
}

std::shared_ptr<NotificationRecord> MakeRecord(const sptr<NotificationRequest> &request)
{
    auto record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->notification = new Notification(request);
    record->bundleOption = MakeBundle();
    return record;
}
}  // namespace

class AnsReminderFlagsServiceTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp()
    {
        MockGetOsAccountLocalIdFromUid(true, 0);
        MockQueryForgroundOsAccountId(true, 0);
        MockBundleManager::MockIsAtomicServiceByBundle(false);
    }
    void TearDown()
    {
        NotificationPreferences::GetInstance()->ClearNotificationInRestoreFactorySettings();
        MockGetOsAccountLocalIdFromUid(true, 0);
        MockQueryForgroundOsAccountId(true, 0);
        MockBundleManager::MockIsAtomicServiceByBundle(false);
    }
};

/**
 * @tc.name: SetRequestBySlotType_00100
 * @tc.desc: Test SetRequestBySlotType with null slot returns after flags initialization.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, SetRequestBySlotType_00100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(nullptr);
    AdvancedNotificationReminderFlagsService::GetInstance()->SetRequestBySlotType(request,
        MakeBundle(), nullptr);
    EXPECT_NE(request->GetFlags(), nullptr);
}

/**
 * @tc.name: SetRequestBySlotType_00101
 * @tc.desc: Test SetRequestBySlotType when uid to userId resolution fails.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, SetRequestBySlotType_00101, Function | SmallTest | Level1)
{
    MockGetOsAccountLocalIdFromUid(false, 0);
    sptr<NotificationRequest> request = new NotificationRequest();
    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    AdvancedNotificationReminderFlagsService::GetInstance()->SetRequestBySlotType(request,
        MakeBundle(), slot);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::NONE);
}

/**
 * @tc.name: SetRequestBySlotType_00102
 * @tc.desc: Test SetRequestBySlotType when resolved userId is invalid.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, SetRequestBySlotType_00102, Function | SmallTest | Level1)
{
    MockGetOsAccountLocalIdFromUid(true, 1);  // userId -2 invalid
    sptr<NotificationRequest> request = new NotificationRequest();
    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    AdvancedNotificationReminderFlagsService::GetInstance()->SetRequestBySlotType(request,
        MakeBundle(), slot);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::NONE);
}

/**
 * @tc.name: SetRequestBySlotType_00103
 * @tc.desc: Test SetRequestBySlotType with all reminder bits enabled in slot.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, SetRequestBySlotType_00103, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerUid(TEST_UID);
    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    slot->SetReminderMode(ALL_REMINDER_BITS);
    AdvancedNotificationReminderFlagsService::GetInstance()->SetRequestBySlotType(request,
        MakeBundle(), slot);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(request->GetFlags()->IsLockScreenEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(request->GetFlags()->IsVibrationEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_TRUE(request->GetFlags()->IsLightScreenEnabled());
    EXPECT_TRUE(request->GetFlags()->IsStatusIconEnabled());
}

/**
 * @tc.name: SetRequestBySlotType_00104
 * @tc.desc: Test SetRequestBySlotType with empty slot reminder mode clears flag bits.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, SetRequestBySlotType_00104, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerUid(TEST_UID);
    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    slot->SetReminderMode(0);
    AdvancedNotificationReminderFlagsService::GetInstance()->SetRequestBySlotType(request,
        MakeBundle(), slot);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::CLOSE);
}

/**
 * @tc.name: SetRequestBySlotType_00105
 * @tc.desc: Test SetRequestBySlotType with silent reminder enabled by user clears flags.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, SetRequestBySlotType_00105, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = MakeBundle();
    NotificationPreferences::GetInstance()->SetSilentReminderEnabled(bundle, true);
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerUid(TEST_UID);
    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    slot->SetReminderMode(ALL_REMINDER_BITS);
    AdvancedNotificationReminderFlagsService::GetInstance()->SetRequestBySlotType(request, bundle, slot);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsLockScreenEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_FALSE(request->GetFlags()->IsLightScreenEnabled());
    EXPECT_EQ(request->GetFlags()->IsVibrationEnabled(), NotificationConstant::FlagStatus::CLOSE);
}

/**
 * @tc.name: SetRequestBySlotType_00106
 * @tc.desc: Test SetRequestBySlotType with common live view request invokes liveview wrapper path.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, SetRequestBySlotType_00106, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerUid(TEST_UID);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    request->SetContent(std::make_shared<NotificationContent>(liveContent));
    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::LIVE_VIEW);
    slot->SetReminderMode(ALL_REMINDER_BITS);
    AdvancedNotificationReminderFlagsService::GetInstance()->SetRequestBySlotType(request,
        MakeBundle(), slot);
    EXPECT_TRUE(request->IsCommonLiveView());
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::OPEN);
}

/**
 * @tc.name: ApplyReminderFlagsToRequest_00100
 * @tc.desc: Test ApplyReminderFlagsToRequest grants banner for SA self atomic service agent.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, ApplyReminderFlagsToRequest_00100, Function | SmallTest | Level1)
{
    MockBundleManager::MockIsAtomicServiceByBundle(true);
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(std::make_shared<NotificationFlags>());
    request->SetCreatorBundleName("com.test.creator");
    request->SetIsAgentNotification(true);
    request->SetNotificationControlFlags(NotificationConstant::ReminderFlag::SA_SELF_BANNER_FLAG);
    AdvancedNotificationReminderFlagsService::GetInstance()->ApplyReminderFlagsToRequest(request, 0,
        TEST_UID, false);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::OPEN);
}

/**
 * @tc.name: ApplyReminderFlagsToRequest_00101
 * @tc.desc: Test ApplyReminderFlagsToRequest skips banner when bundle is not atomic service.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, ApplyReminderFlagsToRequest_00101, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(std::make_shared<NotificationFlags>());
    request->SetCreatorBundleName("com.test.creator");
    request->SetIsAgentNotification(true);
    request->SetNotificationControlFlags(NotificationConstant::ReminderFlag::SA_SELF_BANNER_FLAG);
    AdvancedNotificationReminderFlagsService::GetInstance()->ApplyReminderFlagsToRequest(request, 0,
        TEST_UID, false);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::CLOSE);
}

/**
 * @tc.name: ApplyReminderFlagsToRequest_00102
 * @tc.desc: Test ApplyReminderFlagsToRequest skips banner when creator bundle name is empty.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, ApplyReminderFlagsToRequest_00102, Function | SmallTest | Level1)
{
    MockBundleManager::MockIsAtomicServiceByBundle(true);
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(std::make_shared<NotificationFlags>());
    request->SetIsAgentNotification(true);
    request->SetNotificationControlFlags(NotificationConstant::ReminderFlag::SA_SELF_BANNER_FLAG);
    AdvancedNotificationReminderFlagsService::GetInstance()->ApplyReminderFlagsToRequest(request, 0,
        TEST_UID, false);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::CLOSE);
}

/**
 * @tc.name: ApplyReminderFlagsToRequest_00103
 * @tc.desc: Test ApplyReminderFlagsToRequest skips banner when request is not agent notification.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, ApplyReminderFlagsToRequest_00103, Function | SmallTest | Level1)
{
    MockBundleManager::MockIsAtomicServiceByBundle(true);
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(std::make_shared<NotificationFlags>());
    request->SetCreatorBundleName("com.test.creator");
    request->SetIsAgentNotification(false);
    request->SetNotificationControlFlags(NotificationConstant::ReminderFlag::SA_SELF_BANNER_FLAG);
    AdvancedNotificationReminderFlagsService::GetInstance()->ApplyReminderFlagsToRequest(request, 0,
        TEST_UID, false);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::CLOSE);
}

/**
 * @tc.name: ApplyReminderFlagsToRequest_00104
 * @tc.desc: Test ApplyReminderFlagsToRequest maps each reminder bit to request flag status.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, ApplyReminderFlagsToRequest_00104, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(std::make_shared<NotificationFlags>());
    uint32_t reminderMode = NotificationConstant::ReminderFlag::SOUND_FLAG |
        NotificationConstant::ReminderFlag::LOCKSCREEN_FLAG;
    AdvancedNotificationReminderFlagsService::GetInstance()->ApplyReminderFlagsToRequest(request,
        reminderMode, TEST_UID, false);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(request->GetFlags()->IsLockScreenEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsVibrationEnabled(), NotificationConstant::FlagStatus::CLOSE);
}

/**
 * @tc.name: HandleFlagsWithRequest_00100
 * @tc.desc: Test HandleFlagsWithRequest with silent reminder on clears all flag bits.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, HandleFlagsWithRequest_00100, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = MakeBundle();
    NotificationPreferences::GetInstance()->SetSilentReminderEnabled(bundle, true);
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    AdvancedNotificationReminderFlagsService::GetInstance()->HandleFlagsWithRequest(request, bundle);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsLockScreenEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_FALSE(request->GetFlags()->IsLightScreenEnabled());
    EXPECT_EQ(request->GetFlags()->IsVibrationEnabled(), NotificationConstant::FlagStatus::CLOSE);
}

/**
 * @tc.name: HandleFlagsWithRequest_00101
 * @tc.desc: Test HandleFlagsWithRequest keeps flags when silent reminder is off.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, HandleFlagsWithRequest_00101, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    AdvancedNotificationReminderFlagsService::GetInstance()->HandleFlagsWithRequest(request,
        MakeBundle());
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::OPEN);
}

/**
 * @tc.name: HandleFlagsWithRequest_00102
 * @tc.desc: Test HandleFlagsWithRequest with common live view request takes wrapper branch.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, HandleFlagsWithRequest_00102, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    request->SetContent(std::make_shared<NotificationContent>(liveContent));
    request->SetFlags(MakeAllOpenFlags());
    AdvancedNotificationReminderFlagsService::GetInstance()->HandleFlagsWithRequest(request,
        MakeBundle());
    EXPECT_TRUE(request->IsCommonLiveView());
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::OPEN);
}

/**
 * @tc.name: HandleFlagsWithRequest_00103
 * @tc.desc: Test HandleFlagsWithRequest with system live view request skips silent check.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, HandleFlagsWithRequest_00103, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = MakeBundle();
    NotificationPreferences::GetInstance()->SetSilentReminderEnabled(bundle, true);
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto localContent = std::make_shared<NotificationLocalLiveViewContent>();
    request->SetContent(std::make_shared<NotificationContent>(localContent));
    request->SetFlags(MakeAllOpenFlags());
    AdvancedNotificationReminderFlagsService::GetInstance()->HandleFlagsWithRequest(request, bundle);
    EXPECT_TRUE(request->IsSystemLiveView());
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::OPEN);
}

/**
 * @tc.name: HandleFlagsWithRequest_00104
 * @tc.desc: Test HandleFlagsWithRequest returns early for voip live view request.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, HandleFlagsWithRequest_00104, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto normalContent = std::make_shared<NotificationNormalContent>();
    request->SetContent(std::make_shared<NotificationContent>(normalContent));
    request->SetClassification(NotificationConstant::ANS_VOIP);
    request->SetFlags(MakeAllOpenFlags());
    AdvancedNotificationReminderFlagsService::GetInstance()->HandleFlagsWithRequest(request,
        MakeBundle());
    EXPECT_EQ(request->GetClassification(), NotificationConstant::ANS_VOIP);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::OPEN);
}

/**
 * @tc.name: ChangeNotificationByControlFlags_00100
 * @tc.desc: Test ChangeNotificationByControlFlags with null record reports and returns.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, ChangeNotificationByControlFlags_00100, Function | SmallTest | Level1)
{
    AdvancedNotificationReminderFlagsService::GetInstance()->ChangeNotificationByControlFlags(nullptr,
        true);
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    request->SetNotificationControlFlags(NotificationConstant::ReminderFlag::SOUND_FLAG);
    auto record = MakeRecord(request);
    AdvancedNotificationReminderFlagsService::GetInstance()->ChangeNotificationByControlFlags(record,
        true);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
}

/**
 * @tc.name: ChangeNotificationByControlFlags_00101
 * @tc.desc: Test ChangeNotificationByControlFlags with null request in record.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, ChangeNotificationByControlFlags_00101, Function | SmallTest | Level1)
{
    auto record = std::make_shared<NotificationRecord>();
    record->request = nullptr;
    record->notification = new Notification(new NotificationRequest());
    AdvancedNotificationReminderFlagsService::GetInstance()->ChangeNotificationByControlFlags(record,
        true);
    EXPECT_EQ(record->request, nullptr);
}

/**
 * @tc.name: ChangeNotificationByControlFlags_00102
 * @tc.desc: Test ChangeNotificationByControlFlags with null notification in record.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, ChangeNotificationByControlFlags_00102, Function | SmallTest | Level1)
{
    auto record = std::make_shared<NotificationRecord>();
    record->request = new NotificationRequest();
    record->notification = nullptr;
    AdvancedNotificationReminderFlagsService::GetInstance()->ChangeNotificationByControlFlags(record,
        true);
    EXPECT_EQ(record->notification, nullptr);
}

/**
 * @tc.name: ChangeNotificationByControlFlags_00103
 * @tc.desc: Test ChangeNotificationByControlFlags returns when control flags undefined.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, ChangeNotificationByControlFlags_00103, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    auto record = MakeRecord(request);
    AdvancedNotificationReminderFlagsService::GetInstance()->ChangeNotificationByControlFlags(record,
        true);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::OPEN);
}

/**
 * @tc.name: ChangeNotificationByControlFlags_00104
 * @tc.desc: Test ChangeNotificationByControlFlags returns when request flags is null.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, ChangeNotificationByControlFlags_00104, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetNotificationControlFlags(ALL_REMINDER_BITS);
    auto record = MakeRecord(request);
    AdvancedNotificationReminderFlagsService::GetInstance()->ChangeNotificationByControlFlags(record,
        true);
    EXPECT_EQ(request->GetFlags(), nullptr);
}

/**
 * @tc.name: ChangeNotificationByControlFlags_00105
 * @tc.desc: Test ChangeNotificationByControlFlags disables flags by control flags.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, ChangeNotificationByControlFlags_00105, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    request->SetNotificationControlFlags(ALL_REMINDER_BITS);
    auto record = MakeRecord(request);
    AdvancedNotificationReminderFlagsService::GetInstance()->ChangeNotificationByControlFlags(record,
        true);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsLockScreenEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_FALSE(request->GetFlags()->IsLightScreenEnabled());
    EXPECT_EQ(request->GetFlags()->IsVibrationEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_FALSE(request->GetFlags()->IsStatusIconEnabled());
    EXPECT_FALSE(record->notification->EnableSound());
    EXPECT_FALSE(record->notification->EnableVibrate());
    EXPECT_EQ(request->GetVisibleness(), NotificationConstant::VisiblenessType::SECRET);
}

/**
 * @tc.name: ChangeNotificationByControlFlags_00106
 * @tc.desc: Test ChangeNotificationByControlFlags masks control flags when not agent controller.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, ChangeNotificationByControlFlags_00106, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    request->SetNotificationControlFlags(0x10001);  // bit above 0xFFFF plus sound bit
    auto record = MakeRecord(request);
    AdvancedNotificationReminderFlagsService::GetInstance()->ChangeNotificationByControlFlags(record,
        false);
    EXPECT_EQ(request->GetNotificationControlFlags(), 0x1);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
}

/**
 * @tc.name: ChangeNotificationByControlFlags_00107
 * @tc.desc: Test ChangeNotificationByControlFlags keeps flags closed when not opened before.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, ChangeNotificationByControlFlags_00107, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    auto flags = std::make_shared<NotificationFlags>();
    request->SetFlags(flags);
    request->SetNotificationControlFlags(ALL_REMINDER_BITS);
    auto record = MakeRecord(request);
    AdvancedNotificationReminderFlagsService::GetInstance()->ChangeNotificationByControlFlags(record,
        true);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::NONE);
    EXPECT_EQ(request->GetFlags()->IsVibrationEnabled(), NotificationConstant::FlagStatus::NONE);
    EXPECT_FALSE(request->GetFlags()->IsLightScreenEnabled());
    EXPECT_FALSE(request->GetFlags()->IsStatusIconEnabled());
    EXPECT_EQ(request->GetVisibleness(), NotificationConstant::VisiblenessType::NO_OVERRIDE);
}

/**
 * @tc.name: ChangeNotificationByControlFlags_00108
 * @tc.desc: Test ChangeNotificationByControlFlags only disables bit set in control flags.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, ChangeNotificationByControlFlags_00108, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    request->SetNotificationControlFlags(NotificationConstant::ReminderFlag::SOUND_FLAG);
    auto record = MakeRecord(request);
    AdvancedNotificationReminderFlagsService::GetInstance()->ChangeNotificationByControlFlags(record,
        true);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(request->GetFlags()->IsVibrationEnabled(), NotificationConstant::FlagStatus::OPEN);
}

/**
 * @tc.name: DoNotDisturbUpdataReminderFlags_00100
 * @tc.desc: Test DoNotDisturbUpdataReminderFlags with null record reports and returns.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, DoNotDisturbUpdataReminderFlags_00100, Function | SmallTest | Level1)
{
    AdvancedNotificationReminderFlagsService::GetInstance()->DoNotDisturbUpdataReminderFlags(nullptr);
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    auto record = MakeRecord(request);
    record->notification->SetEnableSound(true);
    AdvancedNotificationReminderFlagsService::GetInstance()->DoNotDisturbUpdataReminderFlags(record);
    EXPECT_FALSE(record->notification->EnableSound());
}

/**
 * @tc.name: DoNotDisturbUpdataReminderFlags_00101
 * @tc.desc: Test DoNotDisturbUpdataReminderFlags with null request in record.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, DoNotDisturbUpdataReminderFlags_00101, Function | SmallTest | Level1)
{
    auto record = std::make_shared<NotificationRecord>();
    record->request = nullptr;
    record->notification = new Notification(new NotificationRequest());
    AdvancedNotificationReminderFlagsService::GetInstance()->DoNotDisturbUpdataReminderFlags(record);
    EXPECT_EQ(record->request, nullptr);
}

/**
 * @tc.name: DoNotDisturbUpdataReminderFlags_00102
 * @tc.desc: Test DoNotDisturbUpdataReminderFlags with null notification in record.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, DoNotDisturbUpdataReminderFlags_00102, Function | SmallTest | Level1)
{
    auto record = std::make_shared<NotificationRecord>();
    record->request = new NotificationRequest();
    record->notification = nullptr;
    AdvancedNotificationReminderFlagsService::GetInstance()->DoNotDisturbUpdataReminderFlags(record);
    EXPECT_EQ(record->notification, nullptr);
}

/**
 * @tc.name: DoNotDisturbUpdataReminderFlags_00103
 * @tc.desc: Test DoNotDisturbUpdataReminderFlags returns when flags is null.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, DoNotDisturbUpdataReminderFlags_00103, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    auto record = MakeRecord(request);
    AdvancedNotificationReminderFlagsService::GetInstance()->DoNotDisturbUpdataReminderFlags(record);
    EXPECT_EQ(request->GetFlags(), nullptr);
}

/**
 * @tc.name: DoNotDisturbUpdataReminderFlags_00104
 * @tc.desc: Test DoNotDisturbUpdataReminderFlags disables all reminders for valid record.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, DoNotDisturbUpdataReminderFlags_00104, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    auto record = MakeRecord(request);
    record->notification->SetEnableSound(true);
    record->notification->SetEnableVibration(true);
    AdvancedNotificationReminderFlagsService::GetInstance()->DoNotDisturbUpdataReminderFlags(record);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsVibrationEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_FALSE(request->GetFlags()->IsLightScreenEnabled());
    EXPECT_FALSE(record->notification->EnableSound());
    EXPECT_FALSE(record->notification->EnableVibrate());
    EXPECT_EQ(request->GetVisibleness(), NotificationConstant::VisiblenessType::SECRET);
}

/**
 * @tc.name: CloseAlert_00100
 * @tc.desc: Test CloseAlert with null record returns without crash.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, CloseAlert_00100, Function | SmallTest | Level1)
{
    AdvancedNotificationReminderFlagsService::GetInstance()->CloseAlert(nullptr);
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    auto record = MakeRecord(request);
    record->notification->SetEnableSound(true);
    AdvancedNotificationReminderFlagsService::GetInstance()->CloseAlert(record);
    EXPECT_FALSE(record->notification->EnableSound());
}

/**
 * @tc.name: CloseAlert_00101
 * @tc.desc: Test CloseAlert with null notification in record.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, CloseAlert_00101, Function | SmallTest | Level1)
{
    auto record = std::make_shared<NotificationRecord>();
    record->request = new NotificationRequest();
    record->notification = nullptr;
    AdvancedNotificationReminderFlagsService::GetInstance()->CloseAlert(record);
    EXPECT_EQ(record->notification, nullptr);
}

/**
 * @tc.name: CloseAlert_00102
 * @tc.desc: Test CloseAlert with null request in record.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, CloseAlert_00102, Function | SmallTest | Level1)
{
    auto record = std::make_shared<NotificationRecord>();
    record->request = nullptr;
    record->notification = new Notification(new NotificationRequest());
    AdvancedNotificationReminderFlagsService::GetInstance()->CloseAlert(record);
    EXPECT_EQ(record->request, nullptr);
}

/**
 * @tc.name: CloseAlert_00103
 * @tc.desc: Test CloseAlert returns when resolving active user fails.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, CloseAlert_00103, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(false, 0);
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    auto record = MakeRecord(request);
    record->notification->SetEnableLight(true);
    record->notification->SetEnableSound(true);
    record->notification->SetEnableVibration(true);
    AdvancedNotificationReminderFlagsService::GetInstance()->CloseAlert(record);
    EXPECT_TRUE(record->notification->EnableLight());
    EXPECT_TRUE(record->notification->EnableSound());
    EXPECT_TRUE(record->notification->EnableVibrate());
}

/**
 * @tc.name: CloseAlert_00104
 * @tc.desc: Test CloseAlert returns when active user id is invalid.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, CloseAlert_00104, Function | SmallTest | Level1)
{
    MockQueryForgroundOsAccountId(true, 3);  // active user id -1
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    auto record = MakeRecord(request);
    record->notification->SetEnableSound(true);
    AdvancedNotificationReminderFlagsService::GetInstance()->CloseAlert(record);
    EXPECT_TRUE(record->notification->EnableSound());
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::OPEN);
}

/**
 * @tc.name: CloseAlert_00105
 * @tc.desc: Test CloseAlert disables all alert reminders for valid record.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, CloseAlert_00105, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    auto record = MakeRecord(request);
    record->notification->SetEnableLight(true);
    record->notification->SetEnableSound(true);
    record->notification->SetEnableVibration(true);
    AdvancedNotificationReminderFlagsService::GetInstance()->CloseAlert(record);
    EXPECT_FALSE(record->notification->EnableLight());
    EXPECT_FALSE(record->notification->EnableSound());
    EXPECT_FALSE(record->notification->EnableVibrate());
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsVibrationEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_FALSE(request->GetFlags()->IsLightScreenEnabled());
}

/**
 * @tc.name: BuildConsumeRequest_00100
 * @tc.desc: Test BuildConsumeRequest with source flags null keeps null flags.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, BuildConsumeRequest_00100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> source = new NotificationRequest();
    sptr<NotificationRequest> request =
        AdvancedNotificationReminderFlagsService::GetInstance()->BuildConsumeRequest(*source);
    ASSERT_NE(request, nullptr);
    EXPECT_EQ(request->GetFlags(), nullptr);
    EXPECT_NE(request->GetDeviceFlags(), nullptr);
    EXPECT_EQ((*request->GetDeviceFlags())[NotificationConstant::CURRENT_DEVICE_TYPE], nullptr);
}

/**
 * @tc.name: BuildConsumeRequest_00101
 * @tc.desc: Test BuildConsumeRequest copies flags and silences sound and vibration only.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, BuildConsumeRequest_00101, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> source = new NotificationRequest();
    source->SetFlags(MakeAllOpenFlags());
    sptr<NotificationRequest> request =
        AdvancedNotificationReminderFlagsService::GetInstance()->BuildConsumeRequest(*source);
    ASSERT_NE(request, nullptr);
    EXPECT_NE(request->GetFlags(), nullptr);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsVibrationEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsLockScreenEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_TRUE(request->GetFlags()->IsLightScreenEnabled());
    EXPECT_NE(request->GetDeviceFlags(), nullptr);
    EXPECT_EQ((*request->GetDeviceFlags())[NotificationConstant::CURRENT_DEVICE_TYPE],
        request->GetFlags());
}

/**
 * @tc.name: BuildConsumeRequest_00102
 * @tc.desc: Test BuildConsumeRequest returns request with sound and vibration bits cleared.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, BuildConsumeRequest_00102, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> source = new NotificationRequest();
    auto flags = std::make_shared<NotificationFlags>(ALL_REMINDER_BITS);
    source->SetFlags(flags);
    sptr<NotificationRequest> request =
        AdvancedNotificationReminderFlagsService::GetInstance()->BuildConsumeRequest(*source);
    ASSERT_NE(request, nullptr);
    EXPECT_NE(request->GetFlags(), nullptr);
    const uint32_t clearedBits = static_cast<uint32_t>(NotificationConstant::ReminderFlag::SOUND_FLAG) |
        static_cast<uint32_t>(NotificationConstant::ReminderFlag::VIBRATION_FLAG);
    EXPECT_EQ(request->GetFlags()->GetReminderFlags(), ALL_REMINDER_BITS & ~clearedBits);
    EXPECT_EQ(source->GetFlags()->GetReminderFlags(), ALL_REMINDER_BITS);
}

/**
 * @tc.name: DisableSilentReplayReminderFlags_00100
 * @tc.desc: Test DisableSilentReplayReminderFlags returns false for null request.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, DisableSilentReplayReminderFlags_00100, Function | SmallTest | Level1)
{
    bool ret = AdvancedNotificationReminderFlagsService::GetInstance()->
        DisableSilentReplayReminderFlags(nullptr);
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: DisableSilentReplayReminderFlags_00101
 * @tc.desc: Test DisableSilentReplayReminderFlags clears five bits for normal request.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, DisableSilentReplayReminderFlags_00101, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    bool ret = AdvancedNotificationReminderFlagsService::GetInstance()->
        DisableSilentReplayReminderFlags(request);
    EXPECT_TRUE(ret);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsVibrationEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsLockScreenEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_FALSE(request->GetFlags()->IsLightScreenEnabled());
}

/**
 * @tc.name: DisableSilentReplayReminderFlags_00102
 * @tc.desc: Test DisableSilentReplayReminderFlags keeps screen bits for common live view.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, DisableSilentReplayReminderFlags_00102, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    request->SetContent(std::make_shared<NotificationContent>(liveContent));
    request->SetFlags(MakeAllOpenFlags());
    bool ret = AdvancedNotificationReminderFlagsService::GetInstance()->
        DisableSilentReplayReminderFlags(request);
    EXPECT_TRUE(ret);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsVibrationEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsLockScreenEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_TRUE(request->GetFlags()->IsLightScreenEnabled());
}

/**
 * @tc.name: RestoreRequestFlags_00100
 * @tc.desc: Test RestoreRequestFlags returns when source request is null.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, RestoreRequestFlags_00100, Function | SmallTest | Level1)
{
    auto record = std::make_shared<NotificationRecord>();
    record->request = new NotificationRequest();
    record->notification = new Notification(nullptr);
    AdvancedNotificationReminderFlagsService::GetInstance()->RestoreRequestFlags(record);
    EXPECT_EQ(record->request->GetFlags(), nullptr);
    EXPECT_EQ(record->request->GetDeviceFlags(), nullptr);
}

/**
 * @tc.name: RestoreRequestFlags_00101
 * @tc.desc: Test RestoreRequestFlags skips restore when source flags both null.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, RestoreRequestFlags_00101, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> source = new NotificationRequest();
    auto record = std::make_shared<NotificationRecord>();
    record->request = new NotificationRequest();
    record->notification = new Notification(source);
    AdvancedNotificationReminderFlagsService::GetInstance()->RestoreRequestFlags(record);
    EXPECT_EQ(record->request->GetFlags(), nullptr);
    EXPECT_EQ(record->request->GetDeviceFlags(), nullptr);
}

/**
 * @tc.name: RestoreRequestFlags_00102
 * @tc.desc: Test RestoreRequestFlags restores flags and device flags from source.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, RestoreRequestFlags_00102, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> source = new NotificationRequest();
    auto sourceFlags = std::make_shared<NotificationFlags>(ALL_REMINDER_BITS);
    auto sourceDeviceFlags = std::make_shared<
        std::map<std::string, std::shared_ptr<NotificationFlags>>>();
    (*sourceDeviceFlags)["headset"] = std::make_shared<NotificationFlags>(ALL_REMINDER_BITS);
    source->SetFlags(sourceFlags);
    source->SetDeviceFlags(sourceDeviceFlags);
    auto record = std::make_shared<NotificationRecord>();
    record->request = new NotificationRequest();
    record->notification = new Notification(source);
    AdvancedNotificationReminderFlagsService::GetInstance()->RestoreRequestFlags(record);
    EXPECT_EQ(record->request->GetFlags(), sourceFlags);
    EXPECT_EQ(record->request->GetDeviceFlags(), sourceDeviceFlags);
    EXPECT_EQ(record->request->GetFlags()->GetReminderFlags(), ALL_REMINDER_BITS);
}

/**
 * @tc.name: RecomputeSnoozeReminderFlags_00100
 * @tc.desc: Test RecomputeSnoozeReminderFlags with null record or null request returns safely.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, RecomputeSnoozeReminderFlags_00100, Function | SmallTest | Level1)
{
    AdvancedNotificationReminderFlagsService::GetInstance()->RecomputeSnoozeReminderFlags(nullptr,
        MakeBundle(), nullptr);
    auto record = MakeRecord(new NotificationRequest());
    record->request = nullptr;
    AdvancedNotificationReminderFlagsService::GetInstance()->RecomputeSnoozeReminderFlags(record,
        MakeBundle(), nullptr);
}

/**
 * @tc.name: RecomputeSnoozeReminderFlags_00101
 * @tc.desc: Test RecomputeSnoozeReminderFlags recomputes stale flags from the slot state and
 *           leaves the snoozed source request untouched (deep-decoupled device flags).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, RecomputeSnoozeReminderFlags_00101, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerUid(TEST_UID);
    // Stale flags inherited from publish time: all reminder ways open.
    request->SetFlags(std::make_shared<NotificationFlags>(ALL_REMINDER_BITS));
    auto deviceFlags = std::make_shared<
        std::map<std::string, std::shared_ptr<NotificationFlags>>>();
    (*deviceFlags)[NotificationConstant::CURRENT_DEVICE_TYPE] =
        std::make_shared<NotificationFlags>(ALL_REMINDER_BITS);
    request->SetDeviceFlags(deviceFlags);
    // Copy-constructed snooze request shares its flags objects with the source.
    auto recordNew = MakeRecord(new NotificationRequest(*request));

    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    slot->SetReminderMode(0);
    AdvancedNotificationReminderFlagsService::GetInstance()->RecomputeSnoozeReminderFlags(recordNew,
        MakeBundle(), slot);

    // Flags are recomputed from the (silent) slot instead of copying the stale ones.
    EXPECT_NE(recordNew->request->GetFlags(), nullptr);
    EXPECT_NE(recordNew->request->GetFlags(), request->GetFlags());
    EXPECT_EQ(recordNew->request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(recordNew->request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::CLOSE);
    // The snoozed source request is not polluted by the recomputation.
    EXPECT_EQ(request->GetFlags()->GetReminderFlags(), ALL_REMINDER_BITS);
    EXPECT_EQ((*request->GetDeviceFlags())[NotificationConstant::CURRENT_DEVICE_TYPE]->GetReminderFlags(),
        ALL_REMINDER_BITS);
    // Device flags map is decoupled and the current-device entry mirrors the recomputed flags.
    EXPECT_NE(recordNew->request->GetDeviceFlags(), deviceFlags);
    EXPECT_EQ((*recordNew->request->GetDeviceFlags())[NotificationConstant::CURRENT_DEVICE_TYPE],
        recordNew->request->GetFlags());
}

/**
 * @tc.name: RecomputeSnoozeReminderFlags_00103
 * @tc.desc: Test RecomputeSnoozeReminderFlags with null slot initializes fresh default flags instead
 *           of copying the stale ones, and the current-device entry mirrors the fresh flags.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, RecomputeSnoozeReminderFlags_00103, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerUid(TEST_UID);
    auto staleFlags = std::make_shared<NotificationFlags>(ALL_REMINDER_BITS);
    request->SetFlags(staleFlags);
    auto recordNew = MakeRecord(request);

    AdvancedNotificationReminderFlagsService::GetInstance()->RecomputeSnoozeReminderFlags(recordNew,
        MakeBundle(), nullptr);

    EXPECT_NE(recordNew->request->GetFlags(), nullptr);
    EXPECT_NE(recordNew->request->GetFlags(), staleFlags);
    EXPECT_EQ(recordNew->request->GetFlags()->GetReminderFlags(), 0);
    EXPECT_EQ(recordNew->request->GetDeviceFlags()->size(), 1);
    EXPECT_EQ((*recordNew->request->GetDeviceFlags())[NotificationConstant::CURRENT_DEVICE_TYPE],
        recordNew->request->GetFlags());
    EXPECT_EQ(staleFlags->GetReminderFlags(), ALL_REMINDER_BITS);
}

/**
 * @tc.name: RecomputeSnoozeReminderFlags_00104
 * @tc.desc: Test RecomputeSnoozeReminderFlags restores reminder ways from an all-open slot after
 *           the stale flags were closed at snooze time.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, RecomputeSnoozeReminderFlags_00104, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerUid(TEST_UID);
    auto staleFlags = std::make_shared<NotificationFlags>(0);
    request->SetFlags(staleFlags);
    auto recordNew = MakeRecord(request);

    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    slot->SetReminderMode(ALL_REMINDER_BITS);
    AdvancedNotificationReminderFlagsService::GetInstance()->RecomputeSnoozeReminderFlags(recordNew,
        MakeBundle(), slot);

    EXPECT_EQ(recordNew->request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(recordNew->request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(recordNew->request->GetFlags()->IsVibrationEnabled(),
        NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(recordNew->request->GetFlags()->IsLockScreenEnabled(),
        NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(staleFlags->GetReminderFlags(), 0);
}

/**
 * @tc.name: DisableReminderFlagsBySilentReminder_00100
 * @tc.desc: Test DisableReminderFlagsBySilentReminder keeps flags when silent reminder off.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, DisableReminderFlagsBySilentReminder_00100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    auto record = MakeRecord(request);
    record->notification->SetEnableLight(true);
    record->notification->SetEnableSound(true);
    record->notification->SetEnableVibration(true);
    AdvancedNotificationReminderFlagsService::GetInstance()->DisableReminderFlagsBySilentReminder(
        record, MakeBundle());
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_TRUE(record->notification->EnableLight());
    EXPECT_TRUE(record->notification->EnableSound());
    EXPECT_TRUE(record->notification->EnableVibrate());
}

/**
 * @tc.name: DisableReminderFlagsBySilentReminder_00101
 * @tc.desc: Test DisableReminderFlagsBySilentReminder disables reminders when silent on.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, DisableReminderFlagsBySilentReminder_00101, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = MakeBundle();
    NotificationPreferences::GetInstance()->SetSilentReminderEnabled(bundle, true);
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    auto record = MakeRecord(request);
    record->notification->SetEnableLight(true);
    record->notification->SetEnableSound(true);
    record->notification->SetEnableVibration(true);
    AdvancedNotificationReminderFlagsService::GetInstance()->DisableReminderFlagsBySilentReminder(
        record, bundle);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsLockScreenEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_FALSE(request->GetFlags()->IsLightScreenEnabled());
    EXPECT_EQ(request->GetFlags()->IsVibrationEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_FALSE(record->notification->EnableLight());
    EXPECT_FALSE(record->notification->EnableSound());
    EXPECT_FALSE(record->notification->EnableVibrate());
}

/**
 * @tc.name: SetCollaborateReminderFlag_00100
 * @tc.desc: Test SetCollaborateReminderFlag sets flags from collaborated reminder flag.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, SetCollaborateReminderFlag_00100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    uint32_t collaborateFlag = NotificationConstant::ReminderFlag::SOUND_FLAG |
        NotificationConstant::ReminderFlag::BANNER_FLAG;
    request->SetCollaboratedReminderFlag(collaborateFlag);
    AdvancedNotificationReminderFlagsService::GetInstance()->SetCollaborateReminderFlag(request);
    EXPECT_NE(request->GetFlags(), nullptr);
    EXPECT_EQ(request->GetFlags()->GetReminderFlags(), collaborateFlag);
}

/**
 * @tc.name: SetBothDistributedFlagBit_00100
 * @tc.desc: Test SetBothDistributedFlagBit clears flag on request flags.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, SetBothDistributedFlagBit_00100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    AdvancedNotificationReminderFlagsService::GetInstance()->SetBothDistributedFlagBit(request,
        NotificationConstant::ReminderFlag::SOUND_FLAG, false);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetFlags()->IsBannerEnabled(), NotificationConstant::FlagStatus::OPEN);
}

/**
 * @tc.name: SetBothDistributedFlagBit_00101
 * @tc.desc: Test SetBothDistributedFlagBit with null request flags does not crash.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, SetBothDistributedFlagBit_00101, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    AdvancedNotificationReminderFlagsService::GetInstance()->SetBothDistributedFlagBit(request,
        NotificationConstant::ReminderFlag::SOUND_FLAG, false);
    EXPECT_EQ(request->GetFlags(), nullptr);
}

/**
 * @tc.name: DisableReminderFlagsByControl_00100
 * @tc.desc: Test DisableReminderFlagsByControl disables each reminder by control bits.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, DisableReminderFlagsByControl_00100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    auto flags = MakeAllOpenFlags();
    request->SetFlags(flags);
    request->SetNotificationControlFlags(ALL_REMINDER_BITS);
    auto record = MakeRecord(request);
    record->notification->SetEnableSound(true);
    record->notification->SetEnableVibration(true);
    AdvancedNotificationReminderFlagsService::GetInstance()->DisableReminderFlagsByControl(record,
        flags, ALL_REMINDER_BITS);
    EXPECT_EQ(flags->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(flags->IsLockScreenEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(flags->IsBannerEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_FALSE(flags->IsLightScreenEnabled());
    EXPECT_EQ(flags->IsVibrationEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_FALSE(flags->IsStatusIconEnabled());
    EXPECT_FALSE(record->notification->EnableSound());
    EXPECT_FALSE(record->notification->EnableVibrate());
    EXPECT_EQ(request->GetVisibleness(), NotificationConstant::VisiblenessType::SECRET);
}

/**
 * @tc.name: DisableReminderFlagsByControl_00101
 * @tc.desc: Test DisableReminderFlagsByControl skips closed flags without control bits.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, DisableReminderFlagsByControl_00101, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    auto flags = std::make_shared<NotificationFlags>();
    request->SetFlags(flags);
    request->SetNotificationControlFlags(0);
    auto record = MakeRecord(request);
    AdvancedNotificationReminderFlagsService::GetInstance()->DisableReminderFlagsByControl(record,
        flags, 0);
    EXPECT_EQ(flags->IsSoundEnabled(), NotificationConstant::FlagStatus::NONE);
    EXPECT_EQ(flags->IsLockScreenEnabled(), NotificationConstant::FlagStatus::NONE);
    EXPECT_EQ(flags->IsBannerEnabled(), NotificationConstant::FlagStatus::NONE);
    EXPECT_FALSE(flags->IsLightScreenEnabled());
    EXPECT_FALSE(flags->IsStatusIconEnabled());
}

/**
 * @tc.name: DisableReminderFlagsByControl_00102
 * @tc.desc: Test DisableReminderFlagsByControl partially disables by single control bit.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, DisableReminderFlagsByControl_00102, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    auto flags = MakeAllOpenFlags();
    request->SetFlags(flags);
    request->SetNotificationControlFlags(NotificationConstant::ReminderFlag::VIBRATION_FLAG);
    auto record = MakeRecord(request);
    record->notification->SetEnableVibration(true);
    AdvancedNotificationReminderFlagsService::GetInstance()->DisableReminderFlagsByControl(record,
        flags, NotificationConstant::ReminderFlag::VIBRATION_FLAG);
    EXPECT_EQ(flags->IsSoundEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(flags->IsVibrationEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_FALSE(record->notification->EnableVibrate());
}

#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
/**
 * @tc.name: SetRequestBySlotType_00200
 * @tc.desc: Test priority reminder mode maps only sound bit to priority flags.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, SetRequestBySlotType_00200, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerUid(TEST_UID);
    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    slot->SetReminderMode(ALL_REMINDER_BITS);
    slot->SetPriorityReminderMode(NotificationConstant::ReminderFlag::SOUND_FLAG);
    AdvancedNotificationReminderFlagsService::GetInstance()->SetRequestBySlotType(request,
        MakeBundle(), slot);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(request->GetPriorityCurrentReminderFlags(),
        static_cast<uint32_t>(NotificationConstant::ReminderFlag::SOUND_FLAG));
}

/**
 * @tc.name: SetRequestBySlotType_00201
 * @tc.desc: Test empty priority reminder mode clears all priority flag bits.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, SetRequestBySlotType_00201, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerUid(TEST_UID);
    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    slot->SetReminderMode(ALL_REMINDER_BITS);
    slot->SetPriorityReminderMode(0);
    AdvancedNotificationReminderFlagsService::GetInstance()->SetRequestBySlotType(request,
        MakeBundle(), slot);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::OPEN);
    EXPECT_EQ(request->GetPriorityCurrentReminderFlags(), 0);
}

/**
 * @tc.name: HandleFlagsWithRequest_00200
 * @tc.desc: Test silent reminder clears normal flags but keeps priority flags.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, HandleFlagsWithRequest_00200, Function | SmallTest | Level1)
{
    sptr<NotificationBundleOption> bundle = MakeBundle();
    NotificationPreferences::GetInstance()->SetSilentReminderEnabled(bundle, true);
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetFlags(MakeAllOpenFlags());
    request->SetPriorityDistributedFlagBit(NotificationConstant::ReminderFlag::SOUND_FLAG, true, {});
    AdvancedNotificationReminderFlagsService::GetInstance()->HandleFlagsWithRequest(request, bundle);
    EXPECT_EQ(request->GetFlags()->IsSoundEnabled(), NotificationConstant::FlagStatus::CLOSE);
    EXPECT_EQ(request->GetPriorityCurrentReminderFlags(), ALL_REMINDER_BITS);
}

/**
 * @tc.name: RecomputeSnoozeReminderFlags_00102
 * @tc.desc: Test snooze recompute keeps empty priority device flags when source is null.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsReminderFlagsServiceTest, RecomputeSnoozeReminderFlags_00102, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new NotificationRequest();
    request->SetOwnerUid(TEST_UID);
    request->SetFlags(std::make_shared<NotificationFlags>(ALL_REMINDER_BITS));
    auto recordNew = MakeRecord(new NotificationRequest(*request));

    sptr<NotificationSlot> slot = new NotificationSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    slot->SetReminderMode(0);
    AdvancedNotificationReminderFlagsService::GetInstance()->RecomputeSnoozeReminderFlags(recordNew,
        MakeBundle(), slot);

    EXPECT_NE(recordNew->request->GetPriorityDeviceFlags(), nullptr);
    EXPECT_EQ(recordNew->request->GetPriorityDeviceFlags()->count("headset"), 0);
}
#endif
}  // namespace Notification
}  // namespace OHOS
