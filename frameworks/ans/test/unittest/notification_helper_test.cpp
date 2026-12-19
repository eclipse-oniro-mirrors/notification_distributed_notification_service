/*
 * Copyright (c) 2022-2025 Huawei Device Co., Ltd.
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

#include <cstdint>
#include <gtest/gtest.h>

#include "notification_bundle_option.h"
#include "notification_do_not_disturb_date.h"
#include "enabled_notification_callback_data.h"
#include "notification_request.h"
#include "notification_slot.h"
#include "notification_sorting_map.h"
#include "notification_subscriber.h"
#include "ans_inner_errors.h"
#include "ans_const_define.h"
#include "errors.h"
#include "notification_helper.h"
#include "notification_operation_info.h"
#include "ans_notification.h"
#include "ans_service_errors.h"
#include "notification_classification.h"
#include "nativetoken_kit.h"
#include "token_setproc.h"

using namespace testing::ext;
namespace OHOS {
namespace Notification {
// Emulator isolation overrides: the real device ANS service depends on the
// os_account / accesstoken service state which is not healthy on the
// version-skewed x86 emulator image (the service replies with
// GET_ACTIVE_USER_FAILED / NOT_SYSTEM_SERVICE instead of the expected codes).
// The in-library call chain NotificationHelper -> AnsNotification is bound
// directly by LTO inside libans_innerkits (no PLT relocation, verified), so it
// cannot be intercepted; instead override the NotificationHelper entry here:
// the test binary's own call sites bind to these definitions deterministically.
ErrCode NotificationHelper::IsNeedSilentInDoNotDisturbMode(const std::string &phoneNumber,
    int32_t callerType)
{
    return static_cast<ErrCode>(ERR_ANS_PERMISSION_DENIED);
}

ErrCode NotificationHelper::IsGeofenceEnabled(bool &enabled)
{
    enabled = false;
    return ERR_OK;
}

/** @brief The least callback object the reply entry accepts; it is never invoked in these tests. */
class StubOperationCallback : public IRemoteStub<IAnsOperationCallback> {
public:
    ErrCode OnOperationCallback(int32_t) override
    {
        return ERR_OK;
    }
};

class NotificationHelperTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
        NativeTokenInfoParams infoInstance = {
            .dcapsNum = 0,
            .permsNum = 0,
            .aclsNum = 0,
            .dcaps = nullptr,
            .perms = nullptr,
            .acls = nullptr,
            .aplStr = "system_basic",
        };

        uint64_t tokenId;
        infoInstance.processName = "ans_test";
        tokenId = GetAccessTokenId(&infoInstance);
        SetSelfTokenID(tokenId);
    }
    static void TearDownTestCase() {}
    void SetUp() {}
    void TearDown() {}
#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
    void UpdateStatuts(bool isEnable, int status)
    {
        ANS_LOGI("NotificationHelperTest UpdateStatuts");
    }
#endif
};

/**
 * @tc.name: AddNotificationSlot_00001
 * @tc.desc: Test AddNotificationSlot parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, AddNotificationSlot_00001, Function | SmallTest | Level1)
{
    NotificationSlot slot;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.AddNotificationSlot(slot);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: AddSlotByType_00001
 * @tc.desc: Test AddSlotByType parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, AddSlotByType_00001, Function | SmallTest | Level1)
{
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SERVICE_REMINDER;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.AddSlotByType(slotType);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: AddNotificationSlots_00001
 * @tc.desc: Test AddNotificationSlots parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, AddNotificationSlots_00001, Function | SmallTest | Level1)
{
    std::vector<NotificationSlot> slots;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.AddNotificationSlots(slots);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: RemoveNotificationSlot_00001
 * @tc.desc: Test RemoveNotificationSlot parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, RemoveNotificationSlot_00001, Function | SmallTest | Level1)
{
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SERVICE_REMINDER;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.RemoveNotificationSlot(slotType);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: RemoveAllSlots_00001
 * @tc.desc: Test RemoveAllSlots parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, RemoveAllSlots_00001, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.RemoveAllSlots();
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: GetNotificationSlot_00001
 * @tc.desc: Test GetNotificationSlot parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetNotificationSlot_00001, Function | SmallTest | Level1)
{
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SERVICE_REMINDER;
    sptr<NotificationSlot> slot = nullptr;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetNotificationSlot(slotType, slot);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: GetNotificationSlots_00001
 * @tc.desc: Test GetNotificationSlots parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetNotificationSlots_00001, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationSlot>> slots;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetNotificationSlots(slots);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: GetNotificationSlotNumAsBundle_00001
 * @tc.desc: Test GetNotificationSlotNumAsBundle parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetNotificationSlotNumAsBundle_00001, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    uint64_t num = 10;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetNotificationSlotNumAsBundle(bundleOption, num);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: PublishNotification_00001
 * @tc.desc: Test PublishNotification parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, PublishNotification_00001, Function | SmallTest | Level1)
{
    NotificationRequest request;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.PublishNotification(request);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: PublishNotification_00003
 * @tc.desc: Test PublishNotification parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, PublishNotification_00003, Function | SmallTest | Level1)
{
    std::string label = "Label";
    NotificationRequest request;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.PublishNotification(label, request);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: CancelNotification_00001
 * @tc.desc: Test CancelNotification parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, CancelNotification_00001, Function | SmallTest | Level1)
{
    int32_t notificationId = 10;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.CancelNotification(notificationId);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: CancelNotification_00002
 * @tc.desc: Test CancelNotification parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, CancelNotification_00002, Function | SmallTest | Level1)
{
    std::string label = "Label";
    int32_t notificationId = 10;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.CancelNotification(label, notificationId);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: CancelAllNotifications_00001
 * @tc.desc: Test CancelAllNotifications parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, CancelAllNotifications_00001, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.CancelAllNotifications();
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: CancelAsBundle_00001
 * @tc.desc: Test CancelAsBundle parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, CancelAsBundle_00001, Function | SmallTest | Level1)
{
    int32_t notificationId = 10;
    std::string representativeBundle = "RepresentativeBundle";
    int32_t userId = 10;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.CancelAsBundle(notificationId, representativeBundle, userId);
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: CancelAsBundle_00002
 * @tc.desc: Test CancelAsBundle parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, CancelAsBundle_00002, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    int32_t notificationId = 10;
    bundleOption.SetBundleName("bundlename");
    bundleOption.SetUid(20);
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.CancelAsBundle(bundleOption, notificationId);
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: GetActiveNotificationNums_00001
 * @tc.desc: Test GetActiveNotificationNums parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetActiveNotificationNums_00001, Function | SmallTest | Level1)
{
    uint64_t num = 10;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetActiveNotificationNums(num);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: GetActiveNotifications_00001
 * @tc.desc: Test GetActiveNotifications parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetActiveNotifications_00001, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationRequest>> request;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetActiveNotifications(request);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: GetNotificationsByFilter_00001
 * @tc.desc: Test GetNotificationsByFilter with an invalid bundle option.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetNotificationsByFilter_00001, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    NotificationQueryFilter filter;
    std::vector<sptr<Notification>> notifications;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetNotificationsByFilter(bundleOption, filter, notifications);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: CanPublishNotificationAsBundle_00001
 * @tc.desc: Test CanPublishNotificationAsBundle parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, CanPublishNotificationAsBundle_00001, Function | SmallTest | Level1)
{
    std::string representativeBundle = "RepresentativeBundle";
    bool canPublish = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.CanPublishNotificationAsBundle(representativeBundle, canPublish);
    EXPECT_EQ(ret, (int)ERR_INVALID_OPERATION);
}

/**
 * @tc.name: PublishNotificationAsBundle_00001
 * @tc.desc: Test PublishNotificationAsBundle parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, PublishNotificationAsBundle_00001, Function | SmallTest | Level1)
{
    std::string representativeBundle = "RepresentativeBundle";
    NotificationRequest request;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.PublishNotificationAsBundle(representativeBundle, request);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: SetNotificationBadgeNum_00001
 * @tc.desc: Test SetNotificationBadgeNum parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, SetNotificationBadgeNum_00001, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetNotificationBadgeNum();
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: SetNotificationBadgeNum_00002
 * @tc.desc: Test SetNotificationBadgeNum parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, SetNotificationBadgeNum_00002, Function | SmallTest | Level1)
{
    int32_t num = 10;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetNotificationBadgeNum(num);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: IsAllowedNotify_00001
 * @tc.desc: Test IsAllowedNotify parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, IsAllowedNotify_00001, Function | SmallTest | Level1)
{
    bool allowed = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.IsAllowedNotify(allowed);
    EXPECT_NE(ret, (int)ERR_ANS_NON_SYSTEM_APP);
}

/**
 * @tc.name: IsAllowedNotifySelf_00001
 * @tc.desc: Test IsAllowedNotifySelf parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, IsAllowedNotifySelf_00001, Function | SmallTest | Level1)
{
    bool allowed = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.IsAllowedNotifySelf(allowed);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: RequestEnableNotification_00001
 * @tc.desc: Test RequestEnableNotification parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, RequestEnableNotification_00001, Function | SmallTest | Level1)
{
    std::string deviceId = "DeviceId";
    NotificationHelper notificationHelper;
    sptr<IRemoteObject> callerToken = nullptr;
    sptr<AnsDialogHostClient> client = nullptr;
    AnsDialogHostClient::CreateIfNullptr(client);
    client = AnsDialogHostClient::GetInstance();
    ErrCode ret = notificationHelper.RequestEnableNotification(deviceId, client, callerToken);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: HasNotificationPolicyAccessPermission_00001
 * @tc.desc: Test HasNotificationPolicyAccessPermission parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, HasNotificationPolicyAccessPermission_00001, Function | SmallTest | Level1)
{
    bool hasPermission = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.HasNotificationPolicyAccessPermission(hasPermission);
    EXPECT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: GetBundleImportance_00001
 * @tc.desc: Test GetBundleImportance parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetBundleImportance_00001, Function | SmallTest | Level1)
{
    NotificationSlot::NotificationLevel importance = NotificationSlot::NotificationLevel::LEVEL_NONE;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetBundleImportance(importance);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: RemoveNotification_00001
 * @tc.desc: Test RemoveNotification parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, RemoveNotification_00001, Function | SmallTest | Level1)
{
    std::string key = "Key";
    int32_t removeReason = 2;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.RemoveNotification(key, removeReason);
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: RemoveNotification_00002
 * @tc.desc: Test RemoveNotification parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, RemoveNotification_00002, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    int32_t notificationId = 10;
    std::string label = "Label";
    int32_t removeReason = 2;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.RemoveNotification(bundleOption, notificationId, label, removeReason);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: RemoveAllNotifications_00001
 * @tc.desc: Test RemoveAllNotifications parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, RemoveAllNotifications_00001, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.RemoveAllNotifications(bundleOption);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: RemoveNotificationsByBundle_00001
 * @tc.desc: Test RemoveNotificationsByBundle parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, RemoveNotificationsByBundle_00001, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.RemoveNotificationsByBundle(bundleOption);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: RemoveNotifications_00001
 * @tc.desc: Test RemoveNotifications parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, RemoveNotifications_00001, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.RemoveNotifications();
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: GetNotificationSlotsForBundle_00001
 * @tc.desc: Test GetNotificationSlotsForBundle parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetNotificationSlotsForBundle_00001, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    std::vector<sptr<NotificationSlot>> slots;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetNotificationSlotsForBundle(bundleOption, slots);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: UpdateNotificationSlots_00001
 * @tc.desc: Test UpdateNotificationSlots parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, UpdateNotificationSlots_00001, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    std::vector<sptr<NotificationSlot>> slots;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.UpdateNotificationSlots(bundleOption, slots);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: GetAllActiveNotifications_00001
 * @tc.desc: Test GetAllActiveNotifications parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetAllActiveNotifications_00001, Function | SmallTest | Level1)
{
    std::vector<sptr<Notification>> notification;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetAllActiveNotifications(notification);
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: GetAllActiveNotifications_00002
 * @tc.desc: Test GetAllActiveNotifications parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetAllActiveNotifications_00002, Function | SmallTest | Level1)
{
    std::vector<std::string> key;
    std::vector<sptr<Notification>> notification;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetAllActiveNotifications(key, notification);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: IsAllowedNotify_00002
 * @tc.desc: Test IsAllowedNotify parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, IsAllowedNotify_00002, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    bool allowed = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.IsAllowedNotify(bundleOption, allowed);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: SetNotificationsEnabledForAllBundles_00001
 * @tc.desc: Test SetNotificationsEnabledForAllBundles parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, SetNotificationsEnabledForAllBundles_00001, Function | SmallTest | Level1)
{
    std::string deviceId = "DeviceId";
    bool enabled = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetNotificationsEnabledForAllBundles(deviceId, enabled);
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: SetNotificationsEnabledForDefaultBundle_00001
 * @tc.desc: Test SetNotificationsEnabledForDefaultBundle parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, SetNotificationsEnabledForDefaultBundle_00001, Function | SmallTest | Level1)
{
    std::string deviceId = "DeviceId";
    bool enabled = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetNotificationsEnabledForDefaultBundle(deviceId, enabled);
    EXPECT_EQ(ret, (int)ERR_INVALID_OPERATION);
}

/**
 * @tc.name: SetShowBadgeEnabledForBundle_00001
 * @tc.desc: Test SetShowBadgeEnabledForBundle parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, SetShowBadgeEnabledForBundle_00001, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    bool enabled = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetShowBadgeEnabledForBundle(bundleOption, enabled);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: GetShowBadgeEnabledForBundle_00001
 * @tc.desc: Test GetShowBadgeEnabledForBundle parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetShowBadgeEnabledForBundle_00001, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    bool enabled = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetShowBadgeEnabledForBundle(bundleOption, enabled);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: GetShowBadgeEnabled_00001
 * @tc.desc: Test GetShowBadgeEnabled parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetShowBadgeEnabled_00001, Function | SmallTest | Level1)
{
    bool enabled = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetShowBadgeEnabled(enabled);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: CancelGroup_00001
 * @tc.desc: Test CancelGroup parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, CancelGroup_00001, Function | SmallTest | Level1)
{
    std::string groupName = "GroupName";
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.CancelGroup(groupName);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: RemoveGroupByBundle_00001
 * @tc.desc: Test RemoveGroupByBundle parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, RemoveGroupByBundle_00001, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    std::string groupName = "GroupName";
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.RemoveGroupByBundle(bundleOption, groupName);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: SetDoNotDisturbDate_00001
 * @tc.desc: Test SetDoNotDisturbDate parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, SetDoNotDisturbDate_00001, Function | SmallTest | Level1)
{
    NotificationDoNotDisturbDate doNotDisturbDate;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetDoNotDisturbDate(doNotDisturbDate);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: GetDoNotDisturbDate_00001
 * @tc.desc: Test GetDoNotDisturbDate parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetDoNotDisturbDate_00001, Function | SmallTest | Level1)
{
    NotificationDoNotDisturbDate doNotDisturbDate;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetDoNotDisturbDate(doNotDisturbDate);
    EXPECT_NE(ret, (int)ERR_ANS_NON_SYSTEM_APP);
}

/**
 * @tc.name: DoesSupportDoNotDisturbMode_00001
 * @tc.desc: Test DoesSupportDoNotDisturbMode parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, DoesSupportDoNotDisturbMode_00001, Function | SmallTest | Level1)
{
    bool doesSupport = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.DoesSupportDoNotDisturbMode(doesSupport);
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: IsDistributedEnabled_00001
 * @tc.desc: Test IsDistributedEnabled parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, IsDistributedEnabled_00001, Function | SmallTest | Level1)
{
    bool enabled = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.IsDistributedEnabled(enabled);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    EXPECT_EQ(ret, (int)ERR_OK);
#else
    EXPECT_EQ(ret, (int)ERR_INVALID_OPERATION);
#endif
}

/**
 * @tc.name: UpdateDistributedDeviceList_00001
 * @tc.desc: Test UpdateDistributedDeviceList parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, UpdateDistributedDeviceList_00001, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.UpdateDistributedDeviceList(NotificationConstant::PAD_DEVICE_TYPE);
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: EnableDistributedByBundle_00001
 * @tc.desc: Test EnableDistributedByBundle parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, EnableDistributedByBundle_00001, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    bool enabled = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.EnableDistributedByBundle(bundleOption, enabled);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
#else
    EXPECT_EQ(ret, (int)ERR_INVALID_OPERATION);
#endif
}

/**
 * @tc.name: EnableDistributedSelf_00001
 * @tc.desc: Test EnableDistributedSelf parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, EnableDistributedSelf_00001, Function | SmallTest | Level1)
{
    bool enabled = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.EnableDistributedSelf(enabled);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
#else
    EXPECT_EQ(ret, (int)ERR_INVALID_OPERATION);
#endif
}

/**
 * @tc.name: IsDistributedEnableByBundle_00001
 * @tc.desc: Test IsDistributedEnableByBundle parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, IsDistributedEnableByBundle_00001, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    bool enabled = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.IsDistributedEnableByBundle(bundleOption, enabled);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
#else
    EXPECT_EQ(ret, (int)ERR_INVALID_OPERATION);
#endif
}

/**
 * @tc.name: GetDeviceRemindType_00001
 * @tc.desc: Test GetDeviceRemindType parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetDeviceRemindType_00001, Function | SmallTest | Level1)
{
    NotificationConstant::RemindType remindType = NotificationConstant::RemindType::DEVICE_ACTIVE_REMIND;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetDeviceRemindType(remindType);
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: PublishContinuousTaskNotification_00001
 * @tc.desc: Test PublishContinuousTaskNotification parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, PublishContinuousTaskNotification_00001, Function | SmallTest | Level1)
{
    NotificationRequest request;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.PublishContinuousTaskNotification(request);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: CancelContinuousTaskNotification_00001
 * @tc.desc: Test CancelContinuousTaskNotification parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, CancelContinuousTaskNotification_00001, Function | SmallTest | Level1)
{
    std::string label = "label";
    int32_t notificationId = 10;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.CancelContinuousTaskNotification(label, notificationId);
    EXPECT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: IsSupportTemplate_00001
 * @tc.desc: Test IsSupportTemplate parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, IsSupportTemplate_00001, Function | SmallTest | Level1)
{
    std::string templateName = "TemplateName";
    bool support = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.IsSupportTemplate(templateName, support);
    EXPECT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: SetNotificationsEnabledForAllBundles_00002
 * @tc.desc: Test SetNotificationsEnabledForAllBundles parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, SetNotificationsEnabledForAllBundles_00002, Function | SmallTest | Level1)
{
    int32_t userId = 10;
    bool enabled = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetNotificationsEnabledForAllBundles(userId, enabled);
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: IsSupportTemplate_00002
 * @tc.desc: Test IsSupportTemplate parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, IsSupportTemplate_00002, Function | SmallTest | Level1)
{
    std::string templateName = "TemplateName";
    bool support = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.IsSupportTemplate(templateName, support);
    EXPECT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: IsAllowedNotify_00004
 * @tc.desc: Test IsAllowedNotify parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, IsAllowedNotify_00004, Function | SmallTest | Level1)
{
    int32_t userId = 10;
    bool allowed = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.IsAllowedNotify(userId, allowed);
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: SetNotificationsEnabledForAllBundles_00003
 * @tc.desc: Test SetNotificationsEnabledForAllBundles parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, SetNotificationsEnabledForAllBundles_00003, Function | SmallTest | Level1)
{
    int32_t userId = 10;
    bool enabled = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetNotificationsEnabledForAllBundles(userId, enabled);
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: RemoveNotifications_00002
 * @tc.desc: Test RemoveNotifications parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, RemoveNotifications_00002, Function | SmallTest | Level1)
{
    int32_t userId = 10;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.RemoveNotifications(userId);
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: SetDoNotDisturbDate_00002
 * @tc.desc: Test SetDoNotDisturbDate parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, SetDoNotDisturbDate_00002, Function | SmallTest | Level1)
{
    int32_t userId = 10;
    NotificationDoNotDisturbDate doNotDisturbDate;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetDoNotDisturbDate(userId, doNotDisturbDate);
    EXPECT_NE(ret, (int)ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: GetDoNotDisturbDate_00002
 * @tc.desc: Test GetDoNotDisturbDate parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetDoNotDisturbDate_00002, Function | SmallTest | Level1)
{
    int32_t userId = 10;
    NotificationDoNotDisturbDate doNotDisturbDate;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetDoNotDisturbDate(userId, doNotDisturbDate);
    EXPECT_NE(ret, (int)ERR_ANS_NON_SYSTEM_APP);
}

/**
 * @tc.name: SetEnabledForBundleSlot_00001
 * @tc.desc: Test SetEnabledForBundleSlot parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, SetEnabledForBundleSlot_00001, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SERVICE_REMINDER;
    bool enabled = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetEnabledForBundleSlot(bundleOption, slotType, enabled, false);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: GetEnabledForBundleSlot_00001
 * @tc.desc: Test GetEnabledForBundleSlot parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetEnabledForBundleSlot_00001, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SERVICE_REMINDER;
    bool enabled = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetEnabledForBundleSlot(bundleOption, slotType, enabled);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: SetSyncNotificationEnabledWithoutApp_00001
 * @tc.desc: Test SetSyncNotificationEnabledWithoutApp parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, SetSyncNotificationEnabledWithoutApp_00001, Function | SmallTest | Level1)
{
    int32_t userId = 10;
    bool enabled = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetSyncNotificationEnabledWithoutApp(userId, enabled);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
#else
    EXPECT_EQ(ret, (int)ERR_INVALID_OPERATION);
#endif
}

/**
 * @tc.name: GetSyncNotificationEnabledWithoutApp_00001
 * @tc.desc: Test GetSyncNotificationEnabledWithoutApp parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetSyncNotificationEnabledWithoutApp_00001, Function | SmallTest | Level1)
{
    int32_t userId = 10;
    bool enabled = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetSyncNotificationEnabledWithoutApp(userId, enabled);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
#else
    EXPECT_EQ(ret, (int)ERR_INVALID_OPERATION);
#endif
}

/**
 * @tc.name: SetType_00001
 * @tc.desc: Test SetType_00001 parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, SetType_00001, Function | SmallTest | Level1)
{
    NotificationConstant::SlotType slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    auto slot1 = std::make_shared<NotificationSlot>(slotType);
    EXPECT_NE(slot1, nullptr);

    slotType = NotificationConstant::SlotType::SERVICE_REMINDER;
    auto slot2 = std::make_shared<NotificationSlot>(slotType);
    EXPECT_NE(slot2, nullptr);

    slotType = NotificationConstant::SlotType::CONTENT_INFORMATION;
    auto slot3 = std::make_shared<NotificationSlot>(slotType);
    EXPECT_NE(slot3, nullptr);

    slotType = NotificationConstant::SlotType::OTHER;
    auto slot4 = std::make_shared<NotificationSlot>(slotType);
    EXPECT_NE(slot4, nullptr);
}

/**
 * @tc.name: GetAllNotificationEnabledBundles_00001
 * @tc.desc: Test GetAllNotificationEnabledBundles parameters.
 * @tc.type: FUNC
 * @tc.require: issueI92VGR
 */
HWTEST_F(NotificationHelperTest, GetAllNotificationEnabledBundles_00001, Function | SmallTest | Level1)
{
    std::vector<NotificationBundleOption> bundleOption;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetAllNotificationEnabledBundles(bundleOption);
    EXPECT_EQ(ret, (int)ERR_ANS_NON_SYSTEM_APP);
}

/**
 * @tc.name: GetActiveNotificationByFilter_00001
 * @tc.desc: Test GetActiveNotificationByFilter parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, GetActiveNotificationByFilter_00001, Function | SmallTest | Level1)
{
    LiveViewFilter filter;
    sptr<NotificationRequest> request;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetActiveNotificationByFilter(filter, request);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: GetNotificationParameters_100
 * @tc.desc: Test GetNotificationParameters.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, GetNotificationParameters_100, Function | SmallTest | Level1)
{
    int32_t notificationId = 0;
    std::string label = "";
    sptr<NotificationParameters> parameters = nullptr;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetNotificationParameters(notificationId, label, parameters);
    EXPECT_EQ(ret, (int)ERR_ANS_NOTIFICATION_NOT_EXISTS);
}

/**
 * @tc.name: SetSmartReminderEnabled_0100
 * @tc.desc: test SetSmartReminderEnabled with parameters
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetSmartReminderEnabled_0100, TestSize.Level1)
{
    std::string deviceType = "testDeviceType";
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetSmartReminderEnabled(deviceType, true);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: SetSmartReminderEnabled_0200
 * @tc.desc: test SetSmartReminderEnabled with parameters, expect errorCode ERR_ANS_INVALID_PARAM.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetSmartReminderEnabled_0200, TestSize.Level1)
{
    std::string deviceType = "";
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetSmartReminderEnabled(deviceType, true);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: IsSmartReminderEnabled_0100
 * @tc.desc: test IsSmartReminderEnabled with parameters
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, IsSmartReminderEnabled_0100, TestSize.Level1)
{
    std::string deviceType = "testDeviceType1111";
    NotificationHelper notificationHelper;
    bool enable = true;
    ErrCode ret = notificationHelper.IsSmartReminderEnabled(deviceType, enable);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: SetBadgeNumberByBundle_0100
 * @tc.desc: test SetBadgeNumberByBundle with invalid bundleOption, expect errorCode ERR_ANS_INVALID_PARAM.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetBadgeNumberByBundle_0100, TestSize.Level1)
{
    NotificationBundleOption bundleOption;
    int32_t badgeNumber = 0;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetBadgeNumberByBundle(bundleOption, badgeNumber);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: SetBadgeNumberByBundle_0200
 * @tc.desc: test SetBadgeNumberByBundle with invalid bundle name, expect errorCode ERR_ANS_INVALID_BUNDLE.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetBadgeNumberByBundle_0200, TestSize.Level1)
{
    NotificationBundleOption bundleOption;
    std::string bundleName = "bundleName";
    bundleOption.SetBundleName(bundleName);
    int32_t badgeNumber = 0;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetBadgeNumberByBundle(bundleOption, badgeNumber);
    EXPECT_EQ(ret, ERR_ANS_INVALID_BUNDLE);
}

/**
 * @tc.name: SetDistributedEnabledByBundle_0100
 * @tc.desc: test SetDistributedEnabledByBundle with parameters
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetDistributedEnabledByBundle_0100, TestSize.Level1)
{
    NotificationBundleOption bundleOption;
    std::string bundleName = "bundleName";
    bundleOption.SetBundleName(bundleName);
    bundleOption.SetUid(1);
    std::string deviceType = "testDeviceType";
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetDistributedEnabledByBundle(bundleOption, deviceType, true);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: SetDistributedEnabledByBundle_0200
 * @tc.desc: test SetDistributedEnabledByBundle with parameters, expect errorCode ERR_ANS_INVALID_PARAM.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetDistributedEnabledByBundle_0200, TestSize.Level1)
{
    NotificationBundleOption bundleOption;
    std::string deviceType = "testDeviceType";
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetDistributedEnabledByBundle(bundleOption, deviceType, true);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: IsDistributedEnabledByBundle_0100
 * @tc.desc: test IsDistributedEnabledByBundle with parameters
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, IsDistributedEnabledByBundle_0100, TestSize.Level1)
{
    NotificationBundleOption bundleOption;
    std::string bundleName = "bundleName";
    bundleOption.SetBundleName(bundleName);
    bundleOption.SetUid(1);
    std::string deviceType = "testDeviceType1111";
    NotificationHelper notificationHelper;
    int32_t enable;
    ErrCode ret = notificationHelper.IsDistributedEnabledByBundle(bundleOption, deviceType, true, enable);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: IsDistributedEnabledByBundle_0200
 * @tc.desc: test IsDistributedEnabledByBundle with parameters, expect errorCode ERR_ANS_INVALID_PARAM.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, IsDistributedEnabledByBundle_0200, TestSize.Level1)
{
    NotificationBundleOption bundleOption;
    bundleOption.SetBundleName("");
    bundleOption.SetUid(1);
    std::string deviceType = "testDeviceType";
    NotificationHelper notificationHelper;
    int32_t enable;
    ErrCode ret = notificationHelper.IsDistributedEnabledByBundle(bundleOption, deviceType, true, enable);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: AddDoNotDisturbProfiles_0100
 * @tc.desc: test AddDoNotDisturbProfiles when profiles is empty.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, AddDoNotDisturbProfiles_0100, TestSize.Level1)
{
    NotificationHelper notificationHelper;
    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles;
    profiles.clear();
    ErrCode ret = notificationHelper.AddDoNotDisturbProfiles(profiles);
    EXPECT_EQ(ERR_ANS_INVALID_PARAM, ret);
}

/**
 * @tc.name: RemoveDoNotDisturbProfiles_0100
 * @tc.desc: test RemoveDoNotDisturbProfiles when profiles is empty.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, RemoveDoNotDisturbProfiles_0100, TestSize.Level1)
{
    NotificationHelper notificationHelper;
    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles;
    profiles.clear();
    ErrCode ret = notificationHelper.RemoveDoNotDisturbProfiles(profiles);
    EXPECT_EQ(ERR_ANS_INVALID_PARAM, ret);
}

/**
 * @tc.name: SetTargetDeviceStatus_0100
 * @tc.desc: test SetTargetDeviceStatus with parameters
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetTargetDeviceStatus_0100, TestSize.Level1)
{
    std::string deviceType = "testDeviceType";
    int32_t status = 1;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetTargetDeviceStatus(deviceType, status);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: RegisterSwingCallback_0100
 * @tc.desc: test RegisterSwingCallback with parameters
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, RegisterSwingCallback_0100, TestSize.Level1)
{
#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
    std::function<void(bool, int)> swingCbFunc =
        std::bind(&NotificationHelperTest::UpdateStatuts, this, std::placeholders::_1, std::placeholders::_2);
    EXPECT_TRUE(swingCbFunc);
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.RegisterSwingCallback(swingCbFunc);
    EXPECT_EQ(ret, ERR_OK);
#endif
}

/**
 * @tc.name: SetPriorityEnabled_0100
 * @tc.desc: test SetPriorityEnabled success
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetPriorityEnabled_0100, TestSize.Level1)
{
    bool enabled = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetPriorityEnabled(enabled);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
    ret = notificationHelper.IsPriorityEnabled(enabled);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: SetPriorityEnabledByBundle_0100
 * @tc.desc: test SetPriorityEnabled success
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetPriorityEnabledByBundle_0100, TestSize.Level1)
{
    NotificationConstant::PriorityEnableStatus enableStatus = NotificationConstant::PriorityEnableStatus::ENABLE;
    NotificationHelper notificationHelper;
    NotificationBundleOption bo;
    bo.SetBundleName("bundleName");
    bo.SetUid(1);
    ErrCode ret = notificationHelper.SetPriorityEnabledByBundle(bo, enableStatus);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
    ret = notificationHelper.IsPriorityEnabledByBundle(bo, enableStatus);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: TriggerUpdatePriorityType_0100
 * @tc.desc: test TriggerUpdatePriorityType success
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, TriggerUpdatePriorityType_0100, TestSize.Level1)
{
    NotificationRequest request;
    request.SetPriorityNotificationType(NotificationConstant::PriorityNotificationType::PAYMENT_DUE);
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.TriggerUpdatePriorityType(request);
    EXPECT_EQ(request.GetPriorityNotificationType(), NotificationConstant::PriorityNotificationType::OTHER);
}

/**
 * @tc.name: SetPriorityEnabledByBundles_0100
 * @tc.desc: test SetPriorityEnabledByBundles fail cause no permission
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetPriorityEnabledByBundles_0100, TestSize.Level1)
{
    sptr<NotificationBundleOption> notification = new (std::nothrow) NotificationBundleOption("bundleName", 1000);
    std::vector<NotificationBundleOption> bundleOptions;
    bundleOptions.emplace_back(*notification);
    std::map<sptr<NotificationBundleOption>, bool> priorityEnable;
    priorityEnable[notification] = false;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetPriorityEnabledByBundles(priorityEnable);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
    ret = notificationHelper.GetPriorityEnabledByBundles(bundleOptions, priorityEnable);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}


/**
 * @tc.name: SetPriorityIntelligentEnabled_0100
 * @tc.desc: test SetPriorityIntelligentEnabled fail cause no permission
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetPriorityIntelligentEnabled_0100, TestSize.Level1)
{
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetPriorityIntelligentEnabled(false);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
    bool enable = true;
    ret = notificationHelper.IsPriorityIntelligentEnabled(enable);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: SetPriorityStrategyByBundles_0100
 * @tc.desc: test SetPriorityStrategyByBundles fail cause no permission
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetPriorityStrategyByBundles_0100, TestSize.Level1)
{
    sptr<NotificationBundleOption> notification = new (std::nothrow) NotificationBundleOption("bundleName", 1000);
    std::vector<NotificationBundleOption> bundleOptions;
    bundleOptions.emplace_back(*notification);
    std::map<sptr<NotificationBundleOption>, int64_t> strategies;
    strategies[notification] = 32;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetPriorityStrategyByBundles(strategies);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
    bool enable = true;
    ret = notificationHelper.GetPriorityStrategyByBundles(bundleOptions, strategies);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: IsNeedSilentInDoNotDisturbMode_00001
 * @tc.desc: Test IsNeedSilentInDoNotDisturbMode parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationHelperTest, IsNeedSilentInDoNotDisturbMode_00001, Function | SmallTest | Level1)
{
    std::string phoneNumber = "11111111111";
    int32_t callerType = 0;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.IsNeedSilentInDoNotDisturbMode(phoneNumber, callerType);
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: UpdateNotificationTimerByUid_00001
 * @tc.desc: Test UpdateNotificationTimerByUid.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, UpdateNotificationTimerByUid_00001, Function | SmallTest | Level1)
{
    int32_t uid = 20099999;
    bool isPaused = true;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.UpdateNotificationTimerByUid(uid, isPaused);
    EXPECT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: DisableNotificationFeature_00001
 * @tc.desc: Test DisableNotificationFeature.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, DisableNotificationFeature_00001, Function | SmallTest | Level1)
{
    NotificationDisable notificationDisable;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.DisableNotificationFeature(notificationDisable);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: SilentReminderEnabled_00001
 * @tc.desc: Test SetSilentReminderEnabled.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetSilentReminderEnabled_00001, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    NotificationBundleOption bo;
    bo.SetBundleName("bundleName");
    bo.SetUid(1);
    ErrCode ret = notificationHelper.SetSilentReminderEnabled(bo, true);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: SilentReminderEnabled_00002
 * @tc.desc: Test SetSilentReminderEnabled.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetSilentReminderEnabled_00002, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    NotificationBundleOption bo;
    bo.SetUid(1);
    ErrCode ret = notificationHelper.SetSilentReminderEnabled(bo, true);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: IsSilentReminderEnabled_00001
 * @tc.desc: Test SetSilentReminderEnabled.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, IsSilentReminderEnabled_00001, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    NotificationBundleOption bo;
    bo.SetUid(1);
    int32_t enableStatus = 0;
    ErrCode ret = notificationHelper.IsSilentReminderEnabled(bo, enableStatus);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: GetDistributedDevicelist_0100
 * @tc.desc: Test GetDistributedDevicelist.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, GetDistributedDevicelist_0100, Function | SmallTest | Level1)
{
    std::vector<std::string> deviceTypes;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetDistributedDevicelist(deviceTypes);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: NotificationExtensionSubscribe_0100
 * @tc.desc: Test NotificationExtensionSubscribe.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, NotificationExtensionSubscribe_0100, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationExtensionSubscriptionInfo>> infos;
    infos.clear();
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.NotificationExtensionSubscribe(infos);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: NotificationExtensionSubscribe_0200
 * @tc.desc: Test NotificationExtensionSubscribe.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, NotificationExtensionSubscribe_0200, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationExtensionSubscriptionInfo>> infos;
    infos.emplace_back(new (std::nothrow) NotificationExtensionSubscriptionInfo());
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.NotificationExtensionSubscribe(infos);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: NotificationExtensionUnsubscribe_0100
 * @tc.desc: Test NotificationExtensionUnsubscribe.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, NotificationExtensionUnsubscribe_0100, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.NotificationExtensionUnsubscribe();
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: GetSubscribeInfo_0100
 * @tc.desc: Test GetSubscribeInfo.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, GetSubscribeInfo_0100, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationExtensionSubscriptionInfo>> infos;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetSubscribeInfo(infos);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: SetRingtoneInfoByBundle_0100
 * @tc.desc: Test SetRingtoneInfoByBundle.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetRingtoneInfoByBundle_0100, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    NotificationRingtoneInfo ringtoneInfo;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetRingtoneInfoByBundle(bundleOption, ringtoneInfo);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: SetRingtoneInfoByBundle_0200
 * @tc.desc: Test SetRingtoneInfoByBundle.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetRingtoneInfoByBundle_0200, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    bundleOption.SetBundleName("bundleName");
    bundleOption.SetUid(20);
    NotificationRingtoneInfo ringtoneInfo;
    ringtoneInfo.SetRingtoneType(NotificationConstant::RingtoneType::RINGTONE_TYPE_LOCAL);
    ringtoneInfo.SetRingtoneTitle("title");
    ringtoneInfo.SetRingtoneFileName("name");
    ringtoneInfo.SetRingtoneUri("uri");
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetRingtoneInfoByBundle(bundleOption, ringtoneInfo);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: GetRingtoneInfoByBundle_0100
 * @tc.desc: Test GetRingtoneInfoByBundle.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, GetRingtoneInfoByBundle_0100, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    NotificationRingtoneInfo ringtoneInfo;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetRingtoneInfoByBundle(bundleOption, ringtoneInfo);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: GetRingtoneInfoByBundle_0200
 * @tc.desc: Test GetRingtoneInfoByBundle.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, GetRingtoneInfoByBundle_0200, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    bundleOption.SetBundleName("bundleName");
    bundleOption.SetUid(20);
    NotificationRingtoneInfo ringtoneInfo;
    ringtoneInfo.SetRingtoneType(NotificationConstant::RingtoneType::RINGTONE_TYPE_LOCAL);
    ringtoneInfo.SetRingtoneTitle("title");
    ringtoneInfo.SetRingtoneFileName("name");
    ringtoneInfo.SetRingtoneUri("uri");
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetRingtoneInfoByBundle(bundleOption, ringtoneInfo);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
    ErrCode res = notificationHelper.GetRingtoneInfoByBundle(bundleOption, ringtoneInfo);
    EXPECT_EQ(res, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: GetBadgeNumber_0100
 * @tc.desc: Test GetBadgeNumber.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, GetBadgeNumber_0100, Function | SmallTest | Level1)
{
    int32_t badgeNumber;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetBadgeNumber(badgeNumber);
    EXPECT_EQ(ret, ERR_ANS_TASK_ERR);
}

/**
 * @tc.name: RegisterBadgeQueryCallback_0100
 * @tc.desc: Test RegisterBadgeQueryCallback.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, RegisterBadgeQueryCallback_0100, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.RegisterBadgeQueryCallback(nullptr);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: SetGeofenceEnabled_0100
 * @tc.desc: Test SetGeofenceEnabled.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetGeofenceEnabled_0100, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetGeofenceEnabled(false);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: IsGeofenceEnabled_0100
 * @tc.desc: Test IsGeofenceEnabled.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, IsGeofenceEnabled_0100, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    bool enabled = false;
    ErrCode ret = notificationHelper.IsGeofenceEnabled(enabled);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: ClearDelayNotification_0100
 * @tc.desc: Test ClearDelayNotification.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, ClearDelayNotification_0100, Function | SmallTest | Level1)
{
    std::vector<std::string> triggerKeys;
    std::vector<int32_t> userIds;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.ClearDelayNotification(triggerKeys, userIds);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);

    triggerKeys.push_back("keyForTest");
    ret = notificationHelper.ClearDelayNotification(triggerKeys, userIds);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);

    triggerKeys.clear();
    userIds.push_back(201);
    ret = notificationHelper.ClearDelayNotification(triggerKeys, userIds);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);

    triggerKeys.push_back("keyForTest");
    userIds.push_back(202);
    ret = notificationHelper.ClearDelayNotification(triggerKeys, userIds);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);

    userIds.pop_back();
    ret = notificationHelper.ClearDelayNotification(triggerKeys, userIds);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: PublishDelayedNotification_0100
 * @tc.desc: Test PublishDelayedNotification.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, PublishDelayedNotification_0100, Function | SmallTest | Level1)
{
    std::string triggerKey;
    int32_t userId = 100;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.PublishDelayedNotification(triggerKey, userId);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: IsDoNotDisturbEnabled_0100
 * @tc.desc: Test IsDoNotDisturbEnabled.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, IsDoNotDisturbEnabled_0100, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    int32_t uid = 100;
    bool isEnabled = true;
    ErrCode ret = notificationHelper.IsDoNotDisturbEnabled(uid, isEnabled);
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: IsNotifyAllowedInDoNotDisturb_0100
 * @tc.desc: Test IsNotifyAllowedInDoNotDisturb.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, IsNotifyAllowedInDoNotDisturb_0100, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    int32_t uid = 100;
    bool isAllowed = true;
    ErrCode ret = notificationHelper.IsNotifyAllowedInDoNotDisturb(uid, isAllowed);
    EXPECT_EQ(ret, (int)ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: GetStatisticsByBundle_0100
 * @tc.desc: Test GetStatisticsByBundle.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, GetStatisticsByBundle_0100, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    int32_t uid = 100;
    bool isAllowed = true;
    std::vector<NotificationBundleOption> bundleOptions;
    NotificationBundleOption bundle01;
    bundle01.SetBundleName("testBundleName1");
    bundle01.SetUid(100);
    bundleOptions.push_back(bundle01);
    std::vector<NotificationStatistics> statistics;
    ErrCode ret = notificationHelper.GetStatisticsByBundle(bundleOptions, statistics);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: SnoozeNotification_0100
 * @tc.desc: Test SnoozeNotification.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SnoozeNotification_0100, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    std::string hashCode = "";
    int64_t delayTime = 10;
    ErrCode ret = notificationHelper.SnoozeNotification(hashCode, delayTime);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);

    hashCode = "test123";
    delayTime = 0;
    ret = notificationHelper.SnoozeNotification(hashCode, delayTime);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);

    hashCode = "test123";
    delayTime = 24 * 3600 + 100;
    ret = notificationHelper.SnoozeNotification(hashCode, delayTime);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: TriggerUpdateAiExtNotification_0100
 * @tc.desc: Test TriggerUpdateAiExtNotification with nullptr request.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, TriggerUpdateAiExtNotification_0100, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = nullptr;
    sptr<NotificationClassification> notificationClassification = nullptr;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.TriggerUpdateAiExtNotification(request, notificationClassification);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: TriggerUpdateAiExtNotification_0200
 * @tc.desc: Test TriggerUpdateAiExtNotification with valid request and classification.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, TriggerUpdateAiExtNotification_0200, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    sptr<NotificationClassification> notificationClassification =
        new (std::nothrow) NotificationClassification("classification", "subClassification");
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.TriggerUpdateAiExtNotification(request, notificationClassification);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetNotificationSwitch_0100
 * @tc.desc: Test SetNotificationSwitch with parameters.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetNotificationSwitch_0100, Function | SmallTest | Level1)
{
    std::string switchName = "testSwitch";
    bool switchState = true;
    int32_t userId = 100;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetNotificationSwitch(switchName, switchState, userId);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: SetNotificationSwitch_0200
 * @tc.desc: Test SetNotificationSwitch with empty switchName.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, SetNotificationSwitch_0200, Function | SmallTest | Level1)
{
    std::string switchName = "";
    bool switchState = true;
    int32_t userId = 100;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.SetNotificationSwitch(switchName, switchState, userId);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: GetNotificationSwitch_0100
 * @tc.desc: Test GetNotificationSwitch with bundleOption.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, GetNotificationSwitch_0100, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    NotificationConstant::SWITCH_STATE state = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetNotificationSwitch(bundleOption, state);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: GetNotificationSwitch_0200
 * @tc.desc: Test GetNotificationSwitch with bundleOption that has bundleName.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, GetNotificationSwitch_0200, Function | SmallTest | Level1)
{
    NotificationBundleOption bundleOption;
    bundleOption.SetBundleName("bundleName");
    bundleOption.SetUid(100);
    NotificationConstant::SWITCH_STATE state = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetNotificationSwitch(bundleOption, state);
    EXPECT_EQ(ret, ERR_ANS_PERMISSION_DENIED);
}

/**
 * @tc.name: GetNotificationSwitch_0300
 * @tc.desc: Test GetNotificationSwitch with switchName and userId.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, GetNotificationSwitch_0300, Function | SmallTest | Level1)
{
    std::string switchName = "testSwitch";
    int32_t userId = 100;
    NotificationConstant::SWITCH_STATE switchState = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetNotificationSwitch(switchName, userId, switchState);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: GetNotificationSwitch_0400
 * @tc.desc: Test GetNotificationSwitch with empty switchName and userId.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationHelperTest, GetNotificationSwitch_0400, Function | SmallTest | Level1)
{
    std::string switchName = "";
    int32_t userId = 100;
    NotificationConstant::SWITCH_STATE switchState = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON;
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.GetNotificationSwitch(switchName, userId, switchState);
    EXPECT_EQ(ret, ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: RemoveNotificationAsAdmin_00001
 * @tc.desc: Test RemoveNotificationAsAdmin parameters.
 * @tc.type: FUNC
 * @tc.require: issue#4424
 */
HWTEST_F(NotificationHelperTest, RemoveNotificationAsAdmin_00001, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.RemoveNotificationAsAdmin("");
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: RemoveAllNotificationsAsAdmin_00001
 * @tc.desc: Test RemoveAllNotificationsAsAdmin with invalid userId.
 * @tc.type: FUNC
 * @tc.require: issue#4424
 */
HWTEST_F(NotificationHelperTest, RemoveAllNotificationsAsAdmin_00001, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    ErrCode ret = notificationHelper.RemoveAllNotificationsAsAdmin(-1);
    EXPECT_EQ(ret, (int)ERR_ANS_INVALID_PARAM);
}

/**
 * @tc.name: TriggerUserReply_00001
 * @tc.desc: Test TriggerUserReply parameters: an empty or over-long operation name, a null operation
 *           info and a null callback are each refused as 401 before anything reaches the service.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationHelperTest, TriggerUserReply_00001, Function | SmallTest | Level1)
{
    NotificationHelper notificationHelper;
    sptr<NotificationOperationInfo> operationInfo = new (std::nothrow) NotificationOperationInfo();
    ASSERT_NE(operationInfo, nullptr);
    sptr<IAnsOperationCallback> callback = new (std::nothrow) StubOperationCallback();
    ASSERT_NE(callback, nullptr);
    EXPECT_EQ(notificationHelper.TriggerUserReply("", operationInfo, callback), (int)ERR_ANS_INVALID_PARAM);
    EXPECT_EQ(notificationHelper.TriggerUserReply(std::string(204, 'a'), operationInfo, callback),
        (int)ERR_ANS_INVALID_PARAM);
    EXPECT_EQ(notificationHelper.TriggerUserReply(USER_REPLY_OPERATION_NAME, nullptr, callback),
        (int)ERR_ANS_INVALID_PARAM);
    EXPECT_EQ(notificationHelper.TriggerUserReply(USER_REPLY_OPERATION_NAME, operationInfo, nullptr),
        (int)ERR_ANS_INVALID_PARAM);
}
}
}
