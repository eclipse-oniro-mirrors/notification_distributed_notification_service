/*
 * Copyright (c) 2023-2025 Huawei Device Co., Ltd.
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
#define private public
#define protected public
#include "notification_clone_bundle_info.h"
#include "ans_inner_errors.h"
#undef private
#undef protected

using namespace testing::ext;
namespace OHOS {
namespace Notification {
constexpr const char *BUNDLE_INFO_NAME = "name";
constexpr const char *BUNDLE_INFO_APP_INDEX = "index";
constexpr const char *BUNDLE_INFO_SLOT_FLAGS = "slotFlags";
constexpr const char *BUNDLE_INFO_PRIORITY_SLOT_FLAGS = "prioritySlotFlags";
constexpr const char *BUNDLE_INFO_SHOW_BADGE = "badge";
constexpr const char *BUNDLE_INFO_ENABLE_NOTIFICATION = "enable";
constexpr const char *BUNDLE_INFO_ENABLEDSTATE_NOTIFICATION = "enabledState";
constexpr const char *BUNDLE_INFO_SLOT_AUTHSTATUS = "slotAuthorized";
constexpr const char *BUNDLE_INFO_SLOT_LIST = "slotList";
constexpr const char *BUNDLE_INFO_SLOT_TYPE = "slotType";
constexpr const char *BUNDLE_INFO_SLOT_ENABLE = "slotEnable";
constexpr const char *BUNDLE_INFO_SLOT_CONTROL = "slotControl";
constexpr const char *BUNDLE_INFO_POP_DIALOG = "popDialog";
constexpr const char *BUNDLE_INFO_RINGTONE_INFO = "ringtone";
constexpr const char *BUNDLE_INFO_SILENT_REMINDER = "enabledSilentReminder";
constexpr const char *BUNDLE_INFO_SUBSCRIPTION_INFO = "extensionSubscriptionInfo";
constexpr const char *BUNDLE_INFO_SUBSCRIPTION_ENABLED = "enableExtensionSubscription";
constexpr const char *BUNDLE_INFO_SUBSCRIPTION_BUNDLES = "extensionSubscriptionBundles";
class NotificationCloneBundleInfoTest : public testing::Test {
public:
    static void SetUpTestCase() {};
    static void TearDownTestCase() {};
    void SetUp() {};
    void TearDown() {};
};

/**
 * @tc.name: SetBundleName_00001
 * @tc.desc: Test SetBundleName parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, SetBundleName_00001, Function | SmallTest | Level1)
{
    std::string bundleName = "BundleName";
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    rrc->SetBundleName(bundleName);
    EXPECT_EQ(rrc->GetBundleName(), bundleName);
}

/**
 * @tc.name: SetAppIndex_00001
 * @tc.desc: Test SetAppIndex parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, SetAppIndex_00001, Function | SmallTest | Level1)
{
    int32_t appIndex = 1;
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    rrc->SetAppIndex(appIndex);
    EXPECT_EQ(rrc->GetAppIndex(), appIndex);
}

/**
 * @tc.name: SetUid_00001
 * @tc.desc: Test SetUid parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, SetUid_00001, Function | SmallTest | Level1)
{
    int32_t uid = 1;
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    rrc->SetUid(uid);
    EXPECT_EQ(rrc->GetUid(), uid);
}

/**
 * @tc.name: SetSlotFlags_00001
 * @tc.desc: Test SetUid parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, SetSlotFlags_00001, Function | SmallTest | Level1)
{
    int32_t slotFlags = 1;
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    rrc->SetSlotFlags(slotFlags);
    EXPECT_EQ(rrc->GetSlotFlags(), slotFlags);
}

/**
 * @tc.name: SetPrioritySlotFlags_00001
 * @tc.desc: Test SetPrioritySlotFlags marks priority slot flags as present in clone payload.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, SetPrioritySlotFlags_00001, Function | SmallTest | Level1)
{
    uint32_t prioritySlotFlags = 40;
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    EXPECT_FALSE(rrc->GetIshasPrioritySlotFlagsClone());
    rrc->SetPrioritySlotFlags(prioritySlotFlags);
    EXPECT_EQ(rrc->GetPrioritySlotFlags(), prioritySlotFlags);
    EXPECT_TRUE(rrc->GetIshasPrioritySlotFlagsClone());
}

/**
 * @tc.name: SetIsShowBadge_00001
 * @tc.desc: Test SetIsShowBadge parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, SetIsShowBadge_00001, Function | SmallTest | Level1)
{
    bool isShowBadge = true;
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    rrc->SetIsShowBadge(isShowBadge);
    EXPECT_EQ(rrc->GetIsShowBadge(), isShowBadge);
}

/**
 * @tc.name: SetEnableNotification_00001
 * @tc.desc: Test SetEnableNotification parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, SetEnableNotification_00001, Function | SmallTest | Level1)
{
    NotificationConstant::SWITCH_STATE enabledNotification = NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON;
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    rrc->SetEnableNotification(enabledNotification);
    EXPECT_EQ(rrc->GetEnableNotification(), enabledNotification);
}

/**
 * @tc.name: AddSlotInfo_00001
 * @tc.desc: Test AddSlotInfo parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, AddSlotInfo_00001, Function | SmallTest | Level1)
{
    NotificationCloneBundleInfo::SlotInfo slotInfo;
    slotInfo.slotType_ = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    slotInfo.enable_ = true;
    slotInfo.isForceControl_ = true;
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    rrc->AddSlotInfo(slotInfo);
    rrc->AddSlotInfo(slotInfo);
    EXPECT_EQ(rrc->GetSlotInfo().size(), 1);
}

/**
 * @tc.name: SetExtensionSubscriptionInfos_00001
 * @tc.desc: Test SetExtensionSubscriptionInfos parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, SetExtensionSubscriptionInfos_00001, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationExtensionSubscriptionInfo>> infos;
    infos.emplace_back(new (std::nothrow) NotificationExtensionSubscriptionInfo());
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    ASSERT_NE(rrc, nullptr);
    rrc->SetExtensionSubscriptionInfos(infos);
    EXPECT_EQ(rrc->GetExtensionSubscriptionInfos().size(), 1);
}

/**
 * @tc.name: SubscriptionInfosFromJson_00001
 * @tc.desc: Test SubscriptionInfosFromJson parameters with nullptr.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, SubscriptionInfosFromJson_00001, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject;
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    ASSERT_NE(rrc, nullptr);
    rrc->SubscriptionInfosFromJson(jsonObject);
    EXPECT_TRUE(rrc->GetExtensionSubscriptionInfos().empty());
}

/**
 * @tc.name: SubscriptionInfosFromJson_00002
 * @tc.desc: Test SubscriptionInfosFromJson parameters without array.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, SubscriptionInfosFromJson_00002, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json{
        "extensionSubscriptionInfo", "test"
    };
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    ASSERT_NE(rrc, nullptr);
    rrc->SubscriptionInfosFromJson(jsonObject);
    EXPECT_TRUE(rrc->GetExtensionSubscriptionInfos().empty());
}

/**
 * @tc.name: SubscriptionInfosFromJson_00003
 * @tc.desc: Test SubscriptionInfosFromJson parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, SubscriptionInfosFromJson_00003, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json{
        {"extensionSubscriptionInfo", {
            {
                {"addr", "addr1"},
                {"isHfp", true},
                {"type", 0}
            }
        }}
    };
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    ASSERT_NE(rrc, nullptr);
    rrc->SubscriptionInfosFromJson(jsonObject);
    EXPECT_EQ(rrc->GetExtensionSubscriptionInfos().size(), 1);
}

/**
 * @tc.name: SetExtensionSubscriptionBundles_00001
 * @tc.desc: Test SetExtensionSubscriptionBundles
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, SetExtensionSubscriptionBundles_00001, Function | SmallTest | Level1)
{
    std::vector<sptr<NotificationBundleOption>> bundles;
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1000);
    bundles.push_back(bundle);
    
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    rrc->SetExtensionSubscriptionBundles(bundles);
    
    auto result = rrc->GetExtensionSubscriptionBundles();
    EXPECT_EQ(result.size(), 1);
    EXPECT_EQ(result[0]->GetBundleName(), "test");
    EXPECT_EQ(result[0]->GetUid(), 1000);
}

/**
 * @tc.name: GetExtensionSubscriptionBundles_00001
 * @tc.desc: Test GetExtensionSubscriptionBundles
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, GetExtensionSubscriptionBundles_00001, Function | SmallTest | Level1)
{
    auto notificationCloneBundleInfo = std::make_shared<NotificationCloneBundleInfo>();
    auto result = notificationCloneBundleInfo->GetExtensionSubscriptionBundles();
    EXPECT_EQ(result.size(), 0);
}

/**
 * @tc.name: ToJson_00001
 * @tc.desc: Test ToJson parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, ToJson_00001, Function | SmallTest | Level1)
{
    std::string bundleName = "BundleName";
    int32_t appIndex = 1;
    int32_t uid = 1;
    int32_t slotFlags = 1;
    bool isShowBadge = true;
    bool hasPoppedDialog = true;
    NotificationConstant::SWITCH_STATE enabledNotification = NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON;
    NotificationCloneBundleInfo::SlotInfo slotInfo;
    slotInfo.slotType_ = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    slotInfo.enable_ = true;
    slotInfo.isForceControl_ = true;
    auto extensionBundle = new NotificationCloneBundleInfo();
    extensionBundle->SetBundleName("ExtensionBundle");
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    rrc->SetBundleName(bundleName);
    rrc->SetAppIndex(appIndex);
    rrc->SetUid(uid);
    rrc->SetSlotFlags(slotFlags);
    rrc->SetIsShowBadge(isShowBadge);
    rrc->SetHasPoppedDialog(hasPoppedDialog);
    rrc->SetEnableNotification(enabledNotification);
    rrc->AddSlotInfo(slotInfo);
    std::vector<std::shared_ptr<NotificationCloneBundleInfo>> extensionBundles;
    extensionBundles.push_back(std::make_shared<NotificationCloneBundleInfo>(*extensionBundle));
    nlohmann::json jsonObject;
    EXPECT_EQ(jsonObject.is_null(), true);
    EXPECT_EQ(jsonObject.is_object(), false);
    rrc->FromJson(jsonObject);
    rrc->ToJson(jsonObject);
    EXPECT_EQ(jsonObject.is_object(), true);
    EXPECT_EQ(rrc->GetSlotInfo().size(), 1);
    rrc->FromJson(jsonObject);
    EXPECT_EQ(rrc->GetSlotInfo().size(), 2);
    EXPECT_EQ(rrc->GetBundleName(), bundleName);
    EXPECT_EQ(rrc->GetAppIndex(), appIndex);
    EXPECT_EQ(rrc->GetUid(), uid);
    EXPECT_EQ(rrc->GetSlotFlags(), slotFlags);
    EXPECT_EQ(rrc->GetIsShowBadge(), isShowBadge);
    EXPECT_EQ(rrc->GetHasPoppedDialog(), hasPoppedDialog);
    EXPECT_EQ(rrc->GetEnableNotification(), enabledNotification);
    delete extensionBundle;
}

/**
 * @tc.name: ToJson_00002
 * @tc.desc: Test ToJson parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, ToJson_00002, Function | SmallTest | Level1)
{
    std::string bundleName = "BundleName";
    int32_t appIndex = 1;
    int32_t uid = 1;
    int32_t slotFlags = 1;
    bool isShowBadge = true;
    NotificationConstant::SWITCH_STATE enabledNotification = NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON;
    std::vector<sptr<NotificationExtensionSubscriptionInfo>> infos;
    auto type = NotificationConstant::SubscribeType::BLUETOOTH;
    infos.emplace_back(new (std::nothrow) NotificationExtensionSubscriptionInfo("addr", type));
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    rrc->SetBundleName(bundleName);
    rrc->SetAppIndex(appIndex);
    rrc->SetUid(uid);
    rrc->SetSlotFlags(slotFlags);
    rrc->SetIsShowBadge(isShowBadge);
    rrc->SetEnableNotification(enabledNotification);
    rrc->SetExtensionSubscriptionInfos(infos);
    nlohmann::json jsonObject;
    EXPECT_EQ(jsonObject.is_null(), true);
    EXPECT_EQ(jsonObject.is_object(), false);
    rrc->FromJson(jsonObject);
    rrc->ToJson(jsonObject);
    EXPECT_EQ(jsonObject.is_object(), true);
    EXPECT_EQ(rrc->GetExtensionSubscriptionInfos().size(), 1);
}

/**
 * @tc.name: ToJson_00003
 * @tc.desc: Test ToJson parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, ToJson_00003, Function | SmallTest | Level1)
{
    std::string bundleName = "BundleName";
    int32_t appIndex = 1;
    int32_t uid = 1;
    int32_t slotFlags = 1;
    bool isShowBadge = true;
    NotificationConstant::SWITCH_STATE enabledNotification = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON;
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    rrc->SetBundleName(bundleName);
    rrc->SetAppIndex(appIndex);
    rrc->SetUid(uid);
    rrc->SetSlotFlags(slotFlags);
    rrc->SetIsShowBadge(isShowBadge);
    rrc->SetEnableNotification(enabledNotification);
    nlohmann::json jsonObject;
    EXPECT_EQ(jsonObject.is_null(), true);
    EXPECT_EQ(jsonObject.is_object(), false);
    rrc->ToJson(jsonObject);
    rrc->FromJson(jsonObject);
    EXPECT_EQ(jsonObject.is_object(), true);
    EXPECT_EQ(rrc->GetEnableNotification(), enabledNotification);
}

static std::string BuildExpectedDumpInfo(const std::shared_ptr<NotificationCloneBundleInfo> &info,
    const std::string &bundleName, int32_t appIndex, int32_t uid, int32_t slotFlags, bool isShowBadge,
    bool hasPoppedDialog, NotificationConstant::SWITCH_STATE enabledNotification,
    const sptr<NotificationRingtoneInfo> &ringtoneInfo)
{
    std::string slotDump = "{";
    for (auto& slot : info->GetSlotInfo()) {
        slotDump += slot.Dump();
        slotDump += ",";
    }
    NotificationCloneBundleInfo::CollaborationSwitch collaborationSwitch;
    slotDump += "}";
    std::string ringtoneDump = ringtoneInfo->Dump();
    std::string dumpInfo = "CloneBundle{ name = " + bundleName +
            ", index = " + std::to_string(appIndex) +
            ", uid = " + std::to_string(uid) +
            ", slotFlags = " + std::to_string(slotFlags) +
            ", prioritySlotFlags = 63" +
            ", ShowBadge = " + std::to_string(isShowBadge) +
            ", popDialog = " + std::to_string(hasPoppedDialog) +
            ", isEnabled = " + std::to_string(static_cast<int32_t>(enabledNotification)) +
            ", slotsInfo = " + slotDump +
            ", ringtone = " + ringtoneDump +
            ", collaboration = " + collaborationSwitch.Dump() +
            ", silentReminderEnabled = 2" +
            " }";
    return dumpInfo;
}

/**
 * @tc.name: Dump_00001
 * @tc.desc: Test Dump parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, Dump_00001, Function | SmallTest | Level1)
{
    std::string bundleName = "BundleName";
    int32_t appIndex = 1;
    int32_t uid = 1;
    int32_t slotFlags = 1;
    bool isShowBadge = true;
    bool hasPoppedDialog = true;
    NotificationConstant::SWITCH_STATE enabledNotification = NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON;
    NotificationCloneBundleInfo::SlotInfo slotInfo;
    slotInfo.slotType_ = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    slotInfo.enable_ = true;
    slotInfo.isForceControl_ = true;
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    rrc->SetBundleName(bundleName);
    rrc->SetAppIndex(appIndex);
    rrc->SetUid(uid);
    rrc->SetSlotFlags(slotFlags);
    rrc->SetIsShowBadge(isShowBadge);
    rrc->SetHasPoppedDialog(hasPoppedDialog);
    rrc->SetEnableNotification(enabledNotification);
    rrc->AddSlotInfo(slotInfo);
    sptr<NotificationRingtoneInfo> ringtoneInfo = new NotificationRingtoneInfo(
        NotificationConstant::RingtoneType::RINGTONE_TYPE_LOCAL, "title", "fileName", "uri");
    rrc->AddRingtoneInfo(ringtoneInfo);
    std::string dumpInfo;
    EXPECT_EQ(dumpInfo.size(), 0);
    dumpInfo = BuildExpectedDumpInfo(rrc, bundleName, appIndex, uid, slotFlags, isShowBadge, hasPoppedDialog,
        enabledNotification, ringtoneInfo);
    EXPECT_EQ(rrc->Dump(), dumpInfo);
}

/**
 * @tc.name: SubscriptionBundlesFromJson_00001
 * @tc.desc: Test SubscriptionBundlesFromJson with non-empty array.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, SubscriptionBundlesFromJson_00001, Function | SmallTest | Level1)
{
    auto bundleInfo = std::make_shared<NotificationCloneBundleInfo>();
    
    nlohmann::json jsonObject = {
        {"extensionSubscriptionBundles", {
            {{"bundleName", "com.example.app1"}, {"uid", 1001}},
            {{"bundleName", "com.example.app2"}, {"uid", 1002}}
        }}
    };

    bundleInfo->SubscriptionBundlesFromJson(jsonObject);
    auto result = bundleInfo->GetExtensionSubscriptionBundles();
    EXPECT_EQ(result.size(), 2);
    EXPECT_EQ(result[0]->GetBundleName(), "com.example.app1");
    EXPECT_EQ(result[0]->GetUid(), 1001);
    EXPECT_EQ(result[1]->GetBundleName(), "com.example.app2");
    EXPECT_EQ(result[1]->GetUid(), 1002);
}

/**
 * @tc.name: SubscriptionBundlesFromJson_00002
 * @tc.desc: Test SubscriptionBundlesFromJson with empty array.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, SubscriptionBundlesFromJson_00002, Function | SmallTest | Level1)
{
    auto bundleInfo = std::make_shared<NotificationCloneBundleInfo>();
    nlohmann::json jsonObject = {
        {"extensionSubscriptionBundles", nlohmann::json::array()}
    };
    
    bundleInfo->SubscriptionBundlesFromJson(jsonObject);
    EXPECT_EQ(bundleInfo->GetExtensionSubscriptionBundles().size(), 0);
}

/**
 * @tc.name: ExtensionSubscriptionFromJson_00001
 * @tc.desc: Test ExtensionSubscriptionFromJson when BUNDLE_INFO_SUBSCRIPTION_ENABLED is missing.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, ExtensionSubscriptionFromJson_00001, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json{
        {"validKey", 123}
    };
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    ASSERT_NE(rrc, nullptr);
    rrc->ExtensionSubscriptionFromJson(jsonObject);
    EXPECT_EQ(rrc->GetEnabledExtensionSubscription(), NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF);
}

/**
 * @tc.name: ExtensionSubscriptionFromJson_00002
 * @tc.desc: Test ExtensionSubscriptionFromJson when BUNDLE_INFO_SUBSCRIPTION_ENABLED not a number.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, ExtensionSubscriptionFromJson_00002, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json{
        {"enableExtensionSubscription", "not_a_number"}
    };
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    ASSERT_NE(rrc, nullptr);
    rrc->ExtensionSubscriptionFromJson(jsonObject);
    EXPECT_EQ(rrc->GetEnabledExtensionSubscription(), NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF);
}

/**
 * @tc.name: ExtensionSubscriptionFromJson_00003
 * @tc.desc: Test ExtensionSubscriptionFromJson when BUNDLE_INFO_SUBSCRIPTION_ENABLED equals CONST_ENABLE_INT.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, ExtensionSubscriptionFromJson_00003, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json{
        {"enableExtensionSubscription", 1}
    };
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    ASSERT_NE(rrc, nullptr);
    rrc->ExtensionSubscriptionFromJson(jsonObject);
    EXPECT_EQ(rrc->GetEnabledExtensionSubscription(), NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON);
}

/**
 * @tc.name: ExtensionSubscriptionFromJson_00004
 * @tc.desc: Test ExtensionSubscriptionFromJson when BUNDLE_INFO_SUBSCRIPTION_ENABLED not equal to CONST_ENABLE_INT.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, ExtensionSubscriptionFromJson_00004, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json{
        {"enableExtensionSubscription", 0}
    };
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    ASSERT_NE(rrc, nullptr);
    rrc->ExtensionSubscriptionFromJson(jsonObject);
    EXPECT_EQ(rrc->GetEnabledExtensionSubscription(), NotificationConstant::SWITCH_STATE::USER_MODIFIED_OFF);
}

/**
 * @tc.name: SlotsFromJson_00001
 * @tc.desc: Test SlotsFromJson when json object does not contain keys.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, SlotsFromJson_00001, Function | SmallTest | Level1)
{
    nlohmann::json jsonArray = nlohmann::json::array();
    jsonArray.emplace_back(nlohmann::json::object());
    nlohmann::json jsonObject = nlohmann::json {
        {BUNDLE_INFO_SLOT_LIST, jsonArray}
    };
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    ASSERT_NE(rrc, nullptr);
    rrc->SlotsFromJson(jsonObject);
    EXPECT_EQ(rrc->GetSlotInfo().size(), 1);
}

/**
 * @tc.name: SlotsFromJson_00002
 * @tc.desc: Test SlotsFromJson when json object contains keys and has wrong type.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, SlotsFromJson_00002, Function | SmallTest | Level1)
{
    nlohmann::json jsonArray = nlohmann::json::array();
    nlohmann::json slotJson = nlohmann::json::object();
    slotJson[BUNDLE_INFO_SLOT_TYPE] = 0;
    slotJson[BUNDLE_INFO_SLOT_ENABLE] = "123";
    slotJson[BUNDLE_INFO_SLOT_CONTROL] = "123";
    slotJson[BUNDLE_INFO_SLOT_AUTHSTATUS] = "123";
    jsonArray.emplace_back(slotJson);
    nlohmann::json jsonObject = nlohmann::json {
        {BUNDLE_INFO_SLOT_LIST, jsonArray}
    };
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    ASSERT_NE(rrc, nullptr);
    rrc->SlotsFromJson(jsonObject);
    EXPECT_EQ(rrc->GetSlotInfo().size(), 1);
}

/**
 * @tc.name: FromJson_00001
 * @tc.desc: Test SlotsFromJson when json object does not contain keys.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, FromJson_00001, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json::object();
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    ASSERT_NE(rrc, nullptr);
    rrc->FromJson(jsonObject);
    EXPECT_EQ(rrc->GetSlotInfo().size(), 0);
}

/**
 * @tc.name: FromJson_00002
 * @tc.desc: Test FromJson when json object contains keys and has wrong type.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, FromJson_00002, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json::object();
    jsonObject[BUNDLE_INFO_NAME] = 1;
    jsonObject[BUNDLE_INFO_APP_INDEX] = "123";
    jsonObject[BUNDLE_INFO_SLOT_FLAGS] = "123";
    jsonObject[BUNDLE_INFO_SHOW_BADGE] = "123";
    jsonObject[BUNDLE_INFO_POP_DIALOG] = "123";
    jsonObject[BUNDLE_INFO_ENABLE_NOTIFICATION] = "123";
    jsonObject[BUNDLE_INFO_ENABLEDSTATE_NOTIFICATION] = "123";
    jsonObject[BUNDLE_INFO_SILENT_REMINDER] = "123";
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    ASSERT_NE(rrc, nullptr);
    rrc->FromJson(jsonObject);
    EXPECT_EQ(rrc->GetSlotInfo().size(), 0);
}

/**
 * @tc.name: RingtoneFromJson_00001
 * @tc.desc: Test SlotsFromJson when json object contains keys.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, RingtoneFromJson_00001, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json::object();
    jsonObject[BUNDLE_INFO_RINGTONE_INFO] = "{}";
    auto rrc = std::make_shared<NotificationCloneBundleInfo>();
    ASSERT_NE(rrc, nullptr);
    rrc->RingtoneFromJson(jsonObject);
    EXPECT_NE(rrc->GetRingtoneInfo(), nullptr);
}

/**
 * @tc.name: CloneSlotInfoJson_00001
 * @tc.desc: Test Json contain json object keys.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, CloneSlotInfoJson_00001, Function | SmallTest | Level1)
{
    NotificationCloneBundleInfo bundleInfo;
    nlohmann::json emptyJson;
    bundleInfo.SlotsFromJson(emptyJson);
    EXPECT_TRUE(bundleInfo.slotsInfo_.empty());
}

/**
 * @tc.name: CloneSlotInfoJson_00002
 * @tc.desc: Test Json contain json object keys.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, CloneSlotInfoJson_00002, Function | SmallTest | Level1)
{
    NotificationCloneBundleInfo bundleInfo;
    nlohmann::json invalidJson = {
        {BUNDLE_INFO_SLOT_LIST, "not an array"}
    };
    bundleInfo.SlotsFromJson(invalidJson);
    EXPECT_TRUE(bundleInfo.slotsInfo_.empty());
}

/**
 * @tc.name: CloneSlotInfoJson_00003
 * @tc.desc: Test Json contain json object keys.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, CloneSlotInfoJson_00003, Function | SmallTest | Level1)
{
    NotificationCloneBundleInfo bundleInfo;
    nlohmann::json validJson = {
        {BUNDLE_INFO_SLOT_LIST, {
            {
                {BUNDLE_INFO_SLOT_TYPE, 1},
                {BUNDLE_INFO_SLOT_ENABLE, 1},
                {BUNDLE_INFO_SLOT_CONTROL, 1},
                {BUNDLE_INFO_SLOT_AUTHSTATUS, 1}
            }
        }}
    };
    bundleInfo.SlotsFromJson(validJson);
    ASSERT_EQ(bundleInfo.slotsInfo_.size(), 1);
    EXPECT_EQ(bundleInfo.slotsInfo_[0].slotType_, static_cast<NotificationConstant::SlotType>(1));
    EXPECT_TRUE(bundleInfo.slotsInfo_[0].enable_);
    EXPECT_TRUE(bundleInfo.slotsInfo_[0].isForceControl_);
    EXPECT_TRUE(bundleInfo.slotsInfo_[0].authorizedStatus_);
}

/**
 * @tc.name: CloneSlotInfoJson_00004
 * @tc.desc: Test Json contain json object keys.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, CloneSlotInfoJson_00004, Function | SmallTest | Level1)
{
    NotificationCloneBundleInfo bundleInfo;
    nlohmann::json nonNumberFieldsJson = {
        {BUNDLE_INFO_SLOT_LIST, {
            {
                {BUNDLE_INFO_SLOT_TYPE, "not a number"},
                {BUNDLE_INFO_SLOT_ENABLE, "not a number"},
                {BUNDLE_INFO_SLOT_CONTROL, "not a number"},
                {BUNDLE_INFO_SLOT_AUTHSTATUS, "not a number"}
            }
        }}
    };
    bundleInfo.SlotsFromJson(nonNumberFieldsJson);
    ASSERT_EQ(bundleInfo.slotsInfo_.size(), 1);
    EXPECT_EQ(bundleInfo.slotsInfo_[0].slotType_, static_cast<NotificationConstant::SlotType>(0));
    EXPECT_FALSE(bundleInfo.slotsInfo_[0].enable_);
    EXPECT_FALSE(bundleInfo.slotsInfo_[0].isForceControl_);
    EXPECT_TRUE(bundleInfo.slotsInfo_[0].authorizedStatus_);
}

/**
 * @tc.name: CloneInfoJson_00001
 * @tc.desc: Test Json contain json object keys.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, CloneInfoJson_00001, Function | SmallTest | Level1)
{
    NotificationCloneBundleInfo bundleInfo;
    bundleInfo.slotsInfo_.push_back({NotificationConstant::SlotType::CUSTOMER_SERVICE, true, false, true});
    bundleInfo.slotsInfo_.push_back({NotificationConstant::SlotType::LIVE_VIEW, false, true, false});

    sptr<NotificationRingtoneInfo> ringtoneInfo = new NotificationRingtoneInfo();
    bundleInfo.ringtoneInfo_ = ringtoneInfo;

    sptr<NotificationExtensionSubscriptionInfo> extension = new NotificationExtensionSubscriptionInfo();
    bundleInfo.extensionSubscriptionInfos_.push_back(extension);

    bundleInfo.bundleName_ = "TestBundle";
    bundleInfo.appIndex_ = 1;
    bundleInfo.slotFlags_ = 0x1F;
    bundleInfo.isShowBadge_ = true;
    bundleInfo.hasPoppedDialog_ = false;
    bundleInfo.isEnabledNotification_ = NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON;
    bundleInfo.silentReminderEnabled_ = NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON;
    bundleInfo.enabledExtensionSubscription_ = NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON;

    nlohmann::json jsonObject;
    bundleInfo.ToJson(jsonObject);

    // check slotsInfo
    ASSERT_TRUE(jsonObject.contains(BUNDLE_INFO_SLOT_LIST));
    auto slotList = jsonObject[BUNDLE_INFO_SLOT_LIST];
    ASSERT_EQ(slotList.size(), 2);
    ASSERT_EQ(slotList[0][BUNDLE_INFO_SLOT_TYPE],
        static_cast<int32_t>(NotificationConstant::SlotType::CUSTOMER_SERVICE));
    ASSERT_EQ(slotList[0][BUNDLE_INFO_SLOT_ENABLE], 1);
    ASSERT_EQ(slotList[0][BUNDLE_INFO_SLOT_CONTROL], 0);
    ASSERT_EQ(slotList[0][BUNDLE_INFO_SLOT_AUTHSTATUS], 1);
    ASSERT_EQ(slotList[1][BUNDLE_INFO_SLOT_TYPE], static_cast<int32_t>(NotificationConstant::SlotType::LIVE_VIEW));
    ASSERT_EQ(slotList[1][BUNDLE_INFO_SLOT_ENABLE], 0);
    ASSERT_EQ(slotList[1][BUNDLE_INFO_SLOT_CONTROL], 1);
    ASSERT_EQ(slotList[1][BUNDLE_INFO_SLOT_AUTHSTATUS], 0);

    // check ringtoneInfo
    ASSERT_TRUE(jsonObject.contains(BUNDLE_INFO_RINGTONE_INFO));

    // check extensionSubscriptionInfos
    ASSERT_TRUE(jsonObject.contains(BUNDLE_INFO_SUBSCRIPTION_INFO));

    // check item
    ASSERT_EQ(jsonObject[BUNDLE_INFO_NAME], "TestBundle");
    ASSERT_EQ(jsonObject[BUNDLE_INFO_APP_INDEX], 1);
    ASSERT_EQ(jsonObject[BUNDLE_INFO_SLOT_FLAGS], 0x1F);
    ASSERT_EQ(jsonObject[BUNDLE_INFO_SHOW_BADGE], 1);
    ASSERT_EQ(jsonObject[BUNDLE_INFO_POP_DIALOG], 0);
    ASSERT_EQ(jsonObject[BUNDLE_INFO_ENABLE_NOTIFICATION], 1);
    ASSERT_EQ(jsonObject[BUNDLE_INFO_ENABLEDSTATE_NOTIFICATION], 1);
    ASSERT_EQ(jsonObject[BUNDLE_INFO_SILENT_REMINDER], 1);
    ASSERT_EQ(jsonObject[BUNDLE_INFO_SUBSCRIPTION_ENABLED], 1);
}


/**
 * @tc.name: CloneInfoJson_00002
 * @tc.desc: Test Json contain json object keys.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, CloneInfoJson_00002, Function | SmallTest | Level1) {
    // lost some item
    nlohmann::json jsonObject = {
        {"name", "com.example.app"},
        {"index", 1},
        {"slotFlags", 2},
        {"badge", 1},
        {"popDialog", 1},
        {"enable", 1},
        {"enabledState", 1},
        {"enabledSilentReminder", 1}
    };

    NotificationCloneBundleInfo bundleInfo;
    bundleInfo.FromJson(jsonObject);

    // check item
    EXPECT_EQ(bundleInfo.bundleName_, "com.example.app");
    EXPECT_EQ(bundleInfo.appIndex_, 1);
    EXPECT_EQ(bundleInfo.slotFlags_, 2);
    EXPECT_TRUE(bundleInfo.isShowBadge_);
    EXPECT_TRUE(bundleInfo.hasPoppedDialog_);
    EXPECT_TRUE(bundleInfo.ishasPoppedSupportClone_);
    EXPECT_EQ(bundleInfo.isEnabledNotification_, NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON);
    EXPECT_EQ(bundleInfo.silentReminderEnabled_, NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON);
}

/**
 * @tc.name: CloneInfoJson_00003
 * @tc.desc: Test Json contain json object keys.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, CloneInfoJson_00003, Function | SmallTest | Level1) {
    // lost some item
    nlohmann::json jsonObject = nullptr;

    NotificationCloneBundleInfo bundleInfo;
    bundleInfo.FromJson(jsonObject);

    // check item
    EXPECT_TRUE(bundleInfo.bundleName_.empty());
    EXPECT_EQ(bundleInfo.appIndex_, -1);
    EXPECT_EQ(bundleInfo.slotFlags_, 0);
    EXPECT_FALSE(bundleInfo.isShowBadge_);
    EXPECT_FALSE(bundleInfo.hasPoppedDialog_);
    EXPECT_FALSE(bundleInfo.ishasPoppedSupportClone_);
    EXPECT_EQ(bundleInfo.isEnabledNotification_, NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF);
    EXPECT_EQ(bundleInfo.silentReminderEnabled_, NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF);
}

/**
 * @tc.name: CloneInfoJson_00004
 * @tc.desc: Test Json contain json object keys.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, CloneInfoJson_00004, Function | SmallTest | Level1) {
    // lost some item
    nlohmann::json jsonObject;

    NotificationCloneBundleInfo bundleInfo;
    bundleInfo.FromJson(jsonObject);

    // check item
    EXPECT_TRUE(bundleInfo.bundleName_.empty());
    EXPECT_EQ(bundleInfo.appIndex_, -1);
    EXPECT_EQ(bundleInfo.slotFlags_, 0);
    EXPECT_FALSE(bundleInfo.isShowBadge_);
    EXPECT_FALSE(bundleInfo.hasPoppedDialog_);
    EXPECT_FALSE(bundleInfo.ishasPoppedSupportClone_);
    EXPECT_EQ(bundleInfo.isEnabledNotification_, NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF);
    EXPECT_EQ(bundleInfo.silentReminderEnabled_, NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF);
}


/**
 * @tc.name: CloneInfoJson_00005
 * @tc.desc: Test Json contain json object keys.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, CloneInfoJson_00005, Function | SmallTest | Level1) {
    // lost some item
    nlohmann::json jsonObject = {
        {"name", "com.example.app"},
        {"index", 1}
    };

    NotificationCloneBundleInfo bundleInfo;
    bundleInfo.FromJson(jsonObject);

    // check item
    EXPECT_EQ(bundleInfo.bundleName_, "com.example.app");
    EXPECT_EQ(bundleInfo.appIndex_, 1);
    EXPECT_EQ(bundleInfo.slotFlags_, 0);
    EXPECT_FALSE(bundleInfo.isShowBadge_);
    EXPECT_FALSE(bundleInfo.hasPoppedDialog_);
    EXPECT_FALSE(bundleInfo.ishasPoppedSupportClone_);
    EXPECT_EQ(bundleInfo.isEnabledNotification_, NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF);
    EXPECT_EQ(bundleInfo.silentReminderEnabled_, NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF);
}

/**
 * @tc.name: CloneInfoJson_00006
 * @tc.desc: Test ToJson keeps the subscription infos and the granted bundle list: they are part of
 *           the clone payload (backup, restore and persistence) and must not be dropped from it.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, CloneInfoJson_00006, Function | SmallTest | Level1) {
    const std::string bluetoothAddress = "AA:BB:CC:DD:EE:FF";
    const std::string grantedBundle = "com.test.granted";
    NotificationCloneBundleInfo bundleInfo;
    bundleInfo.SetBundleName("com.test.clone");
    sptr<NotificationExtensionSubscriptionInfo> subscriptionInfo =
        new (std::nothrow) NotificationExtensionSubscriptionInfo(bluetoothAddress,
            NotificationConstant::SubscribeType::BLUETOOTH);
    ASSERT_NE(subscriptionInfo, nullptr);
    bundleInfo.SetExtensionSubscriptionInfos({ subscriptionInfo });
    sptr<NotificationBundleOption> grantedBundleOption =
        new (std::nothrow) NotificationBundleOption(grantedBundle, 100);
    ASSERT_NE(grantedBundleOption, nullptr);
    bundleInfo.SetExtensionSubscriptionBundles({ grantedBundleOption });

    nlohmann::json jsonObject;
    bundleInfo.ToJson(jsonObject);

    ASSERT_TRUE(jsonObject.contains(BUNDLE_INFO_SUBSCRIPTION_INFO));
    ASSERT_TRUE(jsonObject[BUNDLE_INFO_SUBSCRIPTION_INFO].is_array());
    ASSERT_EQ(jsonObject[BUNDLE_INFO_SUBSCRIPTION_INFO].size(), 1);
    EXPECT_EQ(jsonObject[BUNDLE_INFO_SUBSCRIPTION_INFO][0]["addr"].get<std::string>(), bluetoothAddress);
    ASSERT_TRUE(jsonObject.contains(BUNDLE_INFO_SUBSCRIPTION_BUNDLES));
    ASSERT_TRUE(jsonObject[BUNDLE_INFO_SUBSCRIPTION_BUNDLES].is_array());
    ASSERT_EQ(jsonObject[BUNDLE_INFO_SUBSCRIPTION_BUNDLES].size(), 1);
    EXPECT_EQ(jsonObject[BUNDLE_INFO_SUBSCRIPTION_BUNDLES][0]["bundleName"].get<std::string>(), grantedBundle);
}

/**
 * @tc.name: CloneInfoJson_00007
 * @tc.desc: Test FromJson marks priority slot flags as present when source json contains them.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, CloneInfoJson_00007, Function | SmallTest | Level1) {
    nlohmann::json jsonObject = {
        {"name", "com.example.app"},
        {"prioritySlotFlags", 40}
    };

    NotificationCloneBundleInfo bundleInfo;
    EXPECT_FALSE(bundleInfo.GetIshasPrioritySlotFlagsClone());
    bundleInfo.FromJson(jsonObject);
    EXPECT_EQ(bundleInfo.prioritySlotFlags_, 40);
    EXPECT_TRUE(bundleInfo.GetIshasPrioritySlotFlagsClone());
}

/**
 * @tc.name: CloneInfoJson_00008
 * @tc.desc: Test FromJson keeps priority slot flags absent when source json does not contain them,
 *           so clone restore will not modify local priority reminder data.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, CloneInfoJson_00008, Function | SmallTest | Level1) {
    nlohmann::json jsonObject = {
        {"name", "com.example.app"},
        {"index", 1},
        {"slotFlags", 2}
    };

    NotificationCloneBundleInfo bundleInfo;
    bundleInfo.FromJson(jsonObject);
    EXPECT_EQ(bundleInfo.prioritySlotFlags_, 63);
    EXPECT_FALSE(bundleInfo.GetIshasPrioritySlotFlagsClone());
}

/**
 * @tc.name: CloneInfoJson_00009
 * @tc.desc: Test ToJson only writes prioritySlotFlags when the clone source actually has them,
 *           so the absence survives intermediate clone persistence.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, CloneInfoJson_00009, Function | SmallTest | Level1) {
    NotificationCloneBundleInfo withoutPriorityFlags;
    withoutPriorityFlags.SetBundleName("com.example.app");
    nlohmann::json jsonObject;
    withoutPriorityFlags.ToJson(jsonObject);
    EXPECT_FALSE(jsonObject.contains(BUNDLE_INFO_PRIORITY_SLOT_FLAGS));

    NotificationCloneBundleInfo withPriorityFlags;
    nlohmann::json sourceJson = {
        {"name", "com.example.app"},
        {"prioritySlotFlags", 40}
    };
    withPriorityFlags.FromJson(sourceJson);
    nlohmann::json targetJson;
    withPriorityFlags.ToJson(targetJson);
    ASSERT_TRUE(targetJson.contains(BUNDLE_INFO_PRIORITY_SLOT_FLAGS));
    EXPECT_EQ(targetJson[BUNDLE_INFO_PRIORITY_SLOT_FLAGS], 40);
}

/**
 * @tc.name: CollaborationSwitch_00001
 * @tc.desc: Test Json contain json object keys.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationCloneBundleInfoTest, CollaborationSwitch_00001, Function | SmallTest | Level1) {
    // lost some item
    nlohmann::json jsonObject = {"name", "com.example.app"};
    NotificationCloneBundleInfo::CollaborationSwitch collaborationSwitch;
    // not contain "collaborationSwitch".
    collaborationSwitch.FromJson(jsonObject);
    EXPECT_EQ(collaborationSwitch.pcLiveView_, NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON);
 
    // "collaborationSwitch" is not object.
    jsonObject = {{"collaborationSwitch", "com.example.app"}};
    collaborationSwitch.FromJson(jsonObject);
    EXPECT_EQ(collaborationSwitch.pcLiveView_, NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON);
 
    // "collaborationSwitch" object not contain switch.
    jsonObject = {{"collaborationSwitch", {{"name", "com.example.app"}}}};
    collaborationSwitch.FromJson(jsonObject);
    EXPECT_EQ(collaborationSwitch.pcLiveView_, NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON);
 
    // "collaborationSwitch" object contain switch.
    jsonObject = {{"collaborationSwitch", {
        {"pcLiveView", "com.example.app"}, {"pcNotification", "com.example.app"},
        {"tabletLiveView", "com.example.app"}, {"tabletNotification", "com.example.app"}
    }}};
    collaborationSwitch.FromJson(jsonObject);
    EXPECT_EQ(collaborationSwitch.pcLiveView_, NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON);
 
    // "collaborationSwitch" object contain switch.
    jsonObject = {{"collaborationSwitch",
        {{"pcLiveView", -1}, {"pcNotification", -1}, {"tabletLiveView", -1}, {"tabletNotification", -1}}
    }};
    collaborationSwitch.FromJson(jsonObject);
    EXPECT_EQ(collaborationSwitch.pcLiveView_, NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON);
 
    // "collaborationSwitch" object contain switch.
    jsonObject = {{"collaborationSwitch",
        {{"pcLiveView", 100}, {"pcNotification", 100}, {"tabletLiveView", 100}, {"tabletNotification", 100}}
    }};
    collaborationSwitch.FromJson(jsonObject);
    EXPECT_EQ(collaborationSwitch.pcLiveView_, NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON);
 
    // "collaborationSwitch" object contain switch.
    jsonObject = {{"collaborationSwitch",
        {{"pcLiveView", 0}, {"pcNotification", 1}, {"tabletLiveView", 0}, {"tabletNotification", 1}}
    }};
    collaborationSwitch.FromJson(jsonObject);
    EXPECT_EQ(collaborationSwitch.pcLiveView_, NotificationConstant::SWITCH_STATE::USER_MODIFIED_OFF);
    EXPECT_EQ(collaborationSwitch.pcNotification_, NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON);
}
}
}
