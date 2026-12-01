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

#include "advanced_notification_service.h"
#include "singleton.h"

#include <functional>
#include <iomanip>
#include <sstream>

#include "nlohmann/json.hpp"
#include "access_token_helper.h"
#include "ans_service_errors.h"
#include "ans_log_wrapper.h"
#include "ans_trace_wrapper.h"
#include "ans_permission_def.h"
#include "errors.h"
#include "common_event_manager.h"
#include "common_event_support.h"
#include "os_account_manager_helper.h"
#include "ipc_skeleton.h"
#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
#include "smart_reminder_center.h"
#else
#include "notification_config_parse.h"
#endif

#include "notification_liveview_utils.h"
#include "os_account_manager_helper.h"
#include "advanced_notification_inline.h"
#include "notification_config_parse.h"
#include "notification_extension_wrapper.h"
#include "notification_ai_extension_wrapper.h"
#include "notification_mode_mgr.h"
#include "voice_extension_wrapper.h"
#include "notification_analytics_util.h"
#include "all_scenarios_extension_wrapper.h"
#include "ans_const_define.h"
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
#include "advanced_notification_priority_helper.h"
#endif

namespace OHOS {
namespace Notification {
namespace {
    constexpr char CALL_UI_BUNDLE[] = "com.ohos.callui";
    constexpr char LIVEVIEW_CONFIG_KEY[] = "APP_LIVEVIEW_CONFIG";
    constexpr char ADD_VOICE_SUMMARY_COUNT_KEY[] = "add_voice_summary_count";
    constexpr char NOTIFICATION_VOICE_SUMMARY_COUNT[] = "notification_voice_summary_count";
    constexpr int32_t MAX_VOICE_SUMMARY_COUNT_PER_DAY = 30;
    constexpr uint32_t NOTIFICATION_SETTING_FLAG_BASE = 0x17;
    constexpr uint32_t NOTIFICATION_SETTING_SILENT = 0;
    constexpr int32_t MAX_LIVEVIEW_CONFIG_SIZE = 60;
    constexpr int32_t MAX_CHECK_RETRY_TIME = 3;
    constexpr int32_t PUSH_CHECK_ERR_DEVICE = 6;
    constexpr int32_t PUSH_CHECK_ERR_EXPIRED = 10;
    constexpr int32_t PUSH_CHECK_ERR_AUTH = 11;
    constexpr int32_t MAX_CHECK_NUM = 20;
    constexpr uint64_t DELAY_TIME_CHECK_LIVEVIEW = 10 * 1000 * 1000;
    constexpr uint64_t DELAY_TIME_TRIGGER_LIVEVIEW = 5 * 60 * 1000 * 1000;
    constexpr uint64_t INTERVAL_CHECK_LIVEVIEW = 1000 * 1000;
    constexpr uint64_t BADGENUMBER_SHOW_FLAG = 0x40;
    constexpr uint64_t NOTIFICATION_ENABLED_FLAG = 0x80;
    const std::set<std::string> unAffectDevices = {
        NotificationConstant::LITEWEARABLE_DEVICE_TYPE,
        NotificationConstant::WEARABLE_DEVICE_TYPE
    };
    constexpr int32_t YEAR_MULTIPLIER = 10000;
    constexpr int32_t MONTH_MULTIPLIER = 100;
    constexpr int32_t YEAR_BASE = 1900;

    int64_t GetLocalDateInteger()
    {
        auto now = std::chrono::system_clock::now();
        time_t nowTime = std::chrono::system_clock::to_time_t(now);
        struct tm localTime = {0};
        if (localtime_r(&nowTime, &localTime) == nullptr) {
            ANS_LOGE("Failed to get local time");
            return 0;
        }
        return (localTime.tm_year + YEAR_BASE) * YEAR_MULTIPLIER +
            (localTime.tm_mon + 1) * MONTH_MULTIPLIER + localTime.tm_mday;
    }

    void ApplySlotReminderModeForBundle(const sptr<NotificationSlot> &slot,
        const sptr<NotificationBundleOption> &bundle, bool isSpecifiedSlot, uint32_t defaultSlotFlags,
        int32_t notificationType)
    {
        uint32_t slotFlags = defaultSlotFlags;
        const char *tag = (notificationType == static_cast<int32_t>(
            NotificationConstant::SlotFlagsNotificationType::PRIORITY_NOTIFICATION))
            ? "priority slotflags" : "slotflags";
        auto ret = NotificationPreferences::GetInstance()->GetNotificationSlotFlagsForBundle(
            bundle, slotFlags, notificationType);
        if (ret != ERR_OK) {
            ANS_LOGD("Failed to get %{public}s for bundle, use default slotflags", tag);
        }
        auto configSlotReminderMode = DelayedSingleton<NotificationConfigParse>::GetInstance()->
            GetConfigSlotReminderModeByType(slot->GetType());
        uint32_t reminderMode = configSlotReminderMode & slotFlags;
        if (isSpecifiedSlot) {
            reminderMode &= slot->GetReminderModeByType(notificationType);
        }
        slot->SetReminderModeByType(reminderMode, notificationType);
    }

    static const std::vector<std::string> VALID_ADDITION_CONFIG = {
        CTRL_LIST_KEY,
        AGGREGATE_KEY,
        RING_TRUST_PKG_KEY,
        HEALTH_BUNDLE_WHITE_LIST_KEY,
        PRIORITY_RULE_CONFIG_KEY,
        CAMPAIGN_NOTIFICATION_SWITCH_LIST_PKG_KEY,
        PROXY_PKG_KEY,
        KIOSK_APP_TRUST_LIST_KEY,
        RESTRICTED_MODE_TRUST_LIST_KEY,
        COLLABORATION_BLOCKLIST,
        VOICE_BROADCAST_CONFIG_RULE_KEY,
        LIVE_VIEW_SHARE_FUNC_SWITCH_KEY,
    };
}

ErrCode AdvancedNotificationService::AddSlots(const std::vector<sptr<NotificationSlot>> &slots)
{
    ANS_LOGD("called");

    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    if (slots.size() == 0) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        std::vector<sptr<NotificationSlot>> addSlots;
        for (auto slot : slots) {
            sptr<NotificationSlot> originalSlot;
            result =NotificationPreferences::GetInstance()->GetNotificationSlot(bundleOption,
                slot->GetType(), originalSlot);
            if ((result == ERR_OK) && (originalSlot != nullptr)) {
                continue;
            }

            GenerateSlotReminderMode(slot, bundleOption, true);
            addSlots.push_back(slot);
        }

        if (addSlots.size() == 0) {
            result = ERR_OK;
        } else {
            result = NotificationPreferences::GetInstance()->AddNotificationSlots(bundleOption, addSlots);
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Add slots.");
    return result;
}

ErrCode AdvancedNotificationService::GetSlots(std::vector<sptr<NotificationSlot>> &slots)
{
    ANS_LOGD("called");

    std::vector<sptr<NotificationSlot>> slots_temp;
    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        result = NotificationPreferences::GetInstance()->GetNotificationAllSlots(bundleOption, slots);
        if (result == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST) {
            result = ERR_OK;
            slots.clear();
        }
        NotificationConstant::SWITCH_STATE enableStatus = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
        result = NotificationPreferences::GetInstance()->IsSilentReminderEnabled(bundleOption, enableStatus);
        if (enableStatus == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON) {
            for (auto slot : slots) {
                sptr<NotificationSlot> value(new NotificationSlot(*slot));
                value->SetReminderMode(value->GetSilentReminderMode());
                slots_temp.emplace_back(value);
                ANS_LOGD("GetSlotsByBundle ReminderMode:%{public}d", value->GetReminderMode());
            }
            slots =  slots_temp;
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get slots.");
    return result;
}

ErrCode AdvancedNotificationService::GetSlotsByBundle(
    const sptr<NotificationBundleOption> &bundleOption, std::vector<sptr<NotificationSlot>> &slots)
{
    ANS_LOGD("called");

    std::vector<sptr<NotificationSlot>> slots_temp;
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        ANS_LOGD("IsSystemApp is false.");
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundle = GenerateValidBundleOption(bundleOption);
    if (bundle == nullptr) {
        ANS_LOGD("GenerateValidBundleOption failed.");
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        result = NotificationPreferences::GetInstance()->GetNotificationAllSlots(bundle, slots);
        if (result == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST) {
            result = ERR_OK;
            slots.clear();
        }
        NotificationConstant::SWITCH_STATE enableStatus = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
        result = NotificationPreferences::GetInstance()->IsSilentReminderEnabled(bundle, enableStatus);
        if (enableStatus == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON) {
            for (auto slot : slots) {
                sptr<NotificationSlot> value(new NotificationSlot(*slot));
                value->SetReminderMode(value->GetSilentReminderMode());
                slots_temp.emplace_back(value);
                ANS_LOGD("GetSlotsByBundle ReminderMode:%{public}d", slot->GetReminderMode());
            }
            slots =  slots_temp;
        }
    }));

    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get slots by bundle.");
    return result;
}

ErrCode AdvancedNotificationService::GetSlotByBundle(
    const sptr<NotificationBundleOption> &bundleOption, int32_t slotTypeInt,
    sptr<NotificationSlot> &slot)
{
    ANS_LOGD("called");
    if (slotTypeInt < 0 || slotTypeInt >= static_cast<int32_t>(NotificationConstant::SlotType::ILLEGAL_TYPE)) {
        ANS_LOGE("Invalid slotType: %{public}d", slotTypeInt);
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    NotificationConstant::SlotType slotType = static_cast<NotificationConstant::SlotType>(slotTypeInt);
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        ANS_LOGD("IsSystemApp is false.");
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundle = GenerateValidBundleOption(bundleOption);
    if (bundleOption == nullptr) {
        ANS_LOGD("Failed to generateBundleOption.");
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    ErrCode result = ERR_OK;
    sptr<NotificationSlot> slotFromDb = nullptr;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        result = NotificationPreferences::GetInstance()->GetNotificationSlot(bundle, slotType, slotFromDb);
        if (slotFromDb != nullptr) {
            slot = new (std::nothrow) NotificationSlot(*slotFromDb);
        }
        NotificationConstant::SWITCH_STATE enableStatus = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
        NotificationPreferences::GetInstance()->IsSilentReminderEnabled(bundle, enableStatus);
        if (enableStatus == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON && slot != nullptr) {
            slot->SetReminderMode(slot->GetSilentReminderMode());
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get slots by bundle.");
    if (slot != nullptr) {
        ANS_LOGD("GetSlotByBundle, authStatus: %{public}d), authHintCnt: %{public}d",
            slot->GetAuthorizedStatus(), slot->GetAuthHintCnt());
    }
    return result;
}

ErrCode AdvancedNotificationService::UpdateSlots(
    const sptr<NotificationBundleOption> &bundleOption, const std::vector<sptr<NotificationSlot>> &slots)
{
    ANS_LOGD("called");

    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        ANS_LOGD("AccessTokenHelper::CheckPermission is false.");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundle = GenerateValidBundleOption(bundleOption);
    if (bundle == nullptr) {
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        result = NotificationPreferences::GetInstance()->UpdateNotificationSlots(bundle, slots);
        if (result == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST) {
            result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_SLOT_TYPE_NOT_EXIST;
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Update slots by bundle.");

    if (result == ERR_OK) {
        PublishSlotChangeCommonEvent(bundle);
    }

    return result;
}

ErrCode AdvancedNotificationService::RemoveAllSlots()
{
    ANS_LOGD("called");

    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        ANS_LOGD("GenerateBundleOption defeat.");
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_5, EventBranchId::BRANCH_24);
    message.Message(bundleOption->GetBundleName() + "_" + std::to_string(bundleOption->GetUid()));
    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        sptr<NotificationSlot> liveViewSlot;

        bool isLiveViewSlotExist = true;
        // retain liveview slot before removeNotificationAllSlots
        if (NotificationPreferences::GetInstance()->GetNotificationSlot(
            bundleOption, NotificationConstant::SlotType::LIVE_VIEW, liveViewSlot) != ERR_OK) {
            isLiveViewSlotExist = false;
        }

        result = NotificationPreferences::GetInstance()->RemoveNotificationAllSlots(bundleOption);
        if (result == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST) {
            result = ERR_OK;
        }

        if (!isLiveViewSlotExist) {
            return;
        }
        // retain liveview slot when caller is not sa or systemapp
        if ((result == ERR_OK) &&
            (IsAllowedRemoveSlot(bundleOption, NotificationConstant::SlotType::LIVE_VIEW) != ERR_OK)) {
            std::vector<sptr<NotificationSlot>> slots;

            slots.push_back(liveViewSlot);
            (void)NotificationPreferences::GetInstance()->AddNotificationSlots(bundleOption, slots);
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Remove all slots.");
    message.ErrorCode(result);
    NotificationAnalyticsUtil::ReportModifyEvent(message);
    return result;
}

ErrCode AdvancedNotificationService::AddSlotByType(int32_t slotTypeInt)
{
    ANS_LOGD("called");
    if (slotTypeInt < 0 || slotTypeInt >= static_cast<int32_t>(NotificationConstant::SlotType::ILLEGAL_TYPE)) {
        ANS_LOGE("Invalid slotType: %{public}d", slotTypeInt);
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    NotificationConstant::SlotType slotType = static_cast<NotificationConstant::SlotType>(slotTypeInt);

    if (!AccessTokenHelper::IsSystemApp() && slotType == NotificationConstant::SlotType::EMERGENCY_INFORMATION) {
        ANS_LOGE("Non system app used illegal slot type.");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        sptr<NotificationSlot> slot;
        result = NotificationPreferences::GetInstance()->GetNotificationSlot(bundleOption, slotType, slot);
        if ((result == ERR_OK) && (slot != nullptr)) {
            return;
        }

        slot = new (std::nothrow) NotificationSlot(slotType);
        if (slot == nullptr) {
            ANS_LOGE("Failed to create NotificationSlot instance");
            return;
        }

        GenerateSlotReminderMode(slot, bundleOption);
        std::vector<sptr<NotificationSlot>> slots;
        slots.push_back(slot);
        result = NotificationPreferences::GetInstance()->AddNotificationSlots(bundleOption, slots);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Add slot by type.");
    return result;
}

ErrCode AdvancedNotificationService::GetEnabledForBundleSlotSelf(int32_t slotTypeInt, bool &enabled)
{
    if (slotTypeInt < 0 || slotTypeInt >= static_cast<int32_t>(NotificationConstant::SlotType::ILLEGAL_TYPE)) {
        ANS_LOGE("Invalid slotType: %{public}d", slotTypeInt);
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    NotificationConstant::SlotType slotType = static_cast<NotificationConstant::SlotType>(slotTypeInt);
    ANS_LOGD("slotType: %{public}d", slotType);

    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_15, EventBranchId::BRANCH_0);
    message.Message("st:" + std::to_string(slotType) + "en:" + std::to_string(enabled));
    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        sptr<NotificationSlot> slot;
        result = NotificationPreferences::GetInstance()->GetNotificationSlot(bundleOption, slotType, slot);
        if (result != ERR_OK) {
            ANS_LOGE("Get enable slot self: GetNotificationSlot failed");
            return;
        }
        if (slot == nullptr) {
            ANS_LOGW("Get enable slot: object is null, enabled default true");
            enabled = true;
            result = ERR_OK;
            return;
        }
        enabled = slot->GetEnable();
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get enabled for bundle slot.");
    NotificationAnalyticsUtil::ReportModifyEvent(message);
    return result;
}

static bool IsNotificationTypeValid(int32_t notificationType)
{
    int32_t minType = static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::NOTIFICATION);
    int32_t maxType = static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::PRIORITY_NOTIFICATION);
    if (notificationType < minType || notificationType > maxType) {
        ANS_LOGE("Invalid notificationType.");
        return false;
    }
#ifndef ANS_FEATURE_PRIORITY_NOTIFICATION
    if (notificationType == maxType) {
        return false;
    }
#endif
    return true;
}

ErrCode AdvancedNotificationService::GetSlotFlagsAsBundle(const sptr<NotificationBundleOption> &bundleOption,
    uint32_t &slotFlags, int32_t notificationType)
{
    ANS_LOGD("called");
    slotFlags = 0;
    if (!IsNotificationTypeValid(notificationType)) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundle = GenerateValidBundleOption(bundleOption);
    if (bundle == nullptr) {
        ANS_LOGD("Bundle is null.");
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        result = NotificationPreferences::GetInstance()->GetNotificationSlotFlagsForBundle(
            bundle, slotFlags, notificationType);
        if (result == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST) {
            result = ERR_OK;
            if (notificationType ==
                static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::PRIORITY_NOTIFICATION)) {
                slotFlags = PRIORITY_DEFAULT_SLOT_FLAGS;
            } else {
                slotFlags = DEFAULT_SLOT_FLAGS;
            }
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get slot flags as bundle.");

    return result;
}

ErrCode AdvancedNotificationService::GetNotificationSettings(uint32_t &slotFlags)
{
    ANS_LOGD("called");
    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        ANS_LOGD("Failed to generateBundleOption.");
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        result = NotificationPreferences::GetInstance()->GetNotificationSlotFlagsForBundle(bundleOption, slotFlags);
        if (result == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST) {
            result = ERR_OK;
            slotFlags = DEFAULT_SLOT_FLAGS;
        }
        slotFlags = slotFlags & NOTIFICATION_SETTING_FLAG_BASE;
        NotificationConstant::SWITCH_STATE enableStatus = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
        NotificationPreferences::GetInstance()->IsSilentReminderEnabled(bundleOption, enableStatus);
        if (enableStatus == NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON ||
            enableStatus == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON) {
            slotFlags = NOTIFICATION_SETTING_SILENT;
        }
        bool isShowBadge = false;
        result = NotificationPreferences::GetInstance()->IsShowBadge(bundleOption, isShowBadge);
        if (result == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST || isShowBadge) {
            result = ERR_OK;
            slotFlags |= BADGENUMBER_SHOW_FLAG;
        }
        enableStatus = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
        NotificationPreferences::GetInstance()->GetNotificationsEnabledForBundle(bundleOption, enableStatus);
        if (enableStatus == NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON ||
            enableStatus == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON) {
            slotFlags |= NOTIFICATION_ENABLED_FLAG;
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get notification settings.");

    return result;
}

static ErrCode CheckSlotFlagsModifyPermission(HaMetaMessage &message)
{
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()
        && !AccessTokenHelper::VerifyShellToken(IPCSkeleton::GetCallingTokenID())) {
        ANS_LOGE("IsSystemApp is false.");
        message.ErrorCode(ERR_ANS_INNER_NON_SYSTEM_APP).Append(" Not SystemApp");
        NotificationAnalyticsUtil::ReportModifyEvent(message);
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        ANS_LOGE("Permission denied.");
        message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Append(" Permission denied");
        NotificationAnalyticsUtil::ReportModifyEvent(message);
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }
    return ERR_OK;
}

ErrCode AdvancedNotificationService::SetSlotFlagsAsBundle(const sptr<NotificationBundleOption> &bundleOption,
    uint32_t slotFlags, int32_t notificationType)
{
    ANS_LOGD("called");
    if (bundleOption == nullptr) {
        ANS_LOGE("BundleOption is null.");
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }
    if (!IsNotificationTypeValid(notificationType)) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_8, EventBranchId::BRANCH_2);
    message.Message(bundleOption->GetBundleName() + "_" + std::to_string(bundleOption->GetUid()) +
            " slotFlags:" + std::to_string(slotFlags) + " notificationType:" + std::to_string(notificationType));
    ErrCode permResult = CheckSlotFlagsModifyPermission(message);
    if (permResult != ERR_OK) {
        return permResult;
    }

    sptr<NotificationBundleOption> bundle = GenerateValidBundleOption(bundleOption);
    if (bundle == nullptr) {
        ANS_LOGE("Bundle is null.");
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    uint32_t setFlags = slotFlags;
    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(
        std::bind([&]() {
            uint32_t savedFlags = 0;
            NotificationPreferences::GetInstance()->GetNotificationSlotFlagsForBundle(
                bundle, savedFlags, notificationType);
            slotFlags |= NotificationConstant::ReminderFlag::LIGHTSCREEN_FLAG;
            slotFlags |= NotificationConstant::ReminderFlag::STATUSBAR_ICON_FLAG;
            result = NotificationPreferences::GetInstance()->SetNotificationSlotFlagsForBundle(
                bundle, slotFlags, notificationType);
            if (result != ERR_OK) {
                return;
            }
            message.Message(bundleOption->GetBundleName() + "_" + std::to_string(bundleOption->GetUid()) +
                " set:" + std::to_string(setFlags) + " save:" + std::to_string(savedFlags) + " slot:" +
                std::to_string(slotFlags) + " notificationType:" + std::to_string(notificationType), true);
            result = UpdateSlotReminderModeBySlotFlags(bundle, slotFlags, notificationType);
        }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Set slot flags as bundle.");
    ANS_LOGI("%{public}s_%{public}d, slotFlags: %{public}d %{public}d, notificationType: %{public}d, "
        "SetSlotFlagsAsBundle result: %{public}d",
        bundleOption->GetBundleName().c_str(), bundleOption->GetUid(), slotFlags, setFlags, notificationType, result);
    message.ErrorCode(result);
    NotificationAnalyticsUtil::ReportModifyEvent(message);
    return result;
}

AnsStatus AdvancedNotificationService::AssignValidNotificationSlot(const std::shared_ptr<NotificationRecord> &record,
    const sptr<NotificationBundleOption> &bundleOption)
{
    if (bundleOption == nullptr) {
        ANS_LOGE("Invalid bundleOption.");
        return AnsStatus(ERR_ANS_INNER_INVALID_BUNDLE, "bundleoption null");
    }
    sptr<NotificationSlot> slot;
    NotificationConstant::SlotType slotType = record->request->GetSlotType();
    ErrCode result = NotificationPreferences::GetInstance()->GetNotificationSlot(bundleOption, slotType, slot);
    if ((result == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST) ||
        (result == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_SLOT_TYPE_NOT_EXIST)) {
        if (IsBundleSilentAuthLocked(bundleOption)) {
            ForceEnableSilentAuthBundle(bundleOption);
        }
        slot = new (std::nothrow) NotificationSlot(slotType);
        if (slot == nullptr) {
            ANS_LOGE("Failed to create NotificationSlot instance");
            return AnsStatus(ERR_NO_MEMORY, "Failed to create NotificationSlot instance");
        }

        GenerateSlotReminderMode(slot, bundleOption);
        if (record->request->IsSystemLiveView() || record->isAtomicService ||
            record->request->IsSharedThirdpartyLiveView()) {
            ANS_LOGD("System live view or atomicService or uninstall share liveView no need add sloty.");
            result = ERR_OK;
        } else {
            std::vector<sptr<NotificationSlot>> slots;
            slots.push_back(slot);
            result = NotificationPreferences::GetInstance()->AddNotificationSlots(bundleOption, slots);
        }
    }
    if (result == ERR_OK) {
        std::string bundleName = bundleOption->GetBundleName();
        if (slot != nullptr &&
            (bundleName == CALL_UI_BUNDLE || slot->GetEnable() || record->request->IsSystemLiveView() ||
            (slot->GetType() == NotificationConstant::SlotType::LIVE_VIEW &&
            DelayedSingleton<NotificationConfigParse>::GetInstance()->IsLiveViewEnabled(bundleName)))) {
            record->slot = slot;
        } else {
            result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_SLOT_ENABLED;
            ANS_LOGE("Type[%{public}d] slot enable closed", slotType);
        }
    }
    if (result != ERR_OK) {
        return AnsStatus(result, "assign slot failed", EventSceneId::SCENE_7, EventBranchId::BRANCH_3);
    }
    return AnsStatus();
}

ErrCode AdvancedNotificationService::UpdateSlotReminderModeBySlotFlags(
    const sptr<NotificationBundleOption> &bundle, uint32_t slotFlags, int32_t notificationType)
{
    std::vector<sptr<NotificationSlot>> slots;
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_3, EventBranchId::BRANCH_1);
    ErrCode ret = NotificationPreferences::GetInstance()->GetNotificationAllSlots(bundle, slots);
    if (ret != ERR_OK) {
        message.Message("Failed to get slots by bundle, ret:" + std::to_string(ret), true);
        NotificationAnalyticsUtil::ReportModifyEvent(message);
        return ret;
    }

    message.BundleName((bundle == nullptr) ? "" : bundle->GetBundleName());
    if (slots.empty()) {
        message.Message("The bundle has no slots.", true);
        NotificationAnalyticsUtil::ReportModifyEvent(message);
        return ERR_OK;
    }

    for (auto slot : slots) {
        auto configSlotReminderMode =
            DelayedSingleton<NotificationConfigParse>::GetInstance()->GetConfigSlotReminderModeByType(slot->GetType());
        slot->SetReminderModeByType(slotFlags & configSlotReminderMode, notificationType);
        std::string bundleName = (bundle == nullptr) ? "" : bundle->GetBundleName();
        ANS_LOGD("Update reminderMode of %{public}d in %{public}s, value is %{public}d.",
            slot->GetType(), bundleName.c_str(), slot->GetReminderModeByType(notificationType));
    }

    ret = NotificationPreferences::GetInstance()->UpdateNotificationSlots(bundle, slots);
    if (ret == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST) {
        ret = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_SLOT_TYPE_NOT_EXIST;
    }
    return ret;
}

void AdvancedNotificationService::GenerateSlotReminderMode(const sptr<NotificationSlot> &slot,
    const sptr<NotificationBundleOption> &bundle, bool isSpecifiedSlot, uint32_t defaultSlotFlags)
{
    if (slot == nullptr) {
        ANS_LOGE("Invalid slot.");
        return;
    }
    ApplySlotReminderModeForBundle(slot, bundle, isSpecifiedSlot, defaultSlotFlags,
        static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::NOTIFICATION));
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    ApplySlotReminderModeForBundle(slot, bundle, isSpecifiedSlot, defaultSlotFlags,
        static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::PRIORITY_NOTIFICATION));
#endif
    std::string bundleName = (bundle == nullptr) ? "" : bundle->GetBundleName();
    ANS_LOGI("slotMode type=%{public}d mode=%{public}d priorityMode=%{public}d bundle=%{public}s,%{public}d,%{public}u",
        slot->GetType(), slot->GetReminderMode(), slot->GetPriorityReminderMode(), bundleName.c_str(),
        isSpecifiedSlot, defaultSlotFlags);
}

uint32_t AdvancedNotificationService::GetDefaultSlotFlags(const sptr<NotificationRequest> &request)
{
    auto flags = DEFAULT_SLOT_FLAGS;
    uint32_t notificationControlFlags = request->GetNotificationControlFlags();
    // SA publish own's notification with banner
    if ((notificationControlFlags & NotificationConstant::ReminderFlag::SA_SELF_BANNER_FLAG) != 0) {
        ANS_LOGI("hasSABanner Creator:%{public}s %{public}d,Owner:%{public}s %{public}d,controlFlags:%{public}d",
            request->GetCreatorBundleName().c_str(), request->GetCreatorUid(), request->GetOwnerBundleName().c_str(),
            request->GetOwnerUid(), request->GetNotificationControlFlags());
    }
    if (((notificationControlFlags & NotificationConstant::ReminderFlag::SA_SELF_BANNER_FLAG) != 0) &&
        (request->GetCreatorUid() == IPCSkeleton::GetCallingAppUid() && request->GetCreatorBundleName().empty() &&
        request->GetOwnerBundleName().empty())) {
        return (flags |= NotificationConstant::ReminderFlag::BANNER_FLAG);
    }

    return flags;
}

void UpdateScreenReminderFlag(uint32_t& slotReminderMode, NotificationConstant::SlotType type)
{
    uint32_t before = slotReminderMode;
    uint32_t config = DelayedSingleton<NotificationConfigParse>::GetInstance()->GetConfigSlotReminderModeByType(type);
    uint32_t lightBit = (config & NotificationConstant::ReminderFlag::LIGHTSCREEN_FLAG);
    slotReminderMode |=  lightBit;
    ANS_LOGI("UpdateScreen:%{public}d,%{public}d,%{public}d,%{public}d,%{public}d.",
        type, config, before, lightBit, slotReminderMode);
}

static void SetReminderFlagBit(const sptr<NotificationRequest> &request, uint32_t reminderMode,
    const NotificationConstant::ReminderFlag &bit, bool isPriority, const std::set<std::string> &unaffected)
{
    bool status = (reminderMode & bit) != 0;
    if (isPriority) {
        request->SetPriorityDistributedFlagBit(bit, status, unaffected);
    } else {
        request->SetDistributedFlagBit(bit, status, unaffected);
    }
}

static void ApplyReminderFlagsToRequest(const sptr<NotificationRequest> &request, uint32_t reminderMode,
    int32_t userId, bool isPriority)
{
    uint32_t notificationControlFlags = request->GetNotificationControlFlags();
    if (((notificationControlFlags & NotificationConstant::ReminderFlag::SA_SELF_BANNER_FLAG) != 0) &&
        !request->GetCreatorBundleName().empty() && request->IsAgentNotification() &&
        BundleManagerHelper::GetInstance()->IsAtomicServiceByBundle(request->GetOwnerBundleName(), userId)) {
        reminderMode |= NotificationConstant::ReminderFlag::BANNER_FLAG;
    }
    UpdateScreenReminderFlag(reminderMode, request->GetSlotType());
    SetReminderFlagBit(request, reminderMode, NotificationConstant::ReminderFlag::SOUND_FLAG, isPriority,
        unAffectDevices);
    SetReminderFlagBit(request, reminderMode, NotificationConstant::ReminderFlag::LOCKSCREEN_FLAG, isPriority, {});
    SetReminderFlagBit(request, reminderMode, NotificationConstant::ReminderFlag::BANNER_FLAG, isPriority, {});
    SetReminderFlagBit(request, reminderMode, NotificationConstant::ReminderFlag::LIGHTSCREEN_FLAG, isPriority, {});
    SetReminderFlagBit(request, reminderMode, NotificationConstant::ReminderFlag::VIBRATION_FLAG, isPriority,
        unAffectDevices);
    SetReminderFlagBit(request, reminderMode, NotificationConstant::ReminderFlag::STATUSBAR_ICON_FLAG, isPriority, {});
}

void AdvancedNotificationService::SetRequestBySlotType(const sptr<NotificationRequest> &request,
    const sptr<NotificationBundleOption> &bundleOption)
{
    ANS_LOGD("Called.");
    auto flags = std::make_shared<NotificationFlags>();
    request->SetFlags(flags);
#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
    DelayedSingleton<SmartReminderCenter>::GetInstance()->ReminderDecisionProcess(request);
#endif
    NotificationConstant::SlotType type = request->GetSlotType();

    sptr<NotificationSlot> slot;
    NotificationConstant::SlotType slotType = request->GetSlotType();
    ErrCode result = NotificationPreferences::GetInstance()->GetNotificationSlot(bundleOption, slotType, slot);
    if (slot == nullptr) {
        slot = new (std::nothrow) NotificationSlot(slotType);
        if (slot == nullptr) {
            ANS_LOGE("Failed to create NotificationSlot instance");
            return;
        }
        uint32_t slotFlags = GetDefaultSlotFlags(request);
        GenerateSlotReminderMode(slot, bundleOption, false, slotFlags);
    }

    auto slotReminderMode = slot->GetReminderMode();
    int32_t userId = -1;
    if (OsAccountManagerHelper::GetInstance().GetOsAccountLocalIdFromUid(request->GetOwnerUid(), userId) != ERR_OK ||
        userId < 0) {
        ANS_LOGE("Failed to get valid userId from uid, function: %{public}s, uid: %{public}d",
            __FUNCTION__, request->GetOwnerUid());
        return;
    }
    ApplyReminderFlagsToRequest(request, slotReminderMode, userId, false);
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    // Refresh the isAllPriorityByBundle flag on the original request
    int64_t strategy = PRIORITY_STRATEGY_DEFAULT;
    AdvancedNotificationPriorityHelper::GetInstance()->ShouldSkipPriorityTagging(request, strategy);
    ApplyReminderFlagsToRequest(request, slot->GetPriorityReminderMode(), userId, true);
#endif
    HandleFlagsWithRequest(request, bundleOption);
}

void AdvancedNotificationService::HandleFlagsWithRequest(const sptr<NotificationRequest> &request,
    const sptr<NotificationBundleOption> &bundleOption)
{
    NotificationConstant::SWITCH_STATE enableStatus = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
    if (request->IsCommonLiveView()) {
        Infra::ALL_SCENARIOS_EXTENTION_WRAPPER.UpdateLiveviewReminderFlags(request);
        Infra::ALL_SCENARIOS_EXTENTION_WRAPPER.UpdateLiveviewVoiceContent(request);
    } else if (!request->IsSystemLiveView()) {
        NotificationPreferences::GetInstance()->IsSilentReminderEnabled(bundleOption, enableStatus);
        if (enableStatus == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON) {
            request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::SOUND_FLAG, false, unAffectDevices);
            request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::LOCKSCREEN_FLAG, false);
            request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::BANNER_FLAG, false);
            request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::LIGHTSCREEN_FLAG, false);
            request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::VIBRATION_FLAG, false, unAffectDevices);
        }
    }
    ANS_LOGI("SetFlags key=%{public}s flags=%{public}d priorityFlags=%{public}d cls=%{public}s silent=%{public}d",
        request->GetBaseKey("").c_str(), request->GetFlags()->GetReminderFlags(),
        request->GetPriorityCurrentReminderFlags(),
        request->GetClassification().c_str(), enableStatus);
    if (request->GetClassification() == NotificationConstant::ANS_VOIP &&
        request->GetSlotType() == NotificationConstant::LIVE_VIEW) {
        return;
    }
}

ErrCode AdvancedNotificationService::GetSlotByType(int32_t slotTypeInt, sptr<NotificationSlot> &slot)
{
    ANS_LOGD("called");
    if (slotTypeInt < 0 || slotTypeInt >= static_cast<int32_t>(NotificationConstant::SlotType::ILLEGAL_TYPE)) {
        ANS_LOGE("Invalid slotType: %{public}d", slotTypeInt);
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    NotificationConstant::SlotType slotType = static_cast<NotificationConstant::SlotType>(slotTypeInt);
    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        ANS_LOGD("Failed to generateBundleOption.");
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    sptr<NotificationSlot> slotFromDb = nullptr;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        NotificationPreferences::GetInstance()->GetNotificationSlot(bundleOption, slotType, slotFromDb);
        if (slotFromDb != nullptr) {
            ANS_LOGD("slotFromDb != nullptr");
            slot = new (std::nothrow) NotificationSlot(*slotFromDb);
        }
        NotificationConstant::SWITCH_STATE enableStatus = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
        NotificationPreferences::GetInstance()->IsSilentReminderEnabled(bundleOption, enableStatus);
        if (enableStatus == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON && slot != nullptr) {
            slot->SetReminderMode(slot->GetSilentReminderMode());
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get slot by type.");
    // if get slot failed, it still return ok.
    return ERR_OK;
}

ErrCode AdvancedNotificationService::RemoveSlotByType(int32_t slotTypeInt)
{
    ANS_LOGD("called");

    if (slotTypeInt < 0 || slotTypeInt >= static_cast<int32_t>(NotificationConstant::SlotType::ILLEGAL_TYPE)) {
        ANS_LOGE("Invalid slotType: %{public}d", slotTypeInt);
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    NotificationConstant::SlotType slotType = static_cast<NotificationConstant::SlotType>(slotTypeInt);
    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_5, EventBranchId::BRANCH_23);
    message.Message(bundleOption->GetBundleName() +
        "_" + std::to_string(bundleOption->GetUid()) + " slotType: " + std::to_string(slotTypeInt));
    ErrCode result = ERR_OK;
    ErrCode dbResult = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        result = IsAllowedRemoveSlot(bundleOption, slotType);
        if (result != ERR_OK) {
            ANS_LOGE("Liveview slot cann't remove.");
            return;
        }

        dbResult = NotificationPreferences::GetInstance()->RemoveNotificationSlot(bundleOption, slotType);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Remove slot by type.");
    // if remove slot failed, it still return ok.
    message.ErrorCode(dbResult);
    NotificationAnalyticsUtil::ReportModifyEvent(message);
    return result;
}

ErrCode AdvancedNotificationService::GetSlotNumAsBundle(
    const sptr<NotificationBundleOption> &bundleOption, uint64_t &num)
{
    ANS_LOGD("called");

    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundle = GenerateValidBundleOption(bundleOption);
    if (bundle == nullptr) {
        ANS_LOGD("Bundle is null.");
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        result = NotificationPreferences::GetInstance()->GetNotificationSlotsNumForBundle(bundle, num);
        if (result == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST) {
            result = ERR_OK;
            num = 0;
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get slot num as bundle.");

    return result;
}

ErrCode AdvancedNotificationService::AddSlotThenPublishEvent(
    const sptr<NotificationSlot> &slot,
    const sptr<NotificationBundleOption> &bundle,
    bool enabled, bool isForceControl, int32_t authStatus)
{
    bool allowed = false;
    NotificationConstant::SWITCH_STATE state = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
    ErrCode result = NotificationPreferences::GetInstance()->GetNotificationsEnabledForBundle(bundle, state);
    if (result == ERR_OK) {
        allowed = (state == NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON ||
            state == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON);
    }
    if (result == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST) {
        result = ERR_OK;
        allowed = CheckApiCompatibility(bundle);
        SetDefaultNotificationEnabled(bundle, allowed);
    }

    slot->SetEnable(enabled);
    slot->SetForceControl(isForceControl);
    slot->SetAuthorizedStatus(authStatus);
    std::vector<sptr<NotificationSlot>> slots;
    slots.push_back(slot);
    result = NotificationPreferences::GetInstance()->AddNotificationSlots(bundle, slots);
    if (result != ERR_OK) {
        ANS_LOGE("Set enable slot: AddNotificationSlot failed");
        return result;
    }

    if (!slot->GetEnable()) {
        RemoveNotificationBySlot(bundle, slot, NotificationConstant::DISABLE_SLOT_REASON_DELETE);
    } else {
        if (!slot->GetForceControl() && !allowed) {
            RemoveNotificationBySlot(bundle, slot, NotificationConstant::DISABLE_NOTIFICATION_REASON_DELETE);
        }
    }

    PublishSlotChangeCommonEvent(bundle);
    return result;
}

ErrCode AdvancedNotificationService::SetEnabledForBundleSlotInner(
    const sptr<NotificationBundleOption> &bundleOption,
    const sptr<NotificationBundleOption> &bundle,
    const NotificationConstant::SlotType &slotType, NotificationSlot slotInfo)
{
    sptr<NotificationSlot> slot;
    ErrCode result = NotificationPreferences::GetInstance()->GetNotificationSlot(bundle, slotType, slot);
    if (result == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_SLOT_TYPE_NOT_EXIST ||
        result == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST) {
        slot = new (std::nothrow) NotificationSlot(slotType);
        if (slot == nullptr) {
            ANS_LOGE("Failed to create NotificationSlot ptr.");
            return ERR_ANS_INNER_NO_MEMORY;
        }
        GenerateSlotReminderMode(slot, bundleOption);
        return AddSlotThenPublishEvent(slot, bundle, slotInfo.GetEnable(),
            slotInfo.GetForceControl(), slotInfo.GetAuthorizedStatus());
    } else if ((result == ERR_OK) && (slot != nullptr)) {
        if (slot->GetEnable() == slotInfo.GetEnable() && slot->GetForceControl() == slotInfo.GetForceControl()) {
            slot->SetAuthorizedStatus(slotInfo.GetAuthorizedStatus());
            std::vector<sptr<NotificationSlot>> slots;
            slots.push_back(slot);
            return NotificationPreferences::GetInstance()->AddNotificationSlots(bundle, slots);
        }
        NotificationPreferences::GetInstance()->RemoveNotificationSlot(bundle, slotType);
        return AddSlotThenPublishEvent(slot, bundle, slotInfo.GetEnable(),
            slotInfo.GetForceControl(), slotInfo.GetAuthorizedStatus());
    }
    ANS_LOGE("Set enable slot: GetNotificationSlot failed");
    return result;
}

ErrCode AdvancedNotificationService::SetEnabledForBundleSlot(const sptr<NotificationBundleOption> &bundleOption,
    int32_t slotTypeInt, bool enabled, bool isForceControl)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    if (slotTypeInt < 0 || slotTypeInt >= static_cast<int32_t>(NotificationConstant::SlotType::ILLEGAL_TYPE)) {
        ANS_LOGE("Invalid slotType: %{public}d", slotTypeInt);
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    NotificationConstant::SlotType slotType = static_cast<NotificationConstant::SlotType>(slotTypeInt);
    ANS_LOGD("slotType: %{public}d, enabled: %{public}d, isForceControl: %{public}d",
        slotType, enabled, isForceControl);
    ErrCode result = CheckCommonParams();
    if (result != ERR_OK) {
        return result;
    }

    sptr<NotificationBundleOption> bundle = GenerateValidBundleOption(bundleOption);
    if (bundle == nullptr) {
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_5, EventBranchId::BRANCH_4);
    message.Message(bundleOption->GetBundleName() + "_" +std::to_string(bundleOption->GetUid()) +
        " slotType: " + std::to_string(static_cast<uint32_t>(slotType)) +
        " enabled: " +std::to_string(enabled) + "isForceControl" + std::to_string(isForceControl));
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        NotificationSlot slotInfo = NotificationSlot(slotType);
        slotInfo.SetEnable(enabled);
        slotInfo.SetForceControl(isForceControl);
        slotInfo.SetAuthorizedStatus(NotificationSlot::AuthorizedStatus::AUTHORIZED);
        result = SetEnabledForBundleSlotInner(bundleOption, bundle, slotType, slotInfo);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Set enabled for bundle slot.");

    SendEnableNotificationSlotHiSysEvent(bundleOption, slotType, enabled, result);
    message.ErrorCode(result);
    NotificationAnalyticsUtil::ReportModifyEvent(message);
    ANS_LOGI("%{public}s_%{public}d, SetEnabledForBundleSlot successful.",
        bundleOption->GetBundleName().c_str(), bundleOption->GetUid());
    return result;
}

ErrCode AdvancedNotificationService::GetEnabledForBundleSlot(
    const sptr<NotificationBundleOption> &bundleOption, int32_t slotTypeInt, bool &enabled)
{
    if (slotTypeInt < 0 || slotTypeInt >= static_cast<int32_t>(NotificationConstant::SlotType::ILLEGAL_TYPE)) {
        ANS_LOGE("Invalid slotType: %{public}d", slotTypeInt);
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    NotificationConstant::SlotType slotType = static_cast<NotificationConstant::SlotType>(slotTypeInt);
    ANS_LOGD("slotType: %{public}d", slotType);

    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        ANS_LOGD("VerifyNativeToken and isSystemApp failed.");
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundle = GenerateValidBundleOption(bundleOption);
    if (bundle == nullptr) {
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    int32_t userId = -1;
    OsAccountManagerHelper::GetInstance().GetCurrentCallingUserId(userId);
    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        std::vector<sptr<NotificationBundleOption>> bundles = {bundle};
        std::map<sptr<NotificationBundleOption>, bool> slotEnabled;
        bool dbResult = NotificationPreferences::GetInstance()->GetEnabledForBundleSlots(
            bundles, slotTypeInt, slotEnabled, userId);
        if (!dbResult) {
            result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
            return;
        }
        auto it = slotEnabled.find(bundle);
        if (it != slotEnabled.end()) {
            enabled = it->second;
        } else {
            result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_SLOT_TYPE_NOT_EXIST;
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get enabled for bundle slot.");

    return result;
}

ErrCode AdvancedNotificationService::GetEnabledForBundleSlots(
    const std::vector<sptr<NotificationBundleOption>> &bundleOptions,
    int32_t slotType,
    std::map<sptr<NotificationBundleOption>, bool> &slotEnabled)
{
    ANS_LOGD("GetEnabledForBundleSlots called");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_18, EventBranchId::BRANCH_0);
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        ANS_LOGE("IsSystemApp is false.");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_NON_SYSTEM_APP));
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }
    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        ANS_LOGE("Permission Denied.");
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).BranchId(BRANCH_1));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    if (bundleOptions.empty()) {
        ANS_LOGE("Invalid bundle options.");
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_INVALID_PARAM).BranchId(BRANCH_2));
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    auto resolvedBundles = ResolveBundleOptionUids(bundleOptions);
    if (resolvedBundles.empty()) {
        ANS_LOGD("No valid bundle options after uid resolution, return empty map.");
        message.ErrorCode(ERR_OK).Message("GetEnabledForBundleSlots end").BranchId(BRANCH_3);
        NotificationAnalyticsUtil::ReportModifyEvent(message);
        return ERR_OK;
    }
    int32_t userId = -1;
    OsAccountManagerHelper::GetInstance().GetCurrentCallingUserId(userId);
    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        bool dbResult = NotificationPreferences::GetInstance()->GetEnabledForBundleSlots(
            resolvedBundles, slotType, slotEnabled, userId);
        if (!dbResult) {
            result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
            return;
        }
        result = ERR_OK;
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get enabled for bundle slots.");

    message.ErrorCode(result).Message("GetEnabledForBundleSlots end").BranchId(BRANCH_3);
    NotificationAnalyticsUtil::ReportModifyEvent(message);
    return result;
}

ErrCode AdvancedNotificationService::SetDefaultSlotForBundle(const sptr<NotificationBundleOption> &bundleOption,
    int32_t slotTypeInt, bool enabled, bool isForceControl)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    if (slotTypeInt < 0 || slotTypeInt >= static_cast<int32_t>(NotificationConstant::SlotType::ILLEGAL_TYPE)) {
        ANS_LOGE("Invalid slotType: %{public}d", slotTypeInt);
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    NotificationConstant::SlotType slotType = static_cast<NotificationConstant::SlotType>(slotTypeInt);
    ANS_LOGD("slotType: %{public}d, enabled: %{public}d, isForceControl: %{public}d",
        slotType, enabled, isForceControl);
    ErrCode result = CheckCommonParams();
    if (result != ERR_OK) {
        return result;
    }

    if (bundleOption == nullptr || bundleOption->GetBundleName().empty() || bundleOption->GetUid() <= 0) {
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_5, EventBranchId::BRANCH_5);
    message.Message(bundleOption->GetBundleName() + "_" +std::to_string(bundleOption->GetUid()) +
        " slotType: " + std::to_string(static_cast<uint32_t>(slotType)) +
        " enabled: " +std::to_string(enabled) + "isForceControl" + std::to_string(isForceControl));
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        sptr<NotificationSlot> slot;
        result = NotificationPreferences::GetInstance()->GetNotificationSlot(bundleOption, slotType, slot);
        if (result == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_SLOT_TYPE_NOT_EXIST ||
            result == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST) {
            slot = new (std::nothrow) NotificationSlot(slotType);
            if (slot == nullptr) {
                ANS_LOGE("Failed to create NotificationSlot ptr.");
                result = ERR_ANS_INNER_NO_MEMORY;
                return;
            }
            GenerateSlotReminderMode(slot, bundleOption);
            result = AddSlotThenPublishEvent(slot, bundleOption, enabled, isForceControl,
                NotificationSlot::AuthorizedStatus::NOT_AUTHORIZED);
            return;
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Set default slot for bundle.");

    SendEnableNotificationSlotHiSysEvent(bundleOption, slotType, enabled, result);
    message.ErrorCode(result);
    NotificationAnalyticsUtil::ReportModifyEvent(message);
    ANS_LOGI("%{public}s_%{public}d, SetDefaultSlotForBundle successful.",
        bundleOption->GetBundleName().c_str(), bundleOption->GetUid());
    return result;
}


void AdvancedNotificationService::InvokeCheckConfig(const std::string& requestId)
{
    std::shared_ptr<LiveViewCheckParam> checkParam = nullptr;
    if (!NotificationLiveViewUtils::GetInstance().GetLiveViewCheckData(requestId, checkParam)) {
        ANS_LOGW("Unknow request %{public}s.", requestId.c_str());
        return;
    }
    if (checkParam == nullptr) {
        ANS_LOGW("Invalid data request %{public}s.", requestId.c_str());
        return;
    }

    sptr<IPushCallBack> pushCallBack = nullptr;
    {
        std::lock_guard<ffrt::mutex> lock(pushMutex_);
        if (pushCallBacks_.find(NotificationConstant::SlotType::LIVE_VIEW) == pushCallBacks_.end()) {
            ANS_LOGW("No push check function.");
            NotificationLiveViewUtils::GetInstance().EraseLiveViewCheckData(requestId);
            return;
        }
        pushCallBack = pushCallBacks_[NotificationConstant::SlotType::LIVE_VIEW];
    }
    if (pushCallBack == nullptr) {
        ANS_LOGW("Invalid push check function.");
        NotificationLiveViewUtils::GetInstance().EraseLiveViewCheckData(requestId);
        return;
    }

    int32_t res = pushCallBack->OnCheckLiveView(requestId, checkParam->bundlesName);
    if (res != ERR_OK) {
        ANS_LOGW("Push check failed %{public}d %{public}zu.", res, checkParam->bundlesName.size());
        NotificationLiveViewUtils::GetInstance().EraseLiveViewCheckData(requestId);
    }
}

void AdvancedNotificationService::InvockLiveViewSwitchCheck(
    const std::vector<sptr<NotificationBundleOption>>& bundles, int32_t userId, uint32_t index)
{
    ANS_LOGI("Invock switch start %{public}zu %{public}u %{public}d.", bundles.size(), index, userId);
    int count = 0;
    std::vector<std::string> handleBundles;
    for (; index < bundles.size() && count < MAX_CHECK_NUM; index++) {
        count++;
        if (DelayedSingleton<NotificationConfigParse>::GetInstance()->IsLiveViewEnabled(
            bundles[index]->GetBundleName())) {
            continue;
        }
        if (NotificationLiveViewUtils::GetInstance().CheckLiveViewConfigByBundle(
            bundles[index]->GetBundleName(), NotificationLiveViewUtils::ALL_EVENT, userId)) {
            continue;
        }

        sptr<NotificationSlot> slot;
        if (NotificationPreferences::GetInstance()->GetNotificationSlot(bundles[index],
            NotificationConstant::SlotType::LIVE_VIEW, slot) != ERR_OK) {
            continue;
        }

        NotificationPreferences::GetInstance()->RemoveNotificationSlot(bundles[index],
            NotificationConstant::SlotType::LIVE_VIEW);
        handleBundles.push_back(bundles[index]->GetBundleName());
    }

    ANS_LOGI("Invock switch %{public}zu %{public}u %{public}zu.", bundles.size(), index, handleBundles.size());
    if (!handleBundles.empty()) {
        NotificationAnalyticsUtil::ReportTriggerLiveView(handleBundles);
    }

    if (index >= bundles.size()) {
        NotificationLiveViewUtils::GetInstance().SetLiveViewRebuild(userId,
            NotificationLiveViewUtils::ERASE_FLAG_FINISHED);
        return;
    }

    wptr<AdvancedNotificationService> wThis = this;
    notificationSvrQueue_.Submit([wThis, bundles, userId, index]() {
        sptr<AdvancedNotificationService> sThis = wThis.promote();
        if (sThis == nullptr) {
            ANS_LOGW("Service is null, skip live view switch check.");
            return;
        }
        sThis->InvockLiveViewSwitchCheck(bundles, userId, index);
    },
        INTERVAL_CHECK_LIVEVIEW, "doTriggerLiveView");
}

void AdvancedNotificationService::TriggerLiveViewSwitchCheck(int32_t userId)
{
    if (!NotificationLiveViewUtils::GetInstance().CheckLiveViewRebuild(userId)) {
        return;
    }

    ANS_LOGD("Trigger live view start.");
    wptr<AdvancedNotificationService> wThis = this;
    notificationSvrQueue_.Submit([wThis, userId]() {
        sptr<AdvancedNotificationService> sThis = wThis.promote();
        if (sThis == nullptr) {
            ANS_LOGW("Service is null, skip trigger live view switch check.");
            return;
        }
        std::map<std::string, sptr<NotificationBundleOption>> bundleOptions;
        if (BundleManagerHelper::GetInstance()->GetAllBundleInfo(bundleOptions, userId) != ERR_OK) {
            NotificationLiveViewUtils::GetInstance().SetLiveViewRebuild(userId,
                NotificationLiveViewUtils::ERASE_FLAG_INIT);
            return;
        }
        std::vector<sptr<NotificationBundleOption>> checkBundles;
        std::unordered_map<std::string, std::string> bundlesMap;
        if (NotificationPreferences::GetInstance()->InitBundlesInfo(userId, bundlesMap) != ERR_OK) {
            NotificationLiveViewUtils::GetInstance().SetLiveViewRebuild(userId,
                NotificationLiveViewUtils::ERASE_FLAG_INIT);
            return;
        }

        for (auto item : bundlesMap) {
            if (bundleOptions.count(item.second)) {
                checkBundles.push_back(bundleOptions[item.second]);
            }
        }
        ANS_LOGI("trigger liveview %{public}zu %{public}zu %{public}zu.", bundleOptions.size(), checkBundles.size(),
            bundlesMap.size());
        sThis->InvockLiveViewSwitchCheck(checkBundles, userId, 0);
    },
        DELAY_TIME_TRIGGER_LIVEVIEW, "triggerLiveView");
}

ErrCode AdvancedNotificationService::SetCheckConfig(int32_t response, const std::string& requestId,
    const std::string& key, const std::string& value)
{
    if (key != LIVEVIEW_CONFIG_KEY) {
        ANS_LOGE("Invalid key %{public}s.", key.c_str());
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_AGENT_CONTROLLER)) {
        ANS_LOGE("Permission denied.");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&, response, requestId, value]() {
        if (response == ERR_OK) {
            if (value.length() > STR_500K_SIZE) {
                ANS_LOGE("Invalid value: too long.");
                return;
            }
            Infra::ALL_SCENARIOS_EXTENTION_WRAPPER.UpdateLiveViewConfig(value);
            return;
        }

        ANS_LOGW("Push request failed %{public}s %{public}d.", requestId.c_str(), response);
        if (response == PUSH_CHECK_ERR_DEVICE || response == PUSH_CHECK_ERR_EXPIRED ||
            response == PUSH_CHECK_ERR_AUTH) {
            NotificationLiveViewUtils::GetInstance().EraseLiveViewCheckData(requestId);
            return;
        }

        std::shared_ptr<LiveViewCheckParam> checkParam = nullptr;
        if (!NotificationLiveViewUtils::GetInstance().GetLiveViewCheckData(requestId, checkParam)) {
            ANS_LOGE("Unknow request %{public}s.", requestId.c_str());
            return;
        }
        if (checkParam == nullptr) {
            ANS_LOGE("Invalid data request %{public}s.", requestId.c_str());
            return;
        }

        checkParam->retryTime++;
        if (checkParam->retryTime >= MAX_CHECK_RETRY_TIME) {
            NotificationLiveViewUtils::GetInstance().EraseLiveViewCheckData(requestId);
            ANS_LOGE("Check failed request %{public}s.", requestId.c_str());
            return;
        }

        ANS_LOGI("Push request retry %{public}s %{public}d.", requestId.c_str(), checkParam->retryTime);
        notificationSvrQueue_.Submit([&, requestId]() { InvokeCheckConfig(requestId); },
            DELAY_TIME_CHECK_LIVEVIEW, "checkLiveView");
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Set check config.");

    return ERR_OK;
}

ErrCode AdvancedNotificationService::GetLiveViewConfig(const std::vector<std::string>& bundleList)
{
    if (bundleList.empty() || bundleList.size() > MAX_LIVEVIEW_CONFIG_SIZE) {
        ANS_LOGE("Invalid param %{public}zu.", bundleList.size());
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        ANS_LOGE("Permission denied.");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    int32_t result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        sptr<IPushCallBack> pushCallBack = nullptr;
        {
            std::lock_guard<ffrt::mutex> lock(pushMutex_);
            if (pushCallBacks_.find(NotificationConstant::SlotType::LIVE_VIEW) == pushCallBacks_.end()) {
                ANS_LOGE("No push check.");
                result = ERR_ANS_INNER_PUSH_CHECK_UNREGISTERED;
                return;
            }
            pushCallBack = pushCallBacks_[NotificationConstant::SlotType::LIVE_VIEW];
        }
        if (pushCallBack == nullptr) {
            ANS_LOGE("Invalid push check function.");
            result = ERR_ANS_INNER_PUSH_CHECK_UNREGISTERED;
            return;
        }
        auto param = std::make_shared<LiveViewCheckParam>(bundleList);
        auto requestId = NotificationLiveViewUtils::GetInstance().AddLiveViewCheckData(param);
        int32_t res = pushCallBack->OnCheckLiveView(requestId, bundleList);
        if (res != ERR_OK) {
            result = ERR_ANS_INNER_PUSH_CHECK_FAILED;
            ANS_LOGE("Push check failed %{public}d %{public}zu.", res, bundleList.size());
            NotificationLiveViewUtils::GetInstance().EraseLiveViewCheckData(requestId);
        }
        ANS_LOGI("Get liveViewConfig %{public}s %{public}zu.", requestId.c_str(), bundleList.size());
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get live view config.");
    return result;
}

ErrCode AdvancedNotificationService::GetAllLiveViewEnabledBundlesInner(
    std::vector<NotificationBundleOption> &bundleOption, const int32_t userId)
{
    ANS_LOGD("Called.");
    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        ANS_LOGE("Permission denied.");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }
    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&, userId]() {
        ANS_LOGD("ffrt enter!");
        result = NotificationPreferences::GetInstance()->GetAllLiveViewEnabledBundles(userId, bundleOption);
        if (result != ERR_OK) {
            ANS_LOGE("Get all notification enable status failed");
            return;
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get all live view enabled bundles.");

    return result;
}

ErrCode AdvancedNotificationService::GetAllLiveViewEnabledBundles(
    std::vector<NotificationBundleOption> &bundleOption)
{
    int32_t userId = SUBSCRIBE_USER_INIT;
    if ((OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(userId) != ERR_OK) || (userId < 0)) {
        ANS_LOGE("Failed to get valid active user id!");
        return ERR_ANS_INNER_GET_ACTIVE_USER_FAILED;
    }
    return GetAllLiveViewEnabledBundlesInner(bundleOption, userId);
}

ErrCode AdvancedNotificationService::GetAllLiveViewEnabledBundles(
    std::vector<NotificationBundleOption> &bundleOption, const int32_t userId)
{
    if (!OsAccountManagerHelper::GetInstance().CheckUserExists(userId)) {
        ANS_LOGE("Check user exists failed.");
        return ERR_ANS_INNER_GET_ACTIVE_USER_FAILED;
    }
    return GetAllLiveViewEnabledBundlesInner(bundleOption, userId);
}

bool AdvancedNotificationService::PublishSlotChangeCommonEvent(const sptr<NotificationBundleOption> &bundleOption)
{
    if (bundleOption == nullptr) {
        return false;
    }
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    ANS_LOGD("bundle [%{public}s : %{public}d]", bundleOption->GetBundleName().c_str(), bundleOption->GetUid());

    EventFwk::Want want;
    AppExecFwk::ElementName element;
    element.SetBundleName(bundleOption->GetBundleName());
    want.SetElement(element);
    want.SetParam(AppExecFwk::Constants::UID, bundleOption->GetUid());
    want.SetAction(EventFwk::CommonEventSupport::COMMON_EVENT_SLOT_CHANGE);
    EventFwk::CommonEventData commonData {want};
    if (!EventFwk::CommonEventManager::PublishCommonEvent(commonData)) {
        ANS_LOGE("PublishCommonEvent failed");
        return false;
    }

    return true;
}

ErrCode AdvancedNotificationService::SetAdditionConfig(const std::string &key, const std::string &value)
{
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_8, EventBranchId::BRANCH_1);
    message.Message("key:" + key);
    bool isSubSystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubSystem && !AccessTokenHelper::IsSystemApp()) {
        ANS_LOGE("Not system app or SA!");
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_AGENT_CONTROLLER) &&
        !AccessTokenHelper::CheckPermission(OHOS_PERMISSION_MANAGE_EDM_POLICY)) {
        ANS_LOGE("Permission denied.");
        message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Append(" Permission denied");
        NotificationAnalyticsUtil::ReportModifyEvent(message);
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }
    if (key.empty() ||
        std::find(VALID_ADDITION_CONFIG.begin(), VALID_ADDITION_CONFIG.end(), key) == VALID_ADDITION_CONFIG.end()) {
        ANS_LOGW("Argument param error. not allow key: %{public}s.", key.c_str());
        return ERR_OK;
    }

    if (key == RING_TRUST_PKG_KEY) {
        std::lock_guard<ffrt::mutex> lock(soundPermissionInfo_->dbMutex_);
        soundPermissionInfo_->needUpdateCache_ = true;
    }

    ErrCode result = SyncAdditionConfig(key, value, message);
    if (result != ERR_OK) {
        return result;
    }
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        if (key == KIOSK_APP_TRUST_LIST_KEY &&
            !NotificationModeMgr::GetInstance()->SetKioskAppTrustListFromJson(value)) {
            result = ERR_ANS_INNER_INVALID_PARAM;
            return;
        }
        if (key == RESTRICTED_MODE_TRUST_LIST_KEY &&
            !NotificationModeMgr::GetInstance()->SetRestrictedModeTrustListFromJson(value)) {
            result = ERR_ANS_INNER_INVALID_PARAM;
            return;
        }
        if (key == COLLABORATION_BLOCKLIST) {
            result = NotificationPreferences::GetInstance()->SetCollaborationBlockList(value);
            if (result != ERR_OK) {
                ANS_LOGE("SetCollaborationBlockList failed: %{public}d", result);
                return;
            }
        }
        result = NotificationPreferences::GetInstance()->SetKvToDb(key, value, SUBSCRIBE_USER_INIT);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Set addition config.");
    ANS_LOGI("addCfg ret=%{public}d key=%{public}s", result, key.c_str());
    message.ErrorCode(result);
    NotificationAnalyticsUtil::ReportModifyEvent(message);
    return result;
}

ErrCode AdvancedNotificationService::UpdateVoiceUpdate(const std::string &configKey)
{
    int32_t userId = 0;
    if (OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(userId) != ERR_OK) {
        ANS_LOGE("GetCurrentActiveUserId failed");
        return ERR_ANS_INNER_GET_ACTIVE_USER_FAILED;
    }

    int64_t todayDate = GetLocalDateInteger();
    std::string storedData;
    ErrCode result = NotificationPreferences::GetInstance()->GetKvFromDb(
        NOTIFICATION_VOICE_SUMMARY_COUNT, storedData, userId);

    int32_t currentCount = 0;
    int64_t storedDate = todayDate;
    if (result == ERR_OK && !storedData.empty() && nlohmann::json::accept(storedData)) {
        nlohmann::json jsonData = nlohmann::json::parse(storedData);
        if (jsonData.contains("date") && jsonData["date"].is_number_integer()) {
            storedDate = jsonData["date"].get<int64_t>();
        }
        if (jsonData.contains("count") && jsonData["count"].is_number_integer()) {
            currentCount = jsonData["count"].get<int32_t>();
        }
    }

    if (storedDate == todayDate) {
        currentCount++;
        if (currentCount > MAX_VOICE_SUMMARY_COUNT_PER_DAY) {
            ANS_LOGW("Voice summary count exceeded limit: %{public}d", currentCount);
            return ERR_ANS_INNER_VOICE_SUMMARY_COUNT_EXCEEDED;
        }
    } else {
        currentCount = 1;
        storedDate = todayDate;
    }

    nlohmann::json newJsonData;
    newJsonData["date"] = storedDate;
    newJsonData["count"] = currentCount;
    std::string newData = newJsonData.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);

    result = NotificationPreferences::GetInstance()->SetKvToDb(NOTIFICATION_VOICE_SUMMARY_COUNT, newData, userId);
    ANS_LOGI("Update voice summary count result: %{public}d, %{public}d, %{public}s.",
        result, userId, newData.c_str());
    return ERR_OK;
}

ErrCode AdvancedNotificationService::UpdateInnerConfig(const std::string &configKey, const std::string &configValue)
{
    ANS_LOGI("UpdateInnerConfig: configKey=%{public}s", configKey.c_str());

    bool isSubSystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubSystem) {
        ANS_LOGE("Caller is not native process, not allowed to call UpdateInnerConfig");
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        ANS_LOGE("Permission denied, need OHOS_PERMISSION_NOTIFICATION_AGENT_CONTROLLER permission");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    if (configKey.empty() || configKey != ADD_VOICE_SUMMARY_COUNT_KEY) {
        ANS_LOGE("Invalid config key: %{public}s.", configKey.c_str());
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    return UpdateVoiceUpdate(configKey);
}

ErrCode AdvancedNotificationService::SyncAdditionConfig(
    const std::string &key, const std::string &value, HaMetaMessage &message)
{
    bool isSyncConfig = (key == AGGREGATE_KEY ||
        key == CTRL_LIST_KEY || key == CAMPAIGN_NOTIFICATION_SWITCH_LIST_PKG_KEY);
    if (isSyncConfig) {
#if defined(ENABLE_ANS_EXT_WRAPPER) || defined(ENABLE_ANS_PRIVILEGED_MESSAGE_EXT_WRAPPER)
    ErrCode sync_result = EXTENTION_WRAPPER->SyncAdditionConfig(key, value);
    if (sync_result != ERR_OK) {
        ANS_LOGE("Sync addition config result: %{public}d, key: %{public}s, value: %{public}s",
            sync_result, key.c_str(), value.c_str());
        message.ErrorCode(sync_result).Append(" Sync failed");
        NotificationAnalyticsUtil::ReportModifyEvent(message);
        return sync_result;
    }
#endif
    }
#if defined(ANS_FEATURE_PRIORITY_NOTIFICATION) || defined(ANS_FEATURE_AGGREGATION_NOTIFICATION)
    if (key == PRIORITY_RULE_CONFIG_KEY) {
        int32_t syncResult = NOTIFICATION_AI_EXTENSION_WRAPPER->SyncRules(value);
        message.ErrorCode(syncResult);
        NotificationAnalyticsUtil::ReportModifyEvent(message);
        ANS_LOGI("Sync addition config to ai result: %{public}d, key: %{public}s", syncResult, key.c_str());
        if (syncResult == NOTIFICATION_AI_EXTENSION_WRAPPER->ErrorCode::ERR_FAIL) {
            return ERR_ANS_INNER_SERVICE_NOT_READY;
        }
        if (syncResult != NotificationAiExtensionWrapper::ErrorCode::ERR_OK) {
            return ERR_ANS_INNER_INVALID_PARAM;
        }
    }
#endif
#ifdef NOTIFICATION_VOICE_BROADCAST_ENABLE
    if (key == VOICE_BROADCAST_CONFIG_RULE_KEY) {
        int32_t syncResult = VOICE_EXTENSION_WRAPPER.UpdateVoiceConfig(value);
        message.ErrorCode(syncResult);
        NotificationAnalyticsUtil::ReportModifyEvent(message);
        ANS_LOGI("Sync voice config: %{public}d, key: %{public}s", syncResult, key.c_str());
        if (syncResult != ERR_OK) {
            return ERR_ANS_INNER_INVALID_PARAM;
        }
    }
#endif
    return ERR_OK;
}

bool AdvancedNotificationService::IsAgentRelationship(const std::string &agentBundleName,
    const std::string &sourceBundleName)
{
    return NotificationPreferences::GetInstance()->IsAgentRelationship(agentBundleName, sourceBundleName);
}
}  // namespace Notification
}  // namespace OHOS
