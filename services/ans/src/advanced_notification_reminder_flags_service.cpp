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

#include "advanced_notification_reminder_flags_service.h"

#include <set>

#include "all_scenarios_extension_wrapper.h"
#include "ans_log_wrapper.h"
#include "bundle_manager_helper.h"
#include "errors.h"
#include "notification_analytics_util.h"
#include "notification_config_parse.h"
#include "notification_preferences.h"
#include "os_account_manager_helper.h"
#include "singleton.h"
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
#include "advanced_notification_priority_helper.h"
#endif
#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
#include "smart_reminder_center.h"
#endif
#ifdef ENABLE_ANS_PRIVILEGED_MESSAGE_EXT_WRAPPER
#include "ans_status.h"
#include "notification_extension_wrapper.h"
#endif

namespace OHOS {
namespace Notification {
namespace {
    const std::set<std::string> unAffectDevices = {
        NotificationConstant::LITEWEARABLE_DEVICE_TYPE,
        NotificationConstant::WEARABLE_DEVICE_TYPE
    };
}

AdvancedNotificationReminderFlagsService::AdvancedNotificationReminderFlagsService() {}

AdvancedNotificationReminderFlagsService::~AdvancedNotificationReminderFlagsService() {}

static void UpdateScreenReminderFlag(uint32_t& slotReminderMode, NotificationConstant::SlotType type)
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

// publish flow: flags initialization and control flags handling

#ifdef ENABLE_ANS_PRIVILEGED_MESSAGE_EXT_WRAPPER
AnsStatus AdvancedNotificationReminderFlagsService::HandlePrivilegeMessage(
    const sptr<NotificationRequest> &request, const sptr<NotificationBundleOption> &bundleOption,
    const bool isAgentController)
{
    ANS_LOGD("Called.");
    if (request == nullptr) {
        ANS_LOGE("request is null.");
        return AnsStatus(ERR_ANS_INNER_INVALID_PARAM, "request is null");
    }
    if (request->GetFlags() == nullptr) {
        ANS_LOGE("request flags is null.");
        return AnsStatus(ERR_ANS_INNER_INVALID_PARAM, "request flags is null");
    }
    NotificationConstant::SWITCH_STATE enableStatus = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
    ErrCode queryResult = NotificationPreferences::GetInstance()->IsSilentReminderEnabled(bundleOption, enableStatus);
    if (queryResult != ERR_OK) {
        return AnsStatus(queryResult, "IsSilentReminderEnabled fail");
    }
    bool isSilent = enableStatus == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON ||
        enableStatus == NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON;
    EXTENTION_WRAPPER->HandlePrivilegeMessage(bundleOption, request, isAgentController, isSilent);
    ANS_LOGI("handlePriv key=%{public}s flags=%{public}d priorityFlags=%{public}d", request->GetBaseKey("").c_str(),
        request->GetFlags()->GetReminderFlags(), request->GetPriorityCurrentReminderFlags());
    return AnsStatus();
}
#endif

void AdvancedNotificationReminderFlagsService::SetRequestBySlotType(const sptr<NotificationRequest> &request,
    const sptr<NotificationBundleOption> &bundleOption, const sptr<NotificationSlot> &slot)
{
    ANS_LOGD("Called.");
    auto flags = std::make_shared<NotificationFlags>();
    request->SetFlags(flags);
#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
    DelayedSingleton<SmartReminderCenter>::GetInstance()->ReminderDecisionProcess(request);
#endif
    if (slot == nullptr) {
        return;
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

void AdvancedNotificationReminderFlagsService::ApplyReminderFlagsToRequest(
    const sptr<NotificationRequest> &request, uint32_t reminderMode, int32_t userId, bool isPriority)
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

void AdvancedNotificationReminderFlagsService::HandleFlagsWithRequest(const sptr<NotificationRequest> &request,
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

void AdvancedNotificationReminderFlagsService::SetBothDistributedFlagBit(const sptr<NotificationRequest> &request,
    const NotificationConstant::ReminderFlag &bit, const bool status)
{
    request->SetDistributedFlagBit(bit, status);
    request->SetPriorityDistributedFlagBit(bit, status);
}

void AdvancedNotificationReminderFlagsService::ChangeNotificationByControlFlags(
    const std::shared_ptr<NotificationRecord> &record, const bool isAgentController)
{
    ANS_LOGD("Called.");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_14, EventBranchId::BRANCH_14).
    Message("iAC:" + std::to_string(isAgentController));
    if (record == nullptr || record->request == nullptr || record->notification == nullptr) {
        ANS_LOGE("Make notification record failed.");
        NotificationAnalyticsUtil::ReportModifyEvent(message);
        return;
    }
    uint32_t notificationControlFlags = record->request->GetNotificationControlFlags();
    if (notificationControlFlags == 0) {
        ANS_LOGD("The notificationControlFlags is undefined.");
        return;
    }

    if (!isAgentController) {
        record->request->SetNotificationControlFlags(notificationControlFlags & 0xFFFF);
    }

    auto flags = record->request->GetFlags();
    if (flags == nullptr) {
        ANS_LOGE("The flags is nullptr.");
        NotificationAnalyticsUtil::ReportPublishFailedEvent(record->request, message.BranchId(BRANCH_15));
        return;
    }

    DisableReminderFlagsByControl(record, flags, notificationControlFlags);
    ANS_LOGI("SetFlags-control, Key = %{public}s flags=%{public}d priorityFlags=%{public}d",
        record->request->GetBaseKey("").c_str(),
        record->request->GetFlags()->GetReminderFlags(),
        record->request->GetPriorityCurrentReminderFlags());
}

void AdvancedNotificationReminderFlagsService::DisableReminderFlagsByControl(
    const std::shared_ptr<NotificationRecord> &record, const std::shared_ptr<NotificationFlags> &flags,
    uint32_t notificationControlFlags)
{
    if (flags->IsSoundEnabled() == NotificationConstant::FlagStatus::OPEN &&
        (notificationControlFlags & NotificationConstant::ReminderFlag::SOUND_FLAG) != 0) {
        SetBothDistributedFlagBit(record->request, NotificationConstant::ReminderFlag::SOUND_FLAG, false);
        record->notification->SetEnableSound(false);
    }

    if (flags->IsLockScreenEnabled() == NotificationConstant::FlagStatus::OPEN &&
        (notificationControlFlags & NotificationConstant::ReminderFlag::LOCKSCREEN_FLAG) != 0) {
        SetBothDistributedFlagBit(record->request, NotificationConstant::ReminderFlag::LOCKSCREEN_FLAG, false);
        record->request->SetVisibleness(NotificationConstant::VisiblenessType::SECRET);
    }

    if (flags->IsBannerEnabled() == NotificationConstant::FlagStatus::OPEN &&
        (notificationControlFlags & NotificationConstant::ReminderFlag::BANNER_FLAG) != 0) {
        SetBothDistributedFlagBit(record->request, NotificationConstant::ReminderFlag::BANNER_FLAG, false);
    }

    if (flags->IsLightScreenEnabled() &&
        (notificationControlFlags & NotificationConstant::ReminderFlag::LIGHTSCREEN_FLAG) != 0) {
        SetBothDistributedFlagBit(record->request, NotificationConstant::ReminderFlag::LIGHTSCREEN_FLAG, false);
    }

    if (flags->IsVibrationEnabled() == NotificationConstant::FlagStatus::OPEN &&
        (notificationControlFlags & NotificationConstant::ReminderFlag::VIBRATION_FLAG) != 0) {
        SetBothDistributedFlagBit(record->request, NotificationConstant::ReminderFlag::VIBRATION_FLAG, false);
        record->notification->SetEnableVibration(false);
    }

    if (flags->IsStatusIconEnabled() &&
        (notificationControlFlags & NotificationConstant::ReminderFlag::STATUSBAR_ICON_FLAG) != 0) {
        SetBothDistributedFlagBit(record->request, NotificationConstant::ReminderFlag::STATUSBAR_ICON_FLAG, false);
    }
}

void AdvancedNotificationReminderFlagsService::DoNotDisturbUpdataReminderFlags(
    const std::shared_ptr<NotificationRecord> &record)
{
    ANS_LOGD("Called.");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_14, EventBranchId::BRANCH_10);
    if (record == nullptr || record->request == nullptr || record->notification == nullptr) {
        ANS_LOGE("Make notification record failed.");
        NotificationAnalyticsUtil::ReportModifyEvent(message);
        return;
    }
    auto flags = record->request->GetFlags();
    if (flags == nullptr) {
        ANS_LOGE("The flags is nullptr.");
        NotificationAnalyticsUtil::ReportPublishFailedEvent(record->request, message.BranchId(BRANCH_11));
        return;
    }
    SetBothDistributedFlagBit(record->request, NotificationConstant::ReminderFlag::SOUND_FLAG, false);
    record->notification->SetEnableSound(false);
    record->request->SetVisibleness(NotificationConstant::VisiblenessType::SECRET);
    SetBothDistributedFlagBit(record->request, NotificationConstant::ReminderFlag::BANNER_FLAG, false);
    SetBothDistributedFlagBit(record->request, NotificationConstant::ReminderFlag::LIGHTSCREEN_FLAG, false);
    SetBothDistributedFlagBit(record->request, NotificationConstant::ReminderFlag::VIBRATION_FLAG, false);
    record->notification->SetEnableVibration(false);
    ANS_LOGI("SetFlags-DoNotDisturb, Key = %{public}s flags=%{public}d priorityFlags=%{public}d",
        record->request->GetBaseKey("").c_str(),
        record->request->GetFlags()->GetReminderFlags(),
        record->request->GetPriorityCurrentReminderFlags());
}

void AdvancedNotificationReminderFlagsService::CloseAlert(const std::shared_ptr<NotificationRecord> &record)
{
    if (record == nullptr || record->notification == nullptr || record->request == nullptr) {
        ANS_LOGE("Invalid record.");
        return;
    }
    int32_t userId = SUBSCRIBE_USER_INIT;
    if (OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(userId) != ERR_OK || userId < 0) {
        ANS_LOGE("Failed to get active user id, function: %{public}s", __FUNCTION__);
        return;
    }
    record->notification->SetEnableLight(false);
    record->notification->SetEnableSound(false);
    record->notification->SetEnableVibration(false);
    SetBothDistributedFlagBit(record->request, NotificationConstant::ReminderFlag::SOUND_FLAG, false);
    SetBothDistributedFlagBit(record->request, NotificationConstant::ReminderFlag::LIGHTSCREEN_FLAG, false);
    SetBothDistributedFlagBit(record->request, NotificationConstant::ReminderFlag::VIBRATION_FLAG, false);
    SetBothDistributedFlagBit(record->request, NotificationConstant::ReminderFlag::BANNER_FLAG, false);
    ANS_LOGI("closeAlert key=%{public}s flags=%{public}d priorityFlags=%{public}d",
        record->request->GetBaseKey("").c_str(),
        record->request->GetFlags()->GetReminderFlags(),
        record->request->GetPriorityCurrentReminderFlags());
}

// subscribe-consume flow

sptr<NotificationRequest> AdvancedNotificationReminderFlagsService::BuildConsumeRequest(
    const NotificationRequest &sourceRequest)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest(sourceRequest);
    if (request == nullptr) {
        return nullptr;
    }
    std::shared_ptr<NotificationFlags> flags = request->GetFlags() == nullptr ?
        nullptr : std::make_shared<NotificationFlags>(request->GetFlags()->GetReminderFlags());
    auto notificationFlagsOfDevices =
        std::make_shared<std::map<std::string, std::shared_ptr<NotificationFlags>>>();
    request->SetFlags(flags);
    (*notificationFlagsOfDevices)[NotificationConstant::CURRENT_DEVICE_TYPE] = flags;
    request->SetDeviceFlags(notificationFlagsOfDevices);
    request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::SOUND_FLAG, false);
    request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::VIBRATION_FLAG, false);
    return request;
}

bool AdvancedNotificationReminderFlagsService::DisableSilentReplayReminderFlags(
    const sptr<NotificationRequest> &request)
{
    if (request == nullptr) {
        ANS_LOGE("SilentReplay request is nullptr.");
        return false;
    }
    request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::SOUND_FLAG, false);
    request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::VIBRATION_FLAG, false);
    if (!request->IsCommonLiveView()) {
        request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::LOCKSCREEN_FLAG, false);
        request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::BANNER_FLAG, false);
        request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::LIGHTSCREEN_FLAG, false);
    }
    return true;
}

// owner-update flow

void AdvancedNotificationReminderFlagsService::RestoreRequestFlags(
    const std::shared_ptr<NotificationRecord> &record)
{
    sptr<NotificationRequest> sourceRequest = record->notification->GetNotificationRequestPoint();
    if (sourceRequest == nullptr) {
        return;
    }
    auto flags = sourceRequest->GetFlags();
    auto deviceFlags = sourceRequest->GetDeviceFlags();
    if (flags != nullptr) {
        record->request->SetFlags(flags);
    }
    if (deviceFlags != nullptr) {
        record->request->SetDeviceFlags(deviceFlags);
    }
}

// snooze flow

void AdvancedNotificationReminderFlagsService::RecomputeSnoozeReminderFlags(
    const std::shared_ptr<NotificationRecord> &recordNew,
    const sptr<NotificationBundleOption> &bundleOption, const sptr<NotificationSlot> &slot)
{
    ANS_LOGD("Called.");
    if (recordNew == nullptr || recordNew->request == nullptr) {
        ANS_LOGE("Invalid snooze record.");
        return;
    }
    const sptr<NotificationRequest> &request = recordNew->request;
    PrepareSnoozeDeviceFlag(request, nullptr, false);
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    PrepareSnoozeDeviceFlag(request, nullptr, true);
#endif
    SetRequestBySlotType(request, bundleOption, slot);
    std::shared_ptr<NotificationFlags> flags = request->GetFlags();
    auto deviceFlags = request->GetDeviceFlags();
    if (flags != nullptr && deviceFlags != nullptr) {
        (*deviceFlags)[NotificationConstant::CURRENT_DEVICE_TYPE] = flags;
    }
}

void AdvancedNotificationReminderFlagsService::PrepareSnoozeDeviceFlag(const sptr<NotificationRequest> &request,
    const std::shared_ptr<NotificationFlags> &currentFlags, bool isPriority)
{
    auto deviceFlags = std::make_shared<std::map<std::string, std::shared_ptr<NotificationFlags>>>();
    auto src = isPriority ? request->GetPriorityDeviceFlags() : request->GetDeviceFlags();
    if (src != nullptr) {
        for (auto it = src->begin(); it != src->end(); ++it) {
            if (it->second != nullptr) {
                deviceFlags->emplace(it->first,
                    std::make_shared<NotificationFlags>(it->second->GetReminderFlags()));
            }
        }
    }
    if (isPriority) {
        request->SetPriorityDeviceFlags(deviceFlags);
    } else {
        (*deviceFlags)[NotificationConstant::CURRENT_DEVICE_TYPE] = currentFlags;
        request->SetDeviceFlags(deviceFlags);
    }
}

void AdvancedNotificationReminderFlagsService::DisableReminderFlagsBySilentReminder(
    const std::shared_ptr<NotificationRecord> &record, const sptr<NotificationBundleOption> &bundleOption)
{
    NotificationConstant::SWITCH_STATE enableStatus = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
    NotificationPreferences::GetInstance()->IsSilentReminderEnabled(bundleOption, enableStatus);
    if (enableStatus == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON ||
        enableStatus == NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON) {
        record->notification->SetEnableLight(false);
        record->notification->SetEnableSound(false);
        record->notification->SetEnableVibration(false);
        record->request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::SOUND_FLAG, false);
        record->request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::LOCKSCREEN_FLAG, false);
        record->request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::BANNER_FLAG, false);
        record->request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::LIGHTSCREEN_FLAG, false);
        record->request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::VIBRATION_FLAG, false);
    }
}

// collaborate flow

void AdvancedNotificationReminderFlagsService::SetCollaborateReminderFlag(
    const sptr<NotificationRequest> &request)
{
    auto flags = std::make_shared<NotificationFlags>();
    flags->SetReminderFlags(request->GetCollaboratedReminderFlag());
    request->SetFlags(flags);
    ANS_LOGI("CollaborateReminder %{public}s SetFlags %{public}d %{public}d", request->GetKey().c_str(),
        flags->GetReminderFlags(), request->GetCollaboratedReminderFlag());
}
}  // namespace Notification
}  // namespace OHOS
