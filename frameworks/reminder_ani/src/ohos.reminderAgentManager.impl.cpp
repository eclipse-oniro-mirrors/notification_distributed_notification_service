/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "ohos.reminderAgentManager.manager.proj.hpp"
#include "ohos.reminderAgentManager.manager.impl.hpp"
#include "taihe/runtime.hpp"
#include "stdexcept"

#include "ans_log_wrapper.h"
#include "reminder_helper.h"
#include "notification_helper.h"
#include "reminder_ani_common.h"
#ifdef ANS_FEATURE_API_METRICS_HISTOGRAM
#include "histogram_plugin_macros.h"
#endif

using namespace OHOS;

namespace {
static void HistogramBoolReport(const std::string& name, const bool isSuccess)
{
#ifdef ANS_FEATURE_API_METRICS_HISTOGRAM
    HISTOGRAM_BOOLEAN(name.c_str(), isSuccess);
#endif
}

static bool CheckReminderId(int32_t reminderId,
    int32_t ret = ReminderAgentManagerNapi::Common::ERR_REMINDER_INVALID_PARAM)
{
    if (reminderId < 0) {
        ANSR_LOGW("Param reminder id is illegal.");
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
        return false;
    }
    return true;
}

static bool UnWarpDate(uintptr_t date, ani_long& outValue)
{
    ani_object value = reinterpret_cast<ani_object>(date);
    ani_env* env = ::taihe::get_env();
    if (env == nullptr || value == nullptr) {
        ANSR_LOGE("Env is nullptr.");
        return false;
    }
    static const char* className = "std.core.Date";
    ani_class cls;
    if (ANI_OK != env->FindClass(className, &cls)) {
        ANSR_LOGE("Failed to find class %{public}s.", className);
        return false;
    }
    ani_method get;
    if (ANI_OK != env->Class_FindMethod(cls, "valueOf", nullptr, &get)) {
        ANSR_LOGE("Failed to find method valueOf.");
        return false;
    }
    if (ANI_OK != env->Object_CallMethod_Long(value, get, &outValue)) {
        ANSR_LOGE("Failed to call method valueOf.");
        return false;
    }
    return true;
}

static bool UnWarpNotificationSlot(uintptr_t slot, OHOS::Notification::NotificationConstant::SlotType& outSlot)
{
    ani_object slotObj = reinterpret_cast<ani_object>(slot);
    ani_env* env = ::taihe::get_env();
    if (env == nullptr || slotObj == nullptr) {
        ANSR_LOGE("Env is nullptr or slot is nullptr.");
        return false;
    }
    static const char* className = "notification.notificationSlot.NotificationSlotInner";
    ani_class cls;
    if (ANI_OK != env->FindClass(className, &cls)) {
        ANSR_LOGE("Failed to find class %{public}s.", className);
        return false;
    }
    ani_ref notificationTypeRef = {};
    if (ANI_OK != env->Object_GetPropertyByName_Ref(slotObj, "notificationType", &notificationTypeRef)) {
        ANSR_LOGE("Failed to get property notificationType.");
        return false;
    }
    if (notificationTypeRef == nullptr) {
        ANSR_LOGE("Failed to get property, notificationTypeRef is nullptr.");
        return false;
    }
    ani_boolean isUndefined = ANI_TRUE;
    ani_status status = env->Reference_IsUndefined(notificationTypeRef, &isUndefined);
    if (status != ANI_OK || isUndefined == ANI_TRUE) {
        ANS_LOGE("Failed to check undefined for 'notificationType', status: %{public}d", status);
        return false;
    }
    ani_int intValue;
    status = env->EnumItem_GetValue_Int(static_cast<ani_enum_item>(notificationTypeRef), &intValue);
    if (status != ANI_OK) {
        ANS_LOGE("EnumItem_GetValue_Int failed, status: %{public}d", status);
        return false;
    }
    outSlot = OHOS::Notification::NotificationConstant::SlotType::OTHER;
    ReminderAgentManagerNapi::Common helper;
    helper.ConvertSlotType(static_cast<ReminderAgentManagerNapi::Common::AniSlotType>(intValue), outSlot);
    return true;
}

static bool WarpDate(int64_t time, ani_object &outObj)
{
    ani_env* env = ::taihe::get_env();
    if (env == nullptr || time < 0) {
        ANSR_LOGE("Env is nullptr or time is invalid value.");
        return false;
    }
    ani_class cls;
    ani_status status;
    if (ANI_OK != (status = env->FindClass("std.core.Date", &cls))) {
        ANSR_LOGE("Failed to find class std.core.Date.");
        return false;
    }
    ani_method ctor;
    if ((status = env->Class_FindMethod(cls, "<ctor>", ":", &ctor)) != ANI_OK) {
        ANSR_LOGE("Failed to find method <ctor>. :.");
        return false;
    }
    if ((status = env->Object_New(cls, ctor, &outObj)) != ANI_OK) {
        ANSR_LOGE("Object_New faild.");
        return false;
    }
    ani_long msObj = 0;
    if ((status = env->Object_CallMethodByName_Long(outObj, "setTime", "l:l", &msObj, time))
        != ANI_OK) {
        ANSR_LOGE("Object_CallMethodByName_Long setTime faild.");
        return false;
    }
    return true;
}

int32_t PublishReminderSync(::ohos::reminderAgentManager::manager::ParamReminder const& reminderReq)
{
    std::shared_ptr<OHOS::Notification::ReminderRequest> reminder;
    ReminderAgentManagerNapi::Common helper;
    if (!helper.CreateReminder(reminderReq, reminder)) {
        int32_t ret = ReminderAgentManagerNapi::Common::ERR_REMINDER_INVALID_PARAM;
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret, helper.GetErrorMsg()));
        HistogramBoolReport("BackgroundTasksKit.reminderAgentManager.publishReminder", false);
        return -1;
    }
    int32_t reminderId = -1;
    int32_t ret = OHOS::Notification::ReminderHelper::PublishReminder(*reminder, reminderId);
    if (ret != ERR_OK) {
        // The internal code ERR_REMINDER_NOT_APPLY_CAPABILITY must not be exposed
        // to applications; translate it to the public code 1700002 here while the
        // message is still looked up with the internal code.
        int32_t externalCode = (ret == ReminderAgentManagerNapi::Common::ERR_REMINDER_NOT_APPLY_CAPABILITY)
            ? static_cast<int32_t>(ReminderAgentManagerNapi::Common::ERR_REMINDER_NUMBER_OVERLOAD) : ret;
        ::taihe::set_business_error(externalCode, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
        HistogramBoolReport("BackgroundTasksKit.reminderAgentManager.publishReminder", false);
        return -1;
    }
    HistogramBoolReport("BackgroundTasksKit.reminderAgentManager.publishReminder", true);
    return reminderId;
}

void CancelReminderSync(int32_t reminderId)
{
    if (!CheckReminderId(reminderId)) {
        return;
    }
    int32_t ret = OHOS::Notification::ReminderHelper::CancelReminder(reminderId);
    if (ret != ERR_OK) {
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
    }
}

::taihe::array<::ohos::reminderAgentManager::manager::ParamReminder> GetValidRemindersSync()
{
    std::vector<OHOS::Notification::ReminderRequestAdaptation> reminders;
    int32_t ret = OHOS::Notification::ReminderHelper::GetValidReminders(reminders);
    std::vector<::ohos::reminderAgentManager::manager::ParamReminder> aniReminders;
    if (ret != ERR_OK) {
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
        return ::taihe::array<::ohos::reminderAgentManager::manager::ParamReminder>(aniReminders);
    }
    ReminderAgentManagerNapi::Common helper;
    for (const auto& reminder : reminders) {
        if (reminder.reminderRequest_ == nullptr) {
            continue;
        }
        auto result = helper.GenAniReminder(reminder.reminderRequest_);
        if (result.has_value()) {
            aniReminders.push_back(result.value());
        }
    }
    return ::taihe::array<::ohos::reminderAgentManager::manager::ParamReminder>(aniReminders);
}

void CancelAllRemindersSync()
{
    int32_t ret = OHOS::Notification::ReminderHelper::CancelAllReminders();
    if (ret != ERR_OK) {
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
    }
}

void AddNotificationSlotSync(uintptr_t slot)
{
    OHOS::Notification::NotificationConstant::SlotType notificationSlot;
    int32_t ret = ReminderAgentManagerNapi::Common::ERR_REMINDER_INVALID_PARAM;
    if (!UnWarpNotificationSlot(slot, notificationSlot)) {
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
        return;
    }
    ret = OHOS::Notification::NotificationHelper::AddSlotByType(notificationSlot);
    if (ret != ERR_OK) {
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
    }
}

void RemoveNotificationSlotSync(uintptr_t slotType)
{
    int32_t ret = ReminderAgentManagerNapi::Common::ERR_REMINDER_INVALID_PARAM;
    OHOS::Notification::NotificationConstant::SlotType slot;
    ReminderAgentManagerNapi::Common helper;
    if (!helper.UnWarpSlotType(slotType, slot)) {
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
        return;
    }
    ret = OHOS::Notification::ReminderHelper::RemoveNotificationSlot(slot);
    if (ret != ERR_OK) {
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
    }
}

void AddExcludeDateSync(int32_t reminderId, uintptr_t date)
{
    if (!CheckReminderId(reminderId)) {
        return;
    }
    ani_long dateValue;
    int32_t ret = ERR_OK;
    if (!UnWarpDate(date, dateValue)) {
        ret = ReminderAgentManagerNapi::Common::ERR_REMINDER_INVALID_PARAM;
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
        return;
    }
    if (dateValue <= 0) {
        ANSR_LOGW("Param exclude date is illegal.");
        ret = ReminderAgentManagerNapi::Common::ERR_REMINDER_INVALID_PARAM;
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
        return;
    }
    ret = OHOS::Notification::ReminderHelper::AddExcludeDate(reminderId, static_cast<int64_t>(dateValue));
    if (ret != ERR_OK) {
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
    }
}

void DeleteExcludeDatesSync(int32_t reminderId)
{
    if (!CheckReminderId(reminderId)) {
        return;
    }
    int32_t ret = OHOS::Notification::ReminderHelper::DelExcludeDates(reminderId);
    if (ret != ERR_OK) {
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
    }
}

::taihe::array<uintptr_t> GetExcludeDatesSync(int32_t reminderId)
{
    std::vector<uintptr_t> results;
    if (!CheckReminderId(reminderId)) {
        return ::taihe::array<uintptr_t>(results);
    }
    std::vector<int64_t> dates;
    int32_t ret = OHOS::Notification::ReminderHelper::GetExcludeDates(reminderId, dates);
    if (ret != ERR_OK) {
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
        return ::taihe::array<uintptr_t>(results);
    }
    for (const auto date : dates) {
        ani_object dateObj;
        if (!WarpDate(date, dateObj)) {
            continue;
        }
        results.push_back(reinterpret_cast<uintptr_t>(dateObj));
    }
    return ::taihe::array<uintptr_t>(results);
}

::taihe::array<::ohos::reminderAgentManager::manager::ReminderInfo> GetAllValidRemindersSync()
{
    std::vector<OHOS::Notification::ReminderRequestAdaptation> reminders;
    int32_t ret = OHOS::Notification::ReminderHelper::GetValidReminders(reminders);
    std::vector<::ohos::reminderAgentManager::manager::ReminderInfo> aniReminders;
    if (ret != ERR_OK) {
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
        return ::taihe::array<::ohos::reminderAgentManager::manager::ReminderInfo>(aniReminders);
    }
    ReminderAgentManagerNapi::Common helper;
    for (const auto& reminder : reminders) {
        if (reminder.reminderRequest_ == nullptr) {
            continue;
        }
        auto result = helper.GenAniReminder(reminder.reminderRequest_);
        if (!result.has_value()) {
            continue;
        }
        ::ohos::reminderAgentManager::manager::ReminderInfo reminderInfo {
            .reminderId = reminder.reminderRequest_->GetReminderId(),
            .reminderReq = result.value()
        };
        aniReminders.push_back(reminderInfo);
    }
    return ::taihe::array<::ohos::reminderAgentManager::manager::ReminderInfo>(aniReminders);
}

void UpdateReminderSync(int32_t reminderId, ::ohos::reminderAgentManager::manager::ParamReminder const& reminderReq)
{
    if (!CheckReminderId(reminderId, ReminderAgentManagerNapi::Common::ERR_REMINDER_PARAM_ERROR)) {
        return;
    }
    std::shared_ptr<OHOS::Notification::ReminderRequest> reminder;
    ReminderAgentManagerNapi::Common helper;
    if (!helper.CreateReminder(reminderReq, reminder)) {
        int32_t ret = ReminderAgentManagerNapi::Common::ERR_REMINDER_INVALID_PARAM;
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret, helper.GetErrorMsg()));
        return;
    }
    int32_t ret = OHOS::Notification::ReminderHelper::UpdateReminder(reminderId, *reminder);
    if (ret != ERR_OK) {
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
        return;
    }
}

void CancelReminderOnDisplaySync(int32_t reminderId)
{
    if (!CheckReminderId(reminderId, ReminderAgentManagerNapi::Common::ERR_REMINDER_PARAM_ERROR)) {
        return;
    }
    int32_t ret = OHOS::Notification::ReminderHelper::CancelReminderOnDisplay(reminderId);
    if (ret != ERR_OK) {
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
    }
}

void SubscribeReminderStateSync(::taihe::callback_view<
    void(::taihe::array_view<::ohos::reminderAgentManager::manager::ReminderState> states)> callback)
{
    std::lock_guard<std::mutex> locker(ReminderAgentManagerNapi::Common::callbackMutex_);
    ReminderAgentManagerNapi::CallbackType stateCb = ReminderAgentManagerNapi::CallbackType(callback);
    auto iter = ReminderAgentManagerNapi::Common::callbackList_.begin();
    for (; iter != ReminderAgentManagerNapi::Common::callbackList_.end(); iter++) {
        if (iter->first == stateCb) {
            ANSR_LOGI("Register a exist callback");
            return;
        }
    }
    std::shared_ptr<ReminderAgentManagerNapi::CallbackType> taiheCallback =
        std::make_shared<ReminderAgentManagerNapi::CallbackType>(callback);
    sptr<ReminderAgentManagerNapi::AniReminderStateCallback> listener =
        new (std::nothrow)ReminderAgentManagerNapi::AniReminderStateCallback(taiheCallback);
    int32_t ret = OHOS::Notification::ReminderHelper::RegisterReminderState(listener);
    if (ret != ERR_OK) {
        ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
    }
    ReminderAgentManagerNapi::Common::callbackList_.emplace_back(stateCb, listener);
}

void UnSubscribeReminderStateSync(::taihe::optional_view<::taihe::callback<
    void(::taihe::array_view<::ohos::reminderAgentManager::manager::ReminderState> states)>> callback)
{
    std::lock_guard<std::mutex> locker(ReminderAgentManagerNapi::Common::callbackMutex_);
    if (!callback.has_value()) {
        auto iter = ReminderAgentManagerNapi::Common::callbackList_.begin();
        for (; iter != ReminderAgentManagerNapi::Common::callbackList_.end(); iter++) {
            int32_t ret = OHOS::Notification::ReminderHelper::UnRegisterReminderState(iter->second);
            if (ret != ERR_OK) {
                ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
            }
        }
        ReminderAgentManagerNapi::Common::callbackList_.clear();
        return;
    }
    auto iter = ReminderAgentManagerNapi::Common::callbackList_.begin();
    for (; iter != ReminderAgentManagerNapi::Common::callbackList_.end(); iter++) {
        if (iter->first == callback.value()) {
            int32_t ret = OHOS::Notification::ReminderHelper::UnRegisterReminderState(iter->second);
            if (ret != ERR_OK) {
                ::taihe::set_business_error(ret, ReminderAgentManagerNapi::Common::GetErrCodeMsg(ret));
            }
            ReminderAgentManagerNapi::Common::callbackList_.erase(iter);
            break;
        }
    }
}
}  // namespace

// Since these macros are auto-generate, lint will cause false positive.
// NOLINTBEGIN
TH_EXPORT_CPP_API_PublishReminderSync(PublishReminderSync);
TH_EXPORT_CPP_API_CancelReminderSync(CancelReminderSync);
TH_EXPORT_CPP_API_GetValidRemindersSync(GetValidRemindersSync);
TH_EXPORT_CPP_API_CancelAllRemindersSync(CancelAllRemindersSync);
TH_EXPORT_CPP_API_AddNotificationSlotSync(AddNotificationSlotSync);
TH_EXPORT_CPP_API_RemoveNotificationSlotSync(RemoveNotificationSlotSync);
TH_EXPORT_CPP_API_AddExcludeDateSync(AddExcludeDateSync);
TH_EXPORT_CPP_API_DeleteExcludeDatesSync(DeleteExcludeDatesSync);
TH_EXPORT_CPP_API_GetExcludeDatesSync(GetExcludeDatesSync);
TH_EXPORT_CPP_API_GetAllValidRemindersSync(GetAllValidRemindersSync);
TH_EXPORT_CPP_API_UpdateReminderSync(UpdateReminderSync);
TH_EXPORT_CPP_API_CancelReminderOnDisplaySync(CancelReminderOnDisplaySync);
TH_EXPORT_CPP_API_SubscribeReminderStateSync(SubscribeReminderStateSync);
TH_EXPORT_CPP_API_UnSubscribeReminderStateSync(UnSubscribeReminderStateSync);
// NOLINTEND