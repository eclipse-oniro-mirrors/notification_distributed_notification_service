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

#include "mock_reminder_data_manager.h"

#include "reminder_data_manager.h"

namespace OHOS::Notification {
static int32_t g_mockPublishReminderRet = 0;
static int32_t g_mockUpdateReminderRet = 0;
static int32_t g_mockCancelReminderRet = 0;
static int32_t g_mockCancelAllRemindersRet = 0;
static int32_t g_mockCancelReminderOnDisplayRet = 0;
static int32_t g_mockAddExcludeDateRet = 0;
static int32_t g_mockDelExcludeDatesRet = 0;
static int32_t g_mockGetExcludeDatesRet = 0;
static int32_t g_mockQueryActiveReminderCountRet = 0;
static int32_t g_mockRegisterReminderStateRet = 0;
static int32_t g_mockUnRegisterReminderStateRet = 0;

bool MockReminderDataManager::callCancelAllReminders_ = false;
bool MockReminderDataManager::callRefreshRemindersDueToSysTimeChange_ = false;
bool MockReminderDataManager::callOnUserSwitch_ = false;
bool MockReminderDataManager::callOnUserRemove_ = false;
bool MockReminderDataManager::callOnUnlockScreen_ = false;
bool MockReminderDataManager::callOnDisposedRuleChanged_ = false;
bool MockReminderDataManager::callShowActiveReminder_ = false;
bool MockReminderDataManager::callTerminateAlerting_ = false;
bool MockReminderDataManager::callCloseReminder_ = false;
bool MockReminderDataManager::callSnoozeReminder_ = false;
bool MockReminderDataManager::callHandleCustomButtonClick_ = false;
bool MockReminderDataManager::callClickReminder_ = false;
bool MockReminderDataManager::callOnBundleMgrServiceStart_ = false;
bool MockReminderDataManager::callOnAbilityMgrServiceStart_ = false;
bool MockReminderDataManager::callOnRemoveAppMgr_ = false;
bool MockReminderDataManager::callHandleAutoDeleteReminder_ = false;
bool MockReminderDataManager::callOnLanguageChanged_ = false;
bool MockReminderDataManager::callOnDataShareInsertOrDelete_ = false;
bool MockReminderDataManager::callOnDataShareUpdate_ = false;

void MockReminderDataManager::MockPublishReminder(const int32_t ret)
{
    g_mockPublishReminderRet = ret;
}

void MockReminderDataManager::MockUpdateReminder(const int32_t ret)
{
    g_mockUpdateReminderRet = ret;
}

void MockReminderDataManager::MockCancelReminder(const int32_t ret)
{
    g_mockCancelReminderRet = ret;
}

void MockReminderDataManager::MockCancelAllReminders(const int32_t ret)
{
    g_mockCancelAllRemindersRet = ret;
}

void MockReminderDataManager::MockCancelReminderOnDisplay(const int32_t ret)
{
    g_mockCancelReminderOnDisplayRet = ret;
}

void MockReminderDataManager::MockAddExcludeDate(const int32_t ret)
{
    g_mockAddExcludeDateRet = ret;
}

void MockReminderDataManager::MockDelExcludeDates(const int32_t ret)
{
    g_mockDelExcludeDatesRet = ret;
}

void MockReminderDataManager::MockGetExcludeDates(const int32_t ret)
{
    g_mockGetExcludeDatesRet = ret;
}

void MockReminderDataManager::MockQueryActiveReminderCount(const int32_t ret)
{
    g_mockQueryActiveReminderCountRet = ret;
}

void MockReminderDataManager::MockRegisterReminderState(const int32_t ret)
{
    g_mockRegisterReminderStateRet = ret;
}

void MockReminderDataManager::MockUnRegisterReminderState(const int32_t ret)
{
    g_mockUnRegisterReminderStateRet = ret;
}

void MockReminderDataManager::ResetFlag()
{
    callCancelAllReminders_ = false;
    callRefreshRemindersDueToSysTimeChange_ = false;
    callOnUserSwitch_ = false;
    callOnUserRemove_ = false;
    callOnUnlockScreen_ = false;
    callOnDisposedRuleChanged_ = false;
    callShowActiveReminder_ = false;
    callTerminateAlerting_ = false;
    callCloseReminder_ = false;
    callSnoozeReminder_ = false;
    callHandleCustomButtonClick_ = false;
    callClickReminder_ = false;
    callOnBundleMgrServiceStart_ = false;
    callOnAbilityMgrServiceStart_ = false;
    callOnRemoveAppMgr_ = false;
    callHandleAutoDeleteReminder_ = false;
    callOnLanguageChanged_ = false;
    callOnDataShareInsertOrDelete_ = false;
    callOnDataShareUpdate_ = false;
}

std::shared_ptr<ReminderDataManager> ReminderDataManager::REMINDER_DATA_MANAGER = nullptr;
ReminderDataManager::ReminderDataManager()
{}

ReminderDataManager::~ReminderDataManager()
{}

std::shared_ptr<ReminderDataManager> ReminderDataManager::GetInstance()
{
    return REMINDER_DATA_MANAGER;
}

std::shared_ptr<ReminderDataManager> ReminderDataManager::InitInstance()
{
    if (REMINDER_DATA_MANAGER == nullptr) {
        REMINDER_DATA_MANAGER = std::make_shared<ReminderDataManager>();
    }
    return REMINDER_DATA_MANAGER;
}

ErrCode ReminderDataManager::PublishReminder(const sptr<ReminderRequest>& reminder,
    const int32_t callingUid)
{
    return g_mockPublishReminderRet;
}

ErrCode ReminderDataManager::UpdateReminder(const sptr<ReminderRequest>& reminder,
    const int32_t callingUid)
{
    return g_mockUpdateReminderRet;
}

ErrCode ReminderDataManager::CancelReminder(const int32_t& reminderId, const int32_t callingUid)
{
    return g_mockCancelReminderRet;
}

ErrCode ReminderDataManager::CancelAllReminders(const std::string& packageName, const int32_t userId,
    const int32_t uid, const bool isUninstallApp)
{
    MockReminderDataManager::callCancelAllReminders_ = true;
    return g_mockCancelAllRemindersRet;
}

ErrCode ReminderDataManager::CancelReminderOnDisplay(const int32_t reminderId, const int32_t callingUid)
{
    return g_mockCancelReminderOnDisplayRet;
}

void ReminderDataManager::GetValidReminders(const int32_t callingUid,
    std::vector<ReminderRequestAdaptation>& reminders)
{}

ErrCode ReminderDataManager::AddExcludeDate(const int32_t reminderId, const int64_t date,
    const int32_t callingUid)
{
    return g_mockAddExcludeDateRet;
}

ErrCode ReminderDataManager::DelExcludeDates(const int32_t reminderId, const int32_t callingUid)
{
    return g_mockDelExcludeDatesRet;
}

ErrCode ReminderDataManager::GetExcludeDates(const int32_t reminderId, const int32_t callingUid,
    std::vector<int64_t>& dates)
{
    return g_mockGetExcludeDatesRet;
}
 
ErrCode ReminderDataManager::RegisterReminderState(const int32_t uid, const sptr<IRemoteObject>& object)
{
    return g_mockRegisterReminderStateRet;
}

ErrCode ReminderDataManager::UnRegisterReminderState(const int32_t uid)
{
    return g_mockUnRegisterReminderStateRet;
}

int32_t ReminderDataManager::QueryActiveReminderCount()
{
    return g_mockQueryActiveReminderCountRet;
}

void ReminderDataManager::RefreshRemindersDueToSysTimeChange(uint8_t type)
{
    MockReminderDataManager::callRefreshRemindersDueToSysTimeChange_ = true;
}

void ReminderDataManager::OnUserSwitch(const int32_t& userId)
{
    MockReminderDataManager::callOnUserSwitch_ = true;
}

void ReminderDataManager::OnUserRemove(const int32_t& userId)
{
    MockReminderDataManager::callOnUserRemove_ = true;
}

void ReminderDataManager::OnUnlockScreen()
{
    MockReminderDataManager::callOnUnlockScreen_ = true;
}

void ReminderDataManager::OnDisposedRuleChanged()
{
    MockReminderDataManager::callOnDisposedRuleChanged_ = true;
}

void ReminderDataManager::ShowActiveReminder(const EventFwk::Want& want)
{
    MockReminderDataManager::callShowActiveReminder_ = true;
}

void ReminderDataManager::TerminateAlerting(const EventFwk::Want& want)
{
    MockReminderDataManager::callTerminateAlerting_ = true;
}

void ReminderDataManager::TerminateAlerting()
{
    MockReminderDataManager::callTerminateAlerting_ = true;
}

void ReminderDataManager::CloseReminder(const EventFwk::Want& want, bool cancelNotification, bool isButtonClick)
{
    MockReminderDataManager::callCloseReminder_ = true;
}

void ReminderDataManager::SnoozeReminder(const EventFwk::Want& want)
{
    MockReminderDataManager::callSnoozeReminder_ = true;
}

void ReminderDataManager::HandleCustomButtonClick(const EventFwk::Want& want)
{
    MockReminderDataManager::callHandleCustomButtonClick_ = true;
}

void ReminderDataManager::ClickReminder(const EventFwk::Want& want)
{
    MockReminderDataManager::callClickReminder_ = true;
}

void ReminderDataManager::OnBundleMgrServiceStart()
{
    MockReminderDataManager::callOnBundleMgrServiceStart_ = true;
}

void ReminderDataManager::OnAbilityMgrServiceStart()
{
    MockReminderDataManager::callOnAbilityMgrServiceStart_ = true;
}

void ReminderDataManager::OnRemoveAppMgr()
{
    MockReminderDataManager::callOnRemoveAppMgr_ = true;
}

void ReminderDataManager::HandleAutoDeleteReminder(const int32_t notificationId, const int32_t uid,
    const int64_t autoDeletedTime)
{
    MockReminderDataManager::callHandleAutoDeleteReminder_ = true;
}

void ReminderDataManager::OnLanguageChanged()
{
    MockReminderDataManager::callOnLanguageChanged_ = true;
}

void ReminderDataManager::OnDataShareInsertOrDelete()
{
    MockReminderDataManager::callOnDataShareInsertOrDelete_ = true;
}

void ReminderDataManager::OnDataShareUpdate(const std::map<std::string, sptr<ReminderRequest>>& reminders)
{
    MockReminderDataManager::callOnDataShareUpdate_ = true;
}
} // namespace OHOS::Notification