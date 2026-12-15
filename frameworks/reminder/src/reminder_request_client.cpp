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

#include "reminder_request_client.h"

#include "ans_log_wrapper.h"
#include "ans_inner_errors.h"
#include "notification_helper.h"
#include "reminder_agent_service_proxy.h"

#include "ipc_skeleton.h"
#include "iservice_registry.h"
#include "system_ability_definition.h"

namespace OHOS::Notification {
static constexpr int32_t REMINDER_AGENT_SERVICE_ID = 3204;

ReminderRequestClient::~ReminderRequestClient()
{
    std::lock_guard<ffrt::mutex> lock(serviceLock_);
    Disconnect();
}

void ReminderRequestClient::OnRemoteDied(const wptr<IRemoteObject>& object)
{
    ANSR_LOGE("Reminder agent service died.");
    {
        std::lock_guard<ffrt::mutex> lock(serviceLock_);
        Disconnect();
    }
    {
        std::lock_guard<std::mutex> locker(listenMutex_);
        listenerRegistered_ = false;
    }
}

void ReminderRequestClient::Disconnect()
{
    if (proxy_ != nullptr) {
        if (deathRecipient_ != nullptr) {
            proxy_->AsObject()->RemoveDeathRecipient(deathRecipient_);
        }
        proxy_ = nullptr;
    }
}

ReminderRequestClient::DeathRecipient::DeathRecipient(const std::weak_ptr<ReminderRequestClient>& client)
    : client_(client) {}

ReminderRequestClient::DeathRecipient::~DeathRecipient() {}

void ReminderRequestClient::DeathRecipient::OnRemoteDied(const wptr<IRemoteObject>& object)
{
    std::shared_ptr<ReminderRequestClient> client = client_.lock();
    if (client == nullptr) {
        ANSR_LOGW("ReminderRequestClient has been destroyed.");
        return;
    }
    client->OnRemoteDied(object);
}

ErrCode ReminderRequestClient::AddSlotByType(const NotificationConstant::SlotType& slotType)
{
    return NotificationHelper::AddSlotByType(slotType);
}

ErrCode ReminderRequestClient::AddNotificationSlot(const NotificationSlot& slot)
{
    return NotificationHelper::AddNotificationSlot(slot);
}

ErrCode ReminderRequestClient::RemoveNotificationSlot(const NotificationConstant::SlotType& slotType)
{
    return NotificationHelper::RemoveNotificationSlot(slotType);
}

ErrCode ReminderRequestClient::PublishReminder(const ReminderRequest& reminder, int32_t& reminderId)
{
    AddSlotByType(reminder.GetSlotType());
    sptr<IReminderAgentService> proxy = GetReminderServiceProxy();
    if (!proxy) {
        ANSR_LOGE("GetReminderServiceProxy fail.");
        return ERR_ANS_SERVICE_NOT_CONNECTED;
    }
    return proxy->PublishReminder(reminder, reminderId);
}

ErrCode ReminderRequestClient::UpdateReminder(const int32_t reminderId, const ReminderRequest& reminder)
{
    AddSlotByType(reminder.GetSlotType());
    sptr<IReminderAgentService> proxy = GetReminderServiceProxy();
    if (!proxy) {
        ANSR_LOGE("GetReminderServiceProxy fail.");
        return ERR_ANS_SERVICE_NOT_CONNECTED;
    }
    return proxy->UpdateReminder(reminderId, reminder);
}

ErrCode ReminderRequestClient::CancelReminder(const int32_t reminderId)
{
    sptr<IReminderAgentService> proxy = GetReminderServiceProxy();
    if (!proxy) {
        ANSR_LOGE("GetReminderServiceProxy fail.");
        return ERR_ANS_SERVICE_NOT_CONNECTED;
    }
    return proxy->CancelReminder(reminderId);
}

ErrCode ReminderRequestClient::CancelAllReminders()
{
    sptr<IReminderAgentService> proxy = GetReminderServiceProxy();
    if (!proxy) {
        ANSR_LOGE("GetReminderServiceProxy fail.");
        return ERR_ANS_SERVICE_NOT_CONNECTED;
    }
    return proxy->CancelAllReminders();
}

ErrCode ReminderRequestClient::CancelReminderOnDisplay(const int32_t reminderId)
{
    sptr<IReminderAgentService> proxy = GetReminderServiceProxy();
    if (!proxy) {
        ANSR_LOGE("GetReminderServiceProxy fail.");
        return ERR_ANS_SERVICE_NOT_CONNECTED;
    }
    return proxy->CancelReminderOnDisplay(reminderId);
}

ErrCode ReminderRequestClient::GetValidReminders(std::vector<ReminderRequestAdaptation>& validReminders)
{
    sptr<IReminderAgentService> proxy = GetReminderServiceProxy();
    if (!proxy) {
        ANSR_LOGE("GetReminderServiceProxy fail.");
        return ERR_ANS_SERVICE_NOT_CONNECTED;
    }
    return proxy->GetValidReminders(validReminders);
}

ErrCode ReminderRequestClient::AddExcludeDate(const int32_t reminderId, const int64_t date)
{
    sptr<IReminderAgentService> proxy = GetReminderServiceProxy();
    if (!proxy) {
        ANSR_LOGE("GetReminderServiceProxy fail.");
        return ERR_ANS_SERVICE_NOT_CONNECTED;
    }
    return proxy->AddExcludeDate(reminderId, date);
}

ErrCode ReminderRequestClient::DelExcludeDates(const int32_t reminderId)
{
    sptr<IReminderAgentService> proxy = GetReminderServiceProxy();
    if (!proxy) {
        ANSR_LOGE("GetReminderServiceProxy fail.");
        return ERR_ANS_SERVICE_NOT_CONNECTED;
    }
    return proxy->DelExcludeDates(reminderId);
}

ErrCode ReminderRequestClient::GetExcludeDates(const int32_t reminderId, std::vector<int64_t>& dates)
{
    sptr<IReminderAgentService> proxy = GetReminderServiceProxy();
    if (!proxy) {
        ANSR_LOGE("GetReminderServiceProxy fail.");
        return ERR_ANS_SERVICE_NOT_CONNECTED;
    }
    return proxy->GetExcludeDates(reminderId, dates);
}

ErrCode ReminderRequestClient::RegisterReminderState(const sptr<ReminderStateCallback>& object)
{
    sptr<IReminderAgentService> proxy = GetReminderServiceProxy();
    if (!proxy) {
        ANSR_LOGE("GetReminderServiceProxy fail.");
        return ERR_ANS_SERVICE_NOT_CONNECTED;
    }
    {
        std::lock_guard<std::mutex> locker(listenMutex_);
        if (reminderStateListener_ == nullptr) {
            reminderStateListener_ = new (std::nothrow) ReminderStateListener();
        }
        if (reminderStateListener_ == nullptr) {
            ANSR_LOGE("reminderStateListener_ is nullptr.");
            return ERR_ANS_NO_MEMORY;
        }
        if (!listenerRegistered_) {
            int32_t ret = proxy->RegisterReminderState(reminderStateListener_);
            if (ret != ERR_OK) {
                return ret;
            }
            listenerRegistered_ = true;
        }
        reminderStateListener_->RegisterReminderState(object);
    }
    return ERR_OK;
}

ErrCode ReminderRequestClient::UnRegisterReminderState(const sptr<ReminderStateCallback>& object)
{
    sptr<IReminderAgentService> proxy = GetReminderServiceProxy();
    if (!proxy) {
        ANSR_LOGE("GetReminderServiceProxy fail.");
        return ERR_ANS_SERVICE_NOT_CONNECTED;
    }
    {
        std::lock_guard<std::mutex> locker(listenMutex_);
        if (reminderStateListener_ == nullptr) {
            return ERR_OK;
        }
        reminderStateListener_->UnRegisterReminderState(object);
        if (!reminderStateListener_->IsEmpty() || !listenerRegistered_) {
            return ERR_OK;
        }
        proxy->UnRegisterReminderState();
        listenerRegistered_ = false;
    }
    return ERR_OK;
}

sptr<IReminderAgentService> ReminderRequestClient::GetReminderServiceProxy()
{
    {
        std::lock_guard<ffrt::mutex> lock(serviceLock_);
        if (proxy_ != nullptr) {
            return proxy_;
        }
        auto samgrProxy = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
        if (samgrProxy == nullptr) {
            ANSR_LOGE("GetSystemAbilityManager failed.");
            return nullptr;
        }
        auto object = samgrProxy->CheckSystemAbility(REMINDER_AGENT_SERVICE_ID);
        if (object != nullptr) {
            ANSR_LOGD("Get service succeeded.");
            if (deathRecipient_ == nullptr) {
                deathRecipient_ = new (std::nothrow) DeathRecipient(weak_from_this());
            }
            if (deathRecipient_ == nullptr) {
                ANSR_LOGE("deathRecipient_ is nullptr.");
                return nullptr;
            }
            proxy_ = iface_cast<IReminderAgentService>(object);
            if (proxy_ != nullptr) {
                proxy_->AsObject()->AddDeathRecipient(deathRecipient_);
            }
            return proxy_;
        }
    }

    if (LoadReminderService()) {
        std::lock_guard<ffrt::mutex> lock(serviceLock_);
        if (proxy_ != nullptr) {
            return proxy_;
        }
    }
    ANSR_LOGE("Load reminder service failed.");
    return nullptr;
}

bool ReminderRequestClient::LoadReminderService()
{
    std::unique_lock<ffrt::mutex> lock(serviceLock_);
    auto samgrProxy = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (samgrProxy == nullptr) {
        ANSR_LOGE("GetSystemAbilityManager failed.");
        return false;
    }

    sptr<IRemoteObject> remoteObject = samgrProxy->GetSystemAbility(REMINDER_AGENT_SERVICE_ID);
    if (remoteObject == nullptr) {
        ANSR_LOGE("Failed to Load systemAbility.");
        return false;
    }
    if (deathRecipient_ == nullptr) {
        deathRecipient_ = new (std::nothrow) DeathRecipient(weak_from_this());
    }
    if (deathRecipient_ == nullptr) {
        ANSR_LOGE("deathRecipient_ is nullptr.");
        return false;
    }
    proxy_ = iface_cast<IReminderAgentService>(remoteObject);
    if (proxy_ != nullptr) {
        proxy_->AsObject()->AddDeathRecipient(deathRecipient_);
    }
    return true;
}

void ReminderRequestClient::StartReminderAgentService()
{
    auto reminderServiceProxy = GetReminderServiceProxy();
    if (reminderServiceProxy == nullptr) {
        ANSR_LOGE("GetReminderServiceProxy fail.");
        return;
    }
    ANSR_LOGD("StartReminderService success");
}

void ReminderRequestClient::ReminderStateListener::RegisterReminderState(const sptr<ReminderStateCallback>& object)
{
    if (object == nullptr) {
        return;
    }
    {
        std::lock_guard<std::mutex> locker(mutex_);
        for (auto& item : reminderStateCbs_) {
            if (item == object) {
                ANSR_LOGW("Register an exist callback.");
                return;
            }
        }
        reminderStateCbs_.emplace_back(object);
    }
}

void ReminderRequestClient::ReminderStateListener::UnRegisterReminderState(const sptr<ReminderStateCallback>& object)
{
    std::lock_guard<std::mutex> locker(mutex_);
    reminderStateCbs_.remove(object);
}

bool ReminderRequestClient::ReminderStateListener::IsEmpty()
{
    std::lock_guard<std::mutex> locker(mutex_);
    return reminderStateCbs_.empty();
}

ErrCode ReminderRequestClient::ReminderStateListener::OnReminderState(const std::vector<ReminderState>& states)
{
    std::list<sptr<ReminderStateCallback>> lists;
    {
        std::lock_guard<std::mutex> locker(mutex_);
        lists = reminderStateCbs_;
    }
    for (auto& item : lists) {
        if (item != nullptr) {
            item->OnReminderState(states);
        }
    }
    return ERR_OK;
}
}  // namespace OHOS::Notification
