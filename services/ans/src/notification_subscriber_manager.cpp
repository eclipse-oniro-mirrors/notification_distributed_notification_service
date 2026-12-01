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

#include "notification_subscriber_manager.h"
#include "singleton.h"

#include <algorithm>
#include <memory>
#include <set>

#include "advanced_notification_ai_extension_manager.h"
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
#include "advanced_notification_priority_helper.h"
#include "priority_notification_degrade_manager.h"
#endif
#include "ans_const_define.h"
#include "ans_service_errors.h"
#include "ans_log_wrapper.h"
#include "ans_trace_wrapper.h"
#include "common_event_manager.h"
#include "common_event_publish_info.h"
#include "ipc_skeleton.h"
#include "notification_flags.h"
#include "voice_extension_wrapper.h"
#include "notification_ai_extension_wrapper.h"
#include "notification_classification_mgr.h"
#include "notification_config_parse.h"
#include "notification_extension_wrapper.h"
#include "voice_content_option.h"
#include "os_account_manager.h"
#include "os_account_manager_helper.h"
#include "remote_death_recipient.h"
#include "advanced_notification_service.h"
#include "advanced_notification_reminder_flags_service.h"
#include "notification_analytics_util.h"

#include "bool_wrapper.h"
#include "advanced_notification_inline.h"
#ifdef ALL_SCENARIO_COLLABORATION
#include "distributed_collaboration_service.h"
#endif

namespace OHOS {
namespace Notification {
const uint32_t FILTETYPE_IM = 1 << 0;
const uint32_t FILTETYPE_QUICK_REPLY_IM = 2 << 0;
static const std::string EXTENDINFO_INFO_PRE = "notification_collaboration_";
static const std::string EXTENDINFO_DEVICE_ID = "deviceId";

NotificationSubscriberManager::NotificationSubscriberManager()
{
    ANS_LOGD("called");
    notificationSubQueue_ = std::make_shared<ffrt::queue>("NotificationSubscriberMgr");
    recipient_ = new (std::nothrow)
        RemoteDeathRecipient(std::bind(&NotificationSubscriberManager::OnRemoteDied, this, std::placeholders::_1));
    if (recipient_ == nullptr) {
        ANS_LOGE("Failed to create RemoteDeathRecipient instance");
    }
}

NotificationSubscriberManager::~NotificationSubscriberManager()
{
    ANS_LOGD("called");
    ResetFfrtQueue();
    std::lock_guard<ffrt::mutex> lock(subscriberRecordListMutex_);
    subscriberRecordList_.clear();
}

void NotificationSubscriberManager::ResetFfrtQueue()
{
    if (notificationSubQueue_ != nullptr) {
        auto handler = notificationSubQueue_->submit_h([] {});
        notificationSubQueue_->wait(handler);
        notificationSubQueue_.reset();
    }
}

void NotificationSubscriberManager::WaitForFfrtQueue()
{
    if (notificationSubQueue_ != nullptr) {
        auto handler = notificationSubQueue_->submit_h([] {});
        notificationSubQueue_->wait(handler);
    }
}

ErrCode NotificationSubscriberManager::AddSubscriber(const sptr<IAnsSubscriber> &subscriber,
    const sptr<NotificationSubscribeInfo> &subscribeInfo, uint32_t subscribedFlags)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    if (subscriber == nullptr) {
        ANS_LOGE("null subscriber");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    sptr<NotificationSubscribeInfo> subInfo = subscribeInfo;
    if (subInfo == nullptr) {
        subInfo = new (std::nothrow) NotificationSubscribeInfo();
        if (subInfo == nullptr) {
            ANS_LOGE("null subInfo");
            return ERR_ANS_INNER_NO_MEMORY;
        }
    }
    int32_t callingUid = IPCSkeleton().GetCallingAppUid();
    std::string callingBuneldName = GetClientBundleName();
    subInfo->SetSubscriberBundleName(callingBuneldName);
    subInfo->SetSubscriberUid(callingUid);
    subInfo->SetSubscribedFlags(subscribedFlags);

    auto voiceContentOption = subInfo->GetVoiceContentOption();
    uint32_t currentFlags = subInfo->GetSubscribedFlags();

    if (voiceContentOption != nullptr && voiceContentOption->GetEnabled()) {
        currentFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_VOICE_CONTENT;
        ANS_LOGI("SUBSCRIBE_ON_VOICE_CONTENT flag set for subscriber %{public}s",
            callingBuneldName.c_str());
    } else {
        currentFlags &= ~NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_VOICE_CONTENT;
        ANS_LOGI("SUBSCRIBE_ON_VOICE_CONTENT flag cleared for subscriber %{public}s",
            callingBuneldName.c_str());
    }
    subInfo->SetSubscribedFlags(currentFlags);

    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_9, EventBranchId::BRANCH_2);
    message.Message(callingBuneldName + "_" +
        " user:" + std::to_string(subInfo->GetAppUserId()));
    if (subInfo->GetAppUserId() == SUBSCRIBE_USER_INIT) {
        int32_t userId = SUBSCRIBE_USER_INIT;
        ErrCode ret = OsAccountManagerHelper::GetInstance().GetCurrentCallingUserId(userId);
        if (ret != ERR_OK) {
            ANS_LOGE("Get current calling userId failed.");
            message.ErrorCode(ret).Append(" Get userId Failed");
            NotificationAnalyticsUtil::ReportModifyEvent(message);
            return ret;
        }
        subInfo->AddAppUserId(userId);
    }

    ErrCode result = ERR_ANS_INNER_TASK_ERR;
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return result;
    }

    ffrt::task_handle handler = notificationSubQueue_->submit_h(std::bind([this, &subscriber, &subInfo, &result]() {
        result = this->AddSubscriberInner(subscriber, subInfo);
    }));
    notificationSubQueue_->wait(handler);

    std::string bundleNames;
    for (auto bundleName : subInfo->GetAppNames()) {
        bundleNames += bundleName;
        bundleNames += " ";
    }
    std::string slotTypes;
    for (auto slotType : subInfo->GetSlotTypes()) {
        slotTypes += std::to_string(slotType);
        slotTypes += " ";
    }
    ANS_LOGI("%{public}s_, user: %{public}s, bundleNames: %{public}s, deviceType: %{public}s, slotTypes: %{public}s, "
        "Add subscriber flag %{public}d, result: %{public}d", callingBuneldName.c_str(),
        std::to_string(subInfo->GetAppUserId()).c_str(), bundleNames.c_str(), subInfo->GetDeviceType().c_str(),
        slotTypes.c_str(), currentFlags, result);
    message.ErrorCode(result).Append(bundleNames + "," + subInfo->GetDeviceType() + "," + slotTypes);
    NotificationAnalyticsUtil::ReportModifyEvent(message);
    return result;
}

ErrCode NotificationSubscriberManager::RemoveSubscriber(
    const sptr<IAnsSubscriber> &subscriber, const sptr<NotificationSubscribeInfo> &subscribeInfo)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    if (subscriber == nullptr) {
        ANS_LOGE("null subscriber");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    ErrCode result = ERR_ANS_INNER_TASK_ERR;
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return result;
    }
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_9, EventBranchId::BRANCH_1);
    ffrt::task_handle handler = notificationSubQueue_->submit_h(std::bind([this, &subscriber,
        &subscribeInfo, &result]() {
        ANS_LOGE("ffrt enter!");
        result = this->RemoveSubscriberInner(subscriber, subscribeInfo);
    }));
    notificationSubQueue_->wait(handler);
    std::string appUserId = (subscribeInfo == nullptr) ? "all" : std::to_string(subscribeInfo->GetAppUserId());

    ANS_LOGI("%{public}s_, user: %{public}s, Remove subscriber result: %{public}d", GetClientBundleName().c_str(),
        appUserId.c_str(), result);
    message.Message(GetClientBundleName() + "_" + "  user:" + appUserId);
    message.ErrorCode(result);
    NotificationAnalyticsUtil::ReportModifyEvent(message);
    return result;
}

void NotificationSubscriberManager::NotifyConsumed(
    const sptr<Notification> &notification, const sptr<NotificationSortingMap> &notificationMap)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    AdvancedNotificationPriorityHelper::GetInstance()->SetPriorityTypeToExtendInfo(
        notification->GetNotificationRequestPoint());
    MessageParcel parcel;
    parcel.SetMaxCapacity(NotificationConstant::CAPACITY_520);
    if (!parcel.WriteParcelable(notification)) {
        ANS_LOGE("NotifyConsumed writeParcelable failed.");
        return;
    }
    sptr<Notification> newNotification = parcel.ReadParcelable<Notification>();
    if (newNotification == nullptr) {
        ANS_LOGE("NotifyConsumed null notification");
        return;
    }
    AppExecFwk::EventHandler::Callback NotifyConsumedFunc =
        std::bind(&NotificationSubscriberManager::NotifyConsumedInner,
        this, newNotification, notificationMap);
    notificationSubQueue_->submit(NotifyConsumedFunc);
#else
    AppExecFwk::EventHandler::Callback NotifyConsumedFunc =
        std::bind(&NotificationSubscriberManager::NotifyConsumedInner,
        this, notification, notificationMap);

    notificationSubQueue_->submit(NotifyConsumedFunc);
#endif
}

void NotificationSubscriberManager::BatchNotifyConsumed(const std::vector<sptr<Notification>> &notifications,
    const sptr<NotificationSortingMap> &notificationMap, const std::shared_ptr<SubscriberRecord> &record)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    ANS_LOGI("Start batch notifyConsumed.");
    if (notifications.empty() || notificationMap == nullptr || record == nullptr) {
        ANS_LOGE("Invalid input.");
        return;
    }

    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }

#ifdef ALL_SCENARIO_COLLABORATION
    for (auto item : notifications) {
        DistributedCollaborationService::GetInstance().AddCollaborativeDeleteItem(item);
    }
#endif
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    std::vector<sptr<Notification>> newNotifications;
    for (auto notification : notifications) {
        if (notification == nullptr) {
            newNotifications.emplace_back(nullptr);
            continue;
        }
        AdvancedNotificationPriorityHelper::GetInstance()->SetPriorityTypeToExtendInfo(
            notification->GetNotificationRequestPoint());
        MessageParcel parcel;
        parcel.SetMaxCapacity(NotificationConstant::CAPACITY_520);
        if (!parcel.WriteParcelable(notification)) {
            ANS_LOGE("BatchNotifyConsumed writeParcelable failed.");
            newNotifications.emplace_back(nullptr);
            continue;
        }
        newNotifications.emplace_back(parcel.ReadParcelable<Notification>());
    }
    AppExecFwk::EventHandler::Callback batchNotifyConsumedFunc = std::bind(
        &NotificationSubscriberManager::BatchNotifyConsumedInner,
        this, newNotifications, notificationMap, record);
    notificationSubQueue_->submit(batchNotifyConsumedFunc);
#else
    AppExecFwk::EventHandler::Callback batchNotifyConsumedFunc = std::bind(
        &NotificationSubscriberManager::BatchNotifyConsumedInner,
        this, notifications, notificationMap, record);

    notificationSubQueue_->submit(batchNotifyConsumedFunc);
#endif
}

void NotificationSubscriberManager::NotifyCanceled(
    const sptr<Notification> &notification, const sptr<NotificationSortingMap> &notificationMap, int32_t deleteReason)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);

    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
#ifdef ALL_SCENARIO_COLLABORATION
    DistributedCollaborationService::GetInstance().AddCollaborativeDeleteItem(notification);
#endif
    AppExecFwk::EventHandler::Callback NotifyCanceledFunc = std::bind(
        &NotificationSubscriberManager::NotifyCanceledInner, this, notification, notificationMap, deleteReason);

    notificationSubQueue_->submit(NotifyCanceledFunc);
}

void NotificationSubscriberManager::BatchNotifyCanceled(const std::vector<sptr<Notification>> &notifications,
    const sptr<NotificationSortingMap> &notificationMap, int32_t deleteReason)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);

    if (notificationSubQueue_ == nullptr) {
        ANS_LOGD("queue is nullptr");
        return;
    }
    AppExecFwk::EventHandler::Callback NotifyCanceledFunc = std::bind(
        &NotificationSubscriberManager::BatchNotifyCanceledInner, this, notifications, notificationMap, deleteReason);

    notificationSubQueue_->submit(NotifyCanceledFunc);
}

void NotificationSubscriberManager::NotifyUpdated(const sptr<NotificationSortingMap> &notificationMap)
{
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
    AppExecFwk::EventHandler::Callback NotifyUpdatedFunc =
        std::bind(&NotificationSubscriberManager::NotifyUpdatedInner, this, notificationMap);

    notificationSubQueue_->submit(NotifyUpdatedFunc);
}

void NotificationSubscriberManager::NotifyDoNotDisturbDateChanged(const int32_t &userId,
    const sptr<NotificationDoNotDisturbDate> &date, int32_t uid)
{
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
    AppExecFwk::EventHandler::Callback func =
        std::bind(&NotificationSubscriberManager::NotifyDoNotDisturbDateChangedInner, this, userId, date, uid);

    notificationSubQueue_->submit(func);
}

void NotificationSubscriberManager::NotifyEnabledNotificationChanged(
    const sptr<EnabledNotificationCallbackData> &callbackData)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
    AppExecFwk::EventHandler::Callback func =
        std::bind(&NotificationSubscriberManager::NotifyEnabledNotificationChangedInner, this, callbackData);

    notificationSubQueue_->submit(func);
}

void NotificationSubscriberManager::NotifyEnabledSilentReminderChanged(
    const sptr<EnabledSilentReminderCallbackData> &callbackData)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
    AppExecFwk::EventHandler::Callback func =
        std::bind(&NotificationSubscriberManager::NotifyEnabledSilentReminderChangedInner, this, callbackData);

    notificationSubQueue_->submit(func);
}

void NotificationSubscriberManager::NotifyEnabledPriorityChanged(
    const sptr<EnabledNotificationCallbackData> &callbackData)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
    AppExecFwk::EventHandler::Callback func =
        std::bind(&NotificationSubscriberManager::NotifyEnabledPriorityChangedInner, this, callbackData);
    notificationSubQueue_->submit(func);
}

void NotificationSubscriberManager::NotifyEnabledPriorityByBundleChanged(
    const sptr<EnabledPriorityNotificationByBundleCallbackData> &callbackData)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
    AppExecFwk::EventHandler::Callback func =
        std::bind(&NotificationSubscriberManager::NotifyEnabledPriorityByBundleChangedInner, this, callbackData);
    notificationSubQueue_->submit(func);
}

void NotificationSubscriberManager::NotifyRefreshPrioritySwitch(const std::vector<sptr<NotificationRequest>> &requests,
    const std::map<sptr<NotificationBundleOption>, bool> &priorityEnable)
{
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
    AppExecFwk::EventHandler::Callback func =
        std::bind(&NotificationSubscriberManager::NotifyRefreshPrioritySwitchInner, this, requests, priorityEnable);
    notificationSubQueue_->submit(func);
}

void NotificationSubscriberManager::NotifyRefreshPrioritySwitchInner(
    const std::vector<sptr<NotificationRequest>> &requests,
    const std::map<sptr<NotificationBundleOption>, bool> &priorityEnable)
{
    SendCommonEvent(NotificationConstant::TYPE_PRIORITY_SWITCH_BY_BUNDLE, priorityEnable, 0);
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    std::vector<int32_t> results;
    AdvancedNotificationPriorityHelper::GetInstance()->RefreshPriorityType(
        NotificationAiExtensionWrapper::REFRESH_SWITCH_PRIORITY_TYPE, requests, results);
#endif
}

void NotificationSubscriberManager::NotifyRefreshPriorityIntelligent(
    const bool enabled, const std::vector<sptr<NotificationRequest>> &requests)
{
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
    AppExecFwk::EventHandler::Callback func =
        std::bind(&NotificationSubscriberManager::NotifyRefreshPriorityIntelligentInner, this, enabled, requests);
    notificationSubQueue_->submit(func);
}

void NotificationSubscriberManager::NotifyRefreshPriorityIntelligentInner(
    const bool enabled, const std::vector<sptr<NotificationRequest>> &requests)
{
    std::map<sptr<NotificationBundleOption>, bool> params;
    SendCommonEvent(NotificationConstant::TYPE_PRIORITY_INTELLIGENT_SWITCH, params, enabled);
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    std::vector<int32_t> results;
    AdvancedNotificationPriorityHelper::GetInstance()->RefreshPriorityType(
        NotificationAiExtensionWrapper::REFRESH_SWITCH_PRIORITY_TYPE, requests, results);
#endif
}

void NotificationSubscriberManager::NotifyRefreshPriorityStrategy(
    const std::vector<sptr<NotificationRequest>> &requests,
    const std::map<sptr<NotificationBundleOption>, int64_t> &strategies)
{
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
    AppExecFwk::EventHandler::Callback func =
        std::bind(&NotificationSubscriberManager::NotifyRefreshPriorityStrategyInner, this, requests, strategies);
    notificationSubQueue_->submit(func);
}

void NotificationSubscriberManager::NotifyRefreshPriorityStrategyInner(
    const std::vector<sptr<NotificationRequest>> &requests,
    const std::map<sptr<NotificationBundleOption>, int64_t> &strategies)
{
    SendCommonEvent(NotificationConstant::TYPE_PRIORITY_STRATEGY_BY_BUNDLE, strategies, 0);
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    std::vector<int32_t> results;
    AdvancedNotificationPriorityHelper::GetInstance()->RefreshPriorityType(
        NotificationAiExtensionWrapper::REFRESH_SWITCH_PRIORITY_TYPE, requests, results);
#endif
}

void NotificationSubscriberManager::NotifyRefreshPriorityConfig(const std::vector<sptr<NotificationRequest>> &requests)
{
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
    AppExecFwk::EventHandler::Callback func =
        std::bind(&NotificationSubscriberManager::NotifyRefreshPriorityConfigInner, this, requests);
    notificationSubQueue_->submit(func);
}

void NotificationSubscriberManager::NotifyRefreshPriorityConfigInner(
    const std::vector<sptr<NotificationRequest>> &requests)
{
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    std::vector<int32_t> results;
    AdvancedNotificationPriorityHelper::GetInstance()->RefreshPriorityType(
        NotificationAiExtensionWrapper::REFRESH_KEYWORD_PRIORITY_TYPE, requests, results);
#endif
}

template <typename T>
void NotificationSubscriberManager::SendCommonEvent(
    const uint32_t eventType, const std::map<sptr<NotificationBundleOption>, T> &params, int32_t code)
{
    EventFwk::Want want;
    EventFwk::CommonEventData commonData;
    if (eventType != NotificationConstant::TYPE_PRIORITY_INTELLIGENT_SWITCH && params.empty()) {
        return;
    }
    switch (eventType) {
        case NotificationConstant::TYPE_PRIORITY_INTELLIGENT_SWITCH:
            want.SetAction(NotificationConstant::EVENT_PRIORITY_INTELLIGENT_SWITCH);
            commonData.SetCode(code);
            break;
        case NotificationConstant::TYPE_PRIORITY_SWITCH_BY_BUNDLE: {
                nlohmann::json jsonObject = nlohmann::json::array();
                for (auto &param : params) {
                    bool enabled = param.second;
                    nlohmann::json jsonNode = {{"bundle", param.first->GetBundleName()},
                        {"uid", param.first->GetUid()}, {"enable", enabled}};
                    jsonObject.emplace_back(jsonNode);
                }
                want.SetParam("switches", jsonObject.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace));
                want.SetAction(NotificationConstant::EVENT_PRIORITY_SWITCH_BY_BUNDLE);
            }
            break;
        case NotificationConstant::TYPE_PRIORITY_STRATEGY_BY_BUNDLE: {
                nlohmann::json jsonObject = nlohmann::json::array();
                for (auto &param : params) {
                    nlohmann::json jsonNode = {{"bundle", param.first->GetBundleName()},
                        {"uid", param.first->GetUid()}, {"strategy", param.second}};
                    jsonObject.emplace_back(jsonNode);
                }
                want.SetParam("strategies", jsonObject.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace));
                want.SetAction(NotificationConstant::EVENT_PRIORITY_STRATEGY_BY_BUNDLE);
            }
            break;
        default:
            break;
    }
    commonData.SetWant(want);
    std::vector<std::string> permission { OHOS_PERMISSION_NOTIFICATION_CONTROLLER };
    EventFwk::CommonEventPublishInfo publishInfo;
    publishInfo.SetSubscriberPermissions(permission);
    bool publishResult = EventFwk::CommonEventManager::PublishCommonEvent(commonData, publishInfo);
}

void NotificationSubscriberManager::NotifyEnabledWatchChanged(const uint32_t watchStatus)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
    AppExecFwk::EventHandler::Callback func =
        std::bind(&NotificationSubscriberManager::NotifyEnabledWatchStatusChangedInner, this, watchStatus);

    notificationSubQueue_->submit(func);
}

void NotificationSubscriberManager::NotifySystemUpdate(const sptr<Notification> &notification,
    const sptr<NotificationClassification>& notificationClassification)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
    AppExecFwk::EventHandler::Callback func =
        std::bind(&NotificationSubscriberManager::NotifySystemUpdateInner,
        this, notification, notificationClassification);
    notificationSubQueue_->submit(func);
}

void NotificationSubscriberManager::NotifyBadgeEnabledChanged(const sptr<EnabledNotificationCallbackData> &callbackData)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
    AppExecFwk::EventHandler::Callback func =
        std::bind(&NotificationSubscriberManager::NotifyBadgeEnabledChangedInner, this, callbackData);

    notificationSubQueue_->submit(func);
}

void NotificationSubscriberManager::OnRemoteDied(const wptr<IRemoteObject> &object)
{
    ANS_LOGD("called");
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
    ffrt::task_handle handler = notificationSubQueue_->submit_h(std::bind([this, object]() {
        ANS_LOGD("ffrt enter!");
        std::shared_ptr<SubscriberRecord> record = FindSubscriberRecord(object);
        if (record != nullptr) {
            auto subscriberUid = record->subscriberUid;
            ANS_LOGI("subscriber removed . subscriberUid = %{public}d", record->subscriberUid);
            {
                std::lock_guard<ffrt::mutex> lock(subscriberRecordListMutex_);
                subscriberRecordList_.remove(record);
            }
            if (record->isSubscribeSelf) {
                AdvancedNotificationService::GetInstance()->RemoveSystemLiveViewNotificationsOfSa(subscriberUid);
            }
        }
    }));
    notificationSubQueue_->wait(handler);
}

std::shared_ptr<NotificationSubscriberManager::SubscriberRecord> NotificationSubscriberManager::FindSubscriberRecord(
    const wptr<IRemoteObject> &object)
{
    auto iter = subscriberRecordList_.begin();

    for (; iter != subscriberRecordList_.end(); iter++) {
        if ((*iter)->subscriber->AsObject() == object) {
            return (*iter);
        }
    }
    return nullptr;
}

std::shared_ptr<NotificationSubscriberManager::SubscriberRecord> NotificationSubscriberManager::FindSubscriberRecord(
    const sptr<IAnsSubscriber> &subscriber)
{
    auto iter = subscriberRecordList_.begin();

    for (; iter != subscriberRecordList_.end(); iter++) {
        if ((*iter)->subscriber->AsObject() == subscriber->AsObject()) {
            return (*iter);
        }
    }
    return nullptr;
}

std::shared_ptr<NotificationSubscriberManager::SubscriberRecord> NotificationSubscriberManager::CreateSubscriberRecord(
    const sptr<IAnsSubscriber> &subscriber)
{
    std::shared_ptr<SubscriberRecord> record = std::make_shared<SubscriberRecord>();
    if (record != nullptr) {
        record->subscriber = subscriber;
    }
    return record;
}

void NotificationSubscriberManager::AddRecordInfo(
    std::shared_ptr<SubscriberRecord> &record, const sptr<NotificationSubscribeInfo> &subscribeInfo)
{
    record->bundleList_.clear();
    record->uidList_.clear();
    record->subscribedAll = true;
    for (auto bundle : subscribeInfo->GetAppNames()) {
        record->bundleList_.insert(bundle);
        record->subscribedAll = false;
    }
    for (auto uid : subscribeInfo->GetAppUids()) {
        record->uidList_.insert(uid);
        record->subscribedAll = false;
    }
    record->slotTypes.clear();
    for (auto slotType : subscribeInfo->GetSlotTypes()) {
        record->slotTypes.insert(slotType);
    }
    record->userId = subscribeInfo->GetAppUserId();
    // deviceType is empty, use default
    if (!subscribeInfo->GetDeviceType().empty()) {
        record->deviceType = subscribeInfo->GetDeviceType();
    }
    record->subscriberUid = subscribeInfo->GetSubscriberUid();
    record->subscriberBundleName_ = subscribeInfo->GetSubscriberBundleName();
    record->filterType = subscribeInfo->GetFilterType();
    record->needNotifyApplicationChanged = subscribeInfo->GetNeedNotifyApplication();
    record->needNotifyResponse = subscribeInfo->GetNeedNotifyResponse();
    record->isSubscribeSelf = subscribeInfo->GetIsSubscribeSelf();
    record->subscribedFlags_ = subscribeInfo->GetSubscribedFlags();
    record->enableClassification = subscribeInfo->GetEnableClassification();
    record->needSilentReplayOnSubscribe = subscribeInfo->GetNeedSilentReplayOnSubscribe();
    record->priorityStrategy_ = subscribeInfo->GetPriorityStrategy();
}

void NotificationSubscriberManager::RemoveRecordInfo(
    std::shared_ptr<SubscriberRecord> &record, const sptr<NotificationSubscribeInfo> &subscribeInfo)
{
    if (subscribeInfo != nullptr) {
        for (auto bundle : subscribeInfo->GetAppNames()) {
            if (record->subscribedAll) {
                record->bundleList_.insert(bundle);
            } else {
                record->bundleList_.erase(bundle);
            }
        }
        for (auto uid : subscribeInfo->GetAppUids()) {
            if (record->subscribedAll) {
                record->uidList_.insert(uid);
            } else {
                record->uidList_.erase(uid);
            }
        }
    } else {
        record->bundleList_.clear();
        record->uidList_.clear();
        record->subscribedAll = false;
    }
}

ErrCode NotificationSubscriberManager::AddSubscriberInner(
    const sptr<IAnsSubscriber> &subscriber, const sptr<NotificationSubscribeInfo> &subscribeInfo)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    std::shared_ptr<SubscriberRecord> record = FindSubscriberRecord(subscriber);
    if (record == nullptr) {
        record = CreateSubscriberRecord(subscriber);
        if (record == nullptr) {
            ANS_LOGE("null record");
            return ERR_ANS_INNER_NO_MEMORY;
        }

        {
            std::lock_guard<ffrt::mutex> lock(subscriberRecordListMutex_);
            subscriberRecordList_.push_back(record);
        }
        std::function<void(const std::shared_ptr<SubscriberRecord> &)> onSubscriberAddCallback = nullptr;
        {
            std::lock_guard<ffrt::mutex> lock(onSubscriberAddCallbackMutex_);
            onSubscriberAddCallback = onSubscriberAddCallback_;
        }
        if (subscribeInfo->GetNeedSilentReplayOnSubscribe() && onSubscriberAddCallback != nullptr) {
            onSubscriberAddCallback(record);
        }
        if (subscribeInfo->GetSubscribedFlags() &
            NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_ENABL_WATCH_CHANGED) {
            int watchState = DelayedSingleton<DistributedDeviceStatus>::GetInstance()->GetDeviceStatus(
                NotificationConstant::CURRENT_DEVICE_TYPE) & (1 << DistributedDeviceStatus::OWNER_FLAG);
            NotificationSubscriberManager::GetInstance()->NotifyEnabledWatchChanged(watchState);
        }

        if (recipient_ != nullptr) {
            record->subscriber->AsObject()->AddDeathRecipient(recipient_);
        }
        if (subscribeInfo->GetSubscribedFlags() & NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_CONNECTED) {
            record->subscriber->OnConnected();
        }
        ANS_LOGD("subscriber connected");
    }

    AddRecordInfo(record, subscribeInfo);

    if (subscribeInfo->GetDeviceType() == NotificationConstant::WEARABLE_DEVICE_TYPE ||
        subscribeInfo->GetDeviceType() == NotificationConstant::LITEWEARABLE_DEVICE_TYPE) {
        AdvancedNotificationService::GetInstance()->SetAndPublishSubscriberExistFlag(
            NotificationConstant::WEARABLE_DEVICE_TYPE, true);
    }
    if (subscribeInfo->GetDeviceType() == NotificationConstant::HEADSET_DEVICE_TYPE) {
        AdvancedNotificationService::GetInstance()->SetAndPublishSubscriberExistFlag(
            NotificationConstant::HEADSET_DEVICE_TYPE, true);
    }
    return ERR_OK;
}

ErrCode NotificationSubscriberManager::RemoveSubscriberInner(
    const sptr<IAnsSubscriber> &subscriber, const sptr<NotificationSubscribeInfo> &subscribeInfo)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    std::shared_ptr<SubscriberRecord> record = FindSubscriberRecord(subscriber);

    if (record == nullptr) {
        ANS_LOGE("null record");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    RemoveRecordInfo(record, subscribeInfo);

    if (!record->subscribedAll && record->bundleList_.empty() && record->uidList_.empty()) {
        if (recipient_ != nullptr) {
            record->subscriber->AsObject()->RemoveDeathRecipient(recipient_);
        }
        {
            std::lock_guard<ffrt::mutex> lock(subscriberRecordListMutex_);
            subscriberRecordList_.remove(record);
        }
        if (record->subscribedFlags_ & NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_DISCONNECTED) {
            record->subscriber->OnDisconnected();
        }
        ANS_LOGI("subscriber is disconnected.");
    }

    return ERR_OK;
}

int32_t NotificationSubscriberManager::GetVoiceContentInfo(const sptr<Notification> &notification,
    std::set<std::string>& voiceFlag, std::string& content)
{
    std::string voiceContent;
    sptr<NotificationRequest> request = notification->GetNotificationRequestPoint();
    if (request == nullptr) {
        ANS_LOGW("Get voice content invalid request.");
        return -1;
    }
    auto flagsMap = request->GetDeviceFlags();
    if (flagsMap == nullptr || flagsMap->empty()) {
        return ERR_OK;
    }

    voiceFlag.clear();
    std::string deviceList;
    for (auto record : subscriberRecordList_) {
        if (record->deviceType == NotificationConstant::CURRENT_DEVICE_TYPE) {
            continue;
        }
        if ((flagsMap->find(record->deviceType) != flagsMap->end()) &&
            (record->subscribedFlags_ & NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_VOICE_CONTENT)) {
            voiceFlag.insert(record->deviceType);
            deviceList += record->deviceType + " ";
        }
    }

    if (voiceFlag.empty()) {
        return ERR_OK;
    }
    std::string externInfo;
    int32_t voiceResult = VOICE_EXTENSION_WRAPPER.GenerateVoiceContent(request, content, externInfo);
    ANS_LOGI("Get voice content %{public}zu, %{public}s, %{public}d, %{public}s.", flagsMap->size(),
        deviceList.c_str(), voiceResult, externInfo.c_str());
    if (voiceResult != ERR_OK) {
        content.clear();
        voiceFlag.clear();
    }
    NotificationAnalyticsUtil::ReportVoiceBroadcastInfo(voiceResult, notification->GetKey(), externInfo);
    return voiceResult;
}

int64_t NotificationSubscriberManager::GetBundlePriorityStrategy(const sptr<Notification> &notification)
{
    bool hasPrioritySubscriber = false;
    for (auto record : subscriberRecordList_) {
        if (record->priorityStrategy_ != 0) {
            hasPrioritySubscriber = true;
            break;
        }
    }
    if (!hasPrioritySubscriber) {
        return 0;
    }
    auto request = notification->GetNotificationRequestPoint();
    if (request == nullptr) {
        return 0;
    }
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption();
    if (bundleOption == nullptr) {
        return 0;
    }
    bundleOption->SetBundleName(notification->GetBundleName());
    bundleOption->SetUid(request->GetOwnerUid());
    int64_t bundlePriorityStrategy = 0;
    NotificationPreferences::GetInstance()->GetPriorityStrategyByBundle(bundleOption, bundlePriorityStrategy);
    return bundlePriorityStrategy;
}

void NotificationSubscriberManager::NotifyConsumedInner(const sptr<Notification> &notification,
    const sptr<NotificationSortingMap> &notificationMap)
{
    if (notification == nullptr) {
        ANS_LOGE("null notification");
        return;
    }
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    std::vector<sptr<NotificationClassification>> notificationClassifications = {nullptr};
    std::vector<sptr<NotificationRequest>> requests = {notification->GetNotificationRequestPoint()};
    bool hasAggregationSubscriber = false;
#ifdef ANS_FEATURE_AGGREGATION_NOTIFICATION
    hasAggregationSubscriber = HasAggregationSubscriber();
#endif
    AdvancedNotificationAiExtensionManager::GetInstance()->UpdateNotification(
        requests, notificationClassifications, hasAggregationSubscriber);
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    sptr<NotificationClassification> effectiveClassification = nullptr;
    PriorityNotificationDegradeManager::GetInstance()->ApplyTaggingResult(
        notification->GetKey(), notification->GetNotificationRequestPoint(),
        notificationClassifications.at(0), effectiveClassification);
    std::vector<sptr<NotificationClassification>> effectiveClassifications = {effectiveClassification};
#else
    NotificationClassificationMgr::GetInstance().AddOrUpdate(
        notification->GetKey(), notificationClassifications.at(0));
#endif
    std::string content;
    std::set<std::string> voiceFlag;
    GetVoiceContentInfo(notification, voiceFlag, content);
    int64_t bundlePriorityStrategy = GetBundlePriorityStrategy(notification);
    for (auto record : subscriberRecordList_) {
        ANS_LOGD(
            "%{public}s record->userId = <%{public}d> BundleName  = "
            "<%{public}s deviceType = %{public}s priorityStrategy = %{public}d",
            __FUNCTION__, record->userId, notification->GetBundleName().c_str(),
            record->deviceType.c_str(), record->priorityStrategy_);
        if (record->priorityStrategy_ != 0) {
            NotifyPriorityRecordOnConsumed(record, notification, notificationMap, bundlePriorityStrategy);
            continue;
        }
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
        NotifyRecordOnConsumed(record, notification, notificationMap, content, voiceFlag, effectiveClassifications);
#else
        NotifyRecordOnConsumed(record, notification, notificationMap, content, voiceFlag, notificationClassifications);
#endif
    }
    NotificationSubscriberManager::TrackCodeLog(notification);
}

void NotificationSubscriberManager::NotifyPriorityRecordOnConsumed(const std::shared_ptr<SubscriberRecord> &record,
    const sptr<Notification> &notification, const sptr<NotificationSortingMap> &notificationMap,
    int64_t bundlePriorityStrategy)
{
    bool shouldNotify = record->priorityStrategy_ == 0 ||
        IsSubscribedByPriority(record, notification, bundlePriorityStrategy);
    if (!shouldNotify) {
        ANS_LOGD("%{public}d should not notify", record->priorityStrategy_);
        return;
    }
    auto notificationStub = GenerateSubscribedNotification(record, notification);
    if (notificationStub == nullptr) {
        ANS_LOGW("notificationStub null");
        return;
    }
    MarkConsumedBySubscriber(record, notification);
    DispatchOnConsumed(record, notificationStub, notificationMap);
}

void NotificationSubscriberManager::NotifyRecordOnConsumed(
    const std::shared_ptr<SubscriberRecord> &record, const sptr<Notification> &notification,
    const sptr<NotificationSortingMap> &notificationMap, const std::string &content,
    const std::set<std::string> &voiceFlag,
    const std::vector<sptr<NotificationClassification>> &notificationClassifications)
{
    bool shouldNotify = record->priorityStrategy_ == 0 && IsSubscribedBysubscriber(record, notification) &&
        IsSubscribedByDeviceType(record, notification, false) && ConsumeRecordFilter(record, notification) &&
        (record->subscribedFlags_ & NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_CONSUMED);
    if (!shouldNotify) {
        return;
    }
    std::string deviceVoiceContent;
    if (!content.empty() && voiceFlag.count(record->deviceType) &&
        (record->subscribedFlags_ & NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_VOICE_CONTENT)) {
        deviceVoiceContent = content;
    }
    auto notificationStub = GenerateSubscribedNotification(record, notification, deviceVoiceContent);
    if (notificationStub == nullptr) {
        return;
    }
    if (record->enableClassification && notificationClassifications.size() > 0) {
        notificationStub->SetNotificationClassification(notificationClassifications.at(0));
    }
    notification->GetNotificationRequestPoint()->AddConsumedDevices(record->deviceType);
    DispatchOnConsumed(record, notificationStub, notificationMap);
}

#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
bool NotificationSubscriberManager::GetIsEnableEffectedRemind()
{
    // Ignore the impact of the bundleName and userId for smart reminder switch now.
    std::lock_guard<ffrt::mutex> lock(subscriberRecordListMutex_);
    for (auto record : subscriberRecordList_) {
        if (record->deviceType.compare(NotificationConstant::CURRENT_DEVICE_TYPE) != 0) {
            return true;
        }
    }
    return false;
}

bool NotificationSubscriberManager::IsDeviceTypeSubscriberd(const std::string deviceType)
{
    std::lock_guard<ffrt::mutex> lock(subscriberRecordListMutex_);
    for (auto record : subscriberRecordList_) {
        if (record->deviceType.compare(deviceType) == 0) {
            return true;
        }
    }
    ANS_LOGE("device = %{public}s", deviceType.c_str());
    return false;
}

ErrCode NotificationSubscriberManager::IsDeviceTypeAffordConsume(
    const std::string deviceType,
    const sptr<NotificationRequest> &request,
    bool &result)
{
    std::list<std::shared_ptr<SubscriberRecord>> copySubscriberRecordList;
    {
        std::lock_guard<ffrt::mutex> lock(subscriberRecordListMutex_);
        for (auto record : subscriberRecordList_) {
            if (record->deviceType.compare(deviceType) != 0) {
                continue;
            }
            copySubscriberRecordList.push_back(record);
        }
    }

    for (auto record : copySubscriberRecordList) {
        sptr<Notification> notification = new (std::nothrow) Notification(request);
        if (notification == nullptr) {
            ANS_LOGE("null notification");
            return ERR_ANS_INNER_NO_MEMORY;
        }
        if (IsSubscribedBysubscriber(record, notification) && ConsumeRecordFilter(record, notification)) {
            result = true;
            return ERR_OK;
        }
    }

    result = false;
    return ERR_OK;
}
#endif

void NotificationSubscriberManager::BatchNotifyConsumedInner(
    const std::vector<sptr<Notification>> &notifications, const sptr<NotificationSortingMap> &notificationMap,
    const std::shared_ptr<SubscriberRecord> &record)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    if (notifications.empty() || notificationMap == nullptr || record == nullptr) {
        ANS_LOGE("Invalid input.");
        return;
    }
    if (!(record->subscribedFlags_ & NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_CONSUMED)) {
        ANS_LOGE("Subscriber does not implement OnConsumed method");
        return;
    }

    ANS_LOGD("Record->userId = <%{public}d>", record->userId);
    std::vector<sptr<Notification>> currNotifications;
    for (size_t i = 0; i < notifications.size(); i ++) {
        sptr<Notification> notification = notifications[i];
        if (notification == nullptr) {
            continue;
        }
        bool wearableFlag = false;
        bool headsetFlag = false;
        bool keyNodeFlag = false;
        if (IsSubscribedBysubscriber(record, notification) && IsSubscribedByDeviceType(record, notification, false) &&
            ConsumeRecordFilter(record, notification)) {
            auto notificationStub = GenerateSubscribedNotification(record, notification);
            if (notificationStub == nullptr) {
                continue;
            }
            if (record->enableClassification) {
                auto classifcation = NotificationClassificationMgr::GetInstance().Get(notification->GetKey());
                notificationStub->SetNotificationClassification(classifcation);
            }
            notification->GetNotificationRequestPoint()->AddConsumedDevices(record->deviceType);
            currNotifications.emplace_back(notificationStub);
            if (record->subscriber != nullptr) {
                NotificationSubscriberManager::TrackCodeLog(notificationStub);
            }
        }
    }
    if (!currNotifications.empty()) {
        ANS_LOGD("OnConsumedList currNotifications size = <%{public}zu>", currNotifications.size());
        if (record->subscriber != nullptr) {
            DispatchOnConsumedList(record, currNotifications, notificationMap);
        }
    }
}

void NotificationSubscriberManager::NotifyVoiceNotificationCanceled(const sptr<NotificationRequest>& request)
{
    if (request == nullptr || !request->IsCommonLiveView() || request->GetConsumedDeviceFlag() == 0) {
        return;
    }
    VOICE_EXTENSION_WRAPPER.NotifyVoiceEvent(
        NotificationConstant::EVENT_NOTIFICATION_REMOVED, request);
}

void NotificationSubscriberManager::NotifyCanceledInner(
    const sptr<Notification> &notification, const sptr<NotificationSortingMap> &notificationMap, int32_t deleteReason)
{
    if (notification == nullptr) {
        ANS_LOGE("null notification");
        return;
    }
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    ANS_LOGD("%{public}s notification->GetUserId <%{public}d>", __FUNCTION__, notification->GetUserId());
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = nullptr;

    if (notification->GetNotificationRequestPoint() != nullptr) {
        bool liveView = notification->GetNotificationRequest().IsCommonLiveView();
        HaOperationMessage(liveView).SyncDelete(notification->GetKey());
    }

    if (IsSystemUser(notification->GetUserId())) {
        auto canceledRequest = notification->GetNotificationRequestPoint();
        if (canceledRequest != nullptr &&
            ((canceledRequest->GetWantAgent() != nullptr) ||
            (canceledRequest->GetRemovalWantAgent() != nullptr) ||
            (canceledRequest->GetMaxScreenWantAgent() != nullptr))) {
                HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_11, EventBranchId::BRANCH_0);
                message.Message("User 0 ntf:" + notification->GetKey());
                NotificationAnalyticsUtil::ReportModifyEvent(message);
            }
    }
    ANS_LOGI("CancelNotification key=%{public}s", notification->GetKey().c_str());
    ReportNotificationsRemovedEvent({notification});
    NotifyVoiceNotificationCanceled(notification->GetNotificationRequestPoint());
    NotifyConsumedSubscribers(notification, notificationMap, deleteReason);
    ClearConsumedRecords({notification});
}

void NotificationSubscriberManager::NotifyConsumedSubscribers(
    const sptr<Notification> &notification, const sptr<NotificationSortingMap> &notificationMap, int32_t deleteReason)
{
    if (notification == nullptr || notification->GetNotificationRequestPoint() == nullptr) {
        ANS_LOGE("null notification or request");
        return;
    }
    for (auto record : subscriberRecordList_) {
        ANS_LOGD("%{public}s record->userId = <%{public}d>", __FUNCTION__, record->userId);
        if (!ShouldDispatchToRecord(record, notification) ||
            !(record->subscribedFlags_ & NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_CANCELED)) {
            continue;
        }
        auto notificationStub = GenerateSubscribedNotification(record, notification);
        if (notificationStub == nullptr) {
            continue;
        }
        DispatchOnCanceled(record, notificationStub, notificationMap, deleteReason);
    }
}

bool NotificationSubscriberManager::IsSubscribedBysubscriber(
    const std::shared_ptr<SubscriberRecord> &record, const sptr<Notification> &notification)
{
    auto request = notification->GetNotificationRequestPoint();
    if (request == nullptr) {
        ANS_LOGE("null request");
        return false;
    }
    auto soltType = request->GetSlotType();
    auto bundleNames = notification->GetBundleName();
    auto uid = request->GetOwnerUid();
#ifdef ENABLE_ANS_ADDITIONAL_CONTROL
    if (!record->isSubscribeSelf &&
        EXTENTION_WRAPPER->IsSubscribeControl(record->subscriberBundleName_, soltType)) {
        ANS_LOGD("%{public}s cannot receive %{public}d notification", record->subscriberBundleName_.c_str(), soltType);
        return false;
    }
#endif
    auto iter = std::find(record->bundleList_.begin(), record->bundleList_.end(), bundleNames);
    auto iterUid = std::find(record->uidList_.begin(), record->uidList_.end(), uid);
    bool isSubscribedTheNotification =
        record->subscribedAll || (iter != record->bundleList_.end()) || (iterUid != record->uidList_.end()) ||
        (request->GetCreatorUid() == record->subscriberUid);
    if (!isSubscribedTheNotification) {
        return false;
    }
    auto slotIter = std::find(record->slotTypes.begin(), record->slotTypes.end(), soltType);
    bool isSubscribedSlotType = record->slotTypes.empty() || (slotIter != record->slotTypes.end());
    if (!isSubscribedSlotType) {
        return false;
    }

    if (record->userId == SUBSCRIBE_USER_ALL || IsSystemUser(record->userId)) {
        return true;
    }

    int32_t recvUserId = request->GetReceiverUserId();
    int32_t sendUserId = notification->GetUserId();
    if (record->userId == recvUserId) {
        return true;
    }

    if (IsSystemUser(sendUserId)) {
        return true;
    }

    return false;
}

bool NotificationSubscriberManager::AdjustSubscribedFlags(const std::shared_ptr<SubscriberRecord> &record,
    const sptr<Notification> &notificationStub)
{
#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
    if (notificationStub == nullptr) {
        ANS_LOGE("null notificationStub");
        return false;
    }
    sptr<NotificationRequest> request = notificationStub->GetNotificationRequestPoint();
    if (request == nullptr) {
        ANS_LOGE("null request");
        return false;
    }
    std::string deviceType = record->deviceType;
    bool isPriorityNotification = request->IsPriorityNotification();
    auto flagsMap = isPriorityNotification ? request->GetPriorityDeviceFlags() : request->GetDeviceFlags();
    if (flagsMap != nullptr) {
        auto flagIter = flagsMap->find(deviceType);
        if (flagIter != flagsMap->end() && flagIter->second != nullptr) {
            request->SetFlags(flagIter->second);
            ANS_LOGI("flagsFinal key=%{public}s flags=%{public}d isPriorityNotification=%{public}d dev=%{public}s",
                request->GetBaseKey("").c_str(), request->GetFlags()->GetReminderFlags(),
                isPriorityNotification, deviceType.c_str());
        } else if (isPriorityNotification) {
            auto currentIter = flagsMap->find(NotificationConstant::CURRENT_DEVICE_TYPE);
            if (currentIter != flagsMap->end() && currentIter->second != nullptr) {
                request->SetFlags(currentIter->second);
            }
        }
    }
#else
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    if (notificationStub == nullptr || notificationStub->GetNotificationRequestPoint() == nullptr) {
        ANS_LOGE("null notificationStub");
        return false;
    }
    sptr<NotificationRequest> request = notificationStub->GetNotificationRequestPoint();
    if (request->IsPriorityNotification()) {
        auto flagsMap = request->GetPriorityDeviceFlags();
        if (flagsMap != nullptr) {
            auto currentIter = flagsMap->find(NotificationConstant::CURRENT_DEVICE_TYPE);
            if (currentIter != flagsMap->end() && currentIter->second != nullptr) {
                request->SetFlags(currentIter->second);
            }
        }
    }
#endif
#endif
    return true;
}

static void RecoverInProgressForWearable(
    const std::shared_ptr<NotificationSubscriberManager::SubscriberRecord> &record,
    const sptr<Notification> &notificationStub)
{
    if (record == nullptr || notificationStub == nullptr) {
        return;
    }
    if (record->deviceType != NotificationConstant::WEARABLE_DEVICE_TYPE &&
        record->deviceType != NotificationConstant::LITEWEARABLE_DEVICE_TYPE) {
        return;
    }
    sptr<NotificationRequest> request = notificationStub->GetNotificationRequestPoint();
    if (request == nullptr || request->IsInProgress()) {
        return;
    }
    auto extendInfo = request->GetExtendInfo();
    if (extendInfo == nullptr) {
        return;
    }
    auto value = extendInfo->GetParam(EXTENDINFO_RECOVER_INPROGRESS);
    auto booleanValue = AAFwk::IBoolean::Query(value);
    if (booleanValue == nullptr || !AAFwk::Boolean::Unbox(booleanValue)) {
        return;
    }
    request->SetInProgress(true);
    ANS_LOGI("Recover inProgress for wearable subscriber, deviceType: %{public}s",
        record->deviceType.c_str());
}

sptr<Notification> NotificationSubscriberManager::GenerateSubscribedNotification(
    const std::shared_ptr<SubscriberRecord> &record, const sptr<Notification> &notification,
    const std::string& voiceContent)
{
    sptr<Notification> notificationStub = nullptr;
    if (!record->subscriber->AsObject()->IsProxyObject()) {
        MessageParcel data;
        data.SetMaxCapacity(NotificationConstant::CAPACITY_520);
        if (!data.WriteParcelable(notification)) {
            ANS_LOGE("WriteParcelable failed.");
            return nullptr;
        }
        notificationStub = data.ReadParcelable<Notification>();
    } else {
        notificationStub = new (std::nothrow) Notification(*notification);
    }
    if (!AdjustSubscribedFlags(record, notificationStub)) {
        return nullptr;
    }
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    if (notificationStub == nullptr || notificationStub->GetNotificationRequestPoint() == nullptr) {
        ANS_LOGE("null notificationStub");
        return nullptr;
    }
    if (record->deviceType != NotificationConstant::CURRENT_DEVICE_TYPE) {
        notificationStub->GetNotificationRequestPoint()->SetInnerPriorityNotificationType(
            NotificationConstant::PriorityNotificationType::OTHER);
    }
#endif
    if (notificationStub == nullptr) {
        ANS_LOGE("null notificationStub");
        return nullptr;
    }
    RecoverInProgressForWearable(record, notificationStub);
    if (!voiceContent.empty()) {
        auto content = std::make_shared<NotificationVoiceContent>();
        if (content != nullptr) {
            content->SetTextContent(voiceContent);
            notificationStub->SetVoiceContent(content);
        }
    }
    return notificationStub;
}

bool NotificationSubscriberManager::IsSubscribedByDeviceType(const std::shared_ptr<SubscriberRecord> &record,
    const sptr<Notification> &notification, bool checkConsumedDevice)
{
#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
    sptr<NotificationRequest> request = notification->GetNotificationRequestPoint();
    std::string deviceType = record->deviceType;
    if (request == nullptr) {
        ANS_LOGE("null request");
        return false;
    }
    if (deviceType != NotificationConstant::THIRD_PARTY_WEARABLE_DEVICE_TYPE && checkConsumedDevice &&
        (request->IsCommonLiveView() || request->IsConsumedDevices(deviceType))) {
        return true;
    }
    auto flagsMap = request->GetDeviceFlags();
    if (flagsMap == nullptr || flagsMap->empty()) {
        return true;
    }
    auto flagIter = flagsMap->find(deviceType);
    if (flagIter != flagsMap->end() && flagIter->second != nullptr) {
        return true;
    }
    if (deviceType.empty() || deviceType.compare(NotificationConstant::CURRENT_DEVICE_TYPE) == 0) {
        return true;
    }
    ANS_LOGE("noDevFlags key=%{public}s dev=%{public}s bundle=%{public}s",
        request->GetBaseKey("").c_str(), deviceType.c_str(), record->subscriberBundleName_.c_str());
    return false;
#else
    return true;
#endif
}

bool NotificationSubscriberManager::IsPriorityNotification(const sptr<NotificationRequest> &request) const
{
    if (request == nullptr) {
        return false;
    }
    // The system-side conclusion: a priority type other than OTHER means the notification is a priority one.
    const std::string priorityType = request->GetPriorityNotificationType();
    if (!priorityType.empty() && priorityType != NotificationConstant::PriorityNotificationType::OTHER) {
        return true;
    }
    // Fallback: the conclusion has already been written into extendInfo during publish.
    auto extendInfo = request->GetExtendInfo();
    return extendInfo != nullptr && extendInfo->HasParam(EXTENDINFO_PRIORITY_TYPE);
}

bool NotificationSubscriberManager::IsSubscribedByPriority(
    const std::shared_ptr<SubscriberRecord> &record, const sptr<Notification> &notification,
    int64_t bundlePriorityStrategy)
{
    if (notification == nullptr) {
        return false;
    }
    if (notification->GetRecvUserId() != record->userId) {
        ANS_LOGD("userId not match, notification userId = %{public}d, record userId = %{public}d",
            notification->GetRecvUserId(), record->userId);
        return false;
    }
    auto request = notification->GetNotificationRequestPoint();
    if (request == nullptr) {
        return false;
    }
    if (request->GetDistributedCollaborate()) {
        ANS_LOGD("Distributed collaborate notification");
        return false;
    }
    int32_t strategy = record->priorityStrategy_;
    ANS_LOGD("IsSubscribedByPriority in, strategy=%{public}d, bundleName=%{public}s",
        strategy, notification->GetBundleName().c_str());
    if ((strategy & NotificationConstant::PriorityStrategyStatus::STATUS_ALL_PRIORITY) != 0 &&
        bundlePriorityStrategy == NotificationConstant::PriorityStrategyStatus::STATUS_ALL_PRIORITY) {
        return true;
    }

    auto extendInfo = request->GetExtendInfo();
    if (extendInfo == nullptr) {
        ANS_LOGE("extendInfo null");
        return false;
    }
    AAFwk::WantParams classifyParams = extendInfo->GetWantParams("notificationClassify");
    int32_t priorityType = classifyParams.GetIntParam("type", -1);
    ANS_LOGD("priorityType=%{public}d", priorityType);
    if (priorityType < static_cast<int32_t>(NotificationConstant::PrioritySourceResult::PARAM_IN) ||
        priorityType > static_cast<int32_t>(NotificationConstant::PrioritySourceResult::PUSH_RULE)) {
        ANS_LOGD("invalid priorityType %{public}d", priorityType);
        return false;
    }
    // The classify source only takes effect when the notification has been identified as a priority one.
    if (!IsPriorityNotification(request)) {
        ANS_LOGW("classify source without priority result, bundle=%{public}s, type=%{public}d",
            notification->GetBundleName().c_str(), priorityType);
        return false;
    }

    return MatchPriorityStrategy(strategy, priorityType);
}

// Matches the classify source against the subscriber's priority strategy only. The "is priority
// notification" precondition is verified by IsSubscribedByPriority(), and STATUS_ALL_PRIORITY is
// handled there as well.
bool NotificationSubscriberManager::MatchPriorityStrategy(int32_t strategy, int32_t priorityType)
{
    static const std::map<int32_t, std::vector<int32_t>> strategyToTypes = {
        { NotificationConstant::PriorityStrategyStatus::STATUS_SYSTEM_DEFAULT,
            { static_cast<int32_t>(NotificationConstant::PrioritySourceResult::PARAM_IN),
              static_cast<int32_t>(NotificationConstant::PrioritySourceResult::KEYWORD),
              static_cast<int32_t>(NotificationConstant::PrioritySourceResult::AI),
              static_cast<int32_t>(NotificationConstant::PrioritySourceResult::PUSH_RULE) } },
        { NotificationConstant::PriorityStrategyStatus::STATUS_SYSTEM_RULE,
            { static_cast<int32_t>(NotificationConstant::PrioritySourceResult::PUSH_RULE) } },
        { NotificationConstant::PriorityStrategyStatus::STATUS_INTELLIGENT,
            { static_cast<int32_t>(NotificationConstant::PrioritySourceResult::AI) } },
        { NotificationConstant::PriorityStrategyStatus::STATUS_USER_DEFINED,
            { static_cast<int32_t>(NotificationConstant::PrioritySourceResult::KEYWORD) } },
        { NotificationConstant::PriorityStrategyStatus::STATUS_APPLICATION_DEFINED,
            { static_cast<int32_t>(NotificationConstant::PrioritySourceResult::PARAM_IN) } }
    };

    for (const auto &entry : strategyToTypes) {
        if ((strategy & entry.first) != 0 && std::find(entry.second.begin(), entry.second.end(), priorityType) !=
            entry.second.end()) {
            return true;
        }
    }
    return false;
}

bool NotificationSubscriberManager::ConsumeRecordFilter(
    const std::shared_ptr<SubscriberRecord> &record, const sptr<Notification> &notification)
{
    NotificationRequest request = notification->GetNotificationRequest();
    // filterType
    ANS_LOGD("filterType = %{public}u", record->filterType);
    if (NotificationConstant::SlotType::SOCIAL_COMMUNICATION == request.GetSlotType()) {
        bool isQuickReply = request.HasUserInputButton();
        if (isQuickReply && (record->filterType & FILTETYPE_QUICK_REPLY_IM) > 0) {
            ANS_LOGI("ConsumeRecordFilter-filterType-quickReply");
            return false;
        }
        if (!isQuickReply && (record->filterType & FILTETYPE_IM) > 0) {
            ANS_LOGI("ConsumeRecordFilter-filterType-im");
            return false;
        }
        std::string bundleName = notification->GetBundleName();
        if (isQuickReply && record->deviceType == NotificationConstant::WEARABLE_DEVICE_TYPE &&
            !DelayedSingleton<NotificationConfigParse>::GetInstance()->IsDistributedReplyEnabled(bundleName)) {
            ANS_LOGI("ConsumeRecordFilter-filterType-im bundle %{public}s", bundleName.c_str());
            return false;
        }
    }

    return true;
}

void NotificationSubscriberManager::ClearLiveViewContent(sptr<Notification> &notification)
{
    if (notification == nullptr) {
        return;
    }
    auto requestContent = notification->GetNotificationRequest().GetContent();
    if (requestContent == nullptr) {
        return;
    }
    if (notification->GetNotificationRequest().IsCommonLiveView() &&
        requestContent->GetNotificationContent() != nullptr) {
        auto liveViewContent = std::static_pointer_cast<NotificationLiveViewContent>(
            requestContent->GetNotificationContent());
        liveViewContent->ClearPictureMap();
        ANS_LOGD("live view batch delete clear picture");
    }
    if (notification->GetNotificationRequest().IsSystemLiveView() &&
        requestContent->GetNotificationContent() != nullptr) {
        auto localLiveViewContent = std::static_pointer_cast<NotificationLocalLiveViewContent>(
            requestContent->GetNotificationContent());
        localLiveViewContent->ClearButton();
        localLiveViewContent->ClearCapsuleIcon();
        ANS_LOGD("local live view batch delete clear picture");
    }
}

void NotificationSubscriberManager::CollectCanceledNotifications(
    const std::shared_ptr<SubscriberRecord> &record,
    const std::vector<sptr<Notification>> &notifications,
    std::vector<sptr<Notification>> &currNotifications)
{
    for (size_t i = 0; i < notifications.size(); i ++) {
        sptr<Notification> notification = notifications[i];
        if (notification == nullptr) {
            continue;
        }
        ClearLiveViewContent(notification);
        if (!ShouldDispatchToRecord(record, notification)) {
            continue;
        }
        auto notificationStub = GenerateSubscribedNotification(record, notification);
        if (notificationStub == nullptr) {
            continue;
        }
        currNotifications.emplace_back(notificationStub);
    }
}

void NotificationSubscriberManager::BatchNotifyCanceledInner(const std::vector<sptr<Notification>> &notifications,
    const sptr<NotificationSortingMap> &notificationMap, int32_t deleteReason)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);

    ANS_LOGD("notifications size = <%{public}zu>", notifications.size());

    std::string notificationKeys = "";
    for (auto notification : notifications) {
        if (notification == nullptr) {
            continue;
        }
        notificationKeys.append(notification->GetKey()).append("-");
        if (notification->GetNotificationRequestPoint() != nullptr) {
            bool liveView = notification->GetNotificationRequestPoint()->IsCommonLiveView();
            HaOperationMessage(liveView).SyncDelete(notification->GetKey());
            NotifyVoiceNotificationCanceled(notification->GetNotificationRequestPoint());
        }
    }
    ANS_LOGI("CancelNotification key = %{public}s", notificationKeys.c_str());
    ReportNotificationsRemovedEvent(notifications);
    for (auto record : subscriberRecordList_) {
        if (record == nullptr) {
            continue;
        }
        if (!(record->subscribedFlags_ & (NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_BATCHCANCELED |
            NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_CANCELED))) {
            continue;
        }
        ANS_LOGD("record->userId = <%{public}d>", record->userId);
        std::vector<sptr<Notification>> currNotifications;
        CollectCanceledNotifications(record, notifications, currNotifications);
        if (!currNotifications.empty()) {
            ANS_LOGD("onCanceledList currNotifications size = <%{public}zu>", currNotifications.size());
            if (record->subscriber == nullptr) {
                continue;
            }
            DispatchOnCanceledList(record, currNotifications, notificationMap, deleteReason);
        }
    }
    ClearConsumedRecords(notifications);
}

void NotificationSubscriberManager::NotifyUpdatedInner(const sptr<NotificationSortingMap> &notificationMap)
{
    if (notificationMap == nullptr) {
        ANS_LOGE("null notificationMap");
        return;
    }
    for (auto record : subscriberRecordList_) {
        if (record->subscribedFlags_ & NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_UPDATE) {
            record->subscriber->OnUpdated(notificationMap);
        }
    }
}

template <typename... Args>
void NotificationSubscriberManager::NotifySubscribers(int32_t userId,
    NotificationConstant::SubscribedFlag flags, ErrCode (IAnsSubscriber::*func)(Args...), Args&& ... args)
{
    for (auto& record : subscriberRecordList_) {
        if (IsNeedNotifySubscribers(record, userId) && (record->subscribedFlags_ & flags)) {
            (record->subscriber->*func)(std::forward<Args>(args)...);
        }
    }
}

template <typename... Args>
void NotificationSubscriberManager::NotifySubscribers(int32_t userId, int32_t uid,
    NotificationConstant::SubscribedFlag flags, ErrCode (IAnsSubscriber::*func)(Args...), Args&& ... args)
{
    for (auto& record : subscriberRecordList_) {
        if (IsNeedNotifySubscribers(record, userId, uid) && (record->subscribedFlags_ & flags)) {
            (record->subscriber->*func)(std::forward<Args>(args)...);
        }
    }
}

template <typename... Args>
void NotificationSubscriberManager::NotifySubscribers(int32_t userId, const std::string& bundle,
    NotificationConstant::SubscribedFlag flags, ErrCode (IAnsSubscriber::*func)(Args...), Args&& ... args)
{
    for (auto& record : subscriberRecordList_) {
        if (IsNeedNotifySubscribers(record, userId, bundle) && (record->subscribedFlags_ & flags)) {
            (record->subscriber->*func)(std::forward<Args>(args)...);
        }
    }
}

void NotificationSubscriberManager::NotifySubscribers(int32_t userId,
    ErrCode (IAnsSubscriber::*func)(uint32_t), uint32_t watchStatus)
{
    for (auto& record : subscriberRecordList_) {
        if (record->subscribedFlags_ & NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_ENABL_WATCH_CHANGED) {
            (record->subscriber->*func)(watchStatus);
        }
    }
}

bool NotificationSubscriberManager::IsNeedNotifySubscribers(
    const std::shared_ptr<SubscriberRecord> &record, int32_t userId)
{
    if (record->userId == SUBSCRIBE_USER_ALL || IsSystemUser(record->userId) || IsSystemUser(userId)) {
        return true;
    }
    return record->userId == userId && !record->isSubscribeSelf;
}

bool NotificationSubscriberManager::IsNeedNotifySubscribers(const std::shared_ptr<SubscriberRecord> &record,
    int32_t userId, int32_t uid)
{
    if (record->userId == SUBSCRIBE_USER_ALL || IsSystemUser(record->userId) || IsSystemUser(userId)) {
        return true;
    }

    if (record->userId == userId) {
        if (record->isSubscribeSelf) {
            if (record->subscriberUid == uid) {
                ANS_LOGD("Notify self-subscription(uid = %{public}d) success", uid);
                return true;
            }
        } else {
            return true;
        }
    }
    return false;
}

bool NotificationSubscriberManager::IsNeedNotifySubscribers(const std::shared_ptr<SubscriberRecord> &record,
    const int32_t &userId, const std::string &bundle)
{
    if (record->userId == SUBSCRIBE_USER_ALL || IsSystemUser(record->userId) || IsSystemUser(userId)) {
        return true;
    }

    if (record->userId == userId) {
        if (record->isSubscribeSelf) {
            auto iter = std::find(record->bundleList_.begin(), record->bundleList_.end(), bundle);
            if (iter != record->bundleList_.end()) {
                return true;
            }
        } else {
            return true;
        }
    }
    return false;
}

void NotificationSubscriberManager::NotifyDoNotDisturbDateChangedInner(const int32_t &userId,
    const sptr<NotificationDoNotDisturbDate> &date, int32_t uid)
{
    if (date == nullptr) {
        ANS_LOGE("null date");
        return;
    }
    NotifySubscribers(userId, uid, NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_DONOTDISTURBDATA_CHANGED,
        &IAnsSubscriber::OnDoNotDisturbDateChange, date);
}

void NotificationSubscriberManager::NotifyBadgeEnabledChangedInner(
    const sptr<EnabledNotificationCallbackData> &callbackData)
{
    if (callbackData == nullptr) {
        ANS_LOGE("null callbackData");
        return;
    }
    int32_t userId = SUBSCRIBE_USER_INIT;
    int32_t uid = callbackData->GetUid();
    if (OsAccountManagerHelper::GetInstance().GetOsAccountLocalIdFromUid(uid, userId) != ERR_OK || userId < 0) {
        ANS_LOGE("Failed to get valid userId from uid, function: %{public}s, uid: %{public}d", __FUNCTION__, uid);
        return;
    }
    NotifySubscribers(userId, uid, NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_BADGEENABLE_CHANGED,
        &IAnsSubscriber::OnBadgeEnabledChanged, callbackData);
}

bool NotificationSubscriberManager::IsSystemUser(int32_t userId)
{
    return ((userId >= SUBSCRIBE_USER_SYSTEM_BEGIN) && (userId <= SUBSCRIBE_USER_SYSTEM_END));
}

void NotificationSubscriberManager::NotifyEnabledNotificationChangedInner(
    const sptr<EnabledNotificationCallbackData> &callbackData)
{
    if (callbackData == nullptr) {
        ANS_LOGE("null callbackData");
        return;
    }
    int32_t userId = SUBSCRIBE_USER_INIT;
    if (OsAccountManagerHelper::GetInstance().GetOsAccountLocalIdFromUid(callbackData->GetUid(), userId) != ERR_OK ||
        userId < 0) {
        ANS_LOGE("Failed to get valid userId from uid, function: %{public}s, uid: %{public}d",
            __FUNCTION__, callbackData->GetUid());
        return;
    }
    std::string bundle = callbackData->GetBundle();
    NotifySubscribers(userId, bundle, NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_ENABLENOTIFICATION_CHANGED,
        &IAnsSubscriber::OnEnabledNotificationChanged, callbackData);
}

void NotificationSubscriberManager::NotifyEnabledSilentReminderChangedInner(
    const sptr<EnabledSilentReminderCallbackData> &callbackData)
{
    if (callbackData == nullptr) {
        ANS_LOGE("null callbackData");
        return;
    }
    int32_t userId = SUBSCRIBE_USER_INIT;
    int32_t uid = callbackData->GetUid();
    if (OsAccountManagerHelper::GetInstance().GetOsAccountLocalIdFromUid(uid, userId) != ERR_OK || userId < 0) {
        ANS_LOGE("Failed to get valid userId from uid, function: %{public}s, uid: %{public}d", __FUNCTION__, uid);
        return;
    }
    NotifySubscribers(userId, uid, NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_ENABLEDSILENTREMINDER_CHANGED,
        &IAnsSubscriber::OnEnabledSilentReminderChanged, callbackData);
}

void NotificationSubscriberManager::NotifyEnabledPriorityChangedInner(
    const sptr<EnabledNotificationCallbackData> &callbackData)
{
    if (callbackData == nullptr) {
        ANS_LOGE("null callbackData");
        return;
    }
    int32_t userId = SUBSCRIBE_USER_INIT;
    OHOS::AccountSA::OsAccountManager::GetForegroundOsAccountLocalId(userId);
    if (userId == SUBSCRIBE_USER_INIT) {
        ANS_LOGE("Current user acquisition failed");
        return;
    }
    NotifySubscribers(userId, NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_ENABLEPRIORITY_CHANGED,
        &IAnsSubscriber::OnEnabledPriorityChanged, callbackData);
}

void NotificationSubscriberManager::NotifyEnabledPriorityByBundleChangedInner(
    const sptr<EnabledPriorityNotificationByBundleCallbackData> &callbackData)
{
    if (callbackData == nullptr) {
        ANS_LOGE("null callbackData");
        return;
    }
    int32_t uid = callbackData->GetUid();
    int32_t userId = SUBSCRIBE_USER_INIT;
    OHOS::AccountSA::OsAccountManager::GetForegroundOsAccountLocalId(userId);
    if (userId == SUBSCRIBE_USER_INIT) {
        ANS_LOGE("Current user acquisition failed");
        return;
    }
    NotifySubscribers(userId, uid, NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_ENABLEPRIORITYBYBUNDLE_CHANGED,
        &IAnsSubscriber::OnEnabledPriorityByBundleChanged, callbackData);
}

void NotificationSubscriberManager::NotifyEnabledWatchStatusChangedInner(const uint32_t watchStatus)
{
    int32_t userId = SUBSCRIBE_USER_INIT;
    NotifySubscribers(userId, &IAnsSubscriber::OnEnabledWatchStatusChanged, watchStatus);
}

void NotificationSubscriberManager::NotifySystemUpdateInner(const sptr<Notification> &notification,
    const sptr<NotificationClassification>& notificationClassification)
{
    if (notification == nullptr) {
        ANS_LOGE("NotifySystemUpdateInner fail, null notification");
        return;
    }
    int32_t userId = SUBSCRIBE_USER_INIT;
    OHOS::AccountSA::OsAccountManager::GetForegroundOsAccountLocalId(userId);
    if (userId == SUBSCRIBE_USER_INIT) {
        ANS_LOGE("Current user acquisition failed");
        return;
    }
    auto flags = NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_SYSTEM_UPDATE;
    for (auto& record : subscriberRecordList_) {
        if (IsNeedNotifySubscribers(record, userId) && (record->subscribedFlags_ & flags)) {
            auto notificationStub = GenerateSubscribedNotification(record, notification);
            if (notificationStub == nullptr) {
                continue;
            }
            if (record->enableClassification) {
                notificationStub->SetNotificationClassification(notificationClassification);
            }
            record->subscriber->OnSystemUpdate(notificationStub);
        }
    }
}

void NotificationSubscriberManager::SetBadgeNumber(const sptr<BadgeNumberCallbackData> &badgeData)
{
    if (notificationSubQueue_ == nullptr || badgeData == nullptr) {
        ANS_LOGE("null queue or badgeData");
        return;
    }
    std::function<void()> setBadgeNumberFunc = [this, badgeData] () {
        int32_t userId = SUBSCRIBE_USER_INIT;
        int32_t uid = badgeData->GetUid();
        if (OsAccountManagerHelper::GetInstance().GetOsAccountLocalIdFromUid(uid, userId) != ERR_OK ||
            userId < 0) {
            ANS_LOGE("Failed to get valid userId from uid, function: %{public}s, uid: %{public}d", __FUNCTION__, uid);
            return;
        }
        NotifySubscribers(userId, uid, NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_BADGE_CHANGED,
            &IAnsSubscriber::OnBadgeChanged, badgeData);
        NotificationAnalyticsUtil::ReportBadgeChange(badgeData);
    };
    notificationSubQueue_->submit(setBadgeNumberFunc);
}

void NotificationSubscriberManager::RegisterOnSubscriberAddCallback(
    std::function<void(const std::shared_ptr<SubscriberRecord> &)> callback)
{
    if (callback == nullptr) {
        ANS_LOGE("null callback");
        return;
    }

    std::lock_guard<ffrt::mutex> lock(onSubscriberAddCallbackMutex_);
    onSubscriberAddCallback_ = callback;
}

void NotificationSubscriberManager::UnRegisterOnSubscriberAddCallback()
{
    std::lock_guard<ffrt::mutex> lock(onSubscriberAddCallbackMutex_);
    onSubscriberAddCallback_ = nullptr;
}

void NotificationSubscriberManager::NotifyApplicationInfoNeedChanged(
    const sptr<NotificationApplicationChangeInfo>& applicationChangeInfo)
{
    HITRACE_METER_NAME(HITRACE_TAG_NOTIFICATION, __PRETTY_FUNCTION__);
    if (notificationSubQueue_ == nullptr || applicationChangeInfo == nullptr) {
        ANS_LOGE("queue is nullptr");
        return;
    }
    AppExecFwk::EventHandler::Callback NotifyConsumedFunc =
        std::bind(&NotificationSubscriberManager::NotifyApplicationInfochangedInner, this, applicationChangeInfo);

    notificationSubQueue_->submit(NotifyConsumedFunc);
}

void NotificationSubscriberManager::NotifyApplicationInfochangedInner(
    const sptr<NotificationApplicationChangeInfo>& applicationChangeInfo)
{
    if (applicationChangeInfo == nullptr) {
        ANS_LOGE("Invalid application change info.");
        return;
    }

    HITRACE_METER_NAME(HITRACE_TAG_NOTIFICATION, __PRETTY_FUNCTION__);
    ANS_LOGI("NotifyApplicationInfochangedInner %{public}s", applicationChangeInfo->Dump().c_str());
    for (auto record : subscriberRecordList_) {
        if (record->needNotifyApplicationChanged && (record->subscribedFlags_ &
            NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_APPLICATIONINFONEED_CHANGED)) {
            record->subscriber->OnApplicationInfoNeedChanged(applicationChangeInfo);
        }
    }
}

using SubscriberRecordPtr = std::shared_ptr<NotificationSubscriberManager::SubscriberRecord>;
std::list<SubscriberRecordPtr> NotificationSubscriberManager::GetSubscriberRecords()
{
    std::lock_guard<ffrt::mutex> lock(subscriberRecordListMutex_);
    return subscriberRecordList_;
}

void NotificationSubscriberManager::TrackCodeLog(const sptr<Notification> &notification)
{
    if (notification == nullptr) {
        ANS_LOGE("null record or notification");
        return;
    }
    sptr<NotificationRequest> request = notification->GetNotificationRequestPoint();
    if (request == nullptr) {
        ANS_LOGE("null request");
        return;
    }
    auto flagsMap = request->GetDeviceFlags();
    if (flagsMap == nullptr || flagsMap->empty()) {
        ANS_LOGE("null flagsMap or empty flagsMap");
        return;
    }

    bool keyNode = false;
    bool commonLiveView = request->IsCommonLiveView();
    std::shared_ptr<AAFwk::WantParams> extendInfo = request->GetExtendInfo();
    if (extendInfo != nullptr) {
        auto value = extendInfo->GetParam("collaboration_node");
        AAFwk::IBoolean* ao = AAFwk::IBoolean::Query(value);
        if (ao != nullptr) {
            keyNode = AAFwk::Boolean::Unbox(ao);
        }
    }

    std::string hashCode = notification->GetKey();
    std::vector<std::string> deviceTypes;
    for (auto& flag : *flagsMap) {
        deviceTypes.push_back(flag.first);
    }
    HaOperationMessage operation = HaOperationMessage(commonLiveView).KeyNode(keyNode)
        .SyncPublish(hashCode, deviceTypes);
    NotificationAnalyticsUtil::ReportOperationsDotEvent(operation);
}

ErrCode NotificationSubscriberManager::DistributeOperation(
    const sptr<NotificationOperationInfo>& operationInfo, const sptr<NotificationRequest>& request)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    if (notificationSubQueue_ == nullptr || operationInfo == nullptr) {
        ANS_LOGE("null queue");
        return ERR_ANS_INNER_TASK_ERR;
    }

    ErrCode result = ERR_OK;
    int32_t funcResult = -1;
    ffrt::task_handle handler = notificationSubQueue_->submit_h(std::bind([&]() {
        result = DistributeOperationTask(operationInfo, request, funcResult);
    }));
    notificationSubQueue_->wait(handler);
    ANS_LOGI("Subscriber manager operation %{public}s %{public}d", operationInfo->GetHashCode().c_str(), result);
    return result;
}

ErrCode NotificationSubscriberManager::DistributeOperationTask(const sptr<NotificationOperationInfo>& operationInfo,
    const sptr<NotificationRequest>& request, int32_t &funcResult)
{
    ErrCode result = ERR_OK;
    for (const auto& record : subscriberRecordList_) {
        if (record == nullptr) {
            continue;
        }
        if (!(record->subscribedFlags_ & NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_OPERATIONRESPONSE)) {
            continue;
        }
        std::string notificationUdid = "";
        if (request != nullptr && request->GetExtendInfo() != nullptr) {
            notificationUdid = request->GetExtendInfo()->GetStringParam(EXTENDINFO_INFO_PRE + EXTENDINFO_DEVICE_ID);
        }
        if (record->needNotifyResponse && record->subscriber != nullptr) {
            operationInfo->SetNotificationUdid(notificationUdid);
            result = record->subscriber->OnOperationResponse(operationInfo, funcResult);
            if (result == ERR_OK) {
                return result;
            }
        }
        result = ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
    }
    return result;
}

bool NotificationSubscriberManager::HasAggregationSubscriber()
{
    std::lock_guard<ffrt::mutex> lock(subscriberRecordListMutex_);
    for (const auto &record : subscriberRecordList_) {
        if (record != nullptr && record->enableClassification) {
            return true;
        }
    }
    return false;
}

void NotificationSubscriberManager::NotifyNotificationSwitchChanged(
    const sptr<NotificationSwitchChangedCallbackData> &callbackData)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    if (notificationSubQueue_ == nullptr) {
        ANS_LOGE("null queue");
        return;
    }
    AppExecFwk::EventHandler::Callback func =
        std::bind(&NotificationSubscriberManager::NotifyNotificationSwitchChangedInner, this, callbackData);
    notificationSubQueue_->submit(func);
}

void NotificationSubscriberManager::NotifyNotificationSwitchChangedInner(
    const sptr<NotificationSwitchChangedCallbackData> &callbackData)
{
    if (callbackData == nullptr) {
        ANS_LOGE("null callbackData");
        return;
    }
    int32_t userId = callbackData->GetUserId();
    NotifySubscribers(userId, NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_NOTIFICATION_SWITCH_CHANGED,
        &IAnsSubscriber::OnNotificationSwitchChanged, callbackData);
}

bool NotificationSubscriberManager::ShouldDispatchToRecord(
    const std::shared_ptr<SubscriberRecord> &record, const sptr<Notification> &notification)
{
    if (record == nullptr || notification == nullptr) {
        return false;
    }
    if (record->priorityStrategy_ != 0 && !IsConsumedBySubscriber(record, notification)) {
        return false;
    }
    return IsSubscribedBysubscriber(record, notification) &&
        IsSubscribedByDeviceType(record, notification, true);
}

bool NotificationSubscriberManager::IsConsumedBySubscriber(
    const std::shared_ptr<SubscriberRecord> &record, const sptr<Notification> &notification)
{
    if (record == nullptr || notification == nullptr || notification->GetNotificationRequestPoint() == nullptr) {
        return false;
    }
    if (notification->GetRecvUserId() != record->userId) {
        ANS_LOGD("userId not match, notification userId = %{public}d, record userId = %{public}d",
            notification->GetRecvUserId(), record->userId);
        return false;
    }
    if (notification->GetNotificationRequestPoint()->GetDistributedCollaborate()) {
        ANS_LOGD("Distributed collaborate notification, skip priority subscriber cancel");
        return false;
    }
    std::string hashCode = notification->GetNotificationRequestPoint()->GetNotificationHashCode();
    std::lock_guard<ffrt::mutex> lock(consumedRecordsMutex_);
    auto iter = consumedRecords_.find(hashCode);
    if (iter == consumedRecords_.end()) {
        ANS_LOGD("not consumed, skip priority subscriber cancel");
        return false;
    }
    return iter->second.find(GetSubscriberKey(record)) != iter->second.end();
}

void NotificationSubscriberManager::MarkConsumedBySubscriber(
    const std::shared_ptr<SubscriberRecord> &record, const sptr<Notification> &notification)
{
    if (record == nullptr || notification == nullptr || notification->GetNotificationRequestPoint() == nullptr) {
        return;
    }
    std::string hashCode = notification->GetNotificationRequestPoint()->GetNotificationHashCode();
    if (hashCode.empty()) {
        return;
    }
    std::string subscriberKey = GetSubscriberKey(record);
    std::lock_guard<ffrt::mutex> lock(consumedRecordsMutex_);
    consumedRecords_[hashCode].insert(subscriberKey);
}

void NotificationSubscriberManager::ClearConsumedRecords(const std::vector<sptr<Notification>> &notifications)
{
    std::lock_guard<ffrt::mutex> lock(consumedRecordsMutex_);
    for (auto notification : notifications) {
        if (notification == nullptr || notification->GetNotificationRequestPoint() == nullptr) {
            continue;
        }
        consumedRecords_.erase(notification->GetNotificationRequestPoint()->GetNotificationHashCode());
    }
}

std::string NotificationSubscriberManager::GetSubscriberKey(const std::shared_ptr<SubscriberRecord> &record)
{
    if (record == nullptr) {
        return "";
    }
    return record->subscriberBundleName_ + "_" + std::to_string(record->subscriberUid);
}

void NotificationSubscriberManager::DispatchOnConsumed(const std::shared_ptr<SubscriberRecord> &record,
    const sptr<Notification> &notificationStub, const sptr<NotificationSortingMap> &notificationMap)
{
    if (notificationMap != nullptr) {
        record->subscriber->OnConsumed(notificationStub, notificationMap);
    } else {
        record->subscriber->OnConsumed(notificationStub);
    }
}

void NotificationSubscriberManager::DispatchOnCanceled(const std::shared_ptr<SubscriberRecord> &record,
    const sptr<Notification> &notificationStub, const sptr<NotificationSortingMap> &notificationMap,
    int32_t deleteReason)
{
    if (notificationMap != nullptr) {
        record->subscriber->OnCanceled(notificationStub, notificationMap, deleteReason);
    } else {
        record->subscriber->OnCanceled(notificationStub, deleteReason);
    }
}

void NotificationSubscriberManager::DispatchOnConsumedList(const std::shared_ptr<SubscriberRecord> &record,
    const std::vector<sptr<Notification>> &notificationStubs, const sptr<NotificationSortingMap> &notificationMap)
{
    if (notificationMap != nullptr) {
        record->subscriber->OnConsumedList(notificationStubs, notificationMap);
    } else {
        record->subscriber->OnConsumedList(notificationStubs);
    }
}

void NotificationSubscriberManager::DispatchOnCanceledList(const std::shared_ptr<SubscriberRecord> &record,
    const std::vector<sptr<Notification>> &notificationStubs, const sptr<NotificationSortingMap> &notificationMap,
    int32_t deleteReason)
{
    if (notificationMap != nullptr) {
        record->subscriber->OnCanceledList(notificationStubs, notificationMap, deleteReason);
    } else {
        record->subscriber->OnCanceledList(notificationStubs, deleteReason);
    }
}

void NotificationSubscriberManager::ReportNotificationsRemovedEvent(
    const std::vector<sptr<Notification>> &notifications)
{
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    std::vector<sptr<NotificationBundleOption>> bundleOptions;
    std::vector<sptr<NotificationRequest>> requests;
    AdvancedNotificationService::GetInstance()->GetRequestsFromNotification(notifications, requests);
    NOTIFICATION_AI_EXTENSION_WRAPPER->NotifyPriorityEvent(
        NotificationConstant::EVENT_NOTIFICATION_REMOVED, bundleOptions, requests);
#endif
}
}  // namespace Notification
}  // namespace OHOS
