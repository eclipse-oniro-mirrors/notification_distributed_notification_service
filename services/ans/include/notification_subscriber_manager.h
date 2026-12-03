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

#ifndef BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_INCLUDE_NOTIFICATION_SUBSCRIBER_MANAGER_H
#define BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_INCLUDE_NOTIFICATION_SUBSCRIBER_MANAGER_H

#include <atomic>
#include <list>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>

#include "errors.h"
#include "event_handler.h"
#include "event_runner.h"
#include "ffrt.h"
#include "nocopyable.h"
#include "refbase.h"
#include "singleton.h"

#include "enabled_priority_notification_by_bundle_callback_data.h"
#include "enabled_silent_reminder_callback_data.h"
#include "ians_subscriber.h"
#include "notification_bundle_option.h"
#include "notification_constant.h"
#include "notification_request.h"
#include "notification_sorting_map.h"
#include "notification_subscribe_info.h"
#include "notification_switch_changed_callback_data.h"

namespace OHOS {
namespace Notification {
class NotificationSubscriberManager : public DelayedSingleton<NotificationSubscriberManager> {
public:
    struct SubscriberRecord {
        sptr<IAnsSubscriber> subscriber {nullptr};
        std::set<std::string> bundleList_ {};
        std::set<int32_t> uidList_ {};
        bool subscribedAll {false};
        int32_t userId {SUBSCRIBE_USER_INIT};
        std::string deviceType {NotificationConstant::CURRENT_DEVICE_TYPE};
        int32_t subscriberUid {DEFAULT_UID};
        std::string subscriberBundleName_;
        bool needNotifyApplicationChanged = false;
        bool needNotifyResponse = false;
        uint32_t filterType {0};
        std::set<NotificationConstant::SlotType> slotTypes {};
        bool isSubscribeSelf = false;
        uint32_t subscribedFlags_ {0};
        bool enableClassification = false;
        bool needSilentReplayOnSubscribe = false;
        int32_t priorityStrategy_ = 0;
    };

    /**
     * @brief Add a subscriber.
     *
     * @param subscriber Indicates the AnsSubscriberInterface object.
     * @param subscribeInfo Indicates the NotificationSubscribeInfo object.
     * @param subscribedFlags Indicated the subscriber implemented method by bitset
     * @return Indicates the result code.
     */
    ErrCode AddSubscriber(const sptr<IAnsSubscriber> &subscriber,
        const sptr<NotificationSubscribeInfo> &subscribeInfo, uint32_t subscribedFlags);

    /**
     * @brief Remove a subscriber.
     *
     * @param subscriber Indicates the AnsSubscriberInterface object.
     * @param subscribeInfo Indicates the NotificationSubscribeInfo object.
     * @return Indicates the result code.
     */
    ErrCode RemoveSubscriber(
        const sptr<IAnsSubscriber> &subscriber, const sptr<NotificationSubscribeInfo> &subscribeInfo);

    /**
     * @brief Notify all subscribers on counsumed.
     *
     * @param notification Indicates the Notification object.
     * @param notificationMap Indicates the NotificationSortingMap object.
     */
    void NotifyConsumed(const sptr<Notification> &notification, const sptr<NotificationSortingMap> &notificationMap);

    void BatchNotifyConsumed(const std::vector<sptr<Notification>> &notifications,
        const sptr<NotificationSortingMap> &notificationMap, const std::shared_ptr<SubscriberRecord> &record);

    /**
     * @brief Notify all subscribers on canceled.
     *
     * @param notification Indicates the Notification object.
     * @param notificationMap Indicates the NotificationSortingMap object.
     * @param deleteReason Indicates the delete reason.
     */
    void NotifyCanceled(const sptr<Notification> &notification,
        const sptr<NotificationSortingMap> &notificationMap, int32_t deleteReason);

    void BatchNotifyCanceled(const std::vector<sptr<Notification>> &notifications,
        const sptr<NotificationSortingMap> &notificationMap, int32_t deleteReason);
    /**
     * @brief Notify all subscribers on updated.
     *
     * @param notificationMap Indicates the NotificationSortingMap object.
     */
    void NotifyUpdated(const sptr<NotificationSortingMap> &notificationMap);

    /**
     * @brief Notify all subscribers on dnd date changed.
     *
     * @param userId Indicates which user need consume the update nofitication
     * @param date Indicates the NotificationDoNotDisturbDate object.
     * @param bundle Indicates which bundle need consume the update nofitication
     */
    void NotifyDoNotDisturbDateChanged(const int32_t &userId, const sptr<NotificationDoNotDisturbDate> &date,
        int32_t uid);

    void NotifyEnabledNotificationChanged(const sptr<EnabledNotificationCallbackData> &callbackData);

    /**
     * @brief Notify when the silent reminder switch is changed.
     *
     * @param callbackData Indicates the EnabledSilentReminderCallbackData object.
     */
    void NotifyEnabledSilentReminderChanged(const sptr<EnabledSilentReminderCallbackData> &callbackData);

    /**
    * @brief Notify when the watch status of the device owner changes.
    *
    * @param watchStatus Indicates the current owner's gaze at the screen status.
    */
    void NotifyEnabledWatchChanged(const uint32_t watchStatus);

    /**
     * @brief Notify when the priority notification switch is changed.
     *
     * @param enable Indicates the switch state.
     * @param uid Indicates uid.
     */
    void NotifyEnabledPriorityChanged(const sptr<EnabledNotificationCallbackData> &callbackData);

    /**
     * @brief Notify when the priority notification switch by bundle is changed.
     *
     * @param callbackData Indicates the EnabledPriorityNotificationByBundleCallbackData object.
     */
    void NotifyEnabledPriorityByBundleChanged(
        const sptr<EnabledPriorityNotificationByBundleCallbackData> &callbackData);

    /**
     * @brief Notify when the aggregation switch is changed.
     *
     * @param callbackData Indicates the NotificationSwitchChangedCallbackData object.
     */
    void NotifyNotificationSwitchChanged(const sptr<NotificationSwitchChangedCallbackData> &callbackData);

    /**
     * @brief Checks whether any active subscriber has aggregation classification enabled.
     * Used to determine whether to call the AI extension for classification.
     * @return Returns true if at least one subscriber with aggregation capability is registered.
     */
    bool HasAggregationSubscriber();

    /**
     * @brief notify when the system properties of notification changed.
     *
     * @param notification Indicates the Notification object.
     */
    void NotifySystemUpdate(const sptr<Notification> &notification,
        const sptr<NotificationClassification>& notificationClassification = nullptr);

    /**
     * @brief Notify all subscribers on badge enabled state changed.
     *
     * @param callbackData Indicates the EnabledNotificationCallbackData object.
     */
    void NotifyBadgeEnabledChanged(const sptr<EnabledNotificationCallbackData> &callbackData);

    /**
     * @brief Obtains the death event.
     *
     * @param object Indicates the death object.
     */
    void OnRemoteDied(const wptr<IRemoteObject> &object);

    /**
     * @brief Set badge number.
     *
     * @param uid The application's uid.
     * @param bundleName The application's bundle name.
     * @param badgeNumber The badge number.
     */
    void SetBadgeNumber(const sptr<BadgeNumberCallbackData> &badgeData);

    /**
     * @brief Reset ffrt queue
     */
    void ResetFfrtQueue();
    void WaitForFfrtQueue();

    /**
     * @brief Distribution operation based on hashCode.
     *
     * @param operationInfo Indicates the Notification params.
     * @param request Indicates the Notification request.
     */
    ErrCode DistributeOperation(
        const sptr<NotificationOperationInfo>& operationInfo, const sptr<NotificationRequest>& request);

    ErrCode DistributeOperationTask(const sptr<NotificationOperationInfo>& operationInfo,
        const sptr<NotificationRequest>& request, int32_t &funcResult);

    void RegisterOnSubscriberAddCallback(std::function<void(const std::shared_ptr<SubscriberRecord> &)> callback);

    void UnRegisterOnSubscriberAddCallback();

    std::list<std::shared_ptr<SubscriberRecord>> GetSubscriberRecords();

    void TrackCodeLog(const sptr<Notification> &notification);

#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
    bool GetIsEnableEffectedRemind();
    bool IsDeviceTypeSubscriberd(const std::string deviceType);
    ErrCode IsDeviceTypeAffordConsume(const std::string deviceType,
        const sptr<NotificationRequest> &request, bool &result);
#endif
    void NotifyApplicationInfoNeedChanged(const sptr<NotificationApplicationChangeInfo>& applicationChangeInfo);

    void NotifyRefreshPrioritySwitch(const std::vector<sptr<NotificationRequest>> &requests,
        const std::map<sptr<NotificationBundleOption>, bool> &priorityEnable);

    void NotifyRefreshPriorityIntelligent(const bool enabled, const std::vector<sptr<NotificationRequest>> &requests);

    void NotifyRefreshPriorityStrategy(const std::vector<sptr<NotificationRequest>> &requests,
        const std::map<sptr<NotificationBundleOption>, int64_t> &strategies);

    void NotifyRefreshPriorityConfig(const std::vector<sptr<NotificationRequest>> &requests);
private:
    void NotifyNotificationSwitchChangedInner(const sptr<NotificationSwitchChangedCallbackData> &callbackData);
    void NotifyApplicationInfochangedInner(const sptr<NotificationApplicationChangeInfo>& applicationChangeInfo);
    std::shared_ptr<SubscriberRecord> FindSubscriberRecord(const wptr<IRemoteObject> &object);
    std::shared_ptr<SubscriberRecord> FindSubscriberRecord(const sptr<IAnsSubscriber> &subscriber);
    std::shared_ptr<SubscriberRecord> CreateSubscriberRecord(const sptr<IAnsSubscriber> &subscriber);
    void AddRecordInfo(
        std::shared_ptr<SubscriberRecord> &record, const sptr<NotificationSubscribeInfo> &subscribeInfo);
    void RemoveRecordInfo(
        std::shared_ptr<SubscriberRecord> &record, const sptr<NotificationSubscribeInfo> &subscribeInfo);
    ErrCode AddSubscriberInner(
        const sptr<IAnsSubscriber> &subscriber, const sptr<NotificationSubscribeInfo> &subscribeInfo);
    ErrCode RemoveSubscriberInner(
        const sptr<IAnsSubscriber> &subscriber, const sptr<NotificationSubscribeInfo> &subscribeInfo);

    int32_t GetVoiceContentInfo(const sptr<Notification> &notification, std::set<std::string>& voiceFlag,
        std::string& content);
    void NotifyConsumedInner(
        const sptr<Notification> &notification, const sptr<NotificationSortingMap> &notificationMap);
    void NotifyPriorityRecordOnConsumed(const std::shared_ptr<SubscriberRecord> &record,
        const sptr<Notification> &notification, const sptr<NotificationSortingMap> &notificationMap,
        int64_t bundlePriorityStrategy);
    void NotifyRecordOnConsumed(const std::shared_ptr<SubscriberRecord> &record,
        const sptr<Notification> &notification, const sptr<NotificationSortingMap> &notificationMap,
        const std::string &content, const std::set<std::string> &voiceFlag,
        const std::vector<sptr<NotificationClassification>> &notificationClassifications);
    void BatchNotifyConsumedInner(const std::vector<sptr<Notification>> &notifications,
        const sptr<NotificationSortingMap> &notificationMap,
        const std::shared_ptr<SubscriberRecord> &record);
    void NotifyCanceledInner(const sptr<Notification> &notification,
        const sptr<NotificationSortingMap> &notificationMap, int32_t deleteReason);
    void CollectCanceledNotifications(const std::shared_ptr<SubscriberRecord> &record,
        const std::vector<sptr<Notification>> &notifications,
        std::vector<sptr<Notification>> &currNotifications);
    void BatchNotifyCanceledInner(const std::vector<sptr<Notification>> &notifications,
        const sptr<NotificationSortingMap> &notificationMap, int32_t deleteReason);
    void ClearLiveViewContent(sptr<Notification> &notification);
    void NotifyUpdatedInner(const sptr<NotificationSortingMap> &notificationMap);
    void NotifyDoNotDisturbDateChangedInner(const int32_t &userId, const sptr<NotificationDoNotDisturbDate> &date,
        int32_t uid);
    void NotifyEnabledNotificationChangedInner(const sptr<EnabledNotificationCallbackData> &callbackData);
    void NotifyEnabledSilentReminderChangedInner(const sptr<EnabledSilentReminderCallbackData> &callbackData);
    void NotifyEnabledWatchStatusChangedInner(const uint32_t watchStatus);
    void NotifyEnabledPriorityChangedInner(const sptr<EnabledNotificationCallbackData> &callbackData);
    void NotifyEnabledPriorityByBundleChangedInner(
        const sptr<EnabledPriorityNotificationByBundleCallbackData> &callbackData);
    void NotifySystemUpdateInner(const sptr<Notification> &notification,
        const sptr<NotificationClassification>& notificationClassification = nullptr);
    void NotifyBadgeEnabledChangedInner(const sptr<EnabledNotificationCallbackData> &callbackData);
    bool IsSystemUser(int32_t userId);
    bool IsSubscribedBysubscriber(
        const std::shared_ptr<SubscriberRecord> &record, const sptr<Notification> &notification);
    bool IsSubscribedByDeviceType(const std::shared_ptr<SubscriberRecord> &record,
        const sptr<Notification> &notification, bool checkConsumedDevice);
    bool IsSubscribedByPriority(const std::shared_ptr<SubscriberRecord> &record,
        const sptr<Notification> &notification, int64_t bundlePriorityStrategy);
    int64_t GetBundlePriorityStrategy(const sptr<Notification> &notification);
    bool MatchPriorityStrategy(int32_t strategy, int32_t priorityType);
    bool IsPriorityNotification(const sptr<NotificationRequest> &request) const;
    sptr<Notification> GenerateSubscribedNotification(const std::shared_ptr<SubscriberRecord> &record,
        const sptr<Notification> &notification, const std::string& voiceContent = std::string());
    bool ConsumeRecordFilter(
        const std::shared_ptr<SubscriberRecord> &record, const sptr<Notification> &notification);
    bool IsNeedNotifySubscribers(const std::shared_ptr<SubscriberRecord> &record,
        const int32_t &userId, const std::string &bundle);
    bool IsNeedNotifySubscribers(const std::shared_ptr<SubscriberRecord> &record,
        int32_t userId, int32_t uid);
    bool IsNeedNotifySubscribers(const std::shared_ptr<SubscriberRecord> &record, int32_t userId);
    template <typename... Args>
    void NotifySubscribers(int32_t userId, int32_t uid, NotificationConstant::SubscribedFlag flags,
        ErrCode (IAnsSubscriber::*func)(Args...), Args&& ... args);
    template <typename... Args>
    void NotifySubscribers(int32_t userId, const std::string& bundle, NotificationConstant::SubscribedFlag flags,
        ErrCode (IAnsSubscriber::*func)(Args...), Args&& ... args);
    template <typename... Args>
    void NotifySubscribers(int32_t userId,
        NotificationConstant::SubscribedFlag flags, ErrCode (IAnsSubscriber::*func)(Args...), Args&& ... args);
    void NotifySubscribers(int32_t userId,
        ErrCode (IAnsSubscriber::*func)(uint32_t), uint32_t watchStatus);
    void NotifyRefreshPrioritySwitchInner(const std::vector<sptr<NotificationRequest>> &requests,
        const std::map<sptr<NotificationBundleOption>, bool> &priorityEnable);
    void NotifyRefreshPriorityIntelligentInner(
        const bool enabled, const std::vector<sptr<NotificationRequest>> &requests);
    void NotifyRefreshPriorityStrategyInner(const std::vector<sptr<NotificationRequest>> &requests,
        const std::map<sptr<NotificationBundleOption>, int64_t> &strategies);
    void NotifyRefreshPriorityConfigInner(const std::vector<sptr<NotificationRequest>> &requests);
    template <typename T>
    void SendCommonEvent(
        const uint32_t eventType, const std::map<sptr<NotificationBundleOption>, T> &params, int32_t code);
    void NotifyVoiceNotificationCanceled(const sptr<NotificationRequest>& request);
    void NotifyConsumedSubscribers(const sptr<Notification> &notification,
        const sptr<NotificationSortingMap> &notificationMap, int32_t deleteReason);
    bool ShouldDispatchToRecord(
        const std::shared_ptr<SubscriberRecord> &record, const sptr<Notification> &notification);
    bool IsConsumedBySubscriber(
        const std::shared_ptr<SubscriberRecord> &record, const sptr<Notification> &notification);
    void MarkConsumedBySubscriber(
        const std::shared_ptr<SubscriberRecord> &record, const sptr<Notification> &notification);
    void ClearConsumedRecords(const std::vector<sptr<Notification>> &notifications);
    static std::string GetSubscriberKey(const std::shared_ptr<SubscriberRecord> &record);
    static bool AdjustSubscribedFlags(const std::shared_ptr<SubscriberRecord> &record,
        const sptr<Notification> &notificationStub);
    void DispatchOnConsumed(const std::shared_ptr<SubscriberRecord> &record,
        const sptr<Notification> &notificationStub, const sptr<NotificationSortingMap> &notificationMap);
    void DispatchOnCanceled(const std::shared_ptr<SubscriberRecord> &record,
        const sptr<Notification> &notificationStub, const sptr<NotificationSortingMap> &notificationMap,
        int32_t deleteReason);
    void DispatchOnConsumedList(const std::shared_ptr<SubscriberRecord> &record,
        const std::vector<sptr<Notification>> &notificationStubs,
        const sptr<NotificationSortingMap> &notificationMap);
    void DispatchOnCanceledList(const std::shared_ptr<SubscriberRecord> &record,
        const std::vector<sptr<Notification>> &notificationStubs,
        const sptr<NotificationSortingMap> &notificationMap, int32_t deleteReason);
    void ReportNotificationsRemovedEvent(const std::vector<sptr<Notification>> &notifications);

private:
    ffrt::mutex subscriberRecordListMutex_;
    std::list<std::shared_ptr<SubscriberRecord>> subscriberRecordList_ {};
    std::shared_ptr<OHOS::AppExecFwk::EventRunner> runner_ {};
    std::shared_ptr<OHOS::AppExecFwk::EventHandler> handler_ {};
    sptr<IAnsSubscriber> ansSubscriberProxy_ {};
    sptr<IRemoteObject::DeathRecipient> recipient_ {};
    std::shared_ptr<ffrt::queue> notificationSubQueue_ = nullptr;
    std::function<void(const std::shared_ptr<SubscriberRecord> &)> onSubscriberAddCallback_ = nullptr;
    ffrt::mutex onSubscriberAddCallbackMutex_;
    std::unordered_map<std::string, std::unordered_set<std::string>> consumedRecords_;
    ffrt::mutex consumedRecordsMutex_;

    DECLARE_DELAYED_SINGLETON(NotificationSubscriberManager);
    DISALLOW_COPY_AND_MOVE(NotificationSubscriberManager);
};
}  // namespace Notification
}  // namespace OHOS

#endif  // BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_INCLUDE_NOTIFICATION_SUBSCRIBER_MANAGER_H
