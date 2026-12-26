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

#ifndef BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_ANS_INCLUDE_ADVANCED_NOTIFICATION_SERVICE_H
#define BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_ANS_INCLUDE_ADVANCED_NOTIFICATION_SERVICE_H

#include <ctime>
#include "nocopyable.h"
#include <atomic>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <utility>
#include <vector>
#include "ans_service_errors.h"

#include "event_handler.h"
#include "event_runner.h"
#include "ffrt.h"
#include "refbase.h"

#include "ans_const_define.h"
#include "ans_manager_stub.h"
#include "bluetooth_host.h"
#include "common_notification_publish_process.h"
#include "distributed_kv_data_manager.h"
#include "distributed_kvstore_death_recipient.h"
#include "live_publish_process.h"
#include "notification.h"
#include "notification_bundle_option.h"
#include "notification_bundle_icon_info.h"
#include "distributed_bundle_option.h"
#include "notification_dialog_manager.h"
#include "notification_do_not_disturb_profile.h"
#include "notification_load_utils.h"
#include "notification_parameters.h"
#include "notification_query_filter.h"
#include "notification_record.h"
#include "notification_silent_auth.h"
#include "notification_slot_filter.h"
#include "notification_sorting_map.h"
#include "permission_filter.h"
#include "push_callback_interface.h"
#include "system_event_observer.h"
#include "notification_subscriber_manager.h"
#include "distributed_device_status.h"
#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
#include "reminder_swing_decision_center.h"
#endif
#include "notification_clone_bundle_info.h"
#include "ibadge_query_callback.h"
#include "ffrt_queue_impl.h"
#include "timer_impl.h"
#include "notification_app_state_observer.h"

namespace OHOS {
namespace Notification {
class HaMetaMessage;

static const uint32_t DEFAULT_SLOT_FLAGS = 59; // 0b111011
static const uint32_t PRIORITY_DEFAULT_SLOT_FLAGS = 63; // 0b111111
static const uint32_t SILENT_REMINDER__SLOT_FLAGS = 32; // 0b100000
constexpr char REMINDER_CAPABILITY[] = "reminder_capability";
constexpr char SOUND_CAPABILITY[] = "sound_capability";

class AdvancedNotificationService final : public AnsManagerStub,
    public std::enable_shared_from_this<AdvancedNotificationService> {
public:
    struct NotificationRequestDb {
        sptr<NotificationRequest> request {nullptr};
        sptr<NotificationBundleOption> bundleOption {nullptr};
    };

    struct PublishNotificationParameter {
        sptr<NotificationRequest> request {nullptr};
        sptr<NotificationBundleOption> bundleOption {nullptr};
        bool isUpdateByOwner = false;
        uint32_t tokenCaller = 0;
        int32_t uid = -1;
        bool isSystemApp = false;
    };

    struct RecentNotification {
        sptr<Notification> notification = nullptr;
        bool isActive = false;
        int32_t deleteReason = 0;
        int64_t deleteTime = 0;
    };

    struct GetRecordParameter {
        int32_t notificationId = -1;
        int32_t uid = -1;
        std::string label;
        std::string bundleName;
        int32_t userId = -1;
    };

    ~AdvancedNotificationService() override;

    DISALLOW_COPY_AND_MOVE(AdvancedNotificationService);

    /**
     * @brief Get the instance of service.
     *
     * @return Returns the instance.
     */
    static sptr<AdvancedNotificationService> GetInstance();

    static std::map<std::string, uint32_t>& GetDefaultSlotConfig();

    /**
     * @brief Clean up service state for test/fuzz processes.
     *
     * Destroys the system event observer (one-way, not re-created) to stop
     * common-event dispatch, then drains or resets the internal FFRT queues.
     * Only test/fuzz code calls this; production never does.
     *
     * @param resetQueues True to reset queues entirely, false to drain only.
     */
    void SelfClean(bool resetQueues = false);

    /**
     * @brief Get notification_svr_queue of service.
     *
     * @return Returns the queue.
     */
    Infra::FfrtQueueImpl GetNotificationSvrQueue();

    // AnsManagerStub

    /**
     * @brief Publishes a notification with a specified label.
     * @note If a notification with the same ID has been published by the current application and has not been deleted,
     *       this method will update the notification.
     *
     * @param label Indicates the label of the notification to publish.
     * @param notification Indicates the NotificationRequest object for setting the notification content.
     *                This parameter must be specified.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode Publish(const std::string &label, const sptr<NotificationRequest> &request) override;

    ErrCode PublishWithMaxCapacity(const std::string& label, const sptr<NotificationRequest>& request) override;

    void SetControlFlagsByFlags(const sptr<NotificationRequest> &request);

    /**
     * @brief Publishes a notification.
     * @note If a notification with the same ID has been published by the current application and has not been deleted,
     *       this method will update the notification.
     *
     * @param notification Indicates the NotificationRequest object for setting the notification content.
     *                This parameter must be specified.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode PublishNotificationForIndirectProxy(const sptr<NotificationRequest> &request) override;

    ErrCode PublishNotificationForIndirectProxyWithMaxCapacity(const sptr<NotificationRequest> &request) override;

    /**
     * @brief Cancels a published notification matching the specified label and notificationId.
     *
     * @param notificationId Indicates the ID of the notification to cancel.
     * @param label Indicates the label of the notification to cancel.
     * @param instanceKey Indicates the application instance key.
     * @return Returns cancel notification result.
     */
    ErrCode Cancel(int32_t notificationId, const std::string &label, const std::string &instanceKey) override;

    /**
     * @brief Cancels all the published notifications.
     *
     * @param instanceKey Indicates the application instance key.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode CancelAll(const std::string &instanceKey) override;

    /**
     * @brief Cancels a published agent notification.
     *
     * @param notificationId Indicates the unique notification ID in the application.
     *                       The value must be the ID of a published notification.
     *                       Otherwise, this method does not take effect.
     * @param representativeBundle Indicates the name of application bundle your application is representing.
     * @param userId Indicates the specific user.
     * @return Returns cancel notification result.
     */
    ErrCode CancelAsBundle(
        int32_t notificationId, const std::string &representativeBundle, int32_t userId) override;

    /**
     * @brief Cancels a published agent notification.
     *
     * @param bundleOption Indicates the bundle of application bundle your application is representing.
     * @param notificationId Indicates the unique notification ID in the application.
     *                       The value must be the ID of a published notification.
     *                       Otherwise, this method does not take effect.
     * @return Returns cancel notification result.
     */
    ErrCode CancelAsBundle(const sptr<NotificationBundleOption> &bundleOption, int32_t notificationId) override;

    /**
     * @brief Cancels a published agent notification.
     *
     * @param bundleOption Indicates the bundle of application bundle your application is representing.
     * @param notificationId Indicates the unique notification ID in the application.
     *                       The value must be the ID of a published notification.
     *                       Otherwise, this method does not take effect.
     * @param userId Indicates the specific user.
     * @return Returns cancel notification result.
     */
    ErrCode CancelAsBundle(
        const sptr<NotificationBundleOption> &bundleOption, int32_t notificationId, int32_t userId) override;

    /**
     * @brief Adds a notification slot by type.
     *
     * @param slotType Indicates the notification slot type to be added.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode AddSlotByType(int32_t slotTypeInt) override;

    /**
     * @brief Creates multiple notification slots.
     *
     * @param slots Indicates the notification slots to create.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode AddSlots(const std::vector<sptr<NotificationSlot>> &slots) override;

    /**
     * @brief Deletes a created notification slot based on the slot ID.
     *
     * @param slotType Indicates the type of the slot, which is created by AddNotificationSlot
     *                 This parameter must be specified.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RemoveSlotByType(int32_t slotTypeInt) override;

    /**
     * @brief Deletes all notification slots.
     *
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RemoveAllSlots() override;

    /**
     * @brief Queries a created notification slot.
     *
     * @param slotType Indicates the ID of the slot, which is created by AddNotificationSlot(NotificationSlot). This
     *        parameter must be specified.
     * @param slot Indicates the created NotificationSlot.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetSlotByType(int32_t slotTypeInt, sptr<NotificationSlot> &slot) override;

    /**
     * @brief Obtains all notification slots of this application.
     *
     * @param slots Indicates the created NotificationSlot.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetSlots(std::vector<sptr<NotificationSlot>> &slots) override;

    /**
     * @brief Obtains the number of slot.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param num Indicates the number of slot.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetSlotNumAsBundle(const sptr<NotificationBundleOption> &bundleOption, uint64_t &num) override;

    /**
     * @brief Obtains active notifications of the current application in the system.
     *
     * @param notifications Indicates active NotificationRequest objects of the current application.
     * @param instanceKey Indicates the application instance key.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetActiveNotifications(std::vector<sptr<NotificationRequest>> &notifications,
        const std::string &instanceKey) override;

    /**
     * @brief Obtains the number of active notifications of the current application in the system.
     *
     * @param num Indicates the number of active notifications of the current application.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetActiveNotificationNums(uint64_t &num) override;

    /**
     * @brief Obtains all active notifications by slot type in the current system. The caller must have system
     * permissions to call this method.
     *
     * @param notification Indicates all active notifications of this application.
     * @return Returns get all active notifications
     */
    ErrCode GetAllNotificationsBySlotType(std::vector<sptr<Notification>> &notifications,
        int32_t slotTypeInt) override;
    ErrCode GetAllNotificationsBySlotType(std::vector<sptr<Notification>> &notifications,
        int32_t slotTypeInt, int32_t userId) override;

    /**
     * @brief Obtains all active notifications in the current system. The caller must have system permissions to
     * call this method.
     *
     * @param notifications Indicates all active notifications of this application.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetAllActiveNotifications(std::vector<sptr<Notification>> &notifications) override;

    /**
     * @brief Obtains the active notifications corresponding to the specified key in the system. To call this method
     * to obtain particular active notifications, you must have received the notifications and obtained the key
     * via {Notification::GetKey()}.
     *
     * @param key Indicates the key array for querying corresponding active notifications.
     *            If this parameter is null, this method returns all active notifications in the system.
     * @param notification Indicates the set of active notifications corresponding to the specified key.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetSpecialActiveNotifications(
        const std::vector<std::string> &key, std::vector<sptr<Notification>> &notifications) override;

    /**
     * @brief Obtains the active notifications of the specified application that match the query filter.
     * This method can be called only by a native process holding ohos.permission.NOTIFICATION_CONTROLLER.
     *
     * @param bundleOption Indicates the bundle name and uid of the application. Both of them are required.
     * @param filter Indicates the query conditions. An empty groupName means that the result is not filtered by group.
     * @param notifications Indicates the active notifications matching the conditions.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetNotificationsByFilter(const sptr<NotificationBundleOption> &bundleOption,
        const sptr<NotificationQueryFilter> &filter, std::vector<sptr<Notification>> &notifications) override;

    ErrCode GetActiveNotificationByFilter(
        const sptr<NotificationBundleOption> &bundleOption, int32_t notificationId, const std::string &label,
        int32_t userId, const std::vector<std::string> &extraInfoKeys, sptr<NotificationRequest> &request) override;

    /**
     * @brief Get notification parameters by id and label.
     *
     * @param notificationId Notification id.
     * @param label Notification label.
     * @param parameters Notification parameters to return.
     * @return Returns ERR_OK on success, error code on failure.
     */
    ErrCode GetNotificationParameters(
        int32_t notificationId, const std::string &label, sptr<NotificationParameters> &parameters) override;

    /**
     * @brief Checks whether your application has permission to publish notifications by calling
     * PublishNotificationAsBundle(string, NotificationRequest) in the name of another application indicated by the
     * given representativeBundle.
     *
     * @param representativeBundle Indicates the name of application bundle your application is representing.
     * @param canPublish Indicates whether your application has permission to publish notifications.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode CanPublishAsBundle(const std::string &representativeBundle, bool &canPublish) override;

    /**
     * @brief Publishes a notification in the name of a specified application bundle.
     * @note If the notification to be published has the same ID as a published notification that has not been canceled,
     * the existing notification will be replaced by the new one.
     *
     * @param notification Indicates the NotificationRequest object for setting the notification content.
     *                This parameter must be specified.
     * @param representativeBundle Indicates the name of the application bundle that allows your application to publish
     *                             notifications for it by calling setNotificationAgent.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode PublishAsBundle(
        const sptr<NotificationRequest>& notification, const std::string &representativeBundle) override;

    ErrCode PublishAsBundleWithMaxCapacity(
        const sptr<NotificationRequest>& notification, const std::string &representativeBundle) override;

    /**
     * @brief Sets the number of active notifications of the current application as the number to be displayed on the
     * notification badge.
     *
     * @param num Indicates the badge number.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SetNotificationBadgeNum(int32_t num) override;

    /**
     * @brief Obtains the importance level of this application.
     *
     * @param importance Indicates the importance level of this application, which can be LEVEL_NONE,
               LEVEL_MIN, LEVEL_LOW, LEVEL_DEFAULT, LEVEL_HIGH, or LEVEL_UNDEFINED.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetBundleImportance(int32_t &importance) override;

    /**
     * @brief Checks whether this application has permission to modify the Do Not Disturb (DND) notification policy.
     *
     * @param granted True if the application has permission; false for otherwise.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode HasNotificationPolicyAccessPermission(bool &granted) override;

    /**
     * @brief Trigger the local live view after the button has been clicked.
     * @note Your application must have platform signature to use this method.
     *
     * @param bundleOption Indicates the bundle name and uid of the application whose notifications has been clicked.
     * @param notificationId Indicates the id of the notification.
     * @param buttonOption Indicates which button has been clicked.
     * @return Returns trigger localLiveView result.
     */
    ErrCode TriggerLocalLiveView(const sptr<NotificationBundleOption> &bundleOption,
        const int32_t notificationId, const sptr<NotificationButtonOption> &buttonOption) override;

    /**
     * @brief Delete notification.
     *
     * @param bundleOption Indicates the NotificationBundleOption of the notification.
     * @param notificationId Indicates the id of the notification.
     * @param label Indicates the label of the notification.
     * @param removeReason Indicates the reason of remove notification.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RemoveNotification(const sptr<NotificationBundleOption> &bundleOption, int32_t notificationId,
        const std::string &label, int32_t removeReason) override;

    /**
     * @brief Delete all notifications.
     *
     * @param bundleOption Indicates the NotificationBundleOption of notifications.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RemoveAllNotifications(const sptr<NotificationBundleOption> &bundleOption) override;

    ErrCode RemoveAllNotificationsForDisable(const sptr<NotificationBundleOption> &bundleOption);

    /**
     * @brief Remove a specified notification as admin (MDM). System live view notifications
     *        and user-deletable-only notifications are protected.
     *
     * @param hashCode Indicates the hash code of the notification, which is the key of the notification.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RemoveNotificationAsAdmin(const std::string &hashCode) override;

    /**
     * @brief Remove all notifications of a specified user as admin (MDM).
     *        System live view notifications and user-deletable-only notifications are kept.
     *
     * @param userId Indicates the user whose notifications are to be removed.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RemoveAllNotificationsAsAdmin(int32_t userId) override;

    ErrCode RemoveNotifications(const std::vector<std::string> &keys, int32_t removeReason) override;

    /**
     * @brief Removes Distributed notifications in the system.
     * @note Your application must have platform signature to use this method.
     * @return Returns remove notifications result.
     */
    ErrCode RemoveDistributedNotifications(const std::vector<std::string>& hashcodes,
        const int32_t slotTypeInt, const int32_t deleteTypeInt,
        const int32_t removeReason, const std::string& deviceId = "") override;

    ErrCode GetUnifiedGroupInfoFromDb(std::string &enable);

    /**
     * @brief Delete notification based on key.
     *
     * @param key Indicates the key to delete notification.
     * @param removeReason Indicates the reason of remove notification.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode Delete(const std::string &key, int32_t removeReason) override;

    /**
     * @brief Remove notifications based on bundle.
     *
     * @param bundleOption Indicates the NotificationBundleOption of notifications.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode DeleteByBundle(const sptr<NotificationBundleOption> &bundleOption) override;

    /**
     * @brief Remove all notifications.
     *
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode DeleteAll() override;

    /**
     * @brief Get all the slots corresponding to the bundle.
     *
     * @param bundleOption Indicates the NotificationBundleOption object.
     * @param slots Indicates the notification slots.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetSlotsByBundle(
        const sptr<NotificationBundleOption> &bundleOption, std::vector<sptr<NotificationSlot>> &slots) override;

    /**
     * @brief Get the specified slot corresponding to the bundle.
     *
     * @param bundleOption Indicates the NotificationBundleOption object.
     * @param slotType Indicates the ID of the slot, which is created by AddNotificationSlot(NotificationSlot). This
     *        parameter must be specified.
     * @param slot Indicates the notification slot.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetSlotByBundle(
        const sptr<NotificationBundleOption> &bundleOption, int32_t slotTypeInt,
        sptr<NotificationSlot> &slot) override;

    /**
     * @brief Update slots according to bundle.
     *
     * @param bundleOption Indicates the NotificationBundleOption object.
     * @param slots Indicates the notification slots to be updated.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode UpdateSlots(
        const sptr<NotificationBundleOption> &bundleOption, const std::vector<sptr<NotificationSlot>> &slots) override;

    /**
     * @brief Allow notifications to be sent based on the deviceId.
     *
     * @param deviceId Indicates the device Id.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RequestEnableNotification(const std::string &deviceId,
        const sptr<IAnsDialogCallback> &callback,
        const sptr<IRemoteObject> &callerToken) override;

    ErrCode RequestEnableNotification(const std::string &deviceId,
        const sptr<IAnsDialogCallback> &callback) override;

    /**
     * @brief Allow application to publish notifications.
     *
     * @param bundleName bundle name.
     * @param uid uid.
     * @return Returns set notifications enabled for the bundle result.
     */
    ErrCode RequestEnableNotification(const std::string& bundleName, int32_t uid) override;

    /**
     * @brief Set whether to allow the specified deviceId to send notifications for current bundle.
     *
     * @param deviceId Indicates the device Id.
     * @param enabled Indicates the flag that allows notification to be pulished.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SetNotificationsEnabledForBundle(const std::string &deviceId, bool enabled) override;

    /**
     * @brief Set whether to allow the specified deviceId to send notifications for all bundles.
     *
     * @param deviceId Indicates the device Id.
     * @param enabled Indicates the flag that allows notification to be pulished.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SetNotificationsEnabledForAllBundles(const std::string &deviceId, bool enabled) override;

    /**
     * @brief Set whether to allow the specified bundle to send notifications.
     *
     * @param bundleOption Indicates the NotificationBundleOption object.
     * @param enabled Indicates the flag that allows notification to be pulished.
     * @param updateUnEnableTime Indicates whether update the unenable time.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SetNotificationsEnabledForSpecialBundle(
        const std::string &deviceId, const sptr<NotificationBundleOption> &bundleOption, bool enabled,
        bool updateUnEnableTime = true) override;

    /**
     * @brief Set whether to allow the specified bundle to send notifications.
     *
     * @param bundleOption Indicates the NotificationBundleOption object.
     * @param enabled Indicates the flag that allows notification to be pulished.
     * @param updateUnEnableTime Indicates whether update the unenable time.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SetNotificationsSystemEnabledForSpecialBundle(
        const std::string &deviceId, const sptr<NotificationBundleOption> &bundleOption, bool enabled,
        bool updateUnEnableTime = true);

    /**
     * @brief Sets whether the bundle allows the banner to display notification.
     *
     * @param bundleOption Indicates the NotificationBundleOption object.
     * @param enabled Indicates the flag that allows badge to be shown.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SetShowBadgeEnabledForBundle(const sptr<NotificationBundleOption> &bundleOption, bool enabled) override;

    /**
     * @brief Sets whether to allow a specified application to to show badge.
     *
     * @param bundleOptions Indicates the bundle name and uid of the application.
     * @param enabled Specifies whether to allow the given application to show badge.
     * @return Returns set result.
     */
    ErrCode SetShowBadgeEnabledForBundles(
        const std::map<sptr<NotificationBundleOption>, bool> &bundleOptions) override;

    /**
     * @brief Gets whether the bundle allows the badge to display the status of notifications.
     *
     * @param bundleOption Indicates the NotificationBundleOption object.
     * @param enabled Indicates the flag that allows badge to be shown.

     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetShowBadgeEnabledForBundle(const sptr<NotificationBundleOption> &bundleOption, bool &enabled) override;

    /**
     * @brief Obtains the flag that whether to allow applications to show badge.
     *
     * @param bundleOptions Indicates the bundle name and uid of the application.
     * @param bundleEnable Allow applications to show badge.
     * @return Returns get result.
     */
    ErrCode GetShowBadgeEnabledForBundles(const std::vector<sptr<NotificationBundleOption>> &bundleOptions,
        std::map<sptr<NotificationBundleOption>, bool> &bundleEnable) override;

    /**
     * @brief Gets whether allows the badge to display the status of notifications.
     *
     * @param enabled Indicates the flag that allows badge to be shown.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetShowBadgeEnabled(bool &enabled) override;

    /**
     * @brief Subscribes notifications.
     *
     * @param subscriber Indicates the subscriber.
     * @param info Indicates the NotificationSubscribeInfo object.
     * @param subscribedFlags Indicated the subscriber implemented method by bitset
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode Subscribe(const sptr<IAnsSubscriber> &subscriber,
        const sptr<NotificationSubscribeInfo> &info, uint32_t subscribedFlags) override;

    ErrCode Subscribe(const sptr<IAnsSubscriber> &subscriber, uint32_t subscribedFlags) override;

        /**
     * @brief SubscribeNotification.
     *
     * @param subscriber Indicates the subscriber.
     * @param info Indicates the NotificationSubscribeInfo object.
     * @param subscribedFlags Indicated the subscriber implemented method by bitset
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SubscribeNotification(const sptr<IAnsSubscriber> &subscriber,
        const sptr<NotificationSubscribeInfo> &info, uint32_t subscribedFlags) override;

    ErrCode SubscribeNotification(const sptr<IAnsSubscriber> &subscriber, uint32_t subscribedFlags) override;

    /**
     * @brief Subscribes notifications self.
     *
     * @param subscriber Indicates the subscriber.
     * @param subscribedFlags Indicated the subscriber implemented method by bitset
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SubscribeSelf(const sptr<IAnsSubscriber> &subscriber, uint32_t subscribedFlags) override;

    /**
     * @brief Subscribes notifications.
     *
     * @param subscriber Indicates the subscriber.
     * @param info Indicates the NotificationSubscribeInfo object.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SubscribeLocalLiveView(const sptr<IAnsSubscriberLocalLiveView> &subscriber,
        const sptr<NotificationSubscribeInfo> &info, const bool isNative) override;

    ErrCode SubscribeLocalLiveView(const sptr<IAnsSubscriberLocalLiveView> &subscriber, const bool isNative) override;

    /**
     * @brief Unsubscribes notifications.
     *
     * @param subscriber Indicates the subscriber.
     * @param info Indicates the NotificationSubscribeInfo object.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode Unsubscribe(const sptr<IAnsSubscriber> &subscriber,
        const sptr<NotificationSubscribeInfo> &info) override;

    ErrCode Unsubscribe(const sptr<IAnsSubscriber> &subscriber) override;

    /**
     * @brief Checks whether this device is allowed to publish notifications.
     *
     * @param allowed Indicates the flag that allows notification.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode IsAllowedNotify(bool &allowed) override;

    /**
     * @brief Checks whether this application is allowed to publish notifications.
     *
     * @param allowed Indicates the flag that allows notification.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode IsAllowedNotifySelf(bool &allowed) override;

    /**
     * @brief Checks whether this application can pop enable notification dialog.
     *
     * @param  canPop True if can pop enable notification dialog
     * @return Returns is canPop result.
     */
    ErrCode CanPopEnableNotificationDialog(const sptr<IAnsDialogCallback> &callback,
        bool &canPop, std::string &bundleName) override;

    /**
     * @brief remove enable notification dialog.
     *
     * @return Returns remove dialog result.
     */
    ErrCode RemoveEnableNotificationDialog() override;

    ErrCode RemoveEnableNotificationDialog(const sptr<NotificationBundleOption> &bundleOption);

    /**
     * @brief Checks whether notifications are allowed for a specific bundle.
     *
     * @param bundleOption Indicates the NotificationBundleOption object.
     * @param allowed Indicates the flag that allows notification.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode IsSpecialBundleAllowedNotify(const sptr<NotificationBundleOption> &bundleOption, bool &allowed) override;

    /**
     * @brief Set do not disturb date.
     *
     * @param date Indicates the NotificationDoNotDisturbDate object.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SetDoNotDisturbDate(const sptr<NotificationDoNotDisturbDate> &date) override;

    /**
     * @brief Get do not disturb date.
     *
     * @param date Indicates the NotificationDoNotDisturbDate object.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetDoNotDisturbDate(sptr<NotificationDoNotDisturbDate> &date) override;

    /**
     * @brief Is Do Not Disturb currently enabled
     *
     * @param userId The userid of the target device.
     * @param enabled True if Do Not Disturb currently enabled
     * @return Returns get result.
     */
    ErrCode IsDoNotDisturbEnabled(int32_t userId, bool &isDoNotDisturbEnabled) override;

    /**
     * @brief Check if the current app does not allow interruptions
     *
     * @param userId The userid of the target device.
     * @param enabled True if current app does not allow interruptions
     * @return Returns get result.
     */
    ErrCode IsNotifyAllowedInDoNotDisturb(int32_t userId, bool &isAllowed) override;

    /**
     * @brief Obtains the notification statistics of the bundleOptions
     *
     * @param bundles The list of bundle option.
     * @param enabled The list of notificationStatistics
     * @return Returns get result.
     */
    ErrCode GetStatisticsByBundle(const std::vector<sptr<NotificationBundleOption>> &bundles,
    std::vector<NotificationStatistics> &statistics) override;

    /**
     * @brief Delays a notification to remind again after a specified time interval
     *
     * @param hashCode The hashCode of the notification to snooze.
     * @param delayTime  The time interval in seconds to delay the reminder.
     * @return Returns set result.
     */
    ErrCode SnoozeNotification(const std::string &hashCode, const int64_t delayTime) override;

    /**
     * @brief Add Do Not Disturb profiles.
     *
     * @param profiles Indicates the list of NotificationDoNotDisturbProfile objects to add.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode AddDoNotDisturbProfiles(const std::vector<sptr<NotificationDoNotDisturbProfile>> &profiles) override;
    ErrCode AddDoNotDisturbProfiles(
        const std::vector<sptr<NotificationDoNotDisturbProfile>> &profiles, const int32_t userId) override;

    /**
     * @brief Remove Do Not Disturb profiles.
     *
     * @param profiles Indicates the list of NotificationDoNotDisturbProfile objects to remove.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RemoveDoNotDisturbProfiles(const std::vector<sptr<NotificationDoNotDisturbProfile>> &profiles) override;
    ErrCode RemoveDoNotDisturbProfiles(
        const std::vector<sptr<NotificationDoNotDisturbProfile>> &profiles, const int32_t userId) override;

    /**
     * @brief Get whether Do Not Disturb mode is supported.
     *
     * @param doesSupport Indicates the flag that supports DND mode.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode DoesSupportDoNotDisturbMode(bool &doesSupport) override;

    /**
     * @brief Is coming call need silent in do not disturb mode.
     *
     * @param phoneNumber the calling format number.
     * @return Returns silent in do not disturb mode.
     */
    ErrCode IsNeedSilentInDoNotDisturbMode(const std::string &phoneNumber, int32_t callerType) override;
    ErrCode IsNeedSilentInDoNotDisturbMode(
        const std::string &phoneNumber, int32_t callerType, const int32_t userId) override;

    /**
     * @brief Cancel notifications according to group.
     *
     * @param groupName Indicates the group name.
     * @param instanceKey Indicates the application instance key.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode CancelGroup(const std::string &groupName, const std::string &instanceKey) override;

    /**
     * @brief Delete notifications according to bundle and group.
     *
     * @param bundleOption Indicates the NotificationBundleOption object.
     * @param groupName Indicates the group name.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RemoveGroupByBundle(
        const sptr<NotificationBundleOption> &bundleOption, const std::string &groupName) override;

    /**
     * @brief Gets whether distributed notification is enabled.
     *
     * @param enabled Indicates the enabled flag.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode IsDistributedEnabled(bool &enabled) override;

    /**
     * @brief Sets distributed notification enabled or disabled.
     *
     * @param enabled Indicates the enabled flag.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode EnableDistributed(bool enabled) override;

    /**
     * @brief Sets distributed notification enabled or disabled for specific bundle.
     *
     * @param bundleOption Indicates the NotificationBundleOption object.
     * @param enabled Indicates the enabled flag.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode EnableDistributedByBundle(const sptr<NotificationBundleOption> &bundleOption, bool enabled) override;

    /**
     * @brief Sets distributed notification enabled or disabled for current bundle.
     *
     * @param enabled Indicates the enabled flag.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode EnableDistributedSelf(bool enabled) override;

    /**
     * @brief Gets whether distributed notification is enabled for specific bundle.
     *
     * @param bundleOption Indicates the NotificationBundleOption object.
     * @param enabled Indicates the enabled flag.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode IsDistributedEnableByBundle(const sptr<NotificationBundleOption> &bundleOption, bool &enabled) override;

    /**
     * @brief Get the reminder type of the current device.
     *
     * @param remindType Reminder type for the device.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetDeviceRemindType(int32_t& remindTypeInt) override;

    /**
     * @brief Publishes a continuous notification.
     *
     * @param request Notification requests that need to be posted.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode PublishContinuousTaskNotification(const sptr<NotificationRequest> &request) override;

    /**
     * @brief Cancels a continuous notification.
     *
     * @param label Identifies the label of the specified notification.
     * @param notificationId Identifies the id of the specified notification.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode CancelContinuousTaskNotification(const std::string &label, int32_t notificationId) override;

    /**
     * @brief Check reminder permission
     */
    bool CheckReminderPermission();

    /**
     * @brief Checks whether this device is support template.
     *
     * @param templateName Identifies the template name for searching as a condition.
     * @param support Identifies the support flag.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode IsSupportTemplate(const std::string &templateName, bool &support) override;

    /**
     * @brief Checks Whether the specified users is allowed to publish notifications.
     *
     * @param userId Identifies the user's id.
     * @param allowed Identifies the allowed flag.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode IsSpecialUserAllowedNotify(int32_t userId, bool &allowed) override;

    /**
     * @brief Sets whether to allow all applications to publish notifications on a specified device. The caller must
     * have system permissions to call this method.
     *
     * @param deviceId Indicates the ID of the device running the application. At present, this parameter can only
     *                 be null or an empty string, indicating the current device.
     * @param enabled Specifies whether to allow all applications to publish notifications. The value true
     *                indicates that notifications are allowed, and the value false indicates that notifications
     *                are not allowed.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SetNotificationsEnabledByUser(int32_t userId, bool enabled) override;

    /**
     * @brief Delete all notifications by user.
     *
     * @param userId Indicates the user id.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode DeleteAllByUser(int32_t userId) override;

    /**
     * @brief Set do not disturb date by user.
     *
     * @param userId Indicates the user id.
     * @param date Indicates NotificationDoNotDisturbDate object.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SetDoNotDisturbDate(int32_t userId, const sptr<NotificationDoNotDisturbDate> &date) override;

    /**
     * @brief Get the do not disturb date by user.
     *
     * @param userId Indicates the user id.
     * @param date Indicates the NotificationDoNotDisturbDate object.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetDoNotDisturbDate(int32_t userId, sptr<NotificationDoNotDisturbDate> &date) override;

    ErrCode SetEnabledForBundleSlot(const sptr<NotificationBundleOption> &bundleOption,
        int32_t slotTypeInt, bool enabled, bool isForceControl) override;

    ErrCode GetEnabledForBundleSlot(const sptr<NotificationBundleOption> &bundleOption,
        int32_t slotTypeInt, bool &enabled) override;

    /**
     * @brief Batch queries the enabled state of the specified slot type for multiple bundles.
     *
     * @param bundleOptions Indicates the bundle options to query.
     * @param slotType Indicates the slot type.
     * @param slotEnabled Indicates the output map from bundle option to enabled state.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetEnabledForBundleSlots(const std::vector<sptr<NotificationBundleOption>> &bundleOptions,
        int32_t slotType,
        std::map<sptr<NotificationBundleOption>, bool> &slotEnabled) override;

    ErrCode GetEnabledForBundleSlotSelf(int32_t slotTypeInt, bool &enabled) override;

    // SystemEvent

    /**
     * @brief Obtains the event of bundle removed.
     *
     * @param bundleOption Indicates the bundle info.
     */
    void OnBundleRemoved(const sptr<NotificationBundleOption> &bundleOption);
    void onBundleRemovedByUserId(const sptr<NotificationBundleOption> &bundleOption, const int32_t userId);

    /**
     * @brief Obtains the event of bundle batch removed.
     *
     * @param notifications Notification vector.
     */
    void ExecBatchCancel(std::vector<sptr<Notification>> &notifications, int32_t &reason);

    /**
     * @brief Obtains the event of user removed.
     *
     * @param userId Indicates the user.
     */
    void OnUserRemoved(const int32_t &userId);

    /**
     * @brief Set whether to sync notifications to devices that do not have the app installed.
     *
     * @param userId Indicates the specific user.
     * @param enabled Allow or disallow sync notifications.
     * @return Returns set enabled result.
     */
    ErrCode SetSyncNotificationEnabledWithoutApp(const int32_t userId, const bool enabled) override;

    /**
     * @brief Obtains whether to sync notifications to devices that do not have the app installed.
     *
     * @param userId Indicates the specific user.
     * @param enabled Allow or disallow sync notifications.
     * @return Returns get enabled result.
     */
    ErrCode GetSyncNotificationEnabledWithoutApp(const int32_t userId, bool &enabled) override;

    /**
     * @brief Obtains the number of slotFlags.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param slot      Indicates the specified slot object
     * @param slotFlags Indicates the slogFlags of slot.
     * @return Returns ERR_OK on success, others on failure.
     */
    /**
     * @brief Obtains the slotFlags of slot for a specified notification type.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param slotFlags Indicates the slogFlags of slot obtained.
     * @param notificationType Indicates the notification type the slotFlags apply to.
     * @return Returns ERR_OK on success, others on failure.
     */
    virtual ErrCode GetSlotFlagsAsBundle(const sptr<NotificationBundleOption>& bundleOption,
        uint32_t &slotFlags, int32_t notificationType) override;

    /**
     * @brief Obtains the number of slotFlags.
     *
     * @param slotFlags Indicates the slogFlags of slot.
     * @return Returns ERR_OK on success, others on failure.
     */
    virtual ErrCode GetNotificationSettings(uint32_t &slotFlags) override;

    /**
     * @brief Set the slotFlags of slot for a specified notification type.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param slot      Indicates the specified slot object
     * @param slotFlags Indicates the slogFlags of slot to set.
     * @param notificationType Indicates the notification type the slotFlags apply to.
     * @return Returns ERR_OK on success, others on failure.
     */
    virtual ErrCode SetSlotFlagsAsBundle(const sptr<NotificationBundleOption>& bundleOption,
        uint32_t slotFlags, int32_t notificationType) override;

#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    /**
     * @brief Obtains the event of turn on screen.
     */
    void OnScreenOn();

    /**
     * @brief Obtains the event of turn off screen.
     */
    void OnScreenOff();
#endif
    void OnResourceRemove(int32_t userId);
    void OnUserStopped(int32_t userId);
    void OnBundleDataCleared(const sptr<NotificationBundleOption> &bundleOption);
    void DeleteAllByUserStopped(int32_t userId);
    void OnDistributedAccountLogout(int32_t userId);
    void DeleteNotificationsByAccountLogout(int32_t userId);

    /**
     * @brief Obtains the event of bundle install.
     *
     * @param bundleOption Indicates the bundle info.
     */
    void OnBundleDataAdd(const sptr<NotificationBundleOption> &bundleOption);

    /**
     * @brief Obtains the event of bundle update.
     *
     * @param bundleOption Indicates the bundle info.
     */
    void OnBundleDataUpdate(const sptr<NotificationBundleOption> &bundleOption);

    /**
     * @brief Boot system completed event callback.
     */
    void OnBootSystemCompleted();

    // Distributed KvStore

    /**
     * @brief Obtains the death event of the Distributed KvStore service.
     */
    void OnDistributedKvStoreDeathRecipient();

    AnsStatus CancelPreparedNotification(int32_t notificationId, const std::string &label,
        const sptr<NotificationBundleOption> &bundleOption, const int32_t reason);

    AnsStatus PrepareNotificationInfo(
        const sptr<NotificationRequest> &request, sptr<NotificationBundleOption> &bundleOption);
    AnsStatus PublishPreparedNotification(const sptr<NotificationRequest> &request,
        const sptr<NotificationBundleOption> &bundleOption, bool isUpdateByOwner = false);
#ifdef ANM_SUPPORT_DUMP
    /**
     * @brief Dump current running status for debuging.
     *
     * @param cmd Indicates the specified dump command.
     * @param bundle Indicates the specified bundle name.
     * @param userId Indicates the specified userId.
     * @param dumpInfo Indicates the container containing datas.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode ShellDump(const std::string &cmd, const std::string &bundle, int32_t userId, int32_t recvUserId,
        std::vector<std::string> &dumpInfo) override;
#endif

    /**
     * @brief Set badge number.
     *
     * @param badgeNumber The badge number.
     * @param instanceKey The application instance key.
     * @return Returns set badge number result.
     */
    ErrCode SetBadgeNumber(int32_t badgeNumber, const std::string &instanceKey) override;

    /**
     * @brief Set badge number by bundle.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param badgeNumber The badge number.
     * @return Returns set badge number by bundle result.
     */
    ErrCode SetBadgeNumberByBundle(const sptr<NotificationBundleOption> &bundleOption, int32_t badgeNumber) override;

    /**
     * @brief Set badge number for dh by bundle.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param badgeNumber The badge number.
     * @return Returns set badge number by bundle result.
     */
    ErrCode SetBadgeNumberForDhByBundle(
        const sptr<NotificationBundleOption> &bundleOption, int32_t badgeNumber) override;

    /**
     * @brief Obtains the badge number of the current application in the system.
     *
     * @param nums Indicates the badge number of the current application.
     * @return Returns get notification badge number result.
     */
    ErrCode GetBadgeNumber(int32_t &badgeNumber) override;

    /**
     * @brief Register BadgeQuery Callback.
     *
     * @param badgeQueryCallback badgeQueryCallback.
     * @return Returns register badgeQuery Callback result.
     */
    ErrCode RegisterBadgeQueryCallback(const sptr<IBadgeQueryCallback> &badgeQueryCallback) override;

    /**
     * @brief Unregister BadgeQuery Callback.
     *
     * @return Returns unregister badgeQuery Callback result.
     */
    ErrCode UnRegisterBadgeQueryCallback() override;

    /**
     * @brief Obtains allow notification application list.
     *
     * @param bundleOption Indicates the bundle bundleOption.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetAllNotificationEnabledBundles(std::vector<NotificationBundleOption> &bundleOption) override;
    ErrCode GetAllNotificationEnabledBundles(
        std::vector<NotificationBundleOption> &bundleOption, const int32_t userId) override;

    /**
     * @brief Register Push Callback.
     *
     * @param pushCallback PushCallBack.
     * @param notificationCheckRequest Filter conditions for push check
     * @return Returns register push Callback result.
     */
    ErrCode RegisterPushCallback(const sptr<IRemoteObject>& pushCallback,
        const sptr<NotificationCheckRequest> &notificationCheckRequest) override;

    /**
     * @brief Unregister Push Callback.
     *
     * @return Returns unregister push Callback result.
     */
    ErrCode UnregisterPushCallback() override;

    /**
     * @brief Sets whether to allow a specified application to publish notifications cross
     * device collaboration. The caller must have system permissions to call this method.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param deviceType Indicates the type of the device running the application.
     * @param enabled Specifies whether to allow the given application to publish notifications. The value
     *                true indicates that notifications are allowed, and the value false indicates that
     *                notifications are not allowed.
     * @return Returns set notifications enabled for specified bundle result.
     */
    ErrCode SetDistributedEnabledByBundle(const sptr<NotificationBundleOption> &bundleOption,
        const std::string &deviceType, const bool enabled, const bool isNotification) override;

    /**
     * @brief Get the bundle list whether to allow a specified application to publish notifications cross
     * device collaboration. The caller must have system permissions to call this method.
     *
     * @param isNotification Indicates notification switch or liveview swtich, default is notification switch.
     * @return Returns the bundle list for cross device collaboration.
     */
    ErrCode GetDistributedBundleListByType(const bool isNotification,
        std::vector<DistributedBundleOption> &enableList) override;

    /**
     * @brief Get the cross device application specified information. The caller must have system
     * permissions to call this method.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @return Returns the detail bundle info for cross device collaboration.
     */
    ErrCode GetDistributedBundleInfo(const std::vector<sptr<NotificationBundleOption>>& bundleOption,
        std::vector<DistributedNotificationBundleInfo>& bundleInfoList) override;

    /**
     * @brief Sets whether to allow a specified application to publish notifications cross
     * device collaboration. The caller must have system permissions to call this method.
     *
     * @param bundles Indicates the bundles.
     * @param deviceType Indicates the type of the device running the application.
     * @return Returns set distributed enabled for specified bundle result.
     */
    ErrCode SetDistributedBundleOption(const std::vector<sptr<DistributedBundleOption>> &bundles,
        const std::string &deviceType) override;

    /**
     * @brief Get whether to allow a specified application to publish notifications cross
     * device collaboration. The caller must have system permissions to call this method.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param deviceType Indicates the type of the device running the application.
     * @param enabled Specifies whether to allow the given application to publish notifications. The value
     *                true indicates that notifications are allowed, and the value false indicates that
     *                notifications are not allowed.
     * @return Returns set notifications enabled for specified bundle result.
     */
    ErrCode IsDistributedEnabledByBundle(const sptr<NotificationBundleOption> &bundleOption,
        const std::string &deviceType, const bool isNotification, int32_t &enabled) override;

    /**
     * @brief Sets whether to allow a specified application to publish notifications cross
     * device collaboration. The caller must have system permissions to call this method.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param enabled Specifies whether to allow the given application to publish notifications. The value
     *                true indicates that notifications are allowed, and the value false indicates that
     *                notifications are not allowed.
     * @return Returns set notifications enabled for specified bundle result.
     */
    ErrCode SetSilentReminderEnabled(const sptr<NotificationBundleOption> &bundleOption, const bool enabled) override;

    /*
     * @brief Get whether to allow a specified application to publish notifications cross
     * device collaboration. The caller must have system permissions to call this method.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param enabled Specifies whether to allow the given application to publish notifications. The value
     *                true indicates that notifications are allowed, and the value false indicates that
     *                notifications are not allowed.
     * @return Returns set notifications enabled for specified bundle result.
     */
    ErrCode IsSilentReminderEnabled(const sptr<NotificationBundleOption> &bundleOption, int32_t &enableStatus) override;

    /**
     * @brief Obtains reminder info of application list.
     *
     * @param bundles Indicates the bundles bundleOption.
     * @param reminderInfo Indicates the bundles reminderInfo.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetReminderInfoByBundles(const std::vector<sptr<NotificationBundleOption>> &bundles,
        std::vector<NotificationReminderInfo> &reminderInfo) override;

    /**
     * @brief Set reminder info for application list.
     *
     * @param reminderInfo Indicates the bundles reminderInfo.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SetReminderInfoByBundles(const std::vector<sptr<NotificationReminderInfo>> &reminderInfo) override;

    /**
     * @brief Set geofence switch.
     *
     * @param enabled Set enable or not.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SetGeofenceEnabled(bool enabled) override;

    /**
     * @brief Checks if the geofence is enabled.
     *
     * @param enabled whether the geofence is enabled.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode IsGeofenceEnabled(bool &enabled) override;

    /**
     * @brief Clear delayed release notification.
     *
     * @param triggerKeys Unique ID of the notifications.
     * @param userIds Indicates the specific users.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode ClearDelayNotification(const std::vector<std::string> &triggerKeys,
        const std::vector<int32_t> &userIds) override;

    /**
     * @brief Publish delayed release notification.
     *
     * @param triggerKey Unique ID of the notification.
     * @param userId Indicates the specific user.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode PublishDelayedNotification(const std::string &triggerKey, int32_t userId) override;

    /**
     * @brief configuring Whether to Synchronize Common Notifications to Target Devices.
     *
     * @param deviceType Target device type.
     * @param enabled Whether to Synchronize Common Notifications to Target Devices.
     * @return Returns configuring Whether to Synchronize Common Notifications to Target Devices result.
     */
    ErrCode SetDistributedEnabled(const std::string &deviceType, const bool enabled) override;

    /**
     * @brief querying Whether to Synchronize Common Devices to Target Devices.
     *
     * @param deviceType Target device type.
     * @param enabled Whether to Synchronize Common Notifications to Target Devices.
     * @return Returns Whether to Synchronize Common Notifications to Target Devices result.
     */
    ErrCode IsDistributedEnabled(const std::string &deviceType, bool &enabled) override;

    /**
     * @brief Obtains the set of supported distributed abilities.
     *
     * @param abilityId The set of supported distributed abilities.
     * @return Returns result in Obtains the set of supported distributed abilities.
     */
    ErrCode GetDistributedAbility(int32_t &abilityId) override;

    /**
     * @brief Get the target device's authorization status.
     *
     * @param deviceType Type of the target device whose status you want to set.
     * @param deviceId The id of the target device.
     * @param userId The userid of the target device.
     * @param isAuth Return The authorization status.
     * @return Returns get result.
     */
    ErrCode GetDistributedAuthStatus(
        const std::string &deviceType, const std::string &deviceId, int32_t userId, bool &isAuth) override;

    /**
     * @brief Set the target device's authorization status.
     *
     * @param deviceType Type of the target device whose status you want to set.
     * @param deviceId The id of the target device.
     * @param userId The userid of the target device.
     * @param isAuth The authorization status.
     * @return Returns set result.
     */
    ErrCode SetDistributedAuthStatus(
        const std::string &deviceType, const std::string &deviceId, int32_t userId, bool isAuth) override;

    /**
     * @brief Set distributed target device list.
     *
     * @param deviceType Type of the target device whose status you want to set.
     * @param userId The userid of the target device.
     * @return Returns set result.
     */
    ErrCode UpdateDistributedDeviceList(const std::string &deviceType) override;

    /**
     * @brief get distributed device list.
     *
     * @param deviceTypes Indicates device types.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetDistributedDevicelist(std::vector<std::string> &deviceTypes) override;

    /**
     * @brief Get Enable smartphone to collaborate with other devices for intelligent reminders
     *
     * @param deviceType Indicates the type of the device running the application.
     * @param enabled Specifies whether to allow the given device to publish notifications.
     *                The value true indicates that notifications are allowed, and the value
     *                false indicates that notifications are not allowed.
     * @return Returns set notifications enabled for specified bundle result.
     */
    ErrCode IsSmartReminderEnabled(const std::string &deviceType, bool &enabled) override;

    /**
     * @brief Set Enable smartphone to collaborate with other devices for intelligent reminders
     *
     * @param deviceType Indicates the type of the device running the application.
     * @param enabled Specifies whether to allow the given device to publish notifications.
     *                The value true indicates that notifications are allowed, and the value
     *                false indicates that notifications are not allowed.
     * @return Returns set notifications enabled for specified bundle result.
     */
    ErrCode SetSmartReminderEnabled(const std::string &deviceType, const bool enabled) override;

    /**
     * @brief Set the channel switch for collaborative reminders.
       The caller must have system permissions to call this method.
     *
     * @param slotType Indicates the slot type of the application.
     * @param deviceType Indicates the type of the device running the application.
     * @param enabled Indicates slot switch status.
     * @return Returns set channel switch result.
     */
    ErrCode SetDistributedEnabledBySlot(
        int32_t slotTypeInt, const std::string &deviceType, bool enabled) override;

    /**
     * @brief Query the channel switch for collaborative reminders.
       The caller must have system permissions to call this method.
     *
     * @param slotType Indicates the slot type of the application.
     * @param deviceType Indicates the type of the device running the application.
     * @param enabled Indicates slot switch status.
     * @return Returns channel switch result.
     */
    ErrCode IsDistributedEnabledBySlot(
        int32_t slotTypeInt, const std::string &deviceType, bool &enabled) override;

    /**
     * @brief Set the status of the target device.
     *
     * @param deviceType Type of the device whose status you want to set.
     * @param status The status.
     * @return Returns set result.
     */
    ErrCode SetTargetDeviceStatus(const std::string &deviceType, uint32_t status,
        const std::string &deviceId) override;

    /**
     * @brief Set the status of the target device.
     *
     * @param deviceType Type of the device whose status you want to set.
     * @param status The status.
     * @return Returns set result.
     */
    ErrCode SetTargetDeviceStatus(const std::string &deviceType, uint32_t status,
        uint32_t controlFlag, const std::string &deviceId, int32_t userId) override;

    ErrCode SetTargetDeviceBundleList(const std::string& deviceType, const std::string& deviceId,
        int operatorType, const std::vector<std::string>& bundleList,
        const std::vector<std::string>& labelList) override;

    ErrCode SetDeviceDistributedBundleList(int32_t type,
        const std::vector<NotificationDistributedBundle>& bundles) override;

    ErrCode SetTargetDeviceAbility(const std::string& deviceType, const int32_t ability) override;

    ErrCode GetLocalDistributedBundleList(const std::string& deviceType,
        std::vector<NotificationDistributedBundle>& bundles) override;

    ErrCode SetTargetDeviceSwitch(const std::string& deviceType, const std::string& deviceId,
        bool notificaitonEnable, bool liveViewEnable) override;

    ErrCode GetTargetDeviceBundleList(const std::string& deviceType, const std::string& deviceId,
        std::vector<std::string>& bundleList, std::vector<std::string>& labelList) override;

    ErrCode GetMutilDeviceStatus(const std::string &deviceType, const uint32_t status,
        std::string& deviceId, int32_t& userId) override;

    /**
     * @brief clear notification when aggregate local switch close.
     */
    void ClearAllNotificationGroupInfo(std::string localSwitch);

    /**
     * @brief Reset pushcallback proxy
     */
    void ResetPushCallbackProxy(NotificationConstant::SlotType slotType);

    /**
     * @brief Set the notification SlotFlags whitelist.
     */
    void SetSlotFlagsTrustlistsAsBundle(const sptr<NotificationBundleOption> &bundleOption);

    /**
     * @brief Init The Default Installation Package Notification Enabled.
     */
    void InitNotificationEnableList();

    /**
     * @brief Init The Default Installation Package Notification Statistics.
     */
    void InitNotificationStatistics();
    /**
     * @brief Remove Local Live Notifications
     */
    ErrCode RemoveSystemLiveViewNotifications(const std::string& bundleName, const int32_t uid, const int32_t pid);

    /**
     * @brief Remove Local Live Notifications created by sa.
     */
    ErrCode RemoveSystemLiveViewNotificationsOfSa(int32_t uid);

    // Might fail if ces subscribe failed, if failed, dialogManager_ will be set nullptr
    bool CreateDialogManager();

    /**
     * @brief Set agent relationship.
     *
     * @param key Indicates storing agent relationship if the value is "PROXY_PKG".
     * @param value Indicates key-value pair of agent relationship.
     * @return Returns set result.
     */
    ErrCode SetAdditionConfig(const std::string &key, const std::string &value) override;

    /**
     * @brief Update inner config.
     *        Requires caller to be native process and have OHOS_PERMISSION_NOTIFICATION_AGENT_CONTROLLER permission.
     *
     * @param configKey Indicates the config key.
     * @param configValue Indicates the config value.
     * @return Returns update result.
     */
    ErrCode UpdateInnerConfig(const std::string &configKey, const std::string &configValue) override;

    /**
     * @brief Update voice summary count with daily limit check.
     *        Limit frequency to 30 times per day for add_voice_summary_count key.
     *        Uses current foreground active user's userId for database operations.
     *
     * @param configKey Indicates the config key, should be "add_voice_summary_count".
     * @return Returns ERR_OK if within limit, ERR_ANS_INNER_VOICE_SUMMARY_COUNT_EXCEEDED if exceeds limit.
     */
    ErrCode UpdateVoiceUpdate(const std::string &configKey);

    /**
     * @brief Set priority config of bundle for intelligent identification.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param value Indicates priority config of bundle.
     * @return Returns set result.
     */
    ErrCode SetBundlePriorityConfig(
        const sptr<NotificationBundleOption> &bundleOption, const std::string &value) override;

    /**
     * @brief Get priority config of bundle for intelligent identification.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param value Indicates priority config of bundle.
     * @return Returns get result.
     */
    ErrCode GetBundlePriorityConfig(const sptr<NotificationBundleOption> &bundleOption, std::string &value) override;

    /**
     * @brief Configuring Whether to allow sending priority notification.
     *
     * @param enabled Whether to allow sending priority notification.
     * @return Returns configuring Whether to allow sending priority notification.
     */
    ErrCode SetPriorityEnabled(const bool enabled) override;

    /**
     * @brief Configuring Whether to allow sending priority notification by bundle.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param enabled Whether to allow sending priority notification by bundle.
     * @return Returns configuring Whether to allow sending priority notification by bundle.
     */
    ErrCode SetPriorityEnabledByBundle(
        const sptr<NotificationBundleOption> &bundleOption, const int32_t enableStatusInt) override;

    /**
     * @brief Query switch for sending priority notification.
     *
     * @param enabled Whether to allow sending priority notification.
     * @return Returns configuring Whether to allow sending priority notification.
     */
    ErrCode IsPriorityEnabled(bool &enabled) override;

    /**
     * @brief Query switch for sending priority notification by bundle.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param enabled Whether to allow sending priority notification by bundle.
     * @return Returns configuring Whether to allow sending priority notification by bundle.
     */
    ErrCode IsPriorityEnabledByBundle(
        const sptr<NotificationBundleOption> &bundleOption, int32_t &enableStatusInt) override;

    /**
     * @brief Configuring whether to allow sending priority notification by bundles.
     *
     * @param priorityEnable indicates the bundle name, uid and priority enable status of the application.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SetPriorityEnabledByBundles(const std::map<sptr<NotificationBundleOption>, bool> &priorityEnable) override;

    /**
     * @brief Query switch for sending priority notification by bundles.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param priorityEnable indicates whether to allow sending priority notification by bundles.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetPriorityEnabledByBundles(const std::vector<sptr<NotificationBundleOption>> &bundleOptions,
        std::map<sptr<NotificationBundleOption>, bool> &priorityEnable) override;

    /**
     * @brief Checks whether the intelligent priority notification service is enabled.
     *
     * @param enabled Whether the intelligent priority notification service is enabled.
     * @return Returns result checking whether the intelligent priority notification service is enabled.
     */
    ErrCode IsPriorityIntelligentEnabled(bool &enabled) override;

    /**
     * @brief Sets the enabling status of the intelligent priority notification.
     *
     * @param enabled Whether the intelligent priority notification service is enabled.
     * @return Returns result setting the enabling status of the intelligent priority notification.
     */
    ErrCode SetPriorityIntelligentEnabled(const bool enabled) override;

    /**
     * @brief Gets the priority strategy of bundles.
     *
     * @param bundleOptions Indicates the bundle name and uid of the application.
     * @param strategies Indicates the priority strategy of bundles.
     * @return Returns result getting the priority strategy of bundles.
     */
    ErrCode GetPriorityStrategyByBundles(const std::vector<sptr<NotificationBundleOption>> &bundleOptions,
        std::map<sptr<NotificationBundleOption>, int64_t> &strategies) override;

    /**
     * @brief Sets the priority strategy of bundles.
     *
     * @param strategies Indicates the priority strategy of bundles.
     * @return Returns result setting the priority strategy of bundles.
     */
    ErrCode SetPriorityStrategyByBundles(const std::map<sptr<NotificationBundleOption>, int64_t> &strategies) override;

    /**
     * @brief Update priority type of notification and notify subscriber.
     *
     * @param request Indicates the NotificationRequest object for setting the notification content.
     *                This parameter must be specified.
     * @return Returns update priority type of notification result.
     */
    ErrCode TriggerUpdatePriorityType(const sptr<NotificationRequest> &request) override;

    /**
     * @brief Triggers asynchronous update of AI extension notification result.
     *
     * This method is called by the closed-source AI library when the classification
     * result is ready after timeout. It asynchronously updates the notification with
     * the extension result and notifies subscribers.
     *
     * @param request Indicates the NotificationRequest object for setting the notification content.
     *                This parameter must be specified.
     * @param notificationClassification Indicates the AI extension result containing aggregation type.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode TriggerUpdateAiExtNotification(const sptr<NotificationRequest> &request,
        const sptr<NotificationClassification> &notificationClassification) override;

    /**
     * @brief Cancels a published agent notification.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param id Indicates the unique notification ID in the application.
     * @return Returns cancel result.
     */
    ErrCode CancelAsBundleWithAgent(const sptr<NotificationBundleOption> &bundleOption, const int32_t id) override;

    /**
     * @brief Resolve the uid of the agent bundle for cancel-as-bundle-with-agent.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param id Indicates the unique notification ID in the application.
     * @param reason Indicates the cancel reason.
     * @param outUid Indicates the resolved uid.
     * @return Returns resolve result.
     */
    ErrCode ResolveAgentUid(const sptr<NotificationBundleOption> &bundleOption, int32_t id,
        int32_t reason, int32_t &outUid);

    /**
     * @brief Init publish process.
     */
    bool InitPublishProcess();

    /**
     * @brief Get publish process by slot type, with lazy initialization.
     */
    std::shared_ptr<BasePublishProcess> GetPublishProcess(NotificationConstant::SlotType slotType);

    /**
    * @brief Recover LiveView from DB.
    */
    void RecoverLiveViewFromDb(int32_t userId = -1);

    /**
     * @brief Recover the live views of userId on USER_SWITCHED. A full boot delivers USER_SWITCHED,
     *        so the system live views recovered here were persisted before the boot: their db rows
     *        are dropped once they are recovered, while the in-memory records are kept, so a later
     *        service start does not recover them again. Nothing is dropped when the recovery of
     *        userId was already done in this process, or on a subfoundation crash/restart (no
     *        USER_SWITCHED), where RecoverLiveViewFromDb keeps the rows.
     */
    void RecoverLiveViewFromDbOnUserSwitch(int32_t userId);

    /**
    * @brief Recover anco application userid.
    */
    void RecoverAncoApplicationUserId(int32_t userId);

#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
    /**
     * @brief Register Swing Callback.
     *
     * @param swingCallback SwingCallBack.
     * @return Returns register swing Callback result.
     */
    ErrCode RegisterSwingCallback(const sptr<IRemoteObject>& swingCallback) override;
#endif

    /**
     * @brief update unified group info.
     */
    void UpdateUnifiedGroupInfo(const std::string &key, std::shared_ptr<NotificationUnifiedGroupInfo> &groupInfo);

    /**
     * @brief Whether reminders are allowed.
     */
    bool AllowUseReminder(const std::string& bundleName);
    bool AllowUseReminder(const std::string& bundleName, const int32_t userId);

    /**
     * @brief Whether reminders are allowed.
     *
     * @param bundleName app bundleName
     * @param isAllowUseReminder is allow use reminder
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode AllowUseReminder(const std::string& bundleName, bool& isAllowUseReminder) override;
    ErrCode AllowUseReminder(const std::string& bundleName, const int32_t userId, bool& isAllowUseReminder) override;

    /**
     * @brief Get do not disturb profile by id.
     *
     * @param id Profile id.
     * @param status Indicates the NotificationDoNotDisturbProfile object.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetDoNotDisturbProfile(int64_t id, sptr<NotificationDoNotDisturbProfile> &profile) override;
    ErrCode GetDoNotDisturbProfile(
        int64_t id, sptr<NotificationDoNotDisturbProfile> &profile, const int32_t userId) override;

    /**
     * @brief Distribution operation based on hashCode.
     *
     * @param hashCode Unique ID of the notification.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode DistributeOperation(const sptr<NotificationOperationInfo>& operationInfo,
        const sptr<IAnsOperationCallback> &callback) override;

    /**
     * @brief Reply distribute operation.
     *
     * @param hashCode Unique ID of the notification.
     * @param result The result of the distribute operation.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode ReplyDistributeOperation(const std::string& hashCode, const int32_t result) override;

    /**
     * @brief Trigger a user reply on a live view notification (feature liveview-user-reply).
     *
     * ERR_OK only means the request was accepted; the final result arrives through callback.
     *
     * @param operationName Identifies the operation scenario; the interface is shared by several
     *        scenarios. Cannot be empty, at most 203 bytes. Currently supported:
     *        USER_REPLY_OPERATION_NAME ("com.ohos.liveview.userReply"); other values are rejected with
     *        ERR_ANS_INNER_INVALID_PARAM.
     * @param operationInfo Indicates the notification hashcode and the user's selection.
     * @param callback Indicates the callback receiving the final result.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode TriggerUserReply(const std::string& operationName, const sptr<NotificationOperationInfo>& operationInfo,
        const sptr<IAnsOperationCallback>& callback) override;

    /**
     * @brief Get notificationRequest by hashCode.
     *
     * @param hashCode Unique ID of the notification.
     * @param notificationRequest The request of of the notification.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetNotificationRequestByHashCode(
        const std::string& hashCode, sptr<NotificationRequest>& notificationRequest) override;

    int32_t OnBackup(MessageParcel& data, MessageParcel& reply);

    int32_t OnRestore(MessageParcel& data, MessageParcel& reply);

    void ResetDistributedEnabled();

    void UpdateCloneBundleInfo(const NotificationCloneBundleInfo cloneBundleInfo, int32_t userId);
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED
    sptr<NotificationBundleOption> GenerateCloneValidBundleOption(const sptr<NotificationBundleOption> &bundleOption);
    void UpdateCloneBundleInfoForExtensionSubscription(int32_t userId,
        const NotificationCloneBundleInfo &cloneBundleInfo, const sptr<NotificationBundleOption> &bundle);
    void DelNormalCloneBundleForExtensionSubscription(const sptr<NotificationBundleOption> &bundle);
#endif

    void UpdateCloneBundleInfoForEnable(
        const NotificationCloneBundleInfo cloneBundleInfo, const sptr<NotificationBundleOption> bundle);

    void UpdateCloneBundleInfoFoSlot(
        const NotificationCloneBundleInfo cloneBundleInfo, const sptr<NotificationBundleOption> bundle);

    ErrCode SetSlotFlagsAndUpdateReminderMode(
        const sptr<NotificationBundleOption> &bundle, uint32_t slotFlags, int32_t notificationType);

    void UpdateCloneBundleInfoFoSilentReminder(
        const NotificationCloneBundleInfo cloneBundleInfo, const sptr<NotificationBundleOption> bundle);

    void UpdateCloneBundleInfoForDistributedEnable(const NotificationCloneBundleInfo cloneBundleInfo);

    void TryStartReminderAgentService();
    /**
     * @brief Update notification timer by uid
     *
     * @param uid uid.
     * @param isPaused if paused
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode UpdateNotificationTimerByUid(const int32_t uid, const bool isPaused) override;

    /**
     * @brief Get the status of the target device.
     *
     * @param deviceType Type of the device whose status you want to set.
     * @param status The status.
     * @return Returns set result.
     */
    ErrCode GetTargetDeviceStatus(const std::string &deviceType, int32_t &status) override;

    /**
     * @brief Obtains allow liveview application list.
     *
     * @param bundleOption Indicates the bundle bundleOption.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetAllLiveViewEnabledBundles(std::vector<NotificationBundleOption> &bundleOption) override;
    ErrCode GetAllLiveViewEnabledBundles(
        std::vector<NotificationBundleOption> &bundleOption, const int32_t userId) override;

    /**
     * @brief Obtains allow distribued application list.
     *
     * @param deviceType Indicates device type.
     * @param bundleOption Indicates the bundle bundleOption.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetAllDistribuedEnabledBundles(const std::string &deviceType,
        std::vector<NotificationBundleOption> &bundleOption) override;

    ErrCode DisableNotificationFeature(const sptr<NotificationDisable> &notificationDisable) override;

    ErrCode SetSilentAuthNotificationInfo(const sptr<NotificationSilentAuth> &silentAuthInfo) override;

    ErrCode GetNotificationSwitchLimitedBundles(
        int32_t userId, std::map<std::string, bool> &switchLimited) override;

    ErrCode GetSilentAuthNotificationBundles(
        int32_t userId, std::vector<std::string> &bundleList) override;

    bool IsDisableNotification(const std::string &bundleName);

    bool IsDisableNotification(const sptr<NotificationBundleOption> &bundleOption);

    bool IsDisableNotification(const std::string &bundleName, const int32_t userId);

    bool IsNeedToControllerByDisableNotification(const sptr<NotificationRequest> &request);
    
    bool IsBundleSilentAuthLocked(const sptr<NotificationBundleOption> &bundleOption);

    bool IsAncoBundleSilentAuthLocked(const sptr<NotificationBundleOption> &bundleOption, int32_t userId);

    /**
     * @brief Single policy point: silent auth locked bundles are exempt from the user-level global switch.
     *
     * @param bundleOption Indicates the target bundle.
     * @param allowed Indicates the current global switch state, set to true when the bundle is locked.
     */
    void ApplySilentAuthGlobalSwitchExemption(const sptr<NotificationBundleOption> &bundleOption, bool &allowed);

    /**
     * @brief Single policy point: for a bundle without a switch record, silent auth locked ones are
     *        allowed to publish and the locked-on record is lazily written.
     *
     * @param bundleOption Indicates the target bundle.
     * @param allowed Indicates the resolved publish permission.
     * @return Returns true when the silent auth policy handled the case, false otherwise.
     */
    bool ResolveSilentAuthBundleNotExist(const sptr<NotificationBundleOption> &bundleOption, bool &allowed);

    static ErrCode CheckSpecialCallerAndResolveTarget(
        const sptr<NotificationBundleOption> &bundleOption, sptr<NotificationBundleOption> &targetBundle);

    ErrCode CheckSpecialBundleSwitchAllowed(const sptr<NotificationBundleOption> &bundleOption,
        const sptr<NotificationBundleOption> &targetBundle, int32_t userId, bool &allowed);

    void ForceEnableSilentAuthBundles(const std::vector<std::string> &bundleList, int32_t userId);

    void ForceEnableSilentAuthBundleInstance(
        const std::string &bundleName, int32_t uid, int32_t appIndex);

    ErrCode ForceEnableSilentAuthBundle(const sptr<NotificationBundleOption> &bundleOption);

    void PublishSilentAuthChangeEvent(int32_t userId);

    ErrCode GetNotificationSwitchLimitedBundlesInner(
        int32_t userId, std::map<std::string, bool> &switchLimited);

    void CollectSilentAuthSwitchLimited(const NotificationSilentAuth &silentAuthInfo,
        int32_t userId, std::map<std::string, bool> &switchLimited);

    void CollectDisabledBundles(int32_t userId, std::map<std::string, bool> &switchLimited);

    void CollectSilentAuthBundleNames(int32_t userId, std::vector<std::string> &bundleList);

    bool GetSilentAuthBundleSwitchEnabled(const std::string &bundleName, int32_t userId);

    void SetAndPublishSubscriberExistFlag(const std::string& deviceType, bool existFlag);
    static sptr<NotificationBundleOption> GenerateBundleOption();
    static sptr<NotificationBundleOption> GenerateValidBundleOption(
        const sptr<NotificationBundleOption> &bundleOption);
    static std::vector<sptr<NotificationBundleOption>> ResolveBundleOptionUids(
        const std::vector<sptr<NotificationBundleOption>> &bundleOptions);
    void UpdateCloneBundleInfoForRingtone(NotificationRingtoneInfo ringtoneInfo, int32_t userId,
        const sptr<NotificationBundleOption> bundle, const NotificationCloneBundleInfo cloneBundleInfo);

    /**
     * @brief set rule of generate hashCode.
     *
     * @param type generate hashCode.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SetHashCodeRule(const uint32_t type) override;
    ErrCode SetHashCodeRule(const uint32_t type, const int32_t userId) override;

    AnsStatus AtomicServicePublish(const sptr<NotificationRequest> &request);

    ErrCode SetDefaultSlotForBundle(const sptr<NotificationBundleOption> &bundleOption,
        int32_t slotTypeInt, bool enabled, bool isForceControl) override;

    ErrCode SetCheckConfig(int32_t response, const std::string& requestId, const std::string& key,
        const std::string& value) override;

    ErrCode GetLiveViewConfig(const std::vector<std::string>& bundleList) override;

    ErrCode SetRingtoneInfoByBundle(const sptr<NotificationBundleOption> &bundle,
        const sptr<NotificationRingtoneInfo> &ringtoneInfo) override;

    ErrCode GetRingtoneInfoByBundle(const sptr<NotificationBundleOption> &bundle,
        sptr<NotificationRingtoneInfo> &ringtoneInfo) override;

    ErrCode ProxyForUnaware(const std::vector<int32_t>& uidList, bool isProxy) override;

    ErrCode NotificationExtensionSubscribe(
        const std::vector<sptr<NotificationExtensionSubscriptionInfo>>& infos) override;

    ErrCode NotificationExtensionSubscribe(int32_t priorityStrategy) override;

    ErrCode NotificationExtensionUnsubscribe() override;

    ErrCode GetSubscribeInfo(std::vector<sptr<NotificationExtensionSubscriptionInfo>>& infos) override;

    ErrCode GetAllSubscriptionBundles(std::vector<sptr<NotificationBundleOption>>& bundles) override;

    ErrCode IsUserGranted(bool& isEnabled) override;

    ErrCode GetUserGrantedState(const sptr<NotificationBundleOption>& targetBundle, bool& enabled) override;

    ErrCode SetUserGrantedState(const sptr<NotificationBundleOption>& targetBundle, bool enabled) override;

    ErrCode GetUserGrantedEnabledBundles(const sptr<NotificationBundleOption>& targetBundle,
        std::vector<sptr<NotificationBundleOption>>& enabledBundles) override;

    ErrCode GetUserGrantedEnabledBundlesForSelf(std::vector<sptr<NotificationBundleOption>>& bundles) override;

    ErrCode SetUserGrantedBundleState(const sptr<NotificationBundleOption>& targetBundle,
        const std::vector<sptr<NotificationBundleOption>>& enabledBundles, bool enabled) override;

    ErrCode GetUserGrantedBundleIcon(
        const std::string& bundleName, sptr<NotificationBundleIconInfo>& bundleIcon) override;

    ErrCode DisableUserGrantedByBundle(const sptr<NotificationBundleOption>& bundle) override;

    ErrCode ValidateExtensionBundleOption(sptr<NotificationBundleOption> &bundleOption);
    ErrCode CanOpenSubscribeSettings() override;

    void SendDialogClickHiSysEvent(const sptr<NotificationBundleOption> &bundleOption,
        bool enabled);

    ErrCode GetNotificationSwitch(const sptr<NotificationBundleOption> &bundleOption,
        int32_t &state) override;

    /**
     * @brief Remove common live view notification
     *
     * @param pid Process id.
     */
    void RemoveCommonLiveViewNotification(const int32_t pid);
    void SnoozeNotificationConsumed(const std::shared_ptr<NotificationRecord> &record);
    std::shared_ptr<NotificationRecord> CreateSnoozeConsumedRecord(
        const std::shared_ptr<NotificationRecord> &record);
    void RecomputeSnoozeRecordFlags(const std::shared_ptr<NotificationRecord> &recordNew);
    bool IsSnoozeNotificationFromSa(const sptr<NotificationRequest> &request);
    bool IsSnoozeNotificationFromIndirectProxy(const sptr<NotificationRequest> &request);
    bool IsSnoozeNotificationFromAgentController(const sptr<NotificationRequest> &request);
    bool IsCanRecoverSnooze(const std::shared_ptr<NotificationRecord> &record);
    void DeleteSnoozeNotificationFromDB(const std::shared_ptr<NotificationRecord> &record);
    bool SetEncryptToDB(const NotificationRequestDb &requestDb);
    void TriggerSnoozeDelay();
    void InsertsnoozeDelayTimer(const std::shared_ptr<NotificationRecord> &record);
    void CreateSnoozeTimer();
    bool StartSnoozeTimer();
    int64_t GetEarliestTriggerTime();
    void CheckSnoozeTimer();
    void SetNextSnoozeTimer(int64_t currentTime);
    void RemoveAllFromSnoozeDelayList(const sptr<NotificationBundleOption> &bundle);
    void RemoveAllFromSnoozeDelayListByUser(int32_t userId);
    bool IsSetSnooze(const std::string &key);
protected:
    /**
     * @brief Query whether there is a agent relationship between the two apps.
     *
     * @param agentBundleName The bundleName of the agent app.
     * @param sourceBundleName The bundleName of the source app.
     * @return Returns true if There is an agent relationship; returns false otherwise.
     */
    bool IsAgentRelationship(const std::string &agentBundleName, const std::string &sourceBundleName);

public:
    void TriggerLiveViewSwitchCheck(int32_t userId);
    bool CheckApiCompatibility(const sptr<NotificationBundleOption> &bundleOption);
    ErrCode SetDefaultNotificationEnabled(
        const sptr<NotificationBundleOption> &bundleOption, bool enabled);
    ErrCode RemoveNotificationBySlot(const sptr<NotificationBundleOption> &bundleOption,
        const sptr<NotificationSlot> &slot, const int reason);
    bool PublishSlotChangeCommonEvent(const sptr<NotificationBundleOption> &bundleOption);
    ErrCode PublishExtensionServiceStateChange(NotificationConstant::EventCodeType eventCode,
        const sptr<NotificationBundleOption> &bundleOption, bool state,
        const std::vector<sptr<NotificationBundleOption>> &enabledBundles = {});
    void ReportRingtoneChanged(const sptr<NotificationBundleOption> &bundleOption,
        const sptr<NotificationRingtoneInfo> &ringtoneInfo, NotificationConstant::RingtoneReportType reportType);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    void InitDistributeCallBack();
#endif
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED
    bool TryStartExtensionSubscribeService();
    void RecoverPrioritySubscriptions(const std::vector<sptr<NotificationBundleOption>> &bundles);
    void ClassifyExtensionBundles(
        const std::vector<sptr<NotificationBundleOption>> &bundles,
        std::vector<sptr<NotificationBundleOption>> &priorityBundles,
        std::vector<sptr<NotificationBundleOption>> &normalBundles);
    bool IsPriorityBundle(const sptr<NotificationBundleOption> &bundle);
    void HandleBundleInstall(const sptr<NotificationBundleOption> &bundleOption);
    void HandleBundleUpdate(const sptr<NotificationBundleOption> &bundleOption);
    void HandleBundleUninstall(const sptr<NotificationBundleOption> &bundleOption);
    void OnBluetoothStateChanged(const int status);
    void OnBluetoothPairedStatusChanged(const OHOS::Bluetooth::BluetoothRemoteDevice &device, int state);
#endif
    void GetCachedNotificationExtensionBundles(std::vector<sptr<NotificationBundleOption>> &extensionBundles);
    ErrCode SetBundlePriorityConfigInner(const sptr<NotificationBundleOption> &bundleOption, const std::string &value);
    ErrCode SetPriorityEnabledByBundleInner(
        const sptr<NotificationBundleOption> &bundleOption, const int32_t enableStatusInt);
    ErrCode SetPriorityEnabledInner(const bool enabled);
    ErrCode SetPriorityIntelligentEnabledInner(const NotificationConstant::SWITCH_STATE enableStatus);
    ErrCode SetPriorityEnabledByBundlesInner(
        const std::map<sptr<NotificationBundleOption>, NotificationConstant::SWITCH_STATE> &priorityEnable);
    ErrCode SetPriorityStrategyByBundlesInner(const std::map<sptr<NotificationBundleOption>, int64_t> &strategies);
    /**
     * @brief Schedules one orphan cache sweep onto notificationSvrQueue_ (any queue
     *        context, in-flight deduplicated): the sweep removes every classification
     *        cache entry (and priority degrade registration) whose notification no
     *        longer exists.
     */
    void ScheduleOrphanClassificationSweep();

#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    /**
     * @brief Degrades one notification on notificationSvrQueue_ (the caller must
     *        guarantee the queue context): degrades the cached request and the
     *        classification triple to the terminal and notifies subscribers.
     *
     * @param key Indicates the key of the notification to degrade.
     * @return Returns true if the notification record exists; false means a
     *         defensive cleanup scenario.
     */
    bool ProcessPriorityDegradeOnQueue(const std::string &key);

    /**
     * @brief External entry of ProcessPriorityDegradeOnQueue: wraps it with a
     *        synchronous submit onto notificationSvrQueue_ for callers outside the
     *        server queue.
     *
     * @param key Indicates the key of the notification to degrade.
     * @return Returns true if the notification record exists; false means a
     *         defensive cleanup scenario.
     */
    bool ProcessPriorityDegrade(const std::string &key);
#endif
    void GetRequestsFromNotification(
        const std::vector<sptr<Notification>> &notifications, std::vector<sptr<NotificationRequest>> &requests);
    ErrCode SetNotDisturbEnableState(int32_t userId, bool& isDoNotDisturbEnabled);
    ErrCode SetNotDisturbWhiteList(int32_t userId);
    void RefreshNotDisturbEnableState();
    void RefreshNotDisturbWhiteList();
    ErrCode SetNotificationSwitch(const std::string &switchName,
        bool state, const int32_t userId) override;

    ErrCode GetNotificationSwitch(const std::string &switchName,
        const int32_t userId, int32_t &state) override;
private:
    struct RecentInfo {
        std::list<std::shared_ptr<RecentNotification>> list;
        size_t recentCount = 16;
    };

    enum UploadStatus {
        CREATE,
        FIRST_UPDATE_TIME_OUT,
        CONTINUOUS_UPDATE_TIME_OUT,
        END,
        FINISH
    };

    struct SoundPermissionInfo {
        std::set<std::string> bundleName_;
        std::atomic<bool> needUpdateCache_ = true;
        bool allPackage_ = false;
        ffrt::mutex dbMutex_;
    };

    enum ContactPolicy {
        FORBID_EVERYONE = 1,
        ALLOW_EVERYONE = 2,
        ALLOW_EXISTING_CONTACTS = 3,
        ALLOW_FAVORITE_CONTACTS = 4,
        ALLOW_SPECIFIED_CONTACTS = 5,
        FORBID_SPECIFIED_CONTACTS = 6,
    };

    AdvancedNotificationService();

#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    /**
     * @brief Build the degrade callback payload: a private copy of the cached
     *        request (after the landing points) instead of the shared record one.
     *
     * @param key Indicates the key of the notification being degraded.
     * @param cacheRequest Indicates the cached request after the landing points.
     * @return Returns the payload notification; null on allocation failure.
     */
    sptr<Notification> BuildDegradeNotification(
        const std::string &key, const sptr<NotificationRequest> &cacheRequest);

    /**
     * @brief Notify the subscribers of a finished degrade; skips the callback when
     *        both carriers already reflect OTHER, otherwise dispatches the payload
     *        of BuildDegradeNotification through the system update chain.
     *
     * @param key Indicates the key of the degraded notification.
     * @param cacheRequest Indicates the cached request after the landing points.
     * @param oldPriorityType Indicates the priority type captured before the degrade.
     * @param cachedClassification Indicates the classification sent to the
     * subscribers, null when none was cached.
     */
    void NotifyDegradeUpdate(const std::string &key, const sptr<NotificationRequest> &cacheRequest,
        const std::string &oldPriorityType,
        const sptr<NotificationClassification> &cachedClassification);
#endif

    /**
     * @brief Orphan cache sweep body (notificationSvrQueue_ context): removes every
     *        classification cache entry (and priority degrade registration) whose
     *        key is not among the live notifications.
     */
    void CleanOrphanClassificationCacheOnQueue();

    /**
     * @brief Set whether to allow the specified bundle to send notifications.
     *
     * @param bundleOption Indicates the NotificationBundleOption object.
     * @param enabled Indicates the flag that allows notification to be pulished.
     * @param updateUnEnableTime Indicates whether update the unenable time.
     * @param isSystemCall Indicates whether set by system.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SetNotificationsEnabledForSpecialBundleImpl(
        const std::string &deviceId, const sptr<NotificationBundleOption> &bundleOption, bool enabled,
        bool updateUnEnableTime = true, bool isSystemCall = false);

    static NotificationConstant::SWITCH_STATE ResolveEnableSwitchState(bool enabled, bool isSystemCall);

    ErrCode CheckSilentAuthDisableProhibited(const sptr<NotificationBundleOption> &bundle,
        const sptr<NotificationBundleOption> &bundleOption, bool enabled, bool isSystemCall,
        HaMetaMessage &message);

    void StartFilters();
    void StopFilters();
    AnsStatus Filter(const std::shared_ptr<NotificationRecord> &record, bool isRecover = false);
    ErrCode CheckPublishPreparedNotification(const std::shared_ptr<NotificationRecord> &record, bool isSystemApp);
    void AddToNotificationList(const std::shared_ptr<NotificationRecord> &record);
    void AddToDelayNotificationList(const std::shared_ptr<NotificationRecord> &record);
    ErrCode CheckCommonLiveViewRights(const sptr<NotificationRequest> &request);
    ErrCode UpdateInNotificationList(const std::shared_ptr<NotificationRecord> &record);
    void UpdateInDelayNotificationList(const std::shared_ptr<NotificationRecord> &record);
    ErrCode AssignToNotificationList(const std::shared_ptr<NotificationRecord> &record, bool isRecover = false);
    ErrCode RemoveFromNotificationList(const sptr<NotificationBundleOption> &bundleOption,
        NotificationKey notificationKey, sptr<Notification> &notification, int32_t removeReason,
        bool isCancel = false);
    ErrCode RemoveFromNotificationList(const std::string &key, sptr<Notification> &notification,
        bool isCancel, int32_t removeReason);
    ErrCode RemoveMatchedNotificationRecord(const std::shared_ptr<NotificationRecord> &record,
        sptr<Notification> &notification, int32_t removeReason, bool isCancel);
    ErrCode RemoveFromNotificationListForDeleteAll(const std::string &key,
        const int32_t &userId, sptr<Notification> &notification, bool removeAll = false);
    bool RemoveFromDelayedNotificationList(const sptr<NotificationBundleOption> &bundleOption,
        const NotificationKey &notificationKey);
    bool RemoveFromDelayedNotificationList(const std::string &key);
    std::shared_ptr<NotificationRecord> GetFromNotificationList(const std::string &key);
    std::shared_ptr<NotificationRecord> GetFromNotificationListByAtomicServiceKey(
        const sptr<NotificationRequest> &request);
    std::shared_ptr<NotificationRecord> GetFromNotificationList(const int32_t ownerUid, const int32_t notificationId);
    std::shared_ptr<NotificationRecord> GetFromDelayedNotificationList(
        const int32_t ownerUid, const int32_t notificationId);
    std::vector<sptr<Notification>> GetAllNotification();
    std::vector<sptr<Notification>> GetNotificationsByBundle(const sptr<NotificationBundleOption> &bundleOption);
    std::vector<std::string> GetNotificationKeys(const sptr<NotificationBundleOption> &bundleOption);
    std::vector<std::string> GetNotificationKeysByBundle(const sptr<NotificationBundleOption> &bundleOption);
    bool IsNotificationExists(const std::string &key);
    void SortNotificationList();
    static bool NotificationCompare(
        const std::shared_ptr<NotificationRecord> &first, const std::shared_ptr<NotificationRecord> &second);
    ErrCode PublishInNotificationList(const std::shared_ptr<NotificationRecord> &record);

    sptr<NotificationSortingMap> GenerateSortingMap();
#ifdef ANM_SUPPORT_DUMP
    std::string TimeToString(int64_t time);
    void ExtendDumpForFlags(std::shared_ptr<NotificationFlags>, std::stringstream &stream);
    ErrCode ActiveNotificationDump(const std::string& bundle, int32_t userId, int32_t recvUserId,
        std::vector<std::string> &dumpInfo);
    ErrCode RecentNotificationDump(const std::string& bundle, int32_t userId, int32_t recvUserId,
        std::vector<std::string> &dumpInfo);
#endif
    void AddToTriggerNotificationList(const std::shared_ptr<NotificationRecord> &record);
    void ProcForDeleteGeofenceLiveView(const std::shared_ptr<NotificationRecord> &record);
    ErrCode OnNotifyDelayedNotification(const PublishNotificationParameter &parameter);
    ErrCode UpdateTriggerNotification(PublishNotificationParameter parameter);
    ErrCode ParseGeofenceNotificationFromDb(const std::string &value, PublishNotificationParameter &requestDb);
    ErrCode ClearAllGeofenceNotificationRequests(const int32_t &userId);
    void FindGeofenceNotificationRecordByKey(const std::string &key,
        std::vector<std::shared_ptr<NotificationRecord>> &outRecord);
    void FindGeofenceNotificationRecordByTriggerKey(const std::string &key,
        std::shared_ptr<NotificationRecord> &outRecord);
    void FindNotificationRecordByKey(const std::string &key, std::shared_ptr<NotificationRecord> &outRecord);
    ErrCode RecoverGeofenceLiveViewFromDb(int32_t userId);
    // dropPersistedSystemLiveView: the recovery was triggered by USER_SWITCHED, so the db row of a
    // recovered system live view is dropped right after the record is restored to memory.
    void ProcessRecoveryEntry(const std::vector<NotificationRequestDb> &requestsdb, size_t index,
        std::vector<std::string> &keys, bool dropPersistedSystemLiveView = false);
    void StartRecoveryTimers(const NotificationRequestDb &requestObj,
        const std::shared_ptr<NotificationRecord> &record);
    bool RecoverLiveViewForUser(int32_t userId, bool dropPersistedSystemLiveView = false);
    void RecoverLiveViewFromDbInner(int32_t userId, bool dropPersistedSystemLiveView);
    ErrCode SetGeofenceTriggerTimer(const std::shared_ptr<NotificationRecord> &record);
    void CancelGeofenceTriggerTimer(const std::shared_ptr<NotificationRecord> &record);
    ErrCode StartGeofenceTriggerTimer(const std::shared_ptr<NotificationRecord> &record,
        int64_t expiredTimePoint, const int32_t reason);
    ErrCode CheckGeofenceNotificationRequest(const sptr<NotificationRequest> &request,
        const sptr<NotificationBundleOption> &bundleOption);
    void UpdateTriggerRequest(sptr<NotificationRequest> &request);
    void RemoveTriggerNotificationListByTriggerKey(std::string triggerKey);
    ErrCode CheckTriggerNotificationRequest(const sptr<NotificationRequest> &request);
    int32_t SetTriggerNotificationRequestToDb(const PublishNotificationParameter &requestDb);
    int32_t GetBatchNotificationRequestsFromDb(std::vector<PublishNotificationParameter> &requests,
        int32_t userId = -1);
    void UpdateTriggerRecord(std::shared_ptr<NotificationRecord> oldRecord,
        std::shared_ptr<NotificationRecord> newRecord);
    ErrCode TriggerNotificationRecordFilter(const std::shared_ptr<NotificationRecord> &record);
    void ExecuteCancelGroupCancelFromTriggerNotificationList(const sptr<NotificationBundleOption>& bundleOption,
        const std::string &groupName);
    AnsStatus PublishPreparedNotificationInner(const PublishNotificationParameter &parameter);
    void RemoveFromTriggerNotificationList(const sptr<NotificationBundleOption> &bundleOption,
        NotificationKey notificationKey);
    ErrCode CheckSwitchStatus(const sptr<NotificationRequest> &request,
        const sptr<NotificationBundleOption> &bundleOption);
    ErrCode CheckGeofenceNotificationRequestLiveViewStatus(const sptr<NotificationRequest> &request);
    void DeleteAllByUserStoppedFromTriggerNotificationList(std::string key, int32_t userId);
    void RemoveFromTriggerNotificationListByAccountLogout(int32_t userId);
    void RemoveFromDelayNotificationListByAccountLogout(int32_t userId);
    void RemoveFromSnoozeDelayListByAccountLogout(int32_t userId);
    void ExecuteRemoveNotificationFromTriggerNotificationList(const sptr<NotificationBundleOption> &bundle,
        int32_t notificationId, const std::string &label);
    void RemoveGroupByBundleFromTriggerNotificationList(const sptr<NotificationBundleOption> &bundle,
        const std::string &groupName);
    ErrCode GetDelayedNotificationParameterByTriggerKey(const std::string &triggerKey,
        PublishNotificationParameter &parameter, std::shared_ptr<NotificationRecord> &record);
    ErrCode CheckLiveViewPendingCreateLiveViewStatus(const sptr<NotificationRequest> &request);
    ErrCode CheckLiveViewPendingEndLiveViewStatus(const sptr<NotificationRequest> &request);
    ErrCode OnNotifyDelayedNotificationInner(const PublishNotificationParameter &parameter,
        const std::shared_ptr<NotificationRecord> &record);
    void GeneratePublishNotificationParameter(const sptr<NotificationRequest> &request,
        const sptr<NotificationBundleOption> &bundleOption, bool isUpdateByOwner,
        PublishNotificationParameter &parameter);
    bool IsGeofenceNotificationRequest(const sptr<NotificationRequest> &request);
    bool IsExistsGeofence(const sptr<NotificationRequest> &request);
    void RemoveAllNotificationsByBundleNameFromTriggerNotificationList(
        const std::string &bundleName);
    void RemoveFromTriggerNotificationList(const std::string &key);
    void RemoveForDeleteAllFromTriggerNotificationList(const std::string &key, int32_t userId);
    void CancelContinuousTaskNotificationFromTriggerNotificationList(const std::string &label, int32_t notificationId,
        int32_t uid);
    std::shared_ptr<NotificationRecord> GetRecordFromTriggerNotificationList(const GetRecordParameter &parameter);
    void RemoveNtfBySlotFromTriggerNotificationList(const sptr<NotificationBundleOption> &bundle,
        const sptr<NotificationSlot> &slot);
#ifdef ANM_SUPPORT_DUMP
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    ErrCode DistributedNotificationDump(const std::string& bundle, int32_t userId, int32_t recvUserId,
        std::vector<std::string> &dumpInfo);
#endif
    ErrCode SetRecentNotificationCount(const std::string arg);
#endif
    void UpdateRecentNotification(sptr<Notification> &notification, bool isDelete, int32_t reason);

    void AdjustDateForDndTypeOnce(int64_t &beginDate, int64_t &endDate);
    AnsStatus PrepareNotificationRequest(const sptr<NotificationRequest> &request);
    AnsStatus PrepareContinuousTaskNotificationRequest(const sptr<NotificationRequest> &request, const int32_t &uid);

    void TriggerRemoveWantAgent(const sptr<NotificationRequest> &request, int32_t removeReason, bool isThirdParty);

    ErrCode IsAllowedNotifySelf(const sptr<NotificationBundleOption> &bundleOption, bool &allowed);

    ErrCode SetNotificationRemindType(sptr<Notification> notification, bool isLocal);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    std::vector<std::string> GetLocalNotificationKeys(const sptr<NotificationBundleOption> &bundleOption);
    NotificationConstant::RemindType GetRemindType();
    ErrCode DoDistributedPublish(
        const sptr<NotificationBundleOption> bundleOption, const std::shared_ptr<NotificationRecord> record);
    ErrCode DoDistributedDelete(
        const std::string deviceId, const std::string bundleName, const sptr<Notification> notification);
    void GetDistributedInfo(const std::string &key, std::string &deviceId, std::string &bundleName);
    bool CheckDistributedNotificationType(const sptr<NotificationRequest> &request);
    void OnDistributedPublish(
        const std::string &deviceId, const std::string &bundleName, sptr<NotificationRequest> &request);
    void OnDistributedUpdate(
        const std::string &deviceId, const std::string &bundleName, sptr<NotificationRequest> &request);
    void OnDistributedDelete(
        const std::string &deviceId, const std::string &bundleName, const std::string &label, int32_t id);
    static ErrCode GetDistributedEnableInApplicationInfo(
        const sptr<NotificationBundleOption> bundleOption, bool &enable);
    bool CheckPublishWithoutApp(const int32_t userId, const sptr<NotificationRequest> &request);
#endif

    void ClearOverTimeRingToneInfo();
    void ClearRingtoneByApplication(int32_t userId, const std::vector<NotificationRingtoneInfo> cloneRingtoneInfos);
    ErrCode SetDoNotDisturbDateByUser(const int32_t &userId, const sptr<NotificationDoNotDisturbDate> &date);
    ErrCode GetDoNotDisturbDateByUser(const int32_t &userId, sptr<NotificationDoNotDisturbDate> &date);
    ErrCode GetHasPoppedDialog(const sptr<NotificationBundleOption> bundleOption, bool &hasPopped);
    static ErrCode GetAppTargetBundle(const sptr<NotificationBundleOption> &bundleOption,
        sptr<NotificationBundleOption> &targetBundle);
    void ReportInfoToResourceSchedule(const int32_t userId, const std::string &bundleName);
#ifdef ANM_SUPPORT_DUMP
    int Dump(int fd, const std::vector<std::u16string> &args) override;
    void GetDumpInfo(const std::vector<std::u16string> &args, std::string &result);
#endif

    static void SendSubscribeHiSysEvent(int32_t pid, int32_t uid, const sptr<NotificationSubscribeInfo> &info,
        ErrCode errCode);
    static void SendUnSubscribeHiSysEvent(int32_t pid, int32_t uid, const sptr<NotificationSubscribeInfo> &info);
    void SendPublishHiSysEvent(const sptr<NotificationRequest> &request, ErrCode errCode);
    void SendCancelHiSysEvent(int32_t notificationId, const std::string &label,
        const sptr<NotificationBundleOption> &bundleOption, ErrCode errCode);
    void SendRemoveHiSysEvent(int32_t notificationId, const std::string &label,
        const sptr<NotificationBundleOption> &bundleOption, ErrCode errCode);
    void SendEnableNotificationHiSysEvent(const sptr<NotificationBundleOption> &bundleOption, bool enabled,
        ErrCode errCode);
    void SendEnableNotificationSlotHiSysEvent(const sptr<NotificationBundleOption> &bundleOption,
        const NotificationConstant::SlotType &slotType, bool enabled, ErrCode errCode);
    void SendFlowControlOccurHiSysEvent(const std::shared_ptr<NotificationRecord> &record);
    void SendLiveViewUploadHiSysEvent(const std::shared_ptr<NotificationRecord> &record, int32_t uploadStatus);

    ErrCode SetRequestBundleInfo(const sptr<NotificationRequest> &request, int32_t uid, std::string &bundle);
    AnsStatus ResolveCreatorUserId(const sptr<NotificationRequest> &request);
    AnsStatus PrePublishNotificationBySa(const sptr<NotificationRequest> &request, int32_t uid, std::string &bundle);
    AnsStatus PrePublishRequest(const sptr<NotificationRequest> &request);
    AnsStatus PublishNotificationBySa(const sptr<NotificationRequest> &request);
    bool IsNeedPushCheck(const sptr<NotificationRequest> &request);
    void FillExtraInfoToJson(const sptr<NotificationRequest> &request,
        sptr<NotificationCheckRequest> &checkRequest, nlohmann::json &jsonObject);
    void CreatePushCheckJson(const sptr<NotificationRequest> &request,
        sptr<NotificationCheckRequest> &checkRequest, nlohmann::json &jsonObject);
    AnsStatus PushCheck(const sptr<NotificationRequest> &request);
    uint64_t StartAutoDelete(const std::shared_ptr<NotificationRecord> &record,
        int64_t deleteTimePoint, int32_t reason);
    void TriggerAutoDelete(const std::string &hashCode, int32_t reason);
    void SendNotificationsOnCanceled(std::vector<sptr<Notification>> &notifications,
        const sptr<NotificationSortingMap> &notificationMap, int32_t deleteReason);
    void SetAgentNotification(sptr<NotificationRequest>& notificationRequest, std::string& bundleName);
    ErrCode IsAllowedNotifyForBundle(const sptr<NotificationBundleOption> &bundleOption, bool &allowed);
    static bool GetBundleInfoByNotificationBundleOption(
        const sptr<NotificationBundleOption> &bundleOption, AppExecFwk::BundleInfo &bundleInfo);

    ErrCode GetTargetRecordList(const int32_t uid, const int32_t pid, NotificationConstant::SlotType slotType,
        NotificationContent::Type contentType, std::vector<std::shared_ptr<NotificationRecord>>& recordList);
    ErrCode GetCommonTargetRecordList(const int32_t uid, NotificationConstant::SlotType slotType,
        NotificationContent::Type contentType, std::vector<std::shared_ptr<NotificationRecord>>& recordList);
    ErrCode RemoveNotificationFromRecordList(const std::vector<std::shared_ptr<NotificationRecord>>& recordList);
    ErrCode OnSubscriberAdd(const std::shared_ptr<NotificationSubscriberManager::SubscriberRecord> &record,
        const int32_t userId);
    void ReplayRecoveredNotifications(const int32_t userId);
    ErrCode OnSubscriberAddWithSilentReplay(
        const std::shared_ptr<NotificationSubscriberManager::SubscriberRecord> &record);
    bool IsLiveViewCanRecover(const sptr<NotificationRequest> request);
    bool IsCanRecoverCommon(const sptr<NotificationRequest> request);
    // Only db-recovered system live views are transient: hidden from subscriber replay and
    // app-facing batch queries. App-published system live views are not transient (issue #4574).
    static bool IsTransientLiveView(const std::shared_ptr<NotificationRecord> &record);
    AnsStatus FillNotificationRecord(const NotificationRequestDb &requestdbObj,
        std::shared_ptr<NotificationRecord> record);
    static int32_t SetNotificationRequestToDb(const NotificationRequestDb &requestDb);
    static int32_t SetNotificationRequestToDbCommon(const NotificationRequestDb &requestDb);
    static int32_t SetNormalNotificationRequestToDb(const NotificationRequestDb &requestDb);
    static bool IsSystemLiveViewPersistCoalesced(const sptr<NotificationRequest> &request);
    static void FinalizeLiveViewDbWrite(const sptr<NotificationRequest> &request);
    static int32_t GetBatchNotificationRequestsFromDb(std::vector<NotificationRequestDb> &requests,
        int32_t userId = -1, std::vector<std::string> *removedBaseKeys = nullptr);
    static int32_t DoubleDeleteNotificationFromDb(const std::string &key,
        const std::string &secureKey, const int32_t userId);
    static int32_t DeleteNotificationRequestFromDb(const std::string &key, const int32_t userId);
    void CancelTimer(uint64_t timerId);
    void BatchCancelTimer(std::vector<uint64_t> timerIds);
    ErrCode UpdateNotificationTimerInfo(const std::shared_ptr<NotificationRecord> &record);
    ErrCode SetFinishTimer(const std::shared_ptr<NotificationRecord> &record);
    ErrCode StartFinishTimer(const std::shared_ptr<NotificationRecord> &record,
        int64_t expireTimePoint, const int32_t reason);
    void CancelFinishTimer(const std::shared_ptr<NotificationRecord> &record);
    ErrCode SetUpdateTimer(const std::shared_ptr<NotificationRecord> &record);
    ErrCode StartUpdateTimer(const std::shared_ptr<NotificationRecord> &record,
        int64_t expireTimePoint, const int32_t reason);
    void CancelUpdateTimer(const std::shared_ptr<NotificationRecord> &record);
    void StartArchiveTimer(const std::shared_ptr<NotificationRecord> &record);
    void CancelArchiveTimer(const std::shared_ptr<NotificationRecord> &record);
    ErrCode StartAutoDeletedTimer(const std::shared_ptr<NotificationRecord> &record);
    void ProcForDeleteLiveView(const std::shared_ptr<NotificationRecord> &record);
    void ProcForDeleteNotificationFromDb(const std::shared_ptr<NotificationRecord> &record);
    void DeleteNotificationFromDb(const std::shared_ptr<NotificationRecord> &record,
        const int32_t removeReason, const bool isCancel);
    void QueryDoNotDisturbProfile(const int32_t &userId, std::string &enable, std::string &profileId);
    void QueryIntelligentExperienceEnable(const int32_t &userId, std::string &enable);
    void CheckDoNotDisturbProfile(const std::shared_ptr<NotificationRecord> &record);
    void ReportDoNotDisturbModeChanged(const int32_t &userId, std::string &enable);
    ErrCode CheckCommonParams();
    std::shared_ptr<NotificationRecord> GetRecordFromNotificationList(
        int32_t notificationId, int32_t uid, const std::string &label, const std::string &bundleName, int32_t userId);
    std::shared_ptr<NotificationRecord> MakeNotificationRecord(
        const sptr<NotificationRequest> &request, const sptr<NotificationBundleOption> &bundleOption);
    void FillActionButtons(const sptr<NotificationRequest> &request);
    ErrCode IsAllowedGetNotificationByFilter(const std::shared_ptr<NotificationRecord> &record,
        const sptr<NotificationBundleOption> &bundleOption);
    ErrCode FillRequestByKeys(const sptr<NotificationRequest> &oldRequest,
        const std::vector<std::string> extraInfoKeys, sptr<NotificationRequest> &newRequest);
    ErrCode IsAllowedRemoveSlot(const sptr<NotificationBundleOption> &bundleOption,
        const NotificationConstant::SlotType &slotType);
    void HandleBadgeEnabledChanged(const sptr<NotificationBundleOption> &bundleOption, bool enabled);
    ErrCode CheckBundleOptionValid(sptr<NotificationBundleOption> &bundleOption);
    sptr<NotificationBundleOption> GenerateValidBundleOptionV2(const sptr<NotificationBundleOption> &bundleOption);
    sptr<NotificationBundleOption> GenerateValidBundleOptionV3(const sptr<NotificationBundleOption> &bundleOption);
    ErrCode GetBundleVersionCode(const sptr<NotificationBundleOption> &bundleOption, uint32_t &versionCode);
    bool IsNeedNotifyConsumed(const sptr<NotificationRequest> &request);
    AnsStatus AddRecordToMemory(const std::shared_ptr<NotificationRecord> &record,
        bool isSystemApp, bool isUpdateByOwner, const bool isAgentController);
    ErrCode DuplicateMsgControl(const sptr<NotificationRequest> &request);
    ErrCode DuplicateMsgControlBySa(const sptr<NotificationRequest> &request);
    void RemoveExpiredUniqueKey();
    void RemoveExpiredDistributedUniqueKey();
    void RemoveExpiredLocalUniqueKey();
    bool IsDuplicateMsg(const std::list<std::pair<std::chrono::system_clock::time_point, std::string>> &msglist,
        const std::string &key);
    void DeleteDuplicateMsgs(const sptr<NotificationBundleOption> &bundleOption);
    ErrCode PublishRemoveDuplicateEvent(const std::shared_ptr<NotificationRecord> &record);
    std::vector<AppExecFwk::BundleInfo> GetBundlesOfActiveUser();
    ErrCode UpdateSlotAuthInfo(const std::shared_ptr<NotificationRecord> &record);
    void FillLockScreenPicture(const sptr<NotificationRequest> &newRequest,
        const sptr<NotificationRequest> &oldRequest);
    static ErrCode SetLockScreenPictureToDb(const sptr<NotificationRequest> &request);
    static ErrCode GetLockScreenPictureFromDb(NotificationRequest *request);
    void RemoveDoNotDisturbProfileTrustList(const sptr<NotificationBundleOption> &bundleOption);
    void RemoveDoNotDisturbProfileTrustList(const sptr<NotificationBundleOption> &bundleOption, const int32_t userId);
    AnsStatus AssignValidNotificationSlot(const std::shared_ptr<NotificationRecord> &record,
        const sptr<NotificationBundleOption> &bundleOption);
    ErrCode UpdateSlotReminderModeBySlotFlags(const sptr<NotificationBundleOption> &bundle, uint32_t slotFlags,
        int32_t notificationType = static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::NOTIFICATION));
        bool VerifyCloudCapability(const int32_t &uid, const std::string &capability);
    ErrCode CheckSoundPermission(const sptr<NotificationRequest> &request,
        sptr<NotificationBundleOption> &bundleOption);
    void GenerateSlotReminderMode(const sptr<NotificationSlot> &slot, const sptr<NotificationBundleOption> &bundle,
        bool isSpecifiedSlot = false, uint32_t defaultSlotFlags = DEFAULT_SLOT_FLAGS);
    sptr<NotificationSlot> PrepareNotificationSlot(const sptr<NotificationRequest> &request,
        const sptr<NotificationBundleOption> &bundleOption);
    bool IsUpdateSystemLiveviewByOwner(const sptr<NotificationRequest> &request);
    bool IsSaCreateSystemLiveViewAsBundle(const std::shared_ptr<NotificationRecord> &record, int32_t ipcUid);
    ErrCode SaPublishSystemLiveViewAsBundle(const std::shared_ptr<NotificationRecord> &record);
    bool IsNotificationExistsInDelayList(const std::string &key);
    uint64_t StartDelayPublishTimer(const int32_t ownerUid, const int32_t notificationId, const uint32_t delayTime);
    ErrCode StartPublishDelayedNotification(const std::shared_ptr<NotificationRecord> &record);
    void StartPublishDelayedNotificationTimeOut(const int32_t ownerUid, const int32_t notificationId);
    AnsStatus UpdateRecordByOwner(const std::shared_ptr<NotificationRecord> &record, bool isSystemApp);
    ErrCode DeleteAllByUserInner(const int32_t &userId, int32_t reason, bool isAsync = false, bool removeAll = false);
    AnsStatus RemoveAllNotificationsInner(const sptr<NotificationBundleOption> &bundleOption, int32_t reason);
    void ExcuteRemoveAllNotificationsInner(const sptr<NotificationBundleOption> &bundleOption,
        const sptr<NotificationBundleOption> &bundle, int32_t &reason);
    void ExcuteRemoveAllNotificationsByBundleName(const std::string &bundleName, int32_t reason, int32_t userId);
    void GetRemoveListForRemoveAll(const sptr<NotificationBundleOption> &bundleOption,
        const sptr<NotificationBundleOption> &bundle, std::vector<std::shared_ptr<NotificationRecord>> &removeList);
    AnsStatus ValidRightsForCancelAsBundle(int32_t notificationId, int32_t &reason);
    ErrCode ExcuteRemoveNotification(const sptr<NotificationBundleOption> &bundle,
        int32_t notificationId, const std::string &label, int32_t &removeReason);
    ErrCode ExcuteRemoveNotificationAsAdmin(const std::string &hashCode);
    ErrCode ExcuteRemoveAllNotificationsAsAdmin(const int32_t userId);
    ErrCode CheckAdminRemoveProtected(const std::shared_ptr<NotificationRecord> &record, int32_t notificationId);
    ErrCode RemoveFromSnoozeDelayListAsAdmin(const std::string &key);
    void RemoveFromTriggerNotificationListByUserAsAdmin(int32_t userId);
    void GetRemoveListForRemoveAllAsAdmin(int32_t userId,
        std::vector<std::shared_ptr<NotificationRecord>> &removeList);
    void ExcuteRemoveNotifications(const std::vector<std::string> &keys, int32_t removeReason);
    void GetRemoveListForRemoveNtfBySlot(const sptr<NotificationBundleOption> &bundle, int32_t reason,
        const sptr<NotificationSlot> &slot, std::vector<std::shared_ptr<NotificationRecord>> &removeList);
    void ExcuteDeleteAll(ErrCode &result, const int32_t reason);
    ErrCode GetNotificationById(const sptr<NotificationBundleOption> &bundle,
        const int32_t notificationId, sptr<Notification> &notification);
    void RemoveNotificationList(const std::shared_ptr<NotificationRecord> &record);
    void StartFinishTimerForUpdate(const std::shared_ptr<NotificationRecord> &record, uint64_t process);
    ErrCode CheckLongTermLiveView(const sptr<NotificationRequest> &request, const std::string &key);
    ErrCode ExcuteCancelGroupCancel(const sptr<NotificationBundleOption>& bundleOption,
        const std::string &groupName, const int32_t reason);
    ErrCode ExcuteCancelAll(const sptr<NotificationBundleOption>& bundleOption, const int32_t reason);
    ErrCode ExcuteDelete(const std::string &key, const int32_t removeReason);
    ErrCode CheckNeedSilent(const std::string &phoneNumber, int32_t callerType, int32_t userId);
    ErrCode QueryContactByProfileId(const std::string &phoneNumber, const std::string &policy, int32_t userId);
    uint32_t GetDefaultSlotFlags(const sptr<NotificationRequest> &request);
    bool IsSystemUser(int32_t userId);
    ErrCode OnRecoverLiveView(const std::vector<std::string> &keys);
    ErrCode CollaborateFilter(const sptr<NotificationRequest> &request);
    ErrCode CollaboratePublish(const sptr<NotificationRequest> &request);
    ErrCode SetCollaborateRequest(const sptr<NotificationRequest> &request);
    ErrCode SetEnabledForBundleSlotInner(const sptr<NotificationBundleOption> &bundleOption,
        const sptr<NotificationBundleOption> &bundle,
        const NotificationConstant::SlotType &slotType, NotificationSlot slotInfo);
    ErrCode AddSlotThenPublishEvent(
        const sptr<NotificationSlot> &slot,
        const sptr<NotificationBundleOption> &bundle,
        bool enabled, bool isForceControl, int32_t authStatus = NotificationSlot::AuthorizedStatus::AUTHORIZED);
    void HandleUpdateLiveViewNotificationTimer(const int32_t uid, const bool isPaused);
    void CancelWantAgent(const sptr<Notification> &notification);
    void CancelOnceWantAgent(const std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> &wantAgent);
    void PublishSubscriberExistFlagEvent(bool headsetExistFlag, bool wearableExistFlag);
    void SetClassificationWithVoip(const sptr<NotificationRequest> &request);
    void UpdateCollaborateTimerInfo(const std::shared_ptr<NotificationRecord> &record);
    void UpdateAncoBundleUserId(const sptr<NotificationBundleOption> &bundleOption);
#ifdef ENABLE_ANS_PRIVILEGED_MESSAGE_EXT_WRAPPER
    void SetDialogPoppedUnEnableTime(const sptr<NotificationBundleOption> &bundleOption);
#endif
    ErrCode CommonRequestEnableNotification(const std::string &deviceId,
        const sptr<IAnsDialogCallback> &callback,
        const sptr<IRemoteObject> &callerToken,
        const sptr<NotificationBundleOption> bundleOption,
        const bool innerLake,
        const bool easyAbroad);
    void ClearSlotTypeData(const sptr<NotificationRequest> &request, int32_t callingUid, int32_t sourceType);
    ErrCode RegisterPushCallbackTokenCheck();
    ErrCode RemoveDistributedNotifications(const std::vector<std::string>& hashcodes,
        const int32_t removeReason);
    ErrCode RemoveDistributedNotifications(const NotificationConstant::SlotType& slotType,
        const int32_t removeReason,
        const NotificationConstant::DistributedDeleteType& deleteType,
        const std::string& deviceId = "");
    ErrCode RemoveDistributedNotificationsByDeviceId(const std::string& deviceId,
        const int32_t removeReason);
    void RemoveDistributedNotificationsByBundle(const sptr<NotificationBundleOption> &bundleOption,
        const bool& notification);
    ErrCode RemoveAllDistributedNotifications(const int32_t removeReason);
    bool ExecuteDeleteDistributedNotification(std::shared_ptr<NotificationRecord>& record,
        std::vector<sptr<Notification>>& notifications, const int32_t removeReason);
    bool IsDistributedNotification(sptr<NotificationRequest> request);
    bool IsFromAccountNotification(const sptr<NotificationRequest> &request);
    void InvockLiveViewSwitchCheck(const std::vector<sptr<NotificationBundleOption>>& bundles,
        int32_t userId, uint32_t index);
    void InvokeCheckConfig(const std::string& requestId);
    AnsStatus HandlePushCheckFailed(const sptr<NotificationRequest> &request, int32_t result);

    template<typename T>
    bool WriteParcelableVector(const std::vector<sptr<T>> &parcelableVector, MessageParcel &data)
    {
        if (!data.WriteInt32(parcelableVector.size())) {
            ANS_LOGE("Failed to write ParcelableVector size.");
            return false;
        }

        for (auto &parcelable : parcelableVector) {
            if (!data.WriteStrongParcelable(parcelable)) {
                ANS_LOGE("Failed to write ParcelableVector");
                return false;
            }
        }
        return true;
    }

    void SetChainIdToExtraInfo(const sptr<NotificationRequest> &request, OHOS::HiviewDFX::HiTraceId traceId);
    void SetIsFromSAToExtendInfo(const sptr<NotificationRequest> &request);
    void SetIsFromIndirectProxyToExtendInfo(const sptr<NotificationRequest> &request);
    void SetIsAgentControllerToExtendInfo(const sptr<NotificationRequest> &request, bool isAgentController);
    void SetPublishByNonSystemAppToExtendInfo(const sptr<NotificationRequest> &request);
    void SetVersionCodeToExtendInfo(const sptr<NotificationRequest> &request);
    void SetLiveViewShareSwitchToExtendInfo(const sptr<NotificationRequest> &request);
    void SetCreateTimeToExtendInfo(const sptr<NotificationRequest> &request, int64_t createTime);

    ErrCode CheckNotificationRequest(const sptr<NotificationRequest> &request);
    ErrCode CheckNotificationRequestLineWantAgents(const std::shared_ptr<NotificationContent> &content,
        bool isAgentController, bool isSystemComp);
    bool IsLiveViewSlotWithNonLiveViewContent(const sptr<NotificationRequest> &request);
    void ReportLiveViewSlotWithNonLiveViewContent(const sptr<NotificationRequest> &request, ErrCode errCode);
    void ReportSystemLiveViewPublish(const sptr<NotificationRequest> &request, ErrCode errCode);

    bool IsReasonClickDelete(const int32_t removeReason);
    void CheckRemovalWantAgent(const sptr<NotificationRequest> &request);
    void ResetIdentityInfoForNonSystemApp(const sptr<NotificationRequest> &request,
        bool isSystemApp, bool isSubsystem);
    ErrCode SetCreatorInfoWithAtomicService(const sptr<NotificationRequest> &request);
    AnsStatus CheckAndPrepareNotificationInfoWithAtomicService(
        const sptr<NotificationRequest> &request, sptr<NotificationBundleOption> &bundleOption);
    AnsStatus ExecutePublishProcess(
        const sptr<NotificationRequest> &request, bool isUpdateByOwnerAllowed);

    ErrCode UpdateNotificationSwitchState(
        const sptr<NotificationBundleOption> &bundleOption, const AppExecFwk::BundleInfo &bundleInfo);
    ErrCode UpdateBundleSwitchStateInner(const sptr<NotificationBundleOption> &bundleOption,
        bool systemDefaultEnable, bool hasRecord, NotificationConstant::SWITCH_STATE currentState);
    std::vector<sptr<NotificationBundleOption>> CollectDefaultEnableBundles(
        const std::vector<AppExecFwk::BundleInfo> &bundleInfos);
    void InitDefaultEnableBundle(const sptr<NotificationBundleOption> &bundleOption,
        const std::map<sptr<NotificationBundleOption>, NotificationConstant::SWITCH_STATE> &recordedStates);
    ErrCode DistributeOperationInner(const sptr<NotificationOperationInfo>& operationInfo);
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED
    void CheckExtensionServiceCondition(std::vector<sptr<NotificationBundleOption>> &bundles,
        std::vector<std::pair<sptr<NotificationBundleOption>,
        std::vector<sptr<NotificationBundleOption>>>> &subscribedBundleInfos,
        std::vector<sptr<NotificationBundleOption>> &unsubscribedBundles);
    void SeparatePrioritySubscribers(std::vector<sptr<NotificationBundleOption>> &bundles);
    void ClassifyNormalSubscribers(const std::vector<sptr<NotificationBundleOption>> &bundles,
        std::vector<std::pair<sptr<NotificationBundleOption>,
        std::vector<sptr<NotificationBundleOption>>>> &subscribedBundleInfos,
        std::vector<sptr<NotificationBundleOption>> &unsubscribedBundles);
    bool IsSystemTypeSubscriber(const sptr<NotificationBundleOption> &bundle);
    ErrCode GetSystemSubscriptionStrategy(const sptr<NotificationBundleOption> &bundle,
        int32_t &priorityStrategy);
    bool CheckBluetoothConnectionInInfos(
        const sptr<NotificationBundleOption> &bundleOption,
        const std::vector<sptr<NotificationExtensionSubscriptionInfo>> &infos);
    void FilterPermissionBundles(std::vector<sptr<NotificationBundleOption>> &bundles,
        std::vector<sptr<NotificationBundleOption>> &mismatchedBundles);
    void FilterGrantedBundles(std::vector<sptr<NotificationBundleOption>> &bundles,
        std::vector<sptr<NotificationBundleOption>> &mismatchedBundles);
    void FilterBundlesByBluetoothConnection(std::vector<sptr<NotificationBundleOption>> &bundles,
        std::vector<sptr<NotificationBundleOption>> &mismatchedBundles);
    bool isExtensionServiceExist();
    int32_t LoadExtensionService();
    int32_t SubscribeExtensionService(const sptr<NotificationBundleOption> &bundleOption,
        const std::vector<sptr<NotificationBundleOption>> &bundles);
    int32_t SubscribeExtensionServiceNotification(const sptr<NotificationBundleOption> &bundleOption,
        int32_t priorityStrategy);
    int32_t UnSubscribeExtensionService(const sptr<NotificationBundleOption> &bundleOption);
    int32_t ShutdownExtensionService();
    void HandleNewWhitelistBundle(const sptr<NotificationBundleOption> &bundleOption);
    bool EnsureBundlesCanSubscribeOrUnsubscribe(const sptr<NotificationBundleOption> &bundle);
    bool EnsureBundlesCanSubscribeOrUnsubscribe(const std::vector<sptr<NotificationBundleOption>> &bundles);
    bool ShutdownExtensionServiceAndUnSubscribed(const sptr<NotificationBundleOption> &bundle);
    bool GetCloneBundleList(const sptr<NotificationBundleOption>& bundleOption,
        std::vector<sptr<NotificationBundleOption>>& cloneBundleList);
    void ProcessBluetoothStateChanged(const int status);
    void ProcessBluetoothPairedStatusChange(int state);
    void CheckBluetoothStateChange();
    std::vector<sptr<NotificationBundleOption>>::iterator FindBundleInCache(
        const sptr<NotificationBundleOption> &bundleOption);
    bool EnsureBundlesCanSubscribePriority(const sptr<NotificationBundleOption> &bundle);
#endif
    void ProcessSetUserGrantedState(const sptr<NotificationBundleOption>& bundle,
        bool enabled, ErrCode& result);
    void ProcessSetUserGrantedBundleState(const sptr<NotificationBundleOption>& bundle,
        const std::vector<sptr<NotificationBundleOption>>& enabledBundles, bool enabled, ErrCode& result);
    void ProcessExtensionSubscriptionInfos(const sptr<NotificationBundleOption>& bundleOption,
        const std::vector<sptr<NotificationExtensionSubscriptionInfo>>& infos, ErrCode& result);
    void ProcessGetUserGrantedBundleIcon(const sptr<NotificationBundleOption>& bundleOption,
        const std::string& bundleName, int32_t& grantedUid, int32_t& grantedAppIndex, ErrCode& result);
    void ProcessDisableUserGrantedByBundle(const sptr<NotificationBundleOption>& bundleOption,
        const sptr<NotificationBundleOption>& bundleProcessed, ErrCode& result);
    void ReportInvalidBundleOption(const sptr<NotificationBundleOption>& targetBundle, HaMetaMessage &message);
    ErrCode GetNotificationExtensionEnabledBundles(std::vector<sptr<NotificationBundleOption>>  &bundles);
    bool HasExtensionSubscriptionStateChanged(const sptr<NotificationBundleOption> &bundle, bool enabled);
    ErrCode PreReminderInfoCheck();
    ErrCode SyncAdditionConfig(const std::string &key, const std::string &value, HaMetaMessage &message);
    bool isProxyForUnaware(const int32_t uid);

    ErrCode SetDistributedEnabledForCollaboration(const sptr<NotificationBundleOption> &bundleOption,
        const std::string &deviceType, const bool enabled, const bool isNotification);
    ErrCode SystemPermissionCheck();
    void RegisterNotDisturbEnableListener();
    sptr<NotificationRequest> BuildRequestWithUri(const sptr<NotificationRequest> &source);
    ErrCode GetAllNotificationsBySlotTypeInner(std::vector<sptr<Notification>> &notifications,
        int32_t slotTypeInt, const int32_t userId);
    ErrCode AddDoNotDisturbProfilesInner(
        const std::vector<sptr<NotificationDoNotDisturbProfile>> &profiles, const int32_t userId);
    ErrCode RemoveDoNotDisturbProfilesInner(
        const std::vector<sptr<NotificationDoNotDisturbProfile>> &profiles, const int32_t userId);
    ErrCode IsNeedSilentInDoNotDisturbModeInner(
        const std::string &phoneNumber, int32_t callerType, const int32_t userId);
    void OnBundleRemovedInner(const sptr<NotificationBundleOption> &bundleOption, int32_t userId = -1);
    ErrCode GetAllNotificationEnabledBundlesInner(
        std::vector<NotificationBundleOption> &bundleOption, int32_t userId = -1);
    ErrCode GetAllLiveViewEnabledBundlesInner(
        std::vector<NotificationBundleOption> &bundleOption, const int32_t userId);
    ErrCode GetDoNotDisturbProfileInner(
        int64_t id, sptr<NotificationDoNotDisturbProfile> &profile, const int32_t userId);
    bool IsDisableNotificationInner(const std::string &bundleName, const int32_t userId);
    ErrCode SetHashCodeRuleInner(const uint32_t type, int32_t userId = -1);
    void DistributedEnabledBySlotChangeStrategy(const std::string &deviceType,
        const NotificationConstant::SlotType slotType, const bool enabled, const ErrCode result);
    ErrCode SetSilentReminderEnabledInner(const sptr<NotificationBundleOption> &bundleOption, const bool enabled);
    template <typename T>
    ErrCode GetValidMapByBundle(const EventBranchId branchId,
        const std::map<sptr<NotificationBundleOption>, T> &originMap,
        std::map<sptr<NotificationBundleOption>, T> &validMap);
    ErrCode GetValidBundles(const std::vector<sptr<NotificationBundleOption>> &bundleOptions,
        std::vector<sptr<NotificationBundleOption>> &validBundleOptions);
    ErrCode QueryNotificationParameters(int32_t notificationId, const std::string &label,
        const sptr<NotificationBundleOption> &bundleOption, sptr<NotificationParameters> &parameters);
    ErrCode ExtractWantAgentInfo(
        const std::shared_ptr<NotificationRecord> record, sptr<NotificationParameters> &parameters);
    bool GrantSoundPermission(const sptr<NotificationRequest> request, sptr<NotificationBundleOption> bundleOption);
    bool IsAtomicServiceCreateOrUpdateByUninstall(const sptr<NotificationRequest> &request);
    ErrCode ExcuteSnoozeNotification(const std::string &hashCode, const int64_t delayTime);
    bool SetSnoozeDelayTimeToDB(const int64_t delayTime, const std::shared_ptr<NotificationRecord> &record);
#ifdef ANS_FEATURE_NOTIFICATION_STATISTICS
    void SetNotificationStatisticsToDB(const std::shared_ptr<NotificationRecord> &record,
        const sptr<NotificationBundleOption> bundleOption, const bool isExists);
#endif

    /**
     * @brief Get list of common live view
     *
     * @param pid Process id.
     * @param recordList Common live view recoreds.
     */
    void GetCommonLiveViewRecordList(const int32_t pid, std::vector<std::shared_ptr<NotificationRecord>>& recordList);

    /**
     * @brief Add observer
     *
     * @param request NotificationRequest.
     */
    void AddAppObserver(const sptr<NotificationRequest> &request);

    /**
     * @brief Remove observer
     *
     * @param pid Process id.
     */
    void RemoveAppObserver(const int32_t pid);

    /**
     * @brief Check pid is exists in observer map
     *
     * @param pid Process id.
     * @return Returns is exists pid in observer map
     */
    bool IsExistsPidInObservers(const int32_t pid);
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    /**
     * @brief Process one delayed update round of TriggerUpdateAiExtNotification
     *        (server queue context, the caller verified record, notification and
     *        cache request non null): arbitrate through the central manager entry
     *        and dispatch by the outcome.
     *
     * @param record Indicates the notification record found by the caller.
     * @param cacheRequest Indicates the cached request extracted and verified by the caller.
     * @param request Indicates the incoming request of the delayed update round.
     * @param notificationClassification Indicates the incoming classification, may be null.
     * @param result Indicates the error code slot of the round, ERR_OK based.
     */
    void ProcessDelayedUpdateOnQueue(const std::shared_ptr<NotificationRecord> &record,
        const sptr<NotificationRequest> &cacheRequest, const sptr<NotificationRequest> &request,
        const sptr<NotificationClassification> &notificationClassification, ErrCode &result);

    /**
     * @brief Handle the drop family of one delayed update round: a null round is a
     *        pure skip; a non null round distributes the system update with a deep
     *        copy of the incoming request carrying the effective type.
     *
     * @param notificationKey Indicates the cached notification key.
     * @param request Indicates the incoming request of the delayed update round.
     * @param notificationClassification Indicates the incoming classification, may be null.
     * @param effectiveClassification Indicates the effective value output of the manager.
     * @param result Indicates the error code slot of the round, ERR_OK based.
     */
    void HandleDroppedDelayedUpdate(const std::string &notificationKey,
        const sptr<NotificationRequest> &request,
        const sptr<NotificationClassification> &notificationClassification,
        const sptr<NotificationClassification> &effectiveClassification, ErrCode &result);

    /**
     * @brief Handle an accepted delayed update round: writes the effective type back
     *        into the cached request and distributes the system update with the
     *        effective value.
     *
     * @param request Indicates the incoming request of the delayed update round.
     * @param cacheRequest Indicates the cached request of the notification record.
     * @param effectiveClassification Indicates the effective value output of the manager.
     * @param result Indicates the error code slot of the round, ERR_OK based.
     */
    void HandleAcceptedDelayedUpdate(const sptr<NotificationRequest> &request,
        const sptr<NotificationRequest> &cacheRequest,
        const sptr<NotificationClassification> &effectiveClassification, ErrCode &result);
#endif
private:
    static sptr<AdvancedNotificationService> instance_;
    static ffrt::mutex instanceMutex_;
    static ffrt::mutex pushMutex_;
    static std::map<NotificationConstant::SlotType, sptr<IPushCallBack>> pushCallBacks_;
    static std::map<NotificationConstant::SlotType, sptr<NotificationCheckRequest>> checkRequests_;
    static ffrt::mutex badgeQueryMutex_;
    static std::map<int32_t, sptr<IBadgeQueryCallback>> badgeQueryCallBack_;
    bool aggregateLocalSwitch_ = false;
    std::atomic<bool> orphanSweepInFlight_ {false};
    std::set<int32_t> recoverReplayUserIds_;
    std::set<int32_t> recoveredLiveViewUserIds_;
    // Coalesce high-frequency system live view persists: last successful write time per base key.
    static std::mutex systemLiveViewPersistMutex_;
    static std::map<std::string, int64_t> systemLiveViewPersistTime_;
    std::shared_ptr<OHOS::AppExecFwk::EventRunner> runner_ = nullptr;
    std::shared_ptr<OHOS::AppExecFwk::EventHandler> handler_ = nullptr;
    std::list<std::shared_ptr<NotificationRecord>> notificationList_;
    std::list<std::shared_ptr<NotificationRecord>> triggerNotificationList_;
    std::list<std::shared_ptr<NotificationRecord>> snoozeDelayTimerList_;
    std::shared_ptr<RecentInfo> recentInfo_ = nullptr;
    std::shared_ptr<SystemEventObserver> systemEventObserver_ = nullptr;
    sptr<IRemoteObject::DeathRecipient> pushRecipient_ = nullptr;
    Infra::FfrtQueueImpl notificationSvrQueue_;
    Infra::TimerImpl timerImpl_;
    std::map<NotificationConstant::SlotType, std::shared_ptr<BasePublishProcess>> publishProcess_;
    ffrt::mutex publishProcessMutex_;
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    std::shared_ptr<DistributedKvStoreDeathRecipient> distributedKvStoreDeathRecipient_ = nullptr;
    DistributedKv::DistributedKvDataManager dataManager_;
    NotificationConstant::DistributedReminderPolicy distributedReminderPolicy_ = DEFAULT_DISTRIBUTED_REMINDER_POLICY;
    std::atomic<bool> localScreenOn_ = true;
#endif
    std::shared_ptr<SoundPermissionInfo> soundPermissionInfo_ = nullptr;
    std::shared_ptr<PermissionFilter> permissonFilter_ = nullptr;
    std::shared_ptr<NotificationSlotFilter> notificationSlotFilter_ = nullptr;
    std::shared_ptr<NotificationDialogManager> dialogManager_ = nullptr;
    std::list<std::pair<std::chrono::system_clock::time_point, std::string>> uniqueKeyList_;
    std::list<std::pair<std::chrono::system_clock::time_point, std::string>> distributedUniqueKeyList_;
    std::list<std::pair<std::chrono::system_clock::time_point, std::string>> localUniqueKeyList_;
    std::list<std::pair<std::shared_ptr<NotificationRecord>, uint64_t>> delayNotificationList_;
    ffrt::mutex delayNotificationMutext_;
    ffrt::mutex triggerNotificationMutex_;
    ffrt::mutex snoozeNotificationMutex_;
    static ffrt::mutex doNotDisturbMutex_;
    std::map<int32_t, std::string> doNotDisturbEnableRecord_;
    bool isCachedAppAndDeviceRelationMap_ = false;
    std::map<std::string, std::string> appAndDeviceRelationMap_;
    std::set<int32_t> proxyForUnawareUidSet_;
    mutable std::shared_mutex proxyForUnawareUidSetMutex_;
    std::atomic<bool> notificationExtensionLoaded_ = false;
    std::shared_ptr<NotificationLoadUtils> notificationExtensionHandler_;
    std::vector<sptr<NotificationBundleOption>> cacheNotificationExtensionBundles_;
    ffrt::mutex notDisturbEnableStateMutex_;
    int32_t notDisturbEnableState_ = -1;
    std::string soundWhiteListString_ = "";
    std::atomic<bool> hasRegisterNotDisturbEnableListener_ = false;
    std::mutex appObserverLock_;
    std::map<int32_t, sptr<AppExecFwk::IApplicationStateObserver>> appObserverMap_;
};

/**
 * @class PushCallbackRecipient
 * PushCallbackRecipient notices IRemoteBroker died.
 */
class PushCallbackRecipient : public IRemoteObject::DeathRecipient {
public:
    PushCallbackRecipient();
    PushCallbackRecipient(const NotificationConstant::SlotType slotType);
    virtual ~PushCallbackRecipient();
    void OnRemoteDied(const wptr<IRemoteObject> &remote);
private:
    NotificationConstant::SlotType slotType_;
};
}  // namespace Notification
}  // namespace OHOS

#endif  // BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_ANS_INCLUDE_ADVANCED_NOTIFICATION_SERVICE_H
