/*
 * Copyright (c) 2021-2026 Huawei Device Co., Ltd.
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

#ifndef BASE_NOTIFICATION_ANS_STANDARD_FRAMEWORKS_ANS_CORE_INCLUDE_ANS_NOTIFICATION_H
#define BASE_NOTIFICATION_ANS_STANDARD_FRAMEWORKS_ANS_CORE_INCLUDE_ANS_NOTIFICATION_H

#include <atomic>
#include <list>
#include <memory>
#include <vector>

#include "ans_dialog_host_client.h"
#include "ans_subscriber_listener.h"
#include "ans_badgequery_listener.h"
#include "ians_manager.h"
#include "notification_bundle_icon_info.h"
#include "notification_classification.h"
#include "notification_constant.h"
#include "notification_extension_subscription_info.h"
#include "notification_local_live_view_subscriber.h"
#include "notification_parameters.h"
#include "notification_query_filter.h"
#include "notification_subscribe_info.h"
#include "notification_subscriber.h"
#include "notification_statistics.h"
#include "want_params.h"
#include "ans_service_errors.h"
#include "distributed_bundle_option.h"
#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
#include "swing_callback_service.h"
#endif

namespace OHOS {
namespace Notification {
class AnsNotification {
public:
    /**
     * @brief Creates a notification slot.
     * @note You can call the NotificationRequest::SetSlotType(NotificationConstant::SlotType) method to bind the slot
     * for publishing. A NotificationSlot instance cannot be used directly after being initialized. Instead, you have to
     * call this method to create a notification slot and bind the slot ID to a NotificationRequest object so that the
     * notification published can have all the characteristics set in the NotificationSlot. After a notification slot is
     * created by using this method, only the name and description of the notification slot can be changed. Changes to
     * the other attributes, such as the vibration status and notification tone, will no longer take effect.
     *
     * @param slot Indicates the notification slot to be created, which is set by NotificationSlot.
     *             This parameter must be specified.
     * @return Returns add notification slot result.
     */
    InnerErrorCode AddNotificationSlot(const NotificationSlot &slot);

    /**
     * @brief Adds a notification slot by type.
     *
     * @param slotType Indicates the notification slot type to be added.
     * @return Returns add notification slot result.
     */
    InnerErrorCode AddSlotByType(const NotificationConstant::SlotType &slotType);

    /**
     * @brief Creates multiple notification slots.
     *
     * @param slots Indicates the notification slots to create.
     * @return Returns add notification slots result.
     */
    InnerErrorCode AddNotificationSlots(const std::vector<NotificationSlot> &slots);

    /**
     * @brief Deletes a created notification slot based on the slot ID.
     *
     * @param slotType Indicates the ID of the slot, which is created by AddNotificationSlot
     *                This parameter must be specified.
     * @return Returns remove notification slot result.
     */
    InnerErrorCode RemoveNotificationSlot(const NotificationConstant::SlotType &slotType);

    /**
     * @brief Deletes all notification slots.
     *
     * @return Returns remove all slots result.
     */
    InnerErrorCode RemoveAllSlots();

    /**
     * @brief Queries a created notification slot.
     *
     * @param slotType Indicates the ID of the slot, which is created by AddNotificationSlot(NotificationSlot). This
     *        parameter must be specified.
     * @param slot Indicates the created NotificationSlot.
     * @return Returns the get notification slot result.
     */
    InnerErrorCode GetNotificationSlot(const NotificationConstant::SlotType &slotType, sptr<NotificationSlot> &slot);

    /**
     * @brief Obtains all notification slots of this application.
     *
     * @param slots Indicates the created NotificationSlot.
     * @return Returns all notification slots of this application.
     */
    InnerErrorCode GetNotificationSlots(std::vector<sptr<NotificationSlot>> &slots);

    /**
     * @brief Obtains number of slot.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param num Indicates number of slot.
     * @return Returns get slot number by bundle result.
     */
    InnerErrorCode GetNotificationSlotNumAsBundle(const NotificationBundleOption &bundleOption, uint64_t &num);

    /**
     * @brief Obtains slotFlags of bundle for a specified notification type.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param slotFlags Indicates slotFlags of bundle obtained.
     * @param notificationType Indicates the notification type the slotFlags apply to.
     * @return Returns get slotflags by bundle result.
     */
    InnerErrorCode GetNotificationSlotFlagsAsBundle(const NotificationBundleOption &bundleOption,
        uint32_t &slotFlags,
        int32_t notificationType = static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::NOTIFICATION));

    /**
     * @brief Obtains slotFlags of bundle.
     *
     * @param slotFlags Indicates slotFlags of bundle.
     * @return Returns get slotflags by bundle result.
     */
    InnerErrorCode GetNotificationSettings(uint32_t &slotFlags);
    /**
     * @brief Set slotFlags of bundle for a specified notification type.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param slotFlags Indicates slotFlags of bundle.
     * @param notificationType Indicates the notification type the slotFlags apply to.
     * @return Returns set slotflags by bundle result.
     */
    InnerErrorCode SetNotificationSlotFlagsAsBundle(const NotificationBundleOption &bundleOption, uint32_t slotFlags,
        int32_t notificationType = static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::NOTIFICATION));

    /**
     * @brief Publishes a notification.
     * @note If a notification with the same ID has been published by the current application and has not been deleted,
     * this method will update the notification.
     *
     * @param request Indicates the NotificationRequest object for setting the notification content.
     *                This parameter must be specified.
     * @return Returns publish notification result.
     */
    InnerErrorCode PublishNotification(const NotificationRequest &request, const std::string &instanceKey = "");

    /**
     * @brief Publishes a notification with a specified label.
     * @note If a notification with the same ID has been published by the current application and has not been deleted,
     *       this method will update the notification.
     *
     * @param label Indicates the label of the notification to publish.
     * @param request Indicates the NotificationRequest object for setting the notification content.
     *                This parameter must be specified.
     * @return Returns publish notification result.
     */
    InnerErrorCode PublishNotification(const std::string &label, const NotificationRequest &request,
        const std::string &instanceKey = "");

    /**
     * @brief Publishes a notification.
     * @note If a notification with the same ID has been published by the current application and has not been deleted,
     * this method will update the notification.
     *
     * @param request Indicates the NotificationRequest object for setting the notification content.
     *                This parameter must be specified.
     * @return Returns publish notification result.
     */
    InnerErrorCode PublishNotificationForIndirectProxy(const NotificationRequest &request);

    /**
     * @brief Cancels a published notification.
     *
     * @param notificationId Indicates the unique notification ID in the application.
     *                       The value must be the ID of a published notification.
     *                       Otherwise, this method does not take effect.
     * @return Returns cancel notification result.
     */
    InnerErrorCode CancelNotification(int32_t notificationId, const std::string &instanceKey = "");

    /**
     * @brief Cancels a published notification matching the specified label and notificationId.
     *
     * @param label Indicates the label of the notification to cancel.
     * @param notificationId Indicates the ID of the notification to cancel.
     * @return Returns cancel notification result.
     */
    InnerErrorCode CancelNotification(const std::string &label, int32_t notificationId,
        const std::string &instanceKey = "");

    /**
     * @brief Cancels all the published notifications.
     * @note To cancel a specified notification, see CancelNotification(int32_t).
     *
     * @return Returns cancel all notifications result.
     */
    InnerErrorCode CancelAllNotifications(const std::string &instanceKey = "");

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
    InnerErrorCode CancelAsBundle(int32_t notificationId, const std::string &representativeBundle, int32_t userId);

    /**
     * @brief Cancels a published agent notification.
     *
     * @param bundleOption Indicates the bundle of application your application is representing.
     * @param notificationId Indicates the unique notification ID in the application.
     *                       The value must be the ID of a published notification.
     *                       Otherwise, this method does not take effect.
     * @return Returns cancel notification result.
     */
    InnerErrorCode CancelAsBundle(const NotificationBundleOption &bundleOption, int32_t notificationId);

    /**
     * @brief Obtains the number of active notifications of the current application in the system.
     *
     * @param num Indicates the number of active notifications of the current application.
     * @return Returns get active notification nums result.
     */
    InnerErrorCode GetActiveNotificationNums(uint64_t &num);

    /**
     * @brief Obtains active notifications of the current application in the system.
     *
     * @param  request Indicates active NotificationRequest objects of the current application.
     * @return Returns get active notifications result.
     */
    InnerErrorCode GetActiveNotifications(std::vector<sptr<NotificationRequest>> &request,
        const std::string &instanceKey = "");

    /**
     * @brief Checks whether your application has permission to publish notifications by calling
     * PublishNotificationAsBundle(string, NotificationRequest) in the name of another application indicated by the
     * given representativeBundle.
     *
     * @param representativeBundle Indicates the name of application bundle your application is representing.
     * @param canPublish Indicates whether your application has permission to publish notifications.
     * @return Returns can publish notification as bundle result.
     */
    InnerErrorCode CanPublishNotificationAsBundle(const std::string &representativeBundle, bool &canPublish);

    /**
     * @brief Publishes a notification in the name of a specified application bundle.
     * @note If the notification to be published has the same ID as a published notification that has not been canceled,
     * the existing notification will be replaced by the new one.
     *
     * @param request Indicates the NotificationRequest object for setting the notification content.
     *                This parameter must be specified.
     * @param representativeBundle Indicates the name of the application bundle that allows your application to publish
     *                             notifications for it by calling setNotificationAgent.
     * @return Returns publish notification as bundle result.
     */
    InnerErrorCode PublishNotificationAsBundle(
        const std::string &representativeBundle, const NotificationRequest &request);

    /**
     * @brief Sets the number of active notifications of the current application as the number to be displayed on the
     * notification badge.
     *
     * @return Returns set notification badge num result.
     */
    InnerErrorCode SetNotificationBadgeNum();

    /**
     * @brief Sets the number to be displayed on the notification badge of the application.
     *
     * @param num Indicates the number to display. A negative number indicates that the badge setting remains unchanged.
     *            The value 0 indicates that no badge is displayed on the application icon.
     *            If the value is greater than 99, 99+ will be displayed.
     * @return Returns set notification badge num result.
     */
    InnerErrorCode SetNotificationBadgeNum(int32_t num);

    /**
     * @brief Checks whether this application has permission to publish notifications. The caller must have
     * system permissions to call this method.
     *
     * @param  allowed True if this application has the permission; returns false otherwise
     * @return Returns is allowed notify result.
     */
    InnerErrorCode IsAllowedNotify(bool &allowed);

    /**
     * @brief Checks whether this application has permission to publish notifications.
     *
     * @param  allowed True if this application has the permission; returns false otherwise
     * @return Returns is allowed notify result.
     */
    InnerErrorCode IsAllowedNotifySelf(bool &allowed);

    /**
     * @brief Checks whether this application can pop enable notification dialog.
     *
     * @param  canPop True if can pop enable notification dialog
     * @return Returns is canPop result.
     */
    InnerErrorCode CanPopEnableNotificationDialog(sptr<AnsDialogHostClient> &hostClient,
        bool &canPop, std::string &bundleName);

    /**
     * @brief remove enable notification dialog.
     *
     * @return Returns remove dialog result.
     */
    InnerErrorCode RemoveEnableNotificationDialog();

    /**
     * @brief Allows the current application to publish notifications on a specified device.
     *
     * @param deviceId Indicates the ID of the device running the application. At present, this parameter can
     *                 only be null or an empty string, indicating the current device.
     * @return Returns set notifications enabled for default bundle result.
     */
    InnerErrorCode RequestEnableNotification(std::string &deviceId,
        sptr<AnsDialogHostClient> &hostClient,
        sptr<IRemoteObject> &callerToken);

    /**
     * @brief Allow application to publish notifications.
     *
     * @param bundleName bundle name.
     * @param uid uid.
     * @return Returns set notifications enabled for the bundle result.
     */
    InnerErrorCode RequestEnableNotification(const std::string bundleName, const int32_t uid);

    /**
     * @brief Checks whether this application has permission to modify the Do Not Disturb (DND) notification policy.
     *
     * @param hasPermission True if this application is suspended; returns false otherwise.
     * @return Returns has notification policy access permission.
     */
    InnerErrorCode HasNotificationPolicyAccessPermission(bool &hasPermission);

    /**
     * @brief Obtains the importance level of this application.
     *
     * @param  importance the importance level of this application, which can be LEVEL_NONE,
               LEVEL_MIN, LEVEL_LOW, LEVEL_DEFAULT, LEVEL_HIGH, or LEVEL_UNDEFINED.
     * @return Returns get bundle importance result
     */
    InnerErrorCode GetBundleImportance(NotificationSlot::NotificationLevel &importance);

    /**
     * @brief Subscribes to notifications from all applications. This method can be called only by applications
     * with required system permissions.
     * @note  To subscribe to a notification, inherit the {NotificationSubscriber} class, override its
     *        callback methods and create a subscriber. The subscriber will be used as a parameter of this method.
     *        After the notification is published, subscribers that meet the filter criteria can receive the
     * notification. To subscribe to notifications published only by specified sources, for example, notifications from
     *        certain applications, call the {SubscribeNotification(NotificationSubscriber, NotificationSubscribeInfo)}
     * method.
     * @deprecated This function is deprecated,
     *             use 'SubscribeNotification(const std::shared_ptr<NotificationSubscriber> &subscriber)'.
     * @param subscriber Indicates the {NotificationSubscriber} to receive notifications.
     *                   This parameter must be specified.
     * @version version{2} system permissions {ohos.permission.NOTIFICATION_DATA_SUBSCRIBE}.
     * @return Returns subscribe notification result.
     */
    InnerErrorCode SubscribeNotificationV26(const std::shared_ptr<NotificationSubscriber> &subscriber);
    InnerErrorCode SubscribeNotificationV26(const std::shared_ptr<NotificationSubscriber> &subscriber,
        const sptr<NotificationSubscribeInfo> &subscribeInfo);

    /**
     * @brief Subscribes to notifications from all applications. This method can be called only by applications
     * with required system permissions.
     * @note  To subscribe to a notification, inherit the {NotificationSubscriber} class, override its
     *        callback methods and create a subscriber. The subscriber will be used as a parameter of this method.
     *        After the notification is published, subscribers that meet the filter criteria can receive the
     * notification. To subscribe to notifications published only by specified sources, for example, notifications from
     *        certain applications, call the {SubscribeNotification(NotificationSubscriber, NotificationSubscribeInfo)}
     * method.
     * @deprecated This function is deprecated,
     *             use 'SubscribeNotification(const std::shared_ptr<NotificationSubscriber> &subscriber)'.
     * @param subscriber Indicates the {NotificationSubscriber} to receive notifications.
     *                   This parameter must be specified.
     * @return Returns subscribe notification result.
     */
    InnerErrorCode SubscribeNotification(const NotificationSubscriber &subscriber);

    /**
     * @brief Subscribes to notifications from all applications. This method can be called only by applications
     * with required system permissions.
     * @note  To subscribe to a notification, inherit the {NotificationSubscriber} class, override its
     *        callback methods and create a subscriber. The subscriber will be used as a parameter of this method.
     *        After the notification is published, subscribers that meet the filter criteria can receive the
     * notification. To subscribe to notifications published only by specified sources, for example, notifications from
     *        certain applications, call the {SubscribeNotification(NotificationSubscriber, NotificationSubscribeInfo)}
     * method.
     *
     * @param subscriber Indicates the {NotificationSubscriber} to receive notifications.
     *                   This parameter must be specified.
     * @return Returns subscribe notification result.
     */
    InnerErrorCode SubscribeNotification(const std::shared_ptr<NotificationSubscriber> &subscriber);

    /**
     * @brief Subscribes to notifications from the appliaction self.
     * @note  To subscribe to a notification, inherit the {NotificationSubscriber} class, override its
     *        callback methods and create a subscriber. The subscriber will be used as a parameter of this method.
     *        After the notification is published, subscribers that meet the filter criteria can receive the
     * notification.
     * @deprecated This function is deprecated,
     *             use 'SubscribeNotificationSelf(const std::shared_ptr<NotificationSubscriber> &subscriber)'.
     * @param subscriber Indicates the {NotificationSubscriber} to receive notifications.
     *                   This parameter must be specified.
     * @return Returns subscribe notification result.
     */
    InnerErrorCode SubscribeNotificationSelf(const NotificationSubscriber &subscriber);

    /**
     * @brief Subscribes to notifications from the appliaction self.
     * @note  To subscribe to a notification, inherit the {NotificationSubscriber} class, override its
     *        callback methods and create a subscriber. The subscriber will be used as a parameter of this method.
     *        After the notification is published, subscribers that meet the filter criteria can receive the
     * notification.
     *
     * @param subscriber Indicates the {NotificationSubscriber} to receive notifications.
     *                   This parameter must be specified.
     * @return Returns subscribe notification result.
     */
    InnerErrorCode SubscribeNotificationSelf(const std::shared_ptr<NotificationSubscriber> &subscriber);

    /**
     * @brief Subscribes liveView notification. This method can be called only by applications
     * with required system permissions.
     * @note  To subscribe to a notification, inherit the {NotificationLocalLiveViewSubscriber} class, override its
     *        callback methods and create a subscriber. The subscriber will be used as a parameter of this method.
     *
     * @param subscriber Indicates the {NotificationLocalLiveViewSubscriber} to receive notifications.
     *                   This parameter must be specified.
     * @return Returns subscribe notification result.
     */
    InnerErrorCode SubscribeLocalLiveViewNotification(const NotificationLocalLiveViewSubscriber &subscriber,
        const bool isNative = true);

    /**
     * @brief Subscribes to all notifications based on the filtering criteria. This method can be called only
     * by applications with required system permissions.
     * @note  After {subscribeInfo} is specified, a subscriber receives only the notifications that
     *        meet the filter criteria specified by {subscribeInfo}.
     *        To subscribe to a notification, inherit the {NotificationSubscriber} class, override its
     *        callback methods and create a subscriber. The subscriber will be used as a parameter of this method.
     *        After the notification is published, subscribers that meet the filter criteria can receive the
     * notification. To subscribe to and receive all notifications, call the
     * {SubscribeNotification(NotificationSubscriber)} method.
     * @deprecated This function is deprecated,
     *             use 'SubscribeNotification(const std::shared_ptr<NotificationSubscriber> &subscriber,
     *             const std::shared_ptr<NotificationSubscribeInfo> &subscribeInfo)'.
     * @param subscriber Indicates the subscribers to receive notifications. This parameter must be specified.
     *                   For details, see {NotificationSubscriber}.
     * @param subscribeInfo Indicates the filters for specified notification sources, including application name,
     *                      user ID, or device name. This parameter is optional.
     * @return Returns subscribe notification result.
     */
    InnerErrorCode SubscribeNotification(
        const NotificationSubscriber &subscriber, const NotificationSubscribeInfo &subscribeInfo);

    /**
     * @brief Subscribes to all notifications based on the filtering criteria. This method can be called only
     * by applications with required system permissions.
     * @note  After {subscribeInfo} is specified, a subscriber receives only the notifications that
     *        meet the filter criteria specified by {subscribeInfo}.
     *        To subscribe to a notification, inherit the {NotificationSubscriber} class, override its
     *        callback methods and create a subscriber. The subscriber will be used as a parameter of this method.
     *        After the notification is published, subscribers that meet the filter criteria can receive the
     * notification. To subscribe to and receive all notifications, call the
     * {SubscribeNotification(NotificationSubscriber)} method.
     *
     * @param subscriber Indicates the subscribers to receive notifications. This parameter must be specified.
     *                   For details, see {NotificationSubscriber}.
     * @param subscribeInfo Indicates the filters for specified notification sources, including application name,
     *                      user ID, or device name. This parameter is optional.
     * @return Returns subscribe notification result.
     */
    InnerErrorCode SubscribeNotification(const std::shared_ptr<NotificationSubscriber> &subscriber,
        const sptr<NotificationSubscribeInfo> &subscribeInfo);

    /**
     * @brief Unsubscribes from all notifications. This method can be called only by applications with required
     * system permissions.
     * @note Generally, you subscribe to a notification by calling the
     *       {SubscribeNotification(NotificationSubscriber)} method. If you do not want your application
     *       to receive a notification any longer, unsubscribe from that notification using this method.
     *       You can unsubscribe from only those notifications that your application has subscribed to.
     *        To unsubscribe from notifications published only by specified sources, for example,
     *       notifications from certain applications, call the
     *       {UnSubscribeNotification(NotificationSubscriber, NotificationSubscribeInfo)} method.
     * @deprecated This function is deprecated,
     *             use 'UnSubscribeNotification(const std::shared_ptr<NotificationSubscriber> &subscriber)'.
     * @param subscriber Indicates the {NotificationSubscriber} to receive notifications.
     *                   This parameter must be specified.
     * @return Returns unsubscribe notification result.
     */
    InnerErrorCode UnSubscribeNotification(NotificationSubscriber &subscriber);

    /**
     * @brief Unsubscribes from all notifications. This method can be called only by applications with required
     * system permissions.
     * @note Generally, you subscribe to a notification by calling the
     *       {SubscribeNotification(NotificationSubscriber)} method. If you do not want your application
     *       to receive a notification any longer, unsubscribe from that notification using this method.
     *       You can unsubscribe from only those notifications that your application has subscribed to.
     *        To unsubscribe from notifications published only by specified sources, for example,
     *       notifications from certain applications, call the
     *       {UnSubscribeNotification(NotificationSubscriber, NotificationSubscribeInfo)} method.
     *
     * @param subscriber Indicates the {NotificationSubscriber} to receive notifications.
     *                   This parameter must be specified.
     * @return Returns unsubscribe notification result.
     */
    InnerErrorCode UnSubscribeNotification(const std::shared_ptr<NotificationSubscriber> &subscriber);

    /**
     * @brief Unsubscribes from all notifications based on the filtering criteria. This method can be called
     * only by applications with required system permissions.
     * @note A subscriber will no longer receive the notifications from specified notification sources.
     *
     * @deprecated This function is deprecated,
     *             use 'UnSubscribeNotification(const std::shared_ptr<NotificationSubscriber> &subscriber,
     *             const std::shared_ptr<NotificationSubscribeInfo> &subscribeInfo)'.
     * @param subscriber Indicates the {NotificationSubscriber} to receive notifications.
     *                   This parameter must be specified.
     * @param subscribeInfo Indicates the filters for , including application name,
     *                      user ID, or device name. This parameter is optional.
     * @return Returns unsubscribe notification result.
     */
    InnerErrorCode UnSubscribeNotification(
        NotificationSubscriber &subscriber, NotificationSubscribeInfo subscribeInfo);

    /**
     * @brief Unsubscribes from all notifications based on the filtering criteria. This method can be called
     * only by applications with required system permissions.
     * @note A subscriber will no longer receive the notifications from specified notification sources.
     *
     * @param subscriber Indicates the {NotificationSubscriber} to receive notifications.
     *                   This parameter must be specified.
     * @param subscribeInfo Indicates the filters for , including application name,
     *                      user ID, or device name. This parameter is optional.
     * @return Returns unsubscribe notification result.
     */
    InnerErrorCode UnSubscribeNotification(const std::shared_ptr<NotificationSubscriber> &subscriber,
        const sptr<NotificationSubscribeInfo> &subscribeInfo);

    /**
     * @brief Trigger the local live view after the button has been clicked.
     * @note Your application must have platform signature to use this method.
     *
     * @param bundleOption Indicates the bundle name and uid of the application whose notifications has been clicked.
     * @param notificationId Indicates the id of the notification.
     * @param buttonOption Indicates which button has been clicked.
     * @return Returns trigger localLiveView result.
     */
    InnerErrorCode TriggerLocalLiveView(const NotificationBundleOption &bundleOption,
        const int32_t notificationId, const NotificationButtonOption &buttonOption);

    /**
     * @brief Removes a specified removable notification of other applications.
     * @note Your application must have platform signature to use this method.
     *
     * @param key Indicates the key of the notification to remove.
     * @param removeReason Indicates the reason of remove notification.
     * @return Returns remove notification result.
     */
    InnerErrorCode RemoveNotification(const std::string &key, int32_t removeReason);

    /**
     * @brief Removes a specified removable notification of other applications.
     * @note Your application must have platform signature to use this method.
     *
     * @param bundleOption Indicates the bundle name and uid of the application whose notifications are to be removed.
     * @param notificationId Indicates the id of the notification to remove.
     * @param label Indicates the label of the notification to remove.
     * @param removeReason Indicates the reason of remove notification.
     * @return Returns remove notification result.
     */
    InnerErrorCode RemoveNotification(const NotificationBundleOption &bundleOption, const int32_t notificationId,
        const std::string &label, int32_t removeReason);

    /**
     * @brief Removes a specified removable notification of other applications.
     * @note Your application must have platform signature to use this method.
     *
     * @param bundleOption Indicates the bundle name and uid of the application whose notifications are to be removed.
     * @return Returns remove notification result.
     */
    InnerErrorCode RemoveAllNotifications(const NotificationBundleOption &bundleOption);

    /**
     * @brief Removes a specified notification as admin (MDM) by hash code. System live view notifications
     *        and user-deletable-only notifications are protected.
     * @note Caller must be a native process holding both
     *       ohos.permission.MANAGE_EDM_POLICY and ohos.permission.NOTIFICATION_CONTROLLER.
     *
     * @param hashCode Indicates the hash code of the notification to remove, which is the key of the
     * notification obtained from notification query or subscription interfaces.
     * @return Returns remove result.
     */
    InnerErrorCode RemoveNotificationAsAdmin(const std::string &hashCode);

    /**
     * @brief Removes all notifications of a specified user as admin (MDM).
     *        System live view notifications and user-deletable-only notifications are kept.
     * @note Caller must be a native process holding both
     *       ohos.permission.MANAGE_EDM_POLICY and ohos.permission.NOTIFICATION_CONTROLLER.
     *
     * @param userId Indicates the user whose notifications are to be removed.
     * @return Returns remove result.
     */
    InnerErrorCode RemoveAllNotificationsAsAdmin(int32_t userId);

    InnerErrorCode RemoveNotifications(const std::vector<std::string> hashcodes, int32_t removeReason);

    /**
     * @brief Removes all removable notifications of a specified bundle.
     * @note Your application must have platform signature to use this method.
     *
     * @param bundleOption Indicates the bundle name and uid of the application whose notifications are to be removed.
     * @return Returns remove notifications result.
     */
    InnerErrorCode RemoveNotificationsByBundle(const NotificationBundleOption &bundleOption);

    /**
     * @brief Removes all removable notifications in the system.
     * @note Your application must have platform signature to use this method.
     *
     * @return Returns remove notifications result.
     */
    InnerErrorCode RemoveNotifications();

    /**
     * @brief Removes Distributed notifications in the system.
     * @note Your application must have platform signature to use this method.
     * @return Returns remove notifications result.
     */
    InnerErrorCode RemoveDistributedNotifications(const std::vector<std::string>& hashcodes,
        const NotificationConstant::SlotType& slotType,
        const NotificationConstant::DistributedDeleteType& deleteType,
        const int32_t removeReason, const std::string& deviceId = "");

    /**
     * @brief Obtains all notification slots belonging to the specified bundle.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param slots Indicates a list of notification slots.
     * @return Returns get notification slots for bundle result.
     */
    InnerErrorCode GetNotificationSlotsForBundle(
        const NotificationBundleOption &bundleOption, std::vector<sptr<NotificationSlot>> &slots);

    /**
     * @brief Obtains notification slot belonging to the specified bundle.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param slotType Indicates the type of the slot, which is created by AddNotificationSlot.
     * @param slot Indicates a notification slot.
     * @return Returns get notification slots for bundle result.
     */
    InnerErrorCode GetNotificationSlotForBundle(
        const NotificationBundleOption &bundleOption, const NotificationConstant::SlotType &slotType,
        sptr<NotificationSlot> &slot);

    /**
     * @brief Updates all notification slots for the specified bundle.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param slots Indicates a list of new notification slots.
     * @return Returns update notification slots for bundle result.
     */
    InnerErrorCode UpdateNotificationSlots(
        const NotificationBundleOption &bundleOption, const std::vector<sptr<NotificationSlot>> &slots);

    /**
     * @brief Obtains all active notifications in the current system. The caller must have system permissions to
     * call this method.
     *
     * @param notification Indicates all active notifications of this application.
     * @return Returns get all active notifications
     */
    InnerErrorCode GetAllActiveNotifications(std::vector<sptr<Notification>> &notification);

    InnerErrorCode GetAllNotificationsBySlotType(std::vector<sptr<Notification>> &notifications,
        const NotificationConstant::SlotType slotType);
    InnerErrorCode GetAllNotificationsBySlotType(std::vector<sptr<Notification>> &notifications,
        const NotificationConstant::SlotType slotType, int32_t userId);

    /**
     * @brief Obtains the active notifications corresponding to the specified key in the system. To call this method
     * to obtain particular active notifications, you must have received the notifications and obtained the key
     * via {Notification::GetKey()}.
     *
     * @param key Indicates the key array for querying corresponding active notifications.
     *            If this parameter is null, this method returns all active notifications in the system.
     * @param notification Indicates the set of active notifications corresponding to the specified key.
     * @return Returns get all active notifications result.
     */
    InnerErrorCode GetAllActiveNotifications(
        const std::vector<std::string> key, std::vector<sptr<Notification>> &notification);

    /**
     * @brief Obtains the active notifications of the specified application that match the query filter.
     *
     * @param bundleOption Indicates the bundle name and uid of the application. Both of them are required.
     * @param filter Indicates the query conditions. An empty groupName means that the result is not filtered by group.
     * @param notifications Indicates the active notifications matching the conditions.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode GetNotificationsByFilter(const NotificationBundleOption &bundleOption,
        const NotificationQueryFilter &filter, std::vector<sptr<Notification>> &notifications);

    /**
     * @brief Obtains the live view notification extra info by the extraInfoKeys. To call this method
     * to obtain particular live view notification extra info, you must have received the
     * @param filter
     * @param extraInfo
     * @return
     */
    InnerErrorCode GetActiveNotificationByFilter(
        const LiveViewFilter &filter, sptr<NotificationRequest> &request);

    /**
     * @brief Get notification parameters by id and label.
     *
     * @param notificationId Notification id.
     * @param label Notification label.
     * @param parameters Notification parameters to parameters.
     * @return Returns ERR_OK on success, error code on failure.
     */
    InnerErrorCode GetNotificationParameters(
        int32_t notificationId, const std::string &label, sptr<NotificationParameters> &parameters);

    /**
     * @brief Checks whether a specified application has the permission to publish notifications. If bundle specifies
     * the current application, no permission is required for calling this method. If bundle specifies another
     * application, the caller must have system permissions.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param allowed True if the application has permissions; returns false otherwise.
     * @return Returns is allowed notify result.
     */
    InnerErrorCode IsAllowedNotify(const NotificationBundleOption &bundleOption, bool &allowed);

    /**
     * @brief Sets whether to allow all applications to publish notifications on a specified device. The caller must
     * have system permissions to call this method.
     *
     * @param deviceId Indicates the ID of the device running the application. At present, this parameter can only
     *                 be null or an empty string, indicating the current device.
     * @param enabled Specifies whether to allow all applications to publish notifications. The value true
     *                indicates that notifications are allowed, and the value false indicates that notifications are not
     *                allowed.
     * @return Returns set notifications enabled for all bundles result.
     */
    InnerErrorCode SetNotificationsEnabledForAllBundles(const std::string &deviceId, bool enabled);

    /**
     * @brief Sets whether to allow the current application to publish notifications on a specified device. The caller
     * must have system permissions to call this method.
     *
     * @param deviceId Indicates the ID of the device running the application. At present, this parameter can
     *                 only be null or an empty string, indicating the current device.
     * @param enabled Specifies whether to allow the current application to publish notifications. The value
     *                true indicates that notifications are allowed, and the value false indicates that
     *                notifications are not allowed.
     * @return Returns set notifications enabled for default bundle result.
     */
    InnerErrorCode SetNotificationsEnabledForDefaultBundle(const std::string &deviceId, bool enabled);

    /**
     * @brief Sets whether to allow a specified application to publish notifications on a specified device. The caller
     * must have system permissions to call this method.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param deviceId Indicates the ID of the device running the application. At present, this parameter can only
     *                 be null or an empty string, indicating the current device.
     * @param enabled Specifies whether to allow the given application to publish notifications. The value
     *                true indicates that notifications are allowed, and the value false indicates that notifications
     *                are not allowed.
     * @return Returns set notifications enabled for specified bundle result.
     */
    InnerErrorCode SetNotificationsEnabledForSpecifiedBundle(
        const NotificationBundleOption &bundleOption, const std::string &deviceId, bool enabled);

    /**
     * @brief Sets whether to allow a specified application to to show badge.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param enabled Specifies whether to allow the given application to show badge.
     * @return Returns set result.
     */
    InnerErrorCode SetShowBadgeEnabledForBundle(const NotificationBundleOption &bundleOption, bool enabled);

    /**
     * @brief Sets whether to allow a specified application to to show badge.
     *
     * @param bundleOptions Indicates the bundle name, uid and is show badge of the application.
     * @return Returns set result.
     */
    InnerErrorCode SetShowBadgeEnabledForBundles(
        const std::vector<std::pair<NotificationBundleOption, bool>> &bundleOptions);

    /**
     * @brief Obtains the flag that whether to allow a specified application to to show badge.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param enabled Specifies whether to allow the given application to show badge.
     * @return Returns get result.
     */
    InnerErrorCode GetShowBadgeEnabledForBundle(const NotificationBundleOption &bundleOption, bool &enabled);

    /**
     * @brief Obtains the flag that whether to allow applications to show badge.
     *
     * @param bundleOptions Indicates the bundle name and uid of the application.
     * @param bundleEnable Allow applications to show badge.
     * @return Returns get result.
     */
    InnerErrorCode GetShowBadgeEnabledForBundles(const std::vector<NotificationBundleOption> &bundleOptions,
        std::map<sptr<NotificationBundleOption>, bool> &bundleEnable);

    /**
     * @brief Obtains the flag that whether to allow the current application to to show badge.
     *
     * @param enabled Specifies whether to allow the given application to show badge.
     * @return Returns get result.
     */
    InnerErrorCode GetShowBadgeEnabled(bool &enabled);

    /**
     * @brief Cancels the notification of the specified group of this application.
     *
     * @param groupName the specified group name.
     * @return Returns cancel group result.
     */
    InnerErrorCode CancelGroup(const std::string &groupName, const std::string &instanceKey = "");

    /**
     * @brief Removes the notification of the specified group of the specified application.
     *
     * @param bundleOption Indicates the bundle name and uid of the specified application.
     * @param groupName Indicates the specified group name.
     * @return Returns remove group by bundle result.
     */
    InnerErrorCode RemoveGroupByBundle(const NotificationBundleOption &bundleOption, const std::string &groupName);

    /**
     * @brief Sets the do not disturb time.
     * @note Your application must have system signature to call this method.
     *
     * @param doNotDisturbDate Indicates the do not disturb time to set.
     * @return Returns set do not disturb time result.
     */
    InnerErrorCode SetDoNotDisturbDate(const NotificationDoNotDisturbDate &doNotDisturbDate);

    /**
     * @brief Obtains the do not disturb time.
     * @note Your application must have system signature to call this method.
     *
     * @param doNotDisturbDate Indicates the do not disturb time to get.
     * @return Returns set do not disturb time result.
     */
    InnerErrorCode GetDoNotDisturbDate(NotificationDoNotDisturbDate &doNotDisturbDate);

    /**
     * @brief Add the do not disturb profiles.
     * @note Your application must have system signature to call this method.
     *
     * @param doNotDisturbProfiles Indicates the do not disturb profiles to add.
     * @return Returns add do not disturb profiles result.
     */
    InnerErrorCode AddDoNotDisturbProfiles(const std::vector<sptr<NotificationDoNotDisturbProfile>> &profiles);
    InnerErrorCode AddDoNotDisturbProfiles(
        const std::vector<sptr<NotificationDoNotDisturbProfile>> &profiles, const int32_t userId);

    /**
     * @brief Remove the do not disturb profiles.
     * @note Your application must have system signature to call this method.
     *
     * @param doNotDisturbProfiles Indicates the do not disturb profiles to remove.
     * @return Returns remove do not disturb profiles result.
     */
    InnerErrorCode RemoveDoNotDisturbProfiles(const std::vector<sptr<NotificationDoNotDisturbProfile>> &profiles);
    InnerErrorCode RemoveDoNotDisturbProfiles(
        const std::vector<sptr<NotificationDoNotDisturbProfile>> &profiles, const int32_t userId);

    /**
     * @brief Obtains the flag that whether to support do not disturb mode.
     *
     * @param doesSupport Specifies whether to support do not disturb mode.
     * @return Returns check result.
     */
    InnerErrorCode DoesSupportDoNotDisturbMode(bool &doesSupport);

    /**
     * @brief Is coming call need silent in do not disturb mode.
     *
     * @param phoneNumber the calling format number.
     * @return Returns silent in do not disturb mode.
     */
    InnerErrorCode IsNeedSilentInDoNotDisturbMode(const std::string &phoneNumber, int32_t callerType);
    InnerErrorCode IsNeedSilentInDoNotDisturbMode(
        const std::string &phoneNumber, int32_t callerType, const int32_t userId);

    /**
     * @brief Checks if the device supports distributed notification.
     *
     * @param enabled True if the device supports distributed notification; false otherwise.
     * @return Returns is distributed enabled result.
     */
    InnerErrorCode IsDistributedEnabled(bool &enabled);

    /**
     * @brief Sets whether the device supports distributed notifications.
     *
     * @param enable Specifies whether to enable the device to support distributed notification.
     *               The value true indicates that the device is enabled to support distributed notifications, and
     *               the value false indicates that the device is forbidden to support distributed notifications.
     * @return Returns enable distributed result.
     */
    InnerErrorCode EnableDistributed(const bool enabled);

    /**
     * @brief Sets whether an application supports distributed notifications.
     *
     * @param bundleOption Indicates the bundle name and uid of an application.
     * @param enabled Specifies whether to enable an application to support distributed notification.
     *                The value true indicates that the application is enabled to support distributed notifications,
     *                and the value false indicates that the application is forbidden to support distributed
     *                notifications.
     * @return Returns enable distributed by bundle result.
     */
    InnerErrorCode EnableDistributedByBundle(const NotificationBundleOption &bundleOption, const bool enabled);

    /**
     * @brief Sets whether this application supports distributed notifications.
     *
     * @param enabled Specifies whether to enable this application to support distributed notification.
     *                The value true indicates that this application is enabled to support distributed notifications,
     *                and the value false indicates that this application is forbidden to support distributed
     *                notifications.
     * @return Returns enable distributed self result.
     */
    InnerErrorCode EnableDistributedSelf(const bool enabled);

    /**
     * @brief Checks whether an application supports distributed notifications.
     *
     * @param bundleOption Indicates the bundle name and uid of an application.
     * @param enabled True if the application supports distributed notification; false otherwise.
     * @return Returns is distributed enabled by bundle result.
     */
    InnerErrorCode IsDistributedEnableByBundle(const NotificationBundleOption &bundleOption, bool &enabled);

    /**
     * @brief Obtains the device remind type.
     * @note Your application must have system signature to call this method.
     *
     * @param remindType Indicates the device remind type to get.
     * @return Returns get device reminder type result.
     */
    InnerErrorCode GetDeviceRemindType(NotificationConstant::RemindType &remindType);

    /**
     * @brief Publishes a continuous task notification.
     *
     * @param request Indicates the NotificationRequest object for setting the notification content.
     *                This parameter must be specified.
     * @return Returns publish continuous task notification result.
     */
    InnerErrorCode PublishContinuousTaskNotification(const NotificationRequest &request);

    /**
     * @brief Cancels a published continuous task notification matching the specified label and notificationId.
     *
     * @param label Indicates the label of the continuous task notification to cancel.
     * @param notificationId Indicates the ID of the continuous task notification to cancel.
     * @return Returns cancel continuous task notification result.
     */
    InnerErrorCode CancelContinuousTaskNotification(const std::string &label, int32_t notificationId);

    /**
     * @brief Obtains whether the template is supported by the system.
     *
     * @param support whether is it a system supported template.
     * @return Returns check result.
     */
    InnerErrorCode IsSupportTemplate(const std::string &templateName, bool &support);

    /**
     * @brief Resets ans manager proxy when OnRemoteDied called.
     */
    void ResetAnsManagerProxy();

    /**
     * @brief try to reconnect ans SA when SA manager OnAddSystemAbility called.
     */
    void Reconnect();
    /**
     * @brief Checks whether this application has permission to publish notifications under the user.
     *
     * @param userId Indicates the userId of the application.
     * @param allowed True if the application has permissions; returns false otherwise.
     * @return Returns get allowed result.
     */
    InnerErrorCode IsAllowedNotify(const int32_t &userId, bool &allowed);

    /**
     * @brief Sets whether to allow all applications to publish notifications on a specified user.
     * The caller must have system permissions to call this method.
     *
     * @param userId Indicates the ID of the user running the application.
     * @param enabled Specifies whether to allow all applications to publish notifications. The value true
     *                indicates that notifications are allowed, and the value false indicates that notifications
     *                are not allowed.
     * @return Returns set notifications enabled for all bundles result.
     */
    InnerErrorCode SetNotificationsEnabledForAllBundles(const int32_t &userId, bool enabled);

    /**
     * @brief Removes notifications under specified user.
     * @note Your application must have platform signature to use this method.
     *
     * @param userId Indicates the ID of user whose notifications are to be removed.
     * @return Returns remove notification result.
     */
    InnerErrorCode RemoveNotifications(const int32_t &userId);

    /**
     * @brief Sets the do not disturb time on a specified user.
     * @note Your application must have system signature to call this method.
     *
     * @param userId Indicates the specific user.
     * @param doNotDisturbDate Indicates the do not disturb time to set.
     * @return Returns set do not disturb time result.
     */
    InnerErrorCode SetDoNotDisturbDate(const int32_t &userId, const NotificationDoNotDisturbDate &doNotDisturbDate);

    /**
     * @brief Obtains the do not disturb time on a specified user.
     * @note Your application must have system signature to call this method.
     *
     * @param userId Indicates the specific user.
     * @param doNotDisturbDate Indicates the do not disturb time to get.
     * @return Returns set do not disturb time result.
     */
    InnerErrorCode GetDoNotDisturbDate(const int32_t &userId, NotificationDoNotDisturbDate &doNotDisturbDate);

    /**
     * Set whether the application slot is enabled.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param slotType Indicates type of slot.
     * @param enable the type of slot enabled.
     * @param isForceControl Indicates whether the slot is affected by the notification switch.
     * @return Returns get slot number by bundle result.
     */
    InnerErrorCode SetEnabledForBundleSlot(const NotificationBundleOption &bundleOption,
        const NotificationConstant::SlotType &slotType, bool enabled, bool isForceControl);

    /**
     * Obtains whether the application slot is enabled.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param slotType Indicates type of slot.
     * @param enable the type of slot enabled to get.
     * @return Returns get slot number by bundle result.
     */
    InnerErrorCode GetEnabledForBundleSlot(
        const NotificationBundleOption &bundleOption, const NotificationConstant::SlotType &slotType, bool &enabled);

    /**
     * Obtains whether the current application slot is enabled.
     *
     * @param slotType Indicates type of slot.
     * @param enable the type of slot enabled to get.
     * @return Returns get enabled result.
     */
    InnerErrorCode GetEnabledForBundleSlotSelf(const NotificationConstant::SlotType &slotType, bool &enabled);

#ifdef ANM_SUPPORT_DUMP
    /**
     * @brief Obtains specific datas via specified dump option.
     *
     * @param cmd Indicates the specified dump command.
     * @param bundle Indicates the specified bundle name.
     * @param userId Indicates the specified userId.
     * @param recvUserId Indicates the specified receiver userId.
     * @param dumpInfo Indicates the container containing datas.
     * @return Returns check result.
     */
    InnerErrorCode ShellDump(const std::string &cmd, const std::string &bundle, int32_t userId, int32_t recvUserId,
        std::vector<std::string> &dumpInfo);
#endif
    /**
     * @brief Set whether to sync notifications to devices that do not have the app installed.
     *
     * @param userId Indicates the specific user.
     * @param enabled Allow or disallow sync notifications.
     * @return Returns set enabled result.
     */
    InnerErrorCode SetSyncNotificationEnabledWithoutApp(const int32_t userId, const bool enabled);

    /**
     * @brief Obtains whether to sync notifications to devices that do not have the app installed.
     *
     * @param userId Indicates the specific user.
     * @param enabled Allow or disallow sync notifications.
     * @return Returns get enabled result.
     */
    InnerErrorCode GetSyncNotificationEnabledWithoutApp(const int32_t userId, bool &enabled);

    /**
     * @brief Set badge number.
     *
     * @param badgeNumber The badge number.
     * @return Returns set badge number result.
     */
    InnerErrorCode SetBadgeNumber(int32_t badgeNumber, const std::string &instanceKey = "");

    /**
     * @brief Set badge number by bundle.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param badgeNumber The badge number.
     * @return Returns set badge number by bundle result.
     */
    InnerErrorCode SetBadgeNumberByBundle(const NotificationBundleOption &bundleOption, int32_t badgeNumber);

    /**
     * @brief Set badge number for dh by bundle.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param badgeNumber The badge number.
     * @return Returns set badge number by bundle result.
     */
    InnerErrorCode SetBadgeNumberForDhByBundle(const NotificationBundleOption &bundleOption, int32_t badgeNumber);

    /**
     * @brief Obtains allow notification application list.
     *
     * @param bundleOption Indicates the bundle bundleOption.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode GetAllNotificationEnabledBundles(std::vector<NotificationBundleOption> &bundleOption);
    InnerErrorCode GetAllNotificationEnabledBundles(
        std::vector<NotificationBundleOption> &bundleOption, const int32_t userId);

    /**
     * @brief Register Push Callback.
     *
     * @param pushCallback PushCallBack.
     * @param notificationCheckRequest Filter conditions for push check
     * @return Returns register PushCallback result.
     */
    InnerErrorCode RegisterPushCallback(
        const sptr<IRemoteObject> &pushCallback, const sptr<NotificationCheckRequest> &notificationCheckRequest);

    /**
     * @brief Unregister Push Callback.
     *
     * @return Returns unregister push Callback result.
     */
    InnerErrorCode UnregisterPushCallback();

    /**
     * @brief Set agent relationship.
     *
     * @param key Indicates storing agent relationship if the value is "PROXY_PKG".
     * @param value Indicates key-value pair of agent relationship.
     * @return Returns set result.
     */
    InnerErrorCode SetAdditionConfig(const std::string &key, const std::string &value);

    /**
     * @brief Update inner config.
     *        Requires caller to be native process and have OHOS_PERMISSION_NOTIFICATION_AGENT_CONTROLLER permission.
     *
     * @param configKey Indicates the config key.
     * @param configValue Indicates the config value.
     * @return Returns update result.
     */
    InnerErrorCode UpdateInnerConfig(const std::string &configKey, const std::string &configValue);

    /**
     * @brief Set priority config of bundle for intelligent identification.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param value Indicates priority config of bundle.
     * @return Returns set result.
     */
    InnerErrorCode SetBundlePriorityConfig(const NotificationBundleOption &bundleOption, const std::string &value);

    /**
     * @brief Get priority config of bundle for intelligent identification.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param value Indicates priority config of bundle.
     * @return Returns get result.
     */
    InnerErrorCode GetBundlePriorityConfig(const NotificationBundleOption &bundleOption, std::string &value);

    /**
     * @brief set priority notification switch.
     *
     * @param enabled Whether to allow sending priority notification.
     * @return Returns set result.
     */
    InnerErrorCode SetPriorityEnabled(const bool enabled);

    /**
     * @brief set priority notification switch with bundle info.
     *
     * @param bundleOption Indicates the bundle bundleOption.
     * @param enableStatus Whether to allow sending priority notification by bundle.
     * @return Returns set result.
     */
    InnerErrorCode SetPriorityEnabledByBundle(
        const NotificationBundleOption &bundleOption, const NotificationConstant::PriorityEnableStatus enableStatus);

    /**
     * @brief Query switch for sending priority notification.
     *
     * @param enabled Whether to allow sending priority notification.
     * @return Returns configuring Whether to allow sending priority notification.
     */
    InnerErrorCode IsPriorityEnabled(bool &enabled);

    /**
     * @brief Query switch for sending priority notification by bundle.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param enableStatus Whether to allow sending priority notification by bundle.
     * @return Returns configuring Whether to allow sending priority notification by bundle.
     */
    InnerErrorCode IsPriorityEnabledByBundle(
        const NotificationBundleOption &bundleOption, NotificationConstant::PriorityEnableStatus &enableStatus);

    /**
     * @brief Configuring whether to allow sending priority notification by bundles.
     *
     * @param priorityEnable indicates the bundle name, uid and priority enable status of the application.
     * @return Returns configuring Whether to allow sending priority notification by bundles.
     */
    InnerErrorCode SetPriorityEnabledByBundles(const std::map<sptr<NotificationBundleOption>, bool> &priorityEnable);

    /**
     * @brief Query switch for sending priority notification by bundles.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param priorityEnable indicates whether to allow sending priority notification by bundles.
     * @return Returns configuring Whether to allow sending priority notification by bundles.
     */
    InnerErrorCode GetPriorityEnabledByBundles(const std::vector<NotificationBundleOption> &bundleOptions,
        std::map<sptr<NotificationBundleOption>, bool> &priorityEnable);

    /**
     * @brief Checks whether the intelligent priority notification service is enabled.
     *
     * @param enabled Whether the intelligent priority notification service is enabled.
     * @return Returns result checking whether the intelligent priority notification service is enabled.
     */
    InnerErrorCode IsPriorityIntelligentEnabled(bool &enabled);

    /**
     * @brief Sets the enabling status of the intelligent priority notification.
     *
     * @param enabled Whether the intelligent priority notification service is enabled.
     * @return Returns result setting the enabling status of the intelligent priority notification.
     */
    InnerErrorCode SetPriorityIntelligentEnabled(const bool enabled);

    /**
     * @brief Gets the priority strategy of bundles.
     *
     * @param bundleOptions Indicates the bundle name and uid of the application.
     * @param strategies Indicates the priority strategy of bundles.
     * @return Returns result getting the priority strategy of bundles.
     */
    InnerErrorCode GetPriorityStrategyByBundles(const std::vector<NotificationBundleOption> &bundleOptions,
        std::map<sptr<NotificationBundleOption>, int64_t> &strategies);

    /**
     * @brief Sets the priority strategy of bundles.
     *
     * @param strategies Indicates the priority strategy of bundles.
     * @return Returns result setting the priority strategy of bundles.
     */
    InnerErrorCode SetPriorityStrategyByBundles(const std::map<sptr<NotificationBundleOption>, int64_t> &strategies);

    /**
     * @brief Update priority type of notification and notify subscriber.
     *
     * @param request Indicates the NotificationRequest object for setting the notification content.
     *                This parameter must be specified.
     * @return Returns update priority type of notification result.
     */
    InnerErrorCode TriggerUpdatePriorityType(const NotificationRequest &request);

    InnerErrorCode SetNotificationSwitch(const std::string &switchName, bool switchState, int32_t userId);

    InnerErrorCode GetNotificationSwitch(
        const std::string &switchName, int32_t userId, NotificationConstant::SWITCH_STATE &switchState);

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
    InnerErrorCode TriggerUpdateAiExtNotification(const sptr<NotificationRequest> &request,
        const sptr<NotificationClassification> &notificationClassification);

    /**
     * @brief Sets whether to allow a specified application to publish notifications cross
     * device collaboration. The caller must have system permissions to call this method.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param deviceType Indicates the type of the device running the application.
     * @param enabled Specifies whether to allow the given application to publish notifications. The value
     *                true indicates that notifications are allowed, and the value false indicates that notifications
     *                are not allowed.
     * @param isNotification Indicates notification switch or liveview swtich, default is notification switch.
     * @return Returns set notifications enabled for specified bundle result.
     */
    InnerErrorCode SetDistributedEnabledByBundle(
        const NotificationBundleOption &bundleOption, const std::string &deviceType, const bool enabled,
        const bool isNotification = true);

    /**
     * @brief Get the bundle list whether to allow a specified application to publish notifications cross
     * device collaboration. The caller must have system permissions to call this method.
     *
     * @param isNotification Indicates notification switch or liveview swtich, default is notification switch.
     * @return Returns the bundle list for cross device collaboration.
     */
    InnerErrorCode GetDistributedBundleListByType(const bool isNotification,
        std::vector<DistributedBundleOption> &enableList);

    /**
     * @brief Get the cross device application specified information. The caller must have system
     * permissions to call this method.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @return Returns the detail bundle info for cross device collaboration.
     */
    InnerErrorCode GetDistributedBundleInfo(const std::vector<NotificationBundleOption>& bundleOption,
        std::vector<DistributedNotificationBundleInfo>& bundleInfoList);

    /**
     * @brief Sets whether to allow a specified application to publish notifications cross
     * device collaboration. The caller must have system permissions to call this method.
     *
     * @param bundles Indicates the bundles.
     * @param deviceType Indicates the type of the device running the application.
     * @return Returns set distributed enabled for specified bundle result.
     */
    InnerErrorCode SetDistributedBundleOption(
        const std::vector<DistributedBundleOption> &bundles, const std::string &deviceType);

    /**
     * @brief get whether to allow a specified application to publish notifications cross
     * device collaboration. The caller must have system permissions to call this method.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param deviceType Indicates the type of the device running the application.
     * @param enabled Specifies whether to allow the given application to publish notifications. The value
     *                true indicates that notifications are allowed, and the value false indicates that notifications
     *                are not allowed.
     * @return Returns set notifications enabled for specified bundle result.
     */
    InnerErrorCode IsDistributedEnabledByBundle(
        const NotificationBundleOption &bundleOption, const std::string &deviceType,
        bool isNotification, int32_t &enabled);

    /**
     * @brief Sets whether to allow a specified application to publish notifications cross
     * device collaboration. The caller must have system permissions to call this method.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param enabled Specifies whether to allow the given application to publish notifications. The value
     *                true indicates that notifications are allowed, and the value false indicates that notifications
     *                are not allowed.
     * @return Returns set notifications enabled for specified bundle result.
     */
    InnerErrorCode SetSilentReminderEnabled(const NotificationBundleOption &bundleOption, const bool enabled);

    /**
     * @brief get whether to allow a specified application to publish notifications cross
     * device collaboration. The caller must have system permissions to call this method.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param enabled Specifies whether to allow the given application to publish notifications. The value
     *                true indicates that notifications are allowed, and the value false indicates that notifications
     *                are not allowed.
     * @return Returns set notifications enabled for specified bundle result.
     */
    InnerErrorCode IsSilentReminderEnabled(const NotificationBundleOption &bundleOption, int32_t &enableStatus);

    /**
     * @brief Configuring Whether to Synchronize Common Notifications to Target Devices.
     *
     * @param deviceType Target device type.
     * @param enabled Whether to Synchronize Common Notifications to Target Devices.
     * @return Returns configuring Whether to Synchronize Common Notifications to Target Devices result.
     */
    InnerErrorCode SetDistributedEnabled(const std::string &deviceType, const bool &enabled);

    /**
     * @brief Querying Whether to Synchronize Common Devices to Target Devices.
     *
     * @param deviceType Target device type.
     * @param enabled Whether to Synchronize Common Notifications to Target Devices.
     * @return Returns Whether to Synchronize Common Notifications to Target Devices result.
     */
    InnerErrorCode IsDistributedEnabled(const std::string &deviceType, bool &enabled);

    /**
     * @brief Obtains the set of supported distributed abilities.
     *
     * @param abilityId The set of supported distributed abilities.
     * @return Returns result in Obtains the set of supported distributed abilities.
     */
    InnerErrorCode GetDistributedAbility(int32_t &abilityId);

    /**
     * @brief Get the target device's authorization status.
     *
     * @param deviceType Type of the target device whose status you want to set.
     * @param deviceId The id of the target device.
     * @param userId The userid of the target device.
     * @param isAuth Return The authorization status.
     * @return Returns get result.
     */
    InnerErrorCode GetDistributedAuthStatus(
        const std::string &deviceType, const std::string &deviceId, int32_t userId, bool &isAuth);

    /**
     * @brief Set the target device's authorization status.
     *
     * @param deviceType Type of the target device whose status you want to set.
     * @param deviceId The id of the target device.
     * @param userId The userid of the target device.
     * @param isAuth The authorization status.
     * @return Returns set result.
     */
    InnerErrorCode SetDistributedAuthStatus(
        const std::string &deviceType, const std::string &deviceId, int32_t userId, bool isAuth);

    /**
     * @brief Set distributed target device list.
     *
     * @param deviceType Type of the target device whose status you want to set.
     * @return Returns set result.
     */
    InnerErrorCode UpdateDistributedDeviceList(const std::string &deviceType);

    /**
     * @brief Get Enable smartphone to collaborate with other devices for intelligent reminders
     *
     * @param deviceType Indicates the type of the device running the application.
     * @param enabled Specifies whether to allow the given application to publish notifications.
     *                The value true indicates that notifications are allowed, and the value
     *                false indicates that notifications are not allowed.
     * @return Returns set notifications enabled for specified bundle result.
     */
    InnerErrorCode IsSmartReminderEnabled(const std::string &deviceType, bool &enabled);

    /**
     * @brief Set Enable smartphone to collaborate with other devices for intelligent reminders
     *
     * @param deviceType Indicates the type of the device running the application.
     * @param enabled Specifies whether to allow the given application to publish notifications.
     *                The value true indicates that notifications are allowed, and the value
     *                false indicates that notifications are not allowed.
     * @return Returns set notifications enabled for specified bundle result.
     */
    InnerErrorCode SetSmartReminderEnabled(const std::string &deviceType, const bool enabled);

    /**
     * @brief Set the channel switch for collaborative reminders.
       The caller must have system permissions to call this method.
     *
     * @param slotType Indicates the slot type of the application.
     * @param deviceType Indicates the type of the device running the application.
     * @param enabled Indicates slot switch status.
     * @return Returns set channel switch result.
     */
    InnerErrorCode SetDistributedEnabledBySlot(
        const NotificationConstant::SlotType &slotType, const std::string &deviceType, const bool enabled);

    /**
     * @brief Query the channel switch for collaborative reminders.
       The caller must have system permissions to call this method.
     *
     * @param slotType Indicates the slot type of the application.
     * @param deviceType Indicates the type of the device running the application.
     * @param enabled Indicates slot switch status.
     * @return Returns channel switch result.
     */
    InnerErrorCode IsDistributedEnabledBySlot(
        const NotificationConstant::SlotType &slotType, const std::string &deviceType, bool &enabled);

    /**
     * @brief Cancels a published agent notification.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param id Indicates the unique notification ID in the application.
     * @return Returns cancel result.
     */
    InnerErrorCode CancelAsBundleWithAgent(const NotificationBundleOption &bundleOption, const int32_t id);

    /**
     * @brief Set the status of the target device.
     *
     * @param deviceType Type of the device whose status you want to set.
     * @param status The status.
     * @return Returns set result.
     */
    InnerErrorCode SetTargetDeviceStatus(const std::string &deviceType, const uint32_t status,
        const std::string deviceId = std::string());

    /**
     * @brief Set the status of the target device.
     *
     * @param deviceType Type of the device whose status you want to set.
     * @param status The status.
     * @param controlFlag The control flag.
     * @return Returns set result.
     */
    InnerErrorCode SetTargetDeviceStatus(const std::string &deviceType,
        const uint32_t status, const uint32_t controlFlag,
        const std::string deviceId = std::string(), int32_t userId = 0);

    InnerErrorCode SetTargetDeviceBundleList(const std::string& deviceType, const std::string& deviceId,
            int operatorType, const std::vector<std::string>& bundleList, const std::vector<std::string>& labelList);

    InnerErrorCode SetTargetDeviceSwitch(const std::string& deviceType, const std::string& deviceId,
            bool notificaitonEnable, bool liveViewEnable);

    InnerErrorCode GetTargetDeviceBundleList(const std::string& deviceType, const std::string& deviceId,
            std::vector<std::string>& bundleList, std::vector<std::string>& labelList);

    InnerErrorCode SetDeviceDistributedBundleList(DistributedBundleChangeType type,
        const std::vector<NotificationDistributedBundle>& bundles);

    InnerErrorCode SetTargetDeviceAbility(const std::string& deviceType, const int32_t ability);

    InnerErrorCode GetLocalDistributedBundleList(const std::string& deviceType,
        std::vector<NotificationDistributedBundle>& bundles);

    InnerErrorCode GetMutilDeviceStatus(const std::string &deviceType, const uint32_t status,
        std::string& deviceId, int32_t& userId);

#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
    /**
     * @brief Register Swing swingCbFunc.
     *
     * @param swingCallback swingCbFunc.
     * @return Returns register swingCbFunc result.
     */
    InnerErrorCode RegisterSwingCallback(const std::function<void(bool, int)> swingCbFunc);
#endif

    /**
     * @brief Get do not disturb profile by id.
     *
     * @param id Profile id.
     * @param status Indicates the NotificationDoNotDisturbProfile objects.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode GetDoNotDisturbProfile(int64_t id, sptr<NotificationDoNotDisturbProfile> &profile);
    InnerErrorCode GetDoNotDisturbProfile(
        int64_t id, sptr<NotificationDoNotDisturbProfile> &profile, const int32_t userId);

    /**
     * @brief Whether reminders are allowed.
     *
     * @param bundleName app bundleName
     * @param isAllowUseReminder is allow use reminder
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode AllowUseReminder(const std::string& bundleName, bool& isAllowUseReminder);
    InnerErrorCode AllowUseReminder(const std::string& bundleName, const int32_t userId, bool& isAllowUseReminder);

    /**
     * @brief Get the status of the target device.
     *
     * @param deviceType Type of the device whose status you want to set.
     * @param status The status.
     * @return Returns set result.
     */
    InnerErrorCode GetTargetDeviceStatus(const std::string &deviceType, int32_t& status);

    /**
     * @brief Ans service died, OnRemoteDied called.
     */
    void OnServiceDied();

    /**
     * @brief Ans service has come back online: re-register all subscriptions still
     * alive in this process (design ADR-7, called by AnsManagerDeathRecipient).
     */
    void ReSubscribeNotifications();

    /**
     * @brief Update Notification Timer by uid.
     *
     * @param uid uid.
     * @return Returns Update result.
     */
    InnerErrorCode UpdateNotificationTimerByUid(const int32_t uid, const bool isPaused);

    /**
     * @brief Set switch and bundle list of disable notification feature.
     *
     * @param notificationDisable Switch and bundle list of disable notification feature.
     * @return Returns set result.
     */
    InnerErrorCode DisableNotificationFeature(const NotificationDisable &notificationDisable);

    /**
     * @brief Set bundle list of silent auth notification.
     *
     * @param bundleList Bundle name list of silent auth management, empty list means cancel the management.
     * @param userId Indicates the user id, SUBSCRIBE_USER_INIT means current active user.
     * @return Returns set result.
     */
    InnerErrorCode SetSilentAuthNotificationInfo(
        const std::vector<std::string> &bundleList, int32_t userId);

    /**
     * @brief Obtains the notification switch limited bundles of the specified user.
     *
     * @param userId Indicates the user id.
     * @param switchLimited Indicates the bundle name and switch state map.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode GetNotificationSwitchLimitedBundles(
        int32_t userId, std::map<std::string, bool> &switchLimited);

    /**
     * @brief Obtains the silent auth managed bundle name list of the specified user.
     *
     * @param userId Indicates the user id.
     * @param bundleList Indicates the silent auth managed bundle name list.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode GetSilentAuthNotificationBundles(
        int32_t userId, std::vector<std::string> &bundleList);

    /**
     * @brief Obtains allow liveview application list.
     *
     * @param bundleOption Indicates the bundle bundleOption.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode GetAllLiveViewEnabledBundles(std::vector<NotificationBundleOption> &bundleOption);
    InnerErrorCode GetAllLiveViewEnabledBundles(
        std::vector<NotificationBundleOption> &bundleOption, const int32_t userId);

    /**
     * @brief Obtains allow distributed application list.
     *
     * @param deviceType Indicates device type.
     * @param bundleOption Indicates the bundle bundleOption.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode GetAllDistribuedEnabledBundles(const std::string& deviceType,
        std::vector<NotificationBundleOption> &bundleOption);

    /**
     * @brief Distribution operation based on hashCode.
     *
     * @param hashCode Unique ID of the notification.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode DistributeOperation(sptr<NotificationOperationInfo>& operationInfo,
        const sptr<IAnsOperationCallback> &callback);

    /**
     * @brief Reply distribute operation.
     *
     * @param hashCode Unique ID of the notification.
     * @param result The result of the distribute operation.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode ReplyDistributeOperation(const std::string& hashCode, const int32_t result);

    /**
     * @brief Trigger a user reply on a live view notification that carries reply buttons.
     *
     * Forwarded to the service; ERR_OK only means accepted, the result comes via operationCallback.
     *
     * @param operationName Identifies the operation scenario (several scenarios share this interface).
     *        Cannot be empty, at most 203 bytes; the service rejects unsupported values with
     *        ERR_ANS_INNER_INVALID_PARAM. Currently supported: USER_REPLY_OPERATION_NAME.
     * @param operationInfo Gives the hashcode and the user's selection.
     * @param callback Indicates the callback receiving the final result.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode TriggerUserReply(const std::string& operationName,
        const sptr<NotificationOperationInfo>& operationInfo, const sptr<IAnsOperationCallback> &callback);

    /**
     * @brief Get notificationRequest by hashCode.
     *
     * @param hashCode Unique ID of the notification.
     * @param notificationRequest The request of of the notification.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode GetNotificationRequestByHashCode(
        const std::string& hashCode, sptr<NotificationRequest>& notificationRequest);

    /**
     * @brief set rule of generate hashCode.
     *
     * @param type generate hashCode.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode SetHashCodeRule(const uint32_t type);
    InnerErrorCode SetHashCodeRule(const uint32_t type, const int32_t userId);

    /**
     * @brief get distributed device list.
     *
     * @param deviceTypes Indicates device types.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode GetDistributedDevicelist(std::vector<std::string> &deviceTypes);

    /**
     * Set whether the application slot is enabled.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param slotType Indicates type of slot.
     * @param enable the type of slot enabled.
     * @param isForceControl Indicates whether the slot is affected by the notification switch.
     * @return Returns get slot number by bundle result.
     */
    InnerErrorCode SetDefaultSlotForBundle(const NotificationBundleOption& bundleOption,
        const NotificationConstant::SlotType &slotType, bool enabled, bool isForceControl);

    /**
     * @brief Set check config.
     *
     * @param response Indicates the result of check.
     * @param requestId Indicates the request.
     * @param key Indicates live view config if the value is "APP_LIVEVIEW_CONFIG".
     * @param value Indicates key-value pair of live view.
     * @return Returns set result.
     */
    InnerErrorCode SetCheckConfig(int32_t response, const std::string& requestId, const std::string& key,
        const std::string& value);

    /**
     * @brief get live view config.
     *
     * @param bundleList Indicates bundle name.
     * @return Returns set result.
     */
    InnerErrorCode GetLiveViewConfig(const std::vector<std::string>& bundleList);

    /**
     * @brief Set the notification extension subscription state.
     * @param bundle Indicates the bundle name and uid of the application.
     * @param ringtoneInfo Custom ringtone information.
     * @return Returns set result.
     */
    InnerErrorCode SetRingtoneInfoByBundle(const NotificationBundleOption& bundle,
        const NotificationRingtoneInfo &ringtoneInfo);

    /**
     * @brief Get the notification extension subscription state.
     * @param bundle Indicates the bundle name and uid of the application.
     * @param ringtoneInfo Custom ringtone information.
     * @return Returns get result.
     */
    InnerErrorCode GetRingtoneInfoByBundle(
        const NotificationBundleOption &bundle, NotificationRingtoneInfo &ringtoneInfo);

    /**
     * @brief Background unaware proxy.
     *
     * @param uidList List of uid applications.
     * @param isPorxy Proxy or Cancel proxy
     * @return Returns request result.
     */
    InnerErrorCode ProxyForUnaware(const std::vector<int32_t>& uidList, bool isProxy);

    /**
     * @brief Obtains reminder info of application list.
     *
     * @param bundles Indicates the bundles bundleOption.
     * @param reminderInfo Indicates the bundles reminderInfo.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode GetReminderInfoByBundles(
        const std::vector<NotificationBundleOption> &bundles, std::vector<NotificationReminderInfo> &reminderInfo);

    /**
     * @brief Set reminder info for application list.
     *
     * @param reminderInfo Indicates the bundles reminderInfo.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode SetReminderInfoByBundles(const std::vector<NotificationReminderInfo> &reminderInfo);

    /**
     * @brief Set geofence switch.
     *
     * @param enabled Set enable or not.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode SetGeofenceEnabled(bool enabled);

    /**
     * @brief Checks if the geofence is enabled.
     *
     * @param enabled whether the geofence is enabled.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode IsGeofenceEnabled(bool &enabled);

    /**
     * @brief Clear delayed release notification.
     *
     * @param triggerKeys Unique ID of the notifications.
     * @param userIds Indicates the specific users.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode ClearDelayNotification(
        const std::vector<std::string> &triggerKeys, const std::vector<int32_t> &userIds);

    /**
     * @brief Publish delayed release notification.
     *
     * @param triggerKey Unique ID of the notification.
     * @param userId Indicates the specific user.
     * @return Returns ERR_OK on success, others on failure.
     */
    InnerErrorCode PublishDelayedNotification(const std::string &triggerKey, int32_t userId);

    /**
     * @brief Subscribe the notification when the bluetooth addr is connected.
     *
     * @param infos The info to be subscribe.
     * @return Returns subscribe result.
     */
    InnerErrorCode NotificationExtensionSubscribe(
        const std::vector<sptr<NotificationExtensionSubscriptionInfo>>& infos);

    /**
     * @brief Subscribe the priority notification.
     *
     * @param priorityStrategy The priority strategy.
     * @return Returns subscribe result.
     */
    InnerErrorCode NotificationExtensionSubscribe(int32_t priorityStrategy);

    /**
     * @brief Unsubscribe the notification.
     *
     * @return Returns unsubscribe result.
     */
    InnerErrorCode NotificationExtensionUnsubscribe();

    /**
     * @brief Obtains the subscribe info for app.
     * @param infos The returned subscribe info.
     * @return Returns get result.
     */
    InnerErrorCode GetSubscribeInfo(std::vector<sptr<NotificationExtensionSubscriptionInfo>>& infos);

    /**
     * @brief Obtains whether the notification extension subscription is enabled.
     * @param enabled True if the subscription is enabled.
     * @return Returns get result.
     */
    InnerErrorCode IsUserGranted(bool& enabled);

    /**
     * @brief Obtains whether the notification extension subscription is enabled.
     * @param targetBundle The bundle option to be queried.
     * @param enabled True if the subscription is enabled.
     * @return Returns get result.
     */
    InnerErrorCode GetUserGrantedState(const NotificationBundleOption& targetBundle, bool& enabled);

    /**
     * @brief Set the notification extension subscription state.
     * @param targetBundle The bundle option to be set.
     * @param enabled True if the subscription is enabled.
     * @return Returns set result.
     */
    InnerErrorCode SetUserGrantedState(const NotificationBundleOption& targetBundle, bool enabled);

    /**
     * @brief Obtains the list of bundleOption which subscribed by targetBundle
     * @param targetBundle The bundle option to be queried.
     * @param enabledBundles the list of subscribed bundle options.
     * @return Returns get result.
     */
    InnerErrorCode GetUserGrantedEnabledBundles(const NotificationBundleOption& targetBundle,
        std::vector<sptr<NotificationBundleOption>>& enabledBundles);

    /**
     * @brief Obtains the list of bundleOption which granted by user.
     * @param bundles The returned list.
     * @return Returns get result.
     */
    InnerErrorCode GetUserGrantedEnabledBundlesForSelf(std::vector<sptr<NotificationBundleOption>>& bundles);

    /**
     * @brief Set the bundleOptions of the extensionAbility to be subscribed or unsubscribed.
     * @param targetBundle The bundle option to be set.
     * @param enabledBundles The bundle option list to be configured.
     * @param enabled Set enabled or not.
     * @return Returns set result.
     */
    InnerErrorCode SetUserGrantedBundleState(const NotificationBundleOption& targetBundle,
        const std::vector<sptr<NotificationBundleOption>>& enabledBundles, bool enabled);

    /**
     * @brief Obtains the current icon of the specified bundle which is granted by self.
     * @param bundleName The bundle name to be queried.
     * @param bundleIcon The returned bundle icon information.
     * @return Returns get result.
     */
    InnerErrorCode GetUserGrantedBundleIcon(
        const std::string& bundleName, sptr<NotificationBundleIconInfo>& bundleIcon);

    /**
     * @brief Disables the notification cooperation switch of the specified bundle granted by self.
     * @param bundle The bundle option to be disabled.
     * @return Returns set result.
     */
    InnerErrorCode DisableUserGrantedByBundle(const NotificationBundleOption& bundle);

    /**
     * @brief Obtains all bundles that are available for notification extension subscription.
     *
     * @param bundles Indicates the returned list of bundle options.
     * @return Returns ERR_OK on success; otherwise returns a specific error code.
     */
    InnerErrorCode GetAllSubscriptionBundles(std::vector<sptr<NotificationBundleOption>>& bundles);

    /**
     * @brief Checks whether the current app is allowed to open the subscribe settings UI.
     *
     * @return Returns ERR_OK if allowed; otherwise returns the specific error code.
     */
    InnerErrorCode CanOpenSubscribeSettings();

    /**
     * @brief Obtains the badge number of the current application in the system.
     *
     * @param badgeNumber Indicates the badge number of the current application.
     * @return Returns get notification badge number result.
     */
    InnerErrorCode GetBadgeNumber(int32_t &badgeNumber);

    /**
     * @brief Register Badge Query Callback.
     *
     * @param badgeQueryCallback BadgeQueryCallback.
     * @return Returns register Badge Query Callback result.
     */
    InnerErrorCode RegisterBadgeQueryCallback(const std::shared_ptr<IBadgeQueryCallback> &badgeQueryCallback);

    /**
     * @brief Unregister Badge Query Callback.
     *
     * @param badgeQueryCallback BadgeQueryCallback.
     * @return Returns unregister Badge Query Callback result.
     */
    InnerErrorCode UnRegisterBadgeQueryCallback(const std::shared_ptr<IBadgeQueryCallback> &badgeQueryCallback);

    /**
     * @brief Is Do Not Disturb currently enabled
     *
     * @param userId The userid of the target device.
     * @param enabled True if Do Not Disturb currently enabled
     * @return Returns get result.
     */
    InnerErrorCode IsDoNotDisturbEnabled(int32_t userId, bool& enabled);

    /**
     * @brief Check if the current app does not allow interruptions
     *
     * @param userId The userid of the target device.
     * @param enabled True if current app does not allow interruptions
     * @return Returns get result.
     */
    InnerErrorCode IsNotifyAllowedInDoNotDisturb(int32_t userId, bool& isAllowed);

    /**
     * @brief get notification switch state.
     *
     * @param bundleOption Indicates the bundle name and uid of the application.
     * @param state The application notification switch state.
     * @return Returns get notification switch state result.
     */
    InnerErrorCode GetNotificationSwitch(const NotificationBundleOption &bundleOption,
        NotificationConstant::SWITCH_STATE &state);

    /**
     * @brief Obtains the notification statistics of the bundleOptions
     *
     * @param bundleOptions The list of bundle option.
     * @param statistics The list of notificationStatistics.
     * @return Returns get result.
     */
    InnerErrorCode GetStatisticsByBundle(const std::vector<NotificationBundleOption> &bundleOptions,
        std::vector<NotificationStatistics> &statistics);

    /**
     * @brief Delays a notification to remind again after a specified time interval
     *
     * @param hashCode The hashCode of the notification to snooze.
     * @param delayTime  The time interval in seconds to delay the reminder.
     * @return Returns set result.
     */
    InnerErrorCode SnoozeNotification(const std::string &hashCode, const int64_t delayTime);

    /**
     * @brief Batch query whether the notification slot is enabled for multiple bundles.
     *
     * @param bundleOptions Indicates the list of bundle name and uid of the applications.
     * @param slotType Indicates the slot type.
     * @param slotEnabled Indicates the output map from bundle option to enabled state.
     * @return Returns get result.
     */
    InnerErrorCode GetEnabledForBundleSlots(const std::vector<NotificationBundleOption> &bundleOptions,
        const NotificationConstant::SlotType &slotType,
        std::map<sptr<NotificationBundleOption>, bool> &slotEnabled);
private:
    /**
     * @brief Gets Ans Manager proxy.
     *
     * @return Returns true if succeed; returns false otherwise.
     */
    sptr<IAnsManager> GetAnsManagerProxy();

    /**
     * @brief Checks if the MediaContent can be published.
     *
     * @param request Indicates the specified request.
     * @return Returns true if the MediaContent can be published; returns false otherwise.
     */
    bool CanPublishMediaContent(const NotificationRequest &request) const;

    /**
     * @brief Checks whether the picture size exceeds the limit.
     *
     * @param request Indicates the specified request.
     * @return Returns the uint32_t.
     */
    InnerErrorCode CheckImageSize(const NotificationRequest &request);

    /**
     * @brief Checks whether the notification doesn't support distribution.
     *
     * @param type Indicates the specified NotificationContent::Type.
     * @return Returns true if the notification doesn't support distribution; returns false otherwise.
     */
    bool IsNonDistributedNotificationType(const NotificationContent::Type &type);

    /**
     * @brief Checks if the LiveViewContent can be published.
     *
     * @param request Indicates the specified request.
     * @return Returns true if the MediaContent can be published; returns false otherwise.
     */
    bool CanPublishLiveViewContent(const NotificationRequest &request) const;

    bool IsValidTemplate(const NotificationRequest &request) const;
    bool IsValidDelayTime(const NotificationRequest &request) const;
    void CreateSubscribeListener(const std::shared_ptr<NotificationSubscriber> &subscriber,
        sptr<SubscriberListener> &listener);
    void CreateBadgeQueryListener(const std::shared_ptr<IBadgeQueryCallback> &badgeQueryCallback,
        sptr<BadgeQueryListener> &listener);
    // Builds the effective filter of a self subscription (the caller's own bundle) so that the
    // replay record can mirror a following partial unsubscribe. Returns nullptr when the own
    // bundle name cannot be resolved; callers then fall back to the legacy record without filter.
    sptr<NotificationSubscribeInfo> BuildSelfSubscribeInfo();

public:
    static std::shared_ptr<AnsNotification> GetInstance();

private:
    // Subscription context kept for auto re-subscription after the ANS service restarts
    // (design ADR-7): the SDK hosts two subscription paths — the shared_ptr style via
    // SubscriberListener (subscribers_) and the reference style via
    // NotificationSubscriber::SubscriberImpl (NAPI/ArkTS chain); weak references avoid
    // extending the lifetime of any subscriber object.
    struct SubscriptionRecord {
        sptr<NotificationSubscribeInfo> subscribeInfo;
        bool isSelf = false;
        bool isV26 = false;
        uint32_t subscribedFlags = 0;
    };
    struct LocalLiveViewSubscriptionRecord {
        bool isNative = false;
    };
    // Outcome of updating the client-side replay record when an unsubscribe arrives. The replay
    // record is the snapshot used to re-subscribe after an ANS restart, so it must track partial
    // unsubscribe. The caller only branches on KEPT (retain the subscriber listener) vs any other
    // value (drop the listener); the remaining values distinguish why no record is kept, for
    // logging and unit tests. This replaces an earlier bool return that left zombie listeners when
    // the record was missing or the remaining-filter rebuild failed.
    enum class ReplayRecordUpdateResult {
        REMOVED,    // record deleted: full unsubscribe, or partial unsubscribe emptied the filter
        KEPT,       // record retained: partial unsubscribe still has filters (or subscribe-all no-op)
        NOT_FOUND,  // no replay record exists for this subscriber
        FAILED,     // remaining-filter rebuild failed; record defensively dropped
    };
    using NormalReplayRecords = std::vector<std::pair<sptr<IAnsSubscriber>, SubscriptionRecord>>;
    using LocalLiveViewReplayRecords =
        std::vector<std::pair<sptr<IAnsSubscriberLocalLiveView>, LocalLiveViewSubscriptionRecord>>;
    void AddSubscriptionRecord(const sptr<IAnsSubscriber> &stub,
        const sptr<NotificationSubscribeInfo> &subscribeInfo, bool isSelf, bool isV26, uint32_t subscribedFlags);
    void AddLocalLiveViewSubscriptionRecord(const sptr<IAnsSubscriberLocalLiveView> &stub, bool isNative);
    void RemoveSubscriptionRecord(const sptr<IAnsSubscriber> &stub);
    void RemoveSubscriptionRecordLocked(const sptr<IAnsSubscriber> &stub);
    ReplayRecordUpdateResult UpdateSubscriptionRecordAfterUnsubscribe(const sptr<IAnsSubscriber> &stub,
        const sptr<NotificationSubscribeInfo> &subscribeInfo);
    ReplayRecordUpdateResult UpdateSubscriptionRecordAfterUnsubscribeLocked(const sptr<IAnsSubscriber> &stub,
        const sptr<NotificationSubscribeInfo> &subscribeInfo);
    void UpdateSubscriberAfterUnsubscribeLocked(const sptr<IAnsSubscriber> &stub,
        const sptr<NotificationSubscribeInfo> &subscribeInfo);
    void CollectReSubscribeRecords(NormalReplayRecords &normalRecords,
        LocalLiveViewReplayRecords &liveViewRecords);
    void CollectBadgeQueryListeners(std::vector<sptr<BadgeQueryListener>> &listeners);
    void ReSubscribeBadgeQueryCallbacks(const sptr<IAnsManager> &proxy,
        const std::vector<sptr<BadgeQueryListener>> &listeners, size_t &successCount, size_t &failedCount,
        bool &retryNeeded);
    ErrCode ReSubscribeNormalRecord(const sptr<IAnsManager> &proxy, const sptr<IAnsSubscriber> &stub,
        const SubscriptionRecord &record);
    bool ReSubscribeNotificationsInternal();
    bool HandleReSubscribeRetry(uint32_t retryAttempt, uint64_t retryEpoch);
    void ScheduleReSubscribeRetry(uint32_t retryAttempt, uint64_t retryEpoch);
    static uint32_t GetReSubscribeRetryDelayMs(uint32_t retryAttempt);
    void InvalidateReSubscribeRetry();

    std::mutex subscriberMutex_;
    std::map<std::shared_ptr<NotificationSubscriber>, sptr<SubscriberListener>> subscribers_;
    std::vector<std::pair<wptr<IAnsSubscriber>, SubscriptionRecord>> subscriptionRecords_;
    std::vector<std::pair<wptr<IAnsSubscriberLocalLiveView>, LocalLiveViewSubscriptionRecord>>
        localLiveViewSubscriptionRecords_;
    std::atomic<bool> reSubscribeRetryScheduled_ {false};
    std::atomic<uint64_t> reSubscribeRetryEpoch_ {0};
    std::atomic<uint64_t> reSubscribeRetryScheduledEpoch_ {0};
    std::mutex badgeQueryMutex_;
    std::map<std::shared_ptr<IBadgeQueryCallback>, sptr<BadgeQueryListener>> badgeQueryCallbacks_;
#ifdef NOTIFICATION_SMART_REMINDER_SUPPORTED
    std::mutex swingMutex_;
    sptr<SwingCallBackService> swingCallBackService_;
#endif
};
}  // namespace Notification
}  // namespace OHOS

#endif  // BASE_NOTIFICATION_ANS_STANDARD_FRAMEWORKS_ANS_CORE_INCLUDE_ANS_NOTIFICATION_H
