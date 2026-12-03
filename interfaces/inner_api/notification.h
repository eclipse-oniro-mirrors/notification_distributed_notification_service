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

#ifndef BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_INTERFACES_INNER_API_NOTIFICATION_H
#define BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_INTERFACES_INNER_API_NOTIFICATION_H

#include "notification_classification.h"
#include "notification_request.h"
#include "notification_voice_content.h"
#include "parcel.h"
#include "uri.h"

namespace OHOS {
namespace Notification {
class Notification final : public Parcelable {
public:
    /**
     * @brief A constructor used to create a Notification instance by existing NotificationRequest object.
     *
     * @param request Indicates the existing NotificationRequest object.
     */
    Notification(const sptr<NotificationRequest> &request);

    /**
     * @brief A constructor used to create a Notification instance by existing NotificationRequest object.
     *
     * @param deviceId Indicates the device id.
     * @param request Indicates the existing NotificationRequest object.
     */
    Notification(const std::string &deviceId, const sptr<NotificationRequest> &request);

    /**
     * @brief A constructor used to create a Notification instance by copying parameters from an existing one.
     *
     * @param other Indicates the Notification object.
     */
    Notification(const Notification &other);

    ~Notification();

    /**
     * @brief Obtains whether to enable the notification light when a notification is received on the device, provided
     * that this device has a notification light.
     *
     * @return Returns true if led light color is set.
     */
    bool EnableLight() const;

    /**
     * @brief Obtains the sound enabled or not, set by ANS.
     *
     * @return Returns true if sound is set.
     */
    bool EnableSound() const;

    /**
     * @brief Obtains the vibrate enabled or not, set by ANS.
     *
     * @return Returns true if vibrate style is set.
     */
    bool EnableVibrate() const;

    /**
     * @brief Obtains the bundle's name which publish this notification.
     *
     * @return Returns the bundle's name.
     */
    std::string GetBundleName() const;

    /**
     * @brief Obtains the bundle's name which create this notification.
     *
     * @return Returns the creator bundle name.
     */
    std::string GetCreateBundle() const;

    /**
     * @brief Obtains the label of this notification.
     *
     * @return Returns the label.
     */
    std::string GetLabel() const;

    /**
     * @brief Obtains the color of the notification light in a NotificationSlot object
     *
     * @return Returns the color of the notification light.
     */
    int32_t GetLedLightColor() const;

    /**
     * @brief Sets the notification display effect, including whether to display this notification on the lock screen,
     * and how it will be presented if displayed.
     *
     * @return Returns the display effect of this notification on the lock screen.
     */
    NotificationConstant::VisiblenessType GetLockscreenVisibleness() const;

    /**
     * @brief The ID passed to setGroup(), or the override, or null.
     *
     * @return Returns the string of group.
     */
    std::string GetGroup() const;

    /**
     * @brief Obtains the id of the notification.
     *
     * @return Returns the id supplied to NotificationManager::Notify(int, NotificationRequest).
     */
    int32_t GetId() const;

    /**
     * @brief A key for this notification record.
     *
     * @return Returns a unique instance key.
     */
    std::string GetKey() const;

    void SetKey(const std::string& key);

    /**
     * @brief Obtains the notification request set by ANS.
     *
     * @return Returns NotificationRequest object.
     */
    NotificationRequest GetNotificationRequest() const;

    /**
     * @brief Obtains the notification request point set by ANS.
     *
     * @return Returns NotificationRequest sptr.
     */
    sptr<NotificationRequest> GetNotificationRequestPoint() const;

    /**
     * @brief Obtains the time notification was posted.
     *
     * @return Returns the time notificationRequest was posted.
     */
    int64_t GetPostTime() const;

    /**
     * @brief Obtains the sound uri.
     *
     * @return Returns the sound set by ANS.
     */
    Uri GetSound() const;

    /**
     * @brief Obtains the UID of the notification creator.
     *
     * @return Returns the UID of the notification creator.
     */
    int32_t GetUid() const;

    /**
     * @brief Obtains the PID of the notification creator.
     *
     * @return Returns the PID of the notification creator.
     */
    pid_t GetPid() const;

    /**
     * @brief Checks whether this notification is unremovable.
     * @return Returns true if this notification is unremovable; returns false otherwise.
     */
    bool IsUnremovable() const;

    /**
     * @brief Obtains the vibration style for this notifications.
     *
     * @return Returns the vibration style.
     */
    std::vector<int64_t> GetVibrationStyle() const;

    /**
     * @brief This notification is part of a group or not.
     *
     * @return Returns true if this notification is part of a group.
     */
    bool IsGroup() const;

    /**
     * @brief Checks whether this notification is displayed as a floating icon on top of the screen.
     *
     * @return Returns true if this notification is displayed as a floating icon; returns false otherwise.
     */
    bool IsFloatingIcon() const;

    /**
     * @brief Obtains the remind type of a notification.
     * @return Returns the remind type of a notification.
     */
    NotificationConstant::RemindType GetRemindType() const;

    /**
     * @brief Whether to support remove allowed.
     * @return Returns the current remove allowed status.
     */
    bool IsRemoveAllowed() const;

    /**
     * @brief Gets the notification source.
     * @return Returns the notification slot type.
     */
    NotificationConstant::SourceType GetSourceType() const;

    /**
     * @brief Gets the device id of the notification source.
     *
     * @return Returns the device id.
     */
    std::string GetDeviceId() const;

    /**
     * @brief Obtains the UserId of the notification creator.
     *
     * @return Returns the UserId of the notification creator.
     */
    int32_t GetUserId() const;

    /**
     * @brief Obtains the instance key of the notification creator.
     *
     * @return Returns the instance key of the notification creator.
     */
    std::string GetInstanceKey() const;

    /**
     * @brief Obtains the UserId of the notification receiver.
     *
     * @return Returns the UserId of the notification receiver.
     */
    int32_t GetRecvUserId() const;

    /**
     * @brief Dumps a string representation of the object.
     *
     * @return Returns a string representation of the object.
     */
    std::string Dump() const;

    /**
     * @brief Marshals a Notification object into a Parcel.
     *
     * @param parcel Indicates the Parcel object for marshalling.
     * @return Returns true if the marshalling is successful; returns false otherwise.
     */
    bool Marshalling(Parcel &parcel) const;

    /**
     * @brief Unmarshals a Notification object from a Parcel.
     *
     * @param Indicates the Parcel object for unmarshalling.
     * @return Returns true if the unmarshalling is successful; returns false otherwise.
     */
    static Notification *Unmarshalling(Parcel &parcel);

    /**
     * @brief Obtains the update timer id.
     *
     * @return Returns the id of the notification update timer.
     */
    uint64_t GetUpdateTimer() const;

    /**
     * @brief Obtains the update timer id.
     *
     * @param updateTimerId the id of the notification update timer.
     */
    void SetUpdateTimer(uint64_t updateTimerId);

    /**
     * @brief Obtains the finish timer id of notification.
     *
     * @return Returns the id of the notification finish timer.
     */
    uint64_t GetFinishTimer() const;

    /**
     * @brief Obtains the finish timer id.
     *
     * @param finishTimerId the id of the notification finish timer.
     */
    void SetFinishTimer(uint64_t finishTimerId);

    /**
     * @brief Obtains the trigger timer id of notification.
     *
     * @return Returns the id of the notification trigger timer.
     */
    uint64_t GetGeofenceTriggerTimer() const;

    /**
     * @brief Obtains the trigger timer id.
     *
     * @param triggerTimerId the id of the notification trigger timer.
     */
    void SetGeofenceTriggerTimer(uint64_t triggerTimerId);

    /**
     * @brief Obtains the archive timer id of notification.
     *
     * @return Returns the id of the notification archive timer.
     */
    uint64_t GetArchiveTimer() const;

    /**
     * @brief Obtains the archive timer id.
     *
     * @param archiveTimerId the id of the notification archive timer.
     */
    void SetArchiveTimer(uint64_t archiveTimerId);

    /**
     * @brief Obtains the autoDeleted timer id of notification.
     *
     * @return Returns the id of the notification autoDeleted timer.
     */
    uint64_t GetAutoDeletedTimer() const;

    /**
     * @brief Obtains the autoDeleted timer id.
     *
     * @param autoDeletedTimerId the id of the notification archive autoDeleted.
     */
    void SetAutoDeletedTimer(uint64_t autoDeletedTimerId);

    /**
     * @brief Sets the voice content of the notification.
     *
     * @param voiceContent Indicates the voice content object.
     */
    void SetVoiceContent(const std::shared_ptr<NotificationVoiceContent> &voiceContent);

    /**
     * @brief Obtains the voice content of the notification.
     *
     * @return Returns the voice content object.
     */
    std::shared_ptr<NotificationVoiceContent> GetVoiceContent() const;

    /**
     * @brief Sets the classification payload attached to this notification callback.
     *
     * @param notificationClassification Indicates the classification payload.
     */
    void SetNotificationClassification(const sptr<NotificationClassification> &notificationClassification);

    /**
     * @brief Obtains the optional classification payload attached to this notification callback.
     *
     * @return Returns the classification payload if present; returns nullptr otherwise.
     */
    sptr<NotificationClassification> GetNotificationClassification() const;
private:
    Notification();
    void SetEnableSound(const bool &enable);
    void SetEnableLight(const bool &enable);
    void SetEnableVibration(const bool &enable);
    void SetLedLightColor(const int32_t &color);
    void SetLockScreenVisbleness(const NotificationConstant::VisiblenessType &visbleness);
    void SetPostTime(const int64_t &time);
    void SetSound(const Uri &sound);
    void SetVibrationStyle(const std::vector<int64_t> &style);
    void SetRemindType(const NotificationConstant::RemindType &reminType);
    void SetRemoveAllowed(bool removeAllowed);
    void SetSourceType(NotificationConstant::SourceType sourceType);
    bool ReadFromParcel(Parcel &parcel);
    bool ReadFromParcelBool(Parcel &parcel);
    bool ReadFromParcelString(Parcel &parcel);
    bool ReadFromParcelInt32(Parcel &parcel);
    bool ReadFromParcelInt64(Parcel &parcel);
    bool ReadFromParcelUint64(Parcel &parcel);
    bool ReadFromParcelParcelable(Parcel &parcel);
    bool MarshallingBool(Parcel &parcel) const;
    bool MarshallingString(Parcel &parcel) const;
    bool MarshallingInt32(Parcel &parcel) const;
    bool MarshallingInt64(Parcel &parcel) const;
    bool MarshallingUint64(Parcel &parcel) const;
    bool MarshallingParcelable(Parcel &parcel) const;

private:
    bool enableSound_ {false};
    bool enableLight_ {false};
    bool enableVibration_ {false};
    bool isRemoveAllowed_ {true};
    std::string key_ {""};
    std::string deviceId_ {""};
    int32_t ledLightColor_ {0};
    NotificationConstant::VisiblenessType lockscreenVisibleness_ {NotificationConstant::VisiblenessType::NO_OVERRIDE};
    NotificationConstant::RemindType remindType_ {NotificationConstant::RemindType::NONE};
    NotificationConstant::SourceType sourceType_ {NotificationConstant::SourceType::TYPE_NORMAL};
    sptr<NotificationRequest> request_ {nullptr};
    int64_t postTime_ {0};
    uint64_t updateTimerId_ {0};
    uint64_t finishTimerId_ {0};
    uint64_t triggerTimerId_ {0};
    uint64_t archiveTimerId_ {0};
    std::shared_ptr<Uri> sound_ {nullptr};
    std::vector<int64_t> vibrationStyle_ {};
    uint64_t autoDeletedTimerId_ {0};
    std::shared_ptr<NotificationVoiceContent> voiceContent_ {nullptr};
    sptr<NotificationClassification> notificationClassification_ {nullptr};

    friend class AdvancedNotificationService;
    friend class AdvancedNotificationReminderFlagsService;
    friend class NotificationSlotFilter;
    friend class DisturbFilter;
};
}  // namespace Notification
}  // namespace OHOS
#endif  // BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_INTERFACES_INNER_API_NOTIFICATION_H
