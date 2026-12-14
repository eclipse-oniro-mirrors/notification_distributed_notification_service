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

#ifndef BASE_NOTIFICATION_ANS_SERVICES_ADVANCED_NOTIFICATION_REMINDER_FLAGS_SERVICE_H
#define BASE_NOTIFICATION_ANS_SERVICES_ADVANCED_NOTIFICATION_REMINDER_FLAGS_SERVICE_H

#include "notification.h"
#include "notification_record.h"
#include "nocopyable.h"
#include "singleton.h"
#ifdef ENABLE_ANS_PRIVILEGED_MESSAGE_EXT_WRAPPER
#include "ans_status.h"
#endif

namespace OHOS {
namespace Notification {
class AdvancedNotificationReminderFlagsService final
    : public DelayedSingleton<AdvancedNotificationReminderFlagsService> {
    DECLARE_DELAYED_SINGLETON(AdvancedNotificationReminderFlagsService);
public:
    DISALLOW_COPY_AND_MOVE(AdvancedNotificationReminderFlagsService);

    // publish flow: flags initialization and control flags handling
#ifdef ENABLE_ANS_PRIVILEGED_MESSAGE_EXT_WRAPPER
    AnsStatus HandlePrivilegeMessage(const sptr<NotificationRequest> &request,
        const sptr<NotificationBundleOption> &bundleOption, const bool isAgentController);
#endif
    void SetRequestBySlotType(const sptr<NotificationRequest> &request,
        const sptr<NotificationBundleOption> &bundleOption, const sptr<NotificationSlot> &slot);
    void ChangeNotificationByControlFlags(const std::shared_ptr<NotificationRecord> &record,
        const bool isAgentController);
    void DoNotDisturbUpdataReminderFlags(const std::shared_ptr<NotificationRecord> &record);
    void CloseAlert(const std::shared_ptr<NotificationRecord> &record);

    // subscribe-consume flow
    sptr<NotificationRequest> BuildConsumeRequest(const NotificationRequest &sourceRequest);
    bool DisableSilentReplayReminderFlags(const sptr<NotificationRequest> &request);

    // owner-update flow
    void RestoreRequestFlags(const std::shared_ptr<NotificationRecord> &record);

    // snooze flow
    void RecomputeSnoozeReminderFlags(const std::shared_ptr<NotificationRecord> &recordNew,
        const sptr<NotificationBundleOption> &bundleOption, const sptr<NotificationSlot> &slot);
    void DisableReminderFlagsBySilentReminder(const std::shared_ptr<NotificationRecord> &record,
        const sptr<NotificationBundleOption> &bundleOption);

    // collaborate flow
    void SetCollaborateReminderFlag(const sptr<NotificationRequest> &request);

private:
    void SetBothDistributedFlagBit(const sptr<NotificationRequest> &request,
        const NotificationConstant::ReminderFlag &bit, const bool status);
    void ApplyReminderFlagsToRequest(const sptr<NotificationRequest> &request, uint32_t reminderMode,
        int32_t userId, bool isPriority);
    void HandleFlagsWithRequest(const sptr<NotificationRequest> &request,
        const sptr<NotificationBundleOption> &bundleOption);
    void PrepareSnoozeDeviceFlag(const sptr<NotificationRequest> &request,
        const std::shared_ptr<NotificationFlags> &currentFlags, bool isPriority);
    void DisableReminderFlagsByControl(const std::shared_ptr<NotificationRecord> &record,
        const std::shared_ptr<NotificationFlags> &flags, uint32_t notificationControlFlags);
};
}  // namespace Notification
}  // namespace OHOS

#endif // BASE_NOTIFICATION_ANS_SERVICES_ADVANCED_NOTIFICATION_REMINDER_FLAGS_SERVICE_H
