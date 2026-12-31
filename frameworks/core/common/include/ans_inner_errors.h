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

#ifndef BASE_NOTIFICATION_ANS_STANDARD_INNERKITS_BASE_INCLUDE_ANS_INNER_ERRORS_H
#define BASE_NOTIFICATION_ANS_STANDARD_INNERKITS_BASE_INCLUDE_ANS_INNER_ERRORS_H

#include <map>
#include <sstream>
#include "errors.h"

namespace OHOS {
namespace Notification {
/**
 * ErrCode layout
 *
 * +-----+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 * | Bit |31|30|29|28|27|26|25|24|23|22|21|20|19|18|17|16|15|14|13|12|11|10|09|08|07|06|05|04|03|02|01|00|
 * +-----+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 * |Field|Reserved|        Subsystem      |  Module      |                              Code             |
 * +-----+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 */

constexpr uint32_t EVENT_SUB_MODULE_OFFSET = 8;  // sub-module offset value

// ANS's module const defined.
enum AnsModule : uint32_t {
    ANS_MODULE_COMMON = 0x00,
};

// Offset of common event sub-system's errcode base.
constexpr ErrCode ANS_COMMON_ERR_OFFSET = ErrCodeOffset(SUBSYS_NOTIFICATION, ANS_MODULE_COMMON);

// Error code defined.
enum ErrorCode : uint32_t {
    ERR_ANS_SERVICE_NOT_READY = ANS_COMMON_ERR_OFFSET + 1,
    ERR_ANS_SERVICE_NOT_CONNECTED,
    ERR_ANS_INVALID_PARAM,
    ERR_ANS_INVALID_UID,
    ERR_ANS_NOT_SYSTEM_SERVICE,
    ERR_ANS_INVALID_PID,
    ERR_ANS_INVALID_BUNDLE,
    ERR_ANS_NOT_ALLOWED,
    ERR_ANS_PARCELABLE_FAILED,
    ERR_ANS_TRANSACT_FAILED,
    ERR_ANS_REMOTE_DEAD,
    ERR_ANS_NO_MEMORY,
    ERR_ANS_TASK_ERR,
    ERR_ANS_NON_SYSTEM_APP,
    ERR_ANS_PERMISSION_DENIED,
    ERR_ANS_NOTIFICATION_NOT_EXISTS,
    ERR_ANS_NOTIFICATION_IS_UNREMOVABLE,
    ERR_ANS_OVER_MAX_ACTIVE_PERSECOND,
    ERR_ANS_ICON_OVER_SIZE,
    ERR_ANS_PICTURE_OVER_SIZE,
    ERR_ANS_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED,
    ERR_ANS_PREFERENCES_NOTIFICATION_SLOT_NOT_EXIST,
    ERR_ANS_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST,
    ERR_ANS_PREFERENCES_NOTIFICATION_SLOT_TYPE_NOT_EXIST,
    ERR_ANS_PREFERENCES_NOTIFICATION_SLOTGROUP_NOT_EXIST,
    ERR_ANS_PREFERENCES_NOTIFICATION_SLOTGROUP_ID_INVALID,
    ERR_ANS_PREFERENCES_NOTIFICATION_SLOTGROUP_EXCEED_MAX_NUM,
    ERR_ANS_PREFERENCES_NOTIFICATION_READ_TEMPLATE_CONFIG_FAILED,
    ERR_ANS_DISTRIBUTED_OPERATION_FAILED,
    ERR_ANS_DISTRIBUTED_GET_INFO_FAILED,
    ERR_ANS_NOTIFICATION_IS_UNALLOWED_REMOVEALLOWED,
    ERR_ANS_GET_ACTIVE_USER_FAILED,
    ERR_ANS_SUBSCRIBER_IS_DELETING,
    ERR_ANS_PREFERENCES_NOTIFICATION_SLOT_ENABLED,
    ERR_ANS_DLP_HAP,
    ERR_ANS_PUSH_CHECK_FAILED,
    ERR_ANS_DIALOG_POP_SUCCEEDED,
    ERR_ANS_DIALOG_IS_POPPING,
    ERR_ANS_PUSH_CHECK_UNREGISTERED,
    ERR_ANS_REPEAT_CREATE,
    ERR_ANS_END_NOTIFICATION,
    ERR_ANS_EXPIRED_NOTIFICATION,
    ERR_ANS_PUSH_CHECK_NETWORK_UNREACHABLE,
    ERR_ANS_PUSH_CHECK_EXTRAINFO_INVALID,
    ERR_ANS_OVER_MAX_UPDATE_PERSECOND,
    ERR_ANS_DUPLICATE_MSG,
    ERR_ANS_NO_AGENT_SETTING,
    ERR_ANS_NO_PROFILE_TEMPLATE,
    ERR_ANS_ENCRYPT_FAIL,
    ERR_ANS_DECRYPT_FAIL,
    ERR_ANS_REJECTED_WITH_DISABLE_NOTIFICATION,
    ERR_ANS_OPERATION_TIMEOUT,
    ERR_ANS_LOCAL_SUBSCRIBE_CHECK_FAILED,
    ERR_ANS_CHECK_WEAK_NETWORK,
    ERR_ANS_NO_CUSTOM_RINGTONE_INFO,
    ERR_ANS_GEOFENCE_ENABLED,
    ERR_ANS_GEOFENCE_EXCEEDED,
    ERR_ANS_VOICE_SUMMARY_COUNT_EXCEEDED,
    ERR_ANS_DEVICE_NOT_SUPPORT,
    ERR_ANS_INVALID_BUNDLE_OPTION,
    ERR_ANS_NOT_IMPL_EXTENSIONABILITY,
    ERR_ANS_GEOFENCING_OPERATION_TIMEOUT,
    ERR_ANS_ERROR_LOCATION_CLOSED,
    ERR_ANS_AWARNESS_SUGGESTIONS_CLOSED,
    ERR_ANS_NOTIFICATION_SNOOZE_NOTALLOWED,
    ERR_ANS_CUSTOM_EXTENSION_EXISTS_CHECK_FAILED,
    ERR_ANS_CUSTOM_EXTENSION_RIGHTS_CHECK_FAILED,
    ERR_ANS_USER_NOT_EXIST,
    ERR_ANS_ADMIN_SYSTEM_LIVE_VIEW_NOT_REMOVABLE,
    ERR_ANS_ADMIN_NOTIFICATION_USER_DELETABLE_ONLY,
    ERR_ANS_REPLY_SCHEDULE_FAILED,
    ERR_ANS_REPLY_TIMER_FAILED,
};

enum ReminderErrorCode : uint32_t {
    ERR_REMINDER_PERMISSION_DENIED = 201,
    ERR_REMINDER_INVALID_PARAM = 401,
    ERR_REMINDER_NOTIFICATION_NOT_ENABLE = 1700001,
    ERR_REMINDER_NUMBER_OVERLOAD,
    ERR_REMINDER_NOT_EXIST,
    ERR_REMINDER_PACKAGE_NOT_EXIST,
    ERR_REMINDER_CALLER_TOKEN_INVALID,
    ERR_REMINDER_DATA_SHARE_PERMISSION_DENIED,
    ERR_REMINDER_PARAM_ERROR,
};

// Internal reminder error code, which must never be exposed to applications directly.
// It indicates that the caller has not applied for the agent reminder development
// capability or its signature is incorrect, so the number of available reminders is 0.
// The JS-NAPI and ArkTS-ANI framework layers must translate it back to
// ERR_REMINDER_NUMBER_OVERLOAD (1700002) with a specific message.
// Keep the value in sync with ERR_REMINDER_NOT_APPLY_CAPABILITY in
// frameworks/reminder_ani/include/reminder_ani_common.h.
constexpr int32_t ERR_REMINDER_NOT_APPLY_CAPABILITY = 230001;

// Notification error msg
extern std::string MANDATORY_PARAMETER_ARE_LEFT_UNSPECIFIED;
extern std::string INCORRECT_PARAMETER_TYPES;
extern std::string PARAMETER_VERIFICATION_FAILED;

// Common error code
const uint32_t ERROR_PERMISSION_DENIED = 201;          // No permission to call the interface.
const uint32_t ERROR_NOT_SYSTEM_APP    = 202;          // Not system application to call the interface.
const uint32_t ERROR_ENTERPRISE_POLICY_PROHIBITED = 203; // Prohibited by enterprise management policies.
const uint32_t ERROR_PARAM_INVALID     = 401;          // Invalid input parameter.
const uint32_t ERROR_SYSTEM_CAP_ERROR  = 801;          // The specified SystemCapability names was not found.

// Notification error code
const int32_t ERROR_INTERNAL_ERROR               = 1600001;    // Internal error.
const int32_t ERROR_IPC_ERROR                    = 1600002;    // Marshalling or unmarshalling error.
const int32_t ERROR_SERVICE_CONNECT_ERROR        = 1600003;    // Failed to connect to the service.
const int32_t ERROR_NOTIFICATION_CLOSED          = 1600004;    // Notification disabled.
const int32_t ERROR_SLOT_CLOSED                  = 1600005;    // Notification slot disabled.
const int32_t ERROR_NOTIFICATION_UNREMOVABLE     = 1600006;    // Notification deletion disabled.
const int32_t ERROR_NOTIFICATION_NOT_EXIST       = 1600007;    // The notification does not exist.
const int32_t ERROR_USER_NOT_EXIST               = 1600008;    // The user does not exist.
// The notification sending frequency reaches the upper limit.
const int32_t ERROR_OVER_MAX_NUM_PER_SECOND      = 1600009;
const int32_t ERROR_DISTRIBUTED_OPERATION_FAILED = 1600010;    // Distributed operation failed.
const int32_t ERROR_READ_TEMPLATE_CONFIG_FAILED  = 1600011;    // Failed to read the template configuration.
const int32_t ERROR_NO_MEMORY                    = 1600012;    // No memory space.
const int32_t ERROR_DIALOG_IS_POPPING            = 1600013;    // A notification dialog box is already displayed.
const int32_t ERROR_NO_RIGHT                     = 1600014;    // No permission.
const int32_t ERROR_REPEAT_SET                   = 1600015;    // Repeat create or end.
const int32_t ERROR_EXPIRED_NOTIFICATION         = 1600016;    // The notification version for this update is too low.
const int32_t ERROR_NO_AGENT_SETTING             = 1600017;    // No corresponding agent relationship configuration.
const int32_t ERROR_SETTING_WINDOW_EXIST         = 1600018;    // The notification settings window is already displayed.
const int32_t ERROR_NO_PROFILE_TEMPLATE          = 1600019;    // The do-not-disturb profile does not exist.
const int32_t ERROR_REJECTED_WITH_DISABLE_NOTIFICATION =
    1600020; // The application is not allowed to send notifications due to permission settings.
const int32_t ERROR_DISTRIBUTED_OPERATION_TIMEOUT          = 1600021;    // Distributed operation timeout.
const int32_t ERROR_BUNDLE_INVALID               = 1600022;    // The specified bundle is invalid.
const int32_t ERROR_NOT_IMPL_EXTENSIONABILITY    =
    1600023;    // App Not Implement NotificationSubscriberExtensionAbility.
const int32_t ERROR_NO_CUSTOM_RINGTONE_INFO      =
    1600024;    // The specified bundle has no custom ringtone information.
const int32_t ERROR_GEOFENCE_ENABLED             = 1600025;    // Geofencing disabled.
const int32_t ERROR_LOCATION_CLOSED              = 1600026;    // The location switch is off.
const int32_t ERROR_AWARNESS_SUGGESTIONS_CLOSED  =
    1600027;    // The "Awareness & suggestions" switch of the location-based service is off.
const int32_t ERR_NOTIFICATION_NOT_SUPPORT       = 1600028;    // This notification is not supported.
const int32_t ERROR_LIVE_VIEW_EXTENSION_NOT_FOUND =
    1600029;    // The system failed to find the ExtensionAbility instance for the custom Live View widget template.
const int32_t ERROR_NETWORK_UNREACHABLE          = 2300007;    // Network unreachable.
const int32_t ERROR_BUNDLE_NOT_FOUND             = 17700001;   // The specified bundle name was not found.

}  // namespace Notification
}  // namespace OHOS

#endif  // BASE_NOTIFICATION_ANS_STANDARD_INNERKITS_BASE_INCLUDE_ANS_INNER_ERRORS_H
