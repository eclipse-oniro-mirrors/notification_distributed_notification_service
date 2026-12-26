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

#ifndef BASE_NOTIFICATION_ANS_STANDARD_INNERKITS_BASE_INCLUDE_ANS_CONST_DEFINE_H
#define BASE_NOTIFICATION_ANS_STANDARD_INNERKITS_BASE_INCLUDE_ANS_CONST_DEFINE_H

#include <vector>

#include "uri.h"

#include "notification_constant.h"

namespace OHOS {
namespace Notification {
// Max active notification number
constexpr size_t MAX_ACTIVE_NUM = 1000;
constexpr uint32_t MAX_ACTIVE_NUM_PERAPP = 100;
constexpr uint32_t MAX_CREATE_NUM_PERSECOND = 15;
constexpr uint32_t MAX_UPDATE_NUM_PERSECOND = 30;
constexpr uint32_t MAX_CREATE_NUM_PERSECOND_PERAPP = 10;
constexpr uint32_t MAX_UPDATE_NUM_PERSECOND_PERAPP = 20;
constexpr std::chrono::seconds CALLER_FLOW_CONTRL_EXPIRE_TIME = std::chrono::seconds(1);
constexpr size_t MAX_SLOT_NUM = 5;
constexpr uint32_t MAX_ICON_SIZE = 192 * 1024;
constexpr uint32_t MAX_PICTURE_SIZE = 2 * 1024 * 1024;
constexpr uint32_t MAX_LIVE_VIEW_ICON_NUM = 11;
constexpr bool SUPPORT_DO_NOT_DISTRUB = true;
constexpr uint32_t SYSTEM_SERVICE_UID = 1000;
constexpr uint32_t MAX_CONVERSATIONAL_NUM = 10000;
constexpr uint32_t MAX_PERMIT_MIME_TYPE_NUM = 10000;
constexpr uint32_t MAX_ACTION_BUTTON_NUM = 3;
constexpr int32_t MAX_PARCELABLE_VECTOR_NUM = 10000;
constexpr int32_t MAX_STATUS_VECTOR_NUM = 1000;
constexpr uint32_t MAX_CANCELED_PARCELABLE_VECTOR_NUM = 200;

constexpr int32_t STR_MAX_SIZE = 204;
constexpr int32_t STR_500K_SIZE = 512000 + 2;
constexpr int32_t COMMON_TEXT_SIZE = 3074;
constexpr int32_t MAX_BUNDLE_LIST_SIZE = 1000;
constexpr uint32_t MAX_SLOT_SIZE = 1000;
constexpr uint32_t MAX_VIBRATION_VALUES_SIZE = 1000;
constexpr uint32_t MAX_EXTENSION_SUBSCRIPTION_INFO_SIZE = 1000;
/**
 * Client-side timeout of triggerUserReply (OPEN-022): the server total is 14 s, plus a 1 s margin.
 */
constexpr int64_t USER_REPLY_SDK_TIMEOUT_MS = 15000;
/**
 * Length limits of triggerUserReply parameters (UTF-8 bytes, OPEN-034); shared by NAPI/ANI/service.
 */
constexpr int32_t USER_REPLY_MAX_SHORT_STRING_LEN = STR_MAX_SIZE - 1;
constexpr int32_t USER_REPLY_MAX_USER_INPUT_LEN = 1027;
/**
 * The operationName of the live view reply scenario. triggerUserReply is shared by several scenarios
 * and uses operationName to tell them apart; this is the one supported today. The supported set is
 * owned by the service (SUPPORTED_OPERATIONS), not by the SDK or the bindings.
 */
constexpr char USER_REPLY_OPERATION_NAME[] = "com.ohos.liveview.userReply";

constexpr int32_t DEFAULT_UID = 0;
constexpr int32_t INVALID_USER_ID = -1;
constexpr int32_t MAX_USER_ID = 10736;
constexpr int64_t INVALID_PROFILE_ID = -1;
constexpr int32_t SUBSCRIBE_USER_INIT = -1;
constexpr int32_t SUBSCRIBE_USER_ALL = -2;
constexpr int32_t SUBSCRIBE_PID_INIT = -1;
constexpr int32_t DEFAULT_USER_ID = 100;
constexpr int32_t ZERO_USERID = 0;
constexpr int32_t SUBSCRIBE_USER_SYSTEM_BEGIN = 0;
constexpr int32_t SUBSCRIBE_USER_SYSTEM_END = 99;
constexpr int32_t NOTIFICATION_MIN_COUNT = 0;
constexpr int32_t NOTIFICATION_MAX_COUNT = 1024;
constexpr uint32_t MAX_PUBLISH_DELAY_TIME = 5;
constexpr int32_t DO_NOT_DISTURB_PROFILE_MIN_ID = 1;
constexpr int32_t DO_NOT_DISTURB_PROFILE_MAX_ID = 10;
constexpr int32_t PKG_INSTALL_STATUS_UNKMOWN = -1;
constexpr int32_t PKG_INSTALL_STATUS_UNINSTALL = 0;
constexpr int32_t PKG_INSTALL_STATUS_INSTALL = 1;
constexpr int64_t PRIORITY_STRATEGY_DEFAULT = static_cast<int64_t>(
    NotificationConstant::PriorityStrategyStatus::STATUS_SYSTEM_DEFAULT |
    NotificationConstant::PriorityStrategyStatus::STATUS_SYSTEM_RULE |
    NotificationConstant::PriorityStrategyStatus::STATUS_INTELLIGENT |
    NotificationConstant::PriorityStrategyStatus::STATUS_USER_DEFINED |
    NotificationConstant::PriorityStrategyStatus::STATUS_APPLICATION_DEFINED);
constexpr int64_t PRIORITY_STRATEGY_INTELLIGENT = static_cast<int64_t>(
    NotificationConstant::PriorityStrategyStatus::STATUS_SYSTEM_RULE |
    NotificationConstant::PriorityStrategyStatus::STATUS_INTELLIGENT |
    NotificationConstant::PriorityStrategyStatus::STATUS_USER_DEFINED |
    NotificationConstant::PriorityStrategyStatus::STATUS_APPLICATION_DEFINED);
constexpr int64_t PRIORITY_STRATEGY_MAX = static_cast<int64_t>(
    NotificationConstant::PriorityStrategyStatus::STATUS_SYSTEM_DEFAULT |
    NotificationConstant::PriorityStrategyStatus::STATUS_SYSTEM_RULE |
    NotificationConstant::PriorityStrategyStatus::STATUS_INTELLIGENT |
    NotificationConstant::PriorityStrategyStatus::STATUS_USER_DEFINED |
    NotificationConstant::PriorityStrategyStatus::STATUS_APPLICATION_DEFINED |
    NotificationConstant::PriorityStrategyStatus::STATUS_ALL_PRIORITY);

extern const std::string AGGREGATE_KEY;
extern const std::string RING_TRUST_PKG_KEY;
extern const std::string PRIORITY_RULE_CONFIG_KEY;
extern const std::string CTRL_LIST_KEY;
extern const std::string CAMPAIGN_NOTIFICATION_SWITCH_LIST_PKG_KEY;
extern const std::string HEALTH_BUNDLE_WHITE_LIST_KEY;
extern const std::string PROXY_PKG_KEY;
extern const std::string DOWNLOAD_TEMPLATE_NAME;
extern const std::string ANS_EXTENDINFO_INFO_PRE;
extern const std::string ANS_EXTENDINFO_DEVICE_ID;
extern const std::string EXTENDINFO_FLAG;
extern const std::string EXTENDINFO_PRIORITY_TYPE;
extern const std::string KIOSK_APP_TRUST_LIST_KEY;
extern const std::string RESTRICTED_MODE_TRUST_LIST_KEY;
extern const std::string COLLABORATION_BLOCKLIST;
extern const std::string VOICE_BROADCAST_CONFIG_RULE_KEY;
extern const std::string LIVE_VIEW_SHARE_FUNC_SWITCH_KEY;
extern const std::string EXTENDINFO_CREATE_TIME;
extern const std::string EXTENDINFO_IS_FROM_ACCOUNT;
extern const std::string EXTENDINFO_RECOVER_INPROGRESS;
extern const std::string EXTENDINFO_PUBLISH_BY_SA;
extern const std::string EXTENDINFO_PUBLISH_FOR_INDIRECT_PROXY;
extern const std::string EXTENDINFO_PUBLISH_BY_AGENT_CONTROLLER;
extern const std::string EXTENDINFO_PUBLISH_BY_DIRECT_AGENCY;
extern const std::string EXTENDINFO_PUBLISH_BY_NON_SYSTEM_APP;

const static std::string DEFAULT_TEMPLATE_PATH("/system/etc/notification_template/external.json");

#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
constexpr NotificationConstant::DistributedReminderPolicy DEFAULT_DISTRIBUTED_REMINDER_POLICY =
    NotificationConstant::DistributedReminderPolicy::DEFAULT;
constexpr bool DEFAULT_DISTRIBUTED_ENABLE_IN_APPLICATION_INFO = false;
#endif
}  // namespace Notification
}  // namespace OHOS

#endif  // BASE_NOTIFICATION_ANS_STANDARD_INNERKITS_BASE_INCLUDE_ANS_CONST_DEFINE_H
