/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "advanced_notification_service.h"
#include "singleton.h"
#include "ans_service_errors.h"

#include "ans_log_wrapper.h"
#include "ans_permission_def.h"
#include "access_token_helper.h"

#include "ipc_skeleton.h"
#include "notification_analytics_util.h"
#include "os_account_manager_helper.h"
#include "string_wrapper.h"
#include "want_agent_helper.h"
#include "health_white_list_util.h"

namespace OHOS {
namespace Notification {
constexpr int32_t RSS_UID = 1096;
constexpr const char *NOTIFICATION_MANAGER_WANTURI = "ohos.notificationManager.wantUri";

inline bool IsContained(const std::vector<std::string> &vec, const std::string &target)
{
    bool isContained = false;

    auto iter = vec.begin();
    while (iter != vec.end()) {
        if (*iter == target) {
            isContained = true;
            break;
        }
        iter++;
    }

    return isContained;
}

ErrCode AdvancedNotificationService::GetActiveNotifications(
    std::vector<sptr<NotificationRequest>> &notifications, const std::string &instanceKey)
{
    ANS_LOGD("called");
    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }
    bundleOption->SetAppInstanceKey(instanceKey);
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("called");
        notifications.clear();
        for (auto record : notificationList_) {
            if (record->request == nullptr || IsTransientLiveView(record)) {
                continue;
            }
            if ((record->bundleOption->GetBundleName() != bundleOption->GetBundleName()) ||
                (record->bundleOption->GetUid() != bundleOption->GetUid()) ||
                (record->notification->GetInstanceKey() != bundleOption->GetAppInstanceKey())) {
                continue;
            }
            auto request = BuildRequestWithUri(record->request);
            if (request != nullptr) {
                notifications.push_back(request);
            }
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get active notifications.");
    return ERR_OK;
}

ErrCode AdvancedNotificationService::GetActiveNotificationNums(uint64_t &num)
{
    ANS_LOGD("called");

    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        ANS_LOGE("null bundleOption");
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("called");
        size_t count = 0;
        for (auto record : notificationList_) {
            if (IsTransientLiveView(record)) {
                continue;
            }
            if ((record->bundleOption->GetBundleName() == bundleOption->GetBundleName()) &&
                (record->bundleOption->GetUid() == bundleOption->GetUid())) {
                count += 1;
            }
        }
        num = static_cast<uint64_t>(count);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get active notifications num.");
    return ERR_OK;
}

ErrCode AdvancedNotificationService::GetAllActiveNotifications(std::vector<sptr<Notification>> &notifications)
{
    ANS_LOGD("called");
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()
        && !AccessTokenHelper::VerifyShellToken(IPCSkeleton::GetCallingTokenID())) {
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    int32_t callingUid = IPCSkeleton::GetCallingAppUid();
    if (callingUid != RSS_UID && !AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        ANS_LOGE("AccessTokenHelper::CheckPermission failed.");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("called");
        notifications.clear();
        for (auto record : notificationList_) {
            if (record->notification == nullptr || record->notification->request_ == nullptr) {
                continue;
            }
            if (IsTransientLiveView(record)) {
                continue;
            }
            notifications.push_back(record->notification);
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get all active notifications.");
    return ERR_OK;
}

ErrCode AdvancedNotificationService::GetAllNotificationsBySlotTypeInner(std::vector<sptr<Notification>> &notifications,
    int32_t slotTypeInt, int32_t userId)
{
    ANS_LOGD("called");

    NotificationConstant::SlotType slotType = static_cast<NotificationConstant::SlotType>(slotTypeInt);
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        ANS_LOGE("AccessTokenHelper::CheckPermission failed.");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("called");
        notifications.clear();
        for (auto record : notificationList_) {
            if (record->notification == nullptr || record->notification->request_ == nullptr) {
                continue;
            }
            if (IsTransientLiveView(record)) {
                continue;
            }
            if (record->notification->request_->GetSlotType() != slotType) {
                continue;
            }

            int32_t receiver = record->notification->request_->GetReceiverUserId();
            if (receiver == SUBSCRIBE_USER_INIT || (receiver != 0 && receiver != userId)) {
                ANS_LOGI("Userid %{public}d %{public}d %{public}s.", receiver, userId,
                    record->notification->GetKey().c_str());
                continue;
            }
            notifications.push_back(record->notification);
        }
        DelayedSingleton<HealthWhiteListUtil>::GetInstance()->AddExtendFlagForRequest(notifications);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get all active notifications inner.");
    return ERR_OK;
}

ErrCode AdvancedNotificationService::GetAllNotificationsBySlotType(std::vector<sptr<Notification>> &notifications,
    int32_t slotTypeInt)
{
    int32_t userId = SUBSCRIBE_USER_INIT;
    if (OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(userId) != ERR_OK) {
        ANS_LOGD("GetActiveUserId is false");
        return ERR_ANS_INNER_GET_ACTIVE_USER_FAILED;
    }
    return GetAllNotificationsBySlotTypeInner(notifications, slotTypeInt, userId);
}

ErrCode AdvancedNotificationService::GetAllNotificationsBySlotType(std::vector<sptr<Notification>> &notifications,
    int32_t slotTypeInt, int32_t userId)
{
    ANS_LOGD("called");
    if (!OsAccountManagerHelper::GetInstance().CheckUserExists(userId)) {
        ANS_LOGE("Check user exists failed.");
        return ERR_ANS_INNER_GET_ACTIVE_USER_FAILED;
    }
    return GetAllNotificationsBySlotTypeInner(notifications, slotTypeInt, userId);
}

ErrCode AdvancedNotificationService::GetSpecialActiveNotifications(
    const std::vector<std::string> &key, std::vector<sptr<Notification>> &notifications)
{
    ANS_LOGD("called");

    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        ANS_LOGE("Check permission is false.");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("called");
        for (auto record : notificationList_) {
            if (IsContained(key, record->notification->GetKey())) {
                notifications.push_back(record->notification);
            }
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get special notifications.");
    return ERR_OK;
}

ErrCode AdvancedNotificationService::GetNotificationsByFilter(const sptr<NotificationBundleOption> &bundleOption,
    const sptr<NotificationQueryFilter> &filter, std::vector<sptr<Notification>> &notifications)
{
    ANS_LOGD("called");
    if (!AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID())) {
        ANS_LOGE("Caller is not a native process.");
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        ANS_LOGE("AccessTokenHelper::CheckPermission failed.");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    if (bundleOption == nullptr || filter == nullptr ||
        bundleOption->GetBundleName().empty() || bundleOption->GetUid() <= 0) {
        ANS_LOGE("Invalid bundle option or query filter.");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    std::string bundleName = bundleOption->GetBundleName();
    int32_t uid = bundleOption->GetUid();
    std::string groupName = filter->GetGroupName();
    auto submitResult = notificationSvrQueue_.SyncSubmit([&]() {
        ANS_LOGD("called");
        notifications.clear();
        for (const auto &record : notificationList_) {
            if (record->request == nullptr || record->notification == nullptr ||
                record->bundleOption == nullptr || record->notification->request_ == nullptr) {
                continue;
            }
            if (IsTransientLiveView(record)) {
                continue;
            }
            if ((record->bundleOption->GetBundleName() != bundleName) ||
                (record->bundleOption->GetUid() != uid)) {
                continue;
            }
            if (!groupName.empty() && (record->request->GetGroupName() != groupName)) {
                continue;
            }
            notifications.push_back(record->notification);
        }
    });
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get notifications by filter.");
    return ERR_OK;
}

ErrCode AdvancedNotificationService::GetActiveNotificationByFilter(
    const sptr<NotificationBundleOption> &bundleOption, int32_t notificationId, const std::string &label,
    int32_t userId, const std::vector<std::string> &extraInfoKeys, sptr<NotificationRequest> &request)
{
    ANS_LOGD("called");
    sptr<NotificationBundleOption> bundle = GenerateValidBundleOption(bundleOption);
    if (bundle == nullptr && bundleOption != nullptr && userId != -1 && !bundleOption->GetBundleName().empty()) {
        bundle = new (std::nothrow) NotificationBundleOption(bundleOption->GetBundleName(), 0);
    }
    if (bundle == nullptr) {
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }
    // get other bundle notification need controller permission
    if (bundle->GetUid() != IPCSkeleton::GetCallingAppUid()) {
        ANS_LOGI_LIMIT("None-self call, uid: %{public}d, curUid: %{public}d.",
            bundle->GetUid(), IPCSkeleton::GetCallingAppUid());
        if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
            ANS_LOGE("Get live view by filter failed because check permission is false.");
            return ERR_ANS_INNER_PERMISSION_DENIED;
        }
    }

    ErrCode result = ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("called");

        auto record = GetRecordFromNotificationList(
            notificationId, bundle->GetUid(), label, bundle->GetBundleName(), userId);
        if ((record == nullptr) || (!record->request->IsCommonLiveView())) {
            return;
        }
        result = IsAllowedGetNotificationByFilter(record, bundle);
        if (result != ERR_OK) {
            return;
        }

        if (extraInfoKeys.empty()) {
            // return all liveViewExtraInfo because no extraInfoKeys
            request = record->request;
            return;
        }
        // obtain extraInfo by extraInfoKeys
        if (FillRequestByKeys(record->request, extraInfoKeys, request) != ERR_OK) {
            return;
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get filter notifications.");

    return result;
}

ErrCode AdvancedNotificationService::GetNotificationParameters(
    int32_t notificationId, const std::string &label, sptr<NotificationParameters> &parameters)
{
    ANS_LOGD("called");

    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    ErrCode result = ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        result = QueryNotificationParameters(notificationId, label, bundleOption, parameters);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get notification parameters");

    return result;
}

ErrCode AdvancedNotificationService::QueryNotificationParameters(
    int32_t notificationId, const std::string &label,
    const sptr<NotificationBundleOption> &bundleOption, sptr<NotificationParameters> &parameters)
{
    ANS_LOGD("called");

    int32_t userId = -1;
    if (OsAccountManagerHelper::GetInstance().GetOsAccountLocalIdFromUid(bundleOption->GetUid(), userId) != ERR_OK ||
        userId < 0) {
        ANS_LOGE("Failed to get valid userId from uid, function: %{public}s, uid: %{public}d",
            __FUNCTION__, bundleOption->GetUid());
        return ERR_ANS_INNER_GET_ACTIVE_USER_FAILED;
    }
    auto record = GetRecordFromNotificationList(
        notificationId, bundleOption->GetUid(), label, bundleOption->GetBundleName(), userId);
    if (record == nullptr || record->request == nullptr) {
        ANS_LOGE("Notification record not found");
        return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
    }

    parameters = new (std::nothrow) NotificationParameters();
    if (parameters == nullptr) {
        ANS_LOGE("Failed to create NotificationParameters");
        return ERR_ANS_INNER_NO_MEMORY;
    }

    return ExtractWantAgentInfo(record, parameters);
}

ErrCode AdvancedNotificationService::ExtractWantAgentInfo(
    const std::shared_ptr<NotificationRecord> record, sptr<NotificationParameters> &parameters)
{
    ANS_LOGD("called");

    auto wantAgent = record->request->GetWantAgent();
    if (wantAgent == nullptr) {
        ANS_LOGE("WantAgent is null, return empty parameters");
        return ERR_OK;
    }

    std::shared_ptr<AAFwk::Want> want = AbilityRuntime::WantAgent::WantAgentHelper::GetWantFromProxy(wantAgent);
    if (want != nullptr) {
        parameters->SetWantAction(want->GetAction());
        parameters->SetWantUri(want->GetUriString());
        auto params = std::make_shared<AAFwk::WantParams>(want->GetParams());
        parameters->SetWantParameters(params);
    }

    return ERR_OK;
}

ErrCode AdvancedNotificationService::GetNotificationRequestByHashCode(
    const std::string& hashCode, sptr<NotificationRequest>& notificationRequest)
{
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        ANS_LOGE("Check permission is false.");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        auto record = GetFromNotificationList(hashCode);
        if (record != nullptr) {
            // Return a private copy, the record in notificationList_ is still being
            // marshalled by other IPC threads and must not be modified here.
            notificationRequest = BuildRequestWithUri(record->request);
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get notifications by hashcode.");
    return ERR_OK;
}

sptr<NotificationRequest> AdvancedNotificationService::BuildRequestWithUri(
    const sptr<NotificationRequest> &source)
{
    if (source == nullptr) {
        ANS_LOGE("null request");
        return nullptr;
    }

    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest(*source);
    if (request == nullptr) {
        ANS_LOGE("Failed to copy notification request");
        return nullptr;
    }

    auto sourceData = source->GetAdditionalData();
    if (sourceData == nullptr) {
        ANS_LOGE("null additionalData");
        return request;
    }
    auto additionalData = std::make_shared<AAFwk::WantParams>(*sourceData);
    additionalData->SetParam(NOTIFICATION_MANAGER_WANTURI, AAFwk::String::Box(""));
    // The additionalData is owned by the returned copy only, never share it with source.
    request->SetAdditionalData(additionalData);

    std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> wantAgent = request->GetWantAgent();
    if (!wantAgent) {
        ANS_LOGD("Failed to get wantAgent!");
        return request;
    }

    std::shared_ptr<AAFwk::Want> want = AbilityRuntime::WantAgent::WantAgentHelper::GetWantFromProxy(wantAgent);
    if (!want) {
        std::string msg = "Get want failed, id:" + std::to_string(request->GetNotificationId()) +
                          ", uid:" + std::to_string(request->GetOwnerUid()) +
                          ", bundle:" + request->GetOwnerBundleName();
        ANS_LOGE("%{public}s", msg.c_str());
        HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_31, EventBranchId::BRANCH_0);
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_TASK_ERR).Message(msg.c_str()));
        return request;
    }

    std::string uri = want->GetUri().ToString();
    if (!uri.empty()) {
        additionalData->SetParam(NOTIFICATION_MANAGER_WANTURI, AAFwk::String::Box(uri));
    }
    return request;
}
} // Notification
} // OHOS
