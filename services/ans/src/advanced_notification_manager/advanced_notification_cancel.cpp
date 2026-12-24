/*
 * Copyright (c) 2025-2025 Huawei Device Co., Ltd.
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
#include "ans_service_errors.h"

#include "ans_trace_wrapper.h"
#include "access_token_helper.h"
#include "ans_permission_def.h"
#include "bundle_manager_helper.h"
#include "ipc_skeleton.h"
#include "notification_analytics_util.h"
#include "notification_bundle_option.h"
#include "notification_classification_mgr.h"
#include "notification_constant.h"
#include "notification_local_live_view_content.h"
#include "notification_subscriber_manager.h"
#include "os_account_manager.h"
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
#include "priority_notification_degrade_manager.h"
#endif

#include "../advanced_notification_inline.cpp"

namespace OHOS {
namespace Notification {
static bool ShouldRemoveDistributedNotification(const sptr<NotificationRequest>& request,
    const NotificationConstant::SlotType& slotType,
    const NotificationConstant::DistributedDeleteType& deleteType,
    const std::string& deviceId)
{
    if (deleteType == NotificationConstant::DistributedDeleteType::EXCLUDE_ONE_SLOT &&
        request->GetSlotType() == slotType) {
        ANS_LOGD("key:%{public}s,ty:%{public}d", request->GetKey().c_str(), request->GetSlotType());
        return false;
    }
    if (deleteType == NotificationConstant::DistributedDeleteType::SLOT &&
        request->GetSlotType() != slotType) {
        ANS_LOGD("key:%{public}s,ty:%{public}d", request->GetKey().c_str(), request->GetSlotType());
        return false;
    }
    if (deviceId.empty()) {
        return true;
    }
    auto extendInfo = request->GetExtendInfo();
    if (extendInfo == nullptr) {
        return false;
    }
    auto key = ANS_EXTENDINFO_INFO_PRE + ANS_EXTENDINFO_DEVICE_ID;
    return extendInfo->GetStringParam(key) == deviceId;
}

ErrCode AdvancedNotificationService::Cancel(int32_t notificationId,
    const std::string &label, const std::string &instanceKey)
{
    ANS_LOGD("called");

    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        std::string message = "get bundleOption is null.";
        OHOS::Notification::HaMetaMessage haMetaMessage = HaMetaMessage(1, 1)
            .ErrorCode(ERR_ANS_INNER_INVALID_BUNDLE).NotificationId(notificationId);
        ReportDeleteFailedEventPush(haMetaMessage, NotificationConstant::APP_CANCEL_REASON_DELETE,
            message);
        ANS_LOGE("%{public}s", message.c_str());
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }
    bundleOption->SetAppInstanceKey(instanceKey);
    AnsStatus ansStatus = CancelPreparedNotification(notificationId, label, bundleOption,
        NotificationConstant::APP_CANCEL_REASON_DELETE);
    if (ansStatus.hasPoint()) {
        HaMetaMessage hateMessage = ansStatus.BuildMessage(true);
        hateMessage.NotificationId(notificationId);
        ReportDeleteFailedEventPush(hateMessage, NotificationConstant::APP_CANCEL_REASON_DELETE, ansStatus.GetMsg());
    }
    return ansStatus.GetErrCode();
}

ErrCode AdvancedNotificationService::CancelAll(const std::string &instanceKey)
{
    ANS_LOGD("called");
    const int reason = NotificationConstant::APP_CANCEL_ALL_REASON_DELETE;
    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }
    bundleOption->SetAppInstanceKey(instanceKey);
    if (isProxyForUnaware(bundleOption->GetUid())) {
        ANS_LOGE("CacelAll proxy uid: %{public}d", bundleOption->GetUid());
        return ERR_OK;
    }
    ErrCode result = ExcuteCancelAll(bundleOption, reason);
    return result;
}

ErrCode AdvancedNotificationService::ExcuteCancelAll(
    const sptr<NotificationBundleOption>& bundleOption, const int32_t reason)
{
    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");

        sptr<Notification> notification = nullptr;

        std::vector<std::string> keys = GetNotificationKeysByBundle(bundleOption);
        std::vector<sptr<Notification>> notifications;
        std::vector<uint64_t> timerIds;
        for (auto key : keys) {
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
            std::string deviceId;
            std::string bundleName;
            GetDistributedInfo(key, deviceId, bundleName);
#endif
            result = RemoveFromNotificationList(key, notification, true, reason);
            if (result != ERR_OK) {
                continue;
            }

            if (notification != nullptr) {
                UpdateRecentNotification(notification, true, reason);
                notifications.emplace_back(notification);
                timerIds.emplace_back(notification->GetAutoDeletedTimer());
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
                DoDistributedDelete(deviceId, bundleName, notification);
#endif
            }
            if (notifications.size() >= MAX_CANCELED_PARCELABLE_VECTOR_NUM) {
                std::vector<sptr<Notification>> currNotificationList = notifications;
                NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(
                    currNotificationList, nullptr, reason);
                notifications.clear();
            }
        }

        if (notifications.empty()) {
            ANS_LOGW("cancelAll deleted 0 notifications, bundleName:%{public}s, uid:%{public}d, "
                "instanceKey:%{public}s", bundleOption->GetBundleName().c_str(), bundleOption->GetUid(),
                bundleOption->GetAppInstanceKey().c_str());
        }
        if (!notifications.empty()) {
            NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(
                notifications, nullptr, reason);
        }
        BatchCancelTimer(timerIds);
        result = ERR_OK;
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Excute cancel all.");
    return result;
}

ErrCode AdvancedNotificationService::CancelAsBundle(
    const sptr<NotificationBundleOption> &bundleOption, int32_t notificationId, int32_t userId)
{
    ANS_LOGD("called");
    int32_t reason = NotificationConstant::APP_CANCEL_AS_BUNELE_REASON_DELETE;
    if (bundleOption == nullptr) {
        ANS_LOGE("null bundleOption");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    AnsStatus ansStatus = ValidRightsForCancelAsBundle(notificationId, reason);
    if (ansStatus.hasPoint()) {
        HaMetaMessage hateMessage = ansStatus.BuildMessage(true);
        hateMessage.NotificationId(notificationId);
        ReportDeleteFailedEventPush(hateMessage, reason, ansStatus.GetMsg());
    }
    int32_t errCode = ansStatus.GetErrCode();
    if (errCode != ERR_OK) {
        return errCode;
    }
    errCode = CheckUserIdParams(userId);
    if (errCode != ERR_OK) {
        std::string message = "userId:" + std::to_string(userId);
        HaMetaMessage haMateMessage = HaMetaMessage(EventSceneId::SCENE_13, EventBranchId::BRANCH_14)
            .ErrorCode(errCode).NotificationId(notificationId);
        ReportDeleteFailedEventPush(haMateMessage, reason, message);
        return errCode;
    }

    int32_t uid = -1;
    if (bundleOption->GetUid() == DEFAULT_UID) {
        std::shared_ptr<BundleManagerHelper> bundleManager = BundleManagerHelper::GetInstance();
        if (bundleManager != nullptr) {
            uid = BundleManagerHelper::GetInstance()->GetDefaultUidByBundleName(bundleOption->GetBundleName(), userId);
        }
    } else {
        uid = bundleOption->GetUid();
    }
    if (uid < 0) {
        std::string message = "uid error";
        OHOS::Notification::HaMetaMessage haMetaMessage = HaMetaMessage(2, 3)
            .ErrorCode(ERR_ANS_INNER_INVALID_UID).NotificationId(notificationId);
        ReportDeleteFailedEventPush(haMetaMessage, reason, message);
        ANS_LOGE("%{public}s", message.c_str());
        return ERR_ANS_INNER_INVALID_UID;
    }
    sptr<NotificationBundleOption> bundle = new (std::nothrow) NotificationBundleOption(
        bundleOption->GetBundleName(), uid);
    ansStatus = CancelPreparedNotification(notificationId, "", bundle, reason);
    if (ansStatus.hasPoint()) {
        HaMetaMessage hateMessage = ansStatus.BuildMessage(true);
        hateMessage.NotificationId(notificationId);
        ReportDeleteFailedEventPush(hateMessage, reason, ansStatus.GetMsg());
    }
    return ansStatus.GetErrCode();
}

AnsStatus AdvancedNotificationService::ValidRightsForCancelAsBundle(int32_t notificationId, int32_t &reason)
{
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()
        && !AccessTokenHelper::VerifyShellToken(IPCSkeleton::GetCallingTokenID())) {
        std::string message = "not systemApp";
        ANS_LOGE("%{public}s", message.c_str());
        return AnsStatus::NonSystemApp(message, EventSceneId::SCENE_2, EventBranchId::BRANCH_1);
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER) ||
        !AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_AGENT_CONTROLLER)) {
        std::string message = "no acl permission";
        ANS_LOGE("%{public}s", message.c_str());
        return AnsStatus::PermissionDeny(message, EventSceneId::SCENE_2, EventBranchId::BRANCH_2);
    }
    return AnsStatus();
}

ErrCode AdvancedNotificationService::CancelAsBundle(
    const sptr<NotificationBundleOption> &bundleOption, int32_t notificationId)
{
    ANS_LOGD("uid = %{public}d", bundleOption->GetUid());
    int32_t userId = -1;
    if (bundleOption->GetUid() != 0) {
        OHOS::AccountSA::OsAccountManager::GetOsAccountLocalIdFromUid(bundleOption->GetUid(), userId);
    } else {
        OHOS::AccountSA::OsAccountManager::GetOsAccountLocalIdFromUid(IPCSkeleton::GetCallingAppUid(), userId);
    }
    return CancelAsBundle(bundleOption, notificationId, userId);
}

ErrCode AdvancedNotificationService::CancelAsBundle(
    int32_t notificationId, const std::string &representativeBundle, int32_t userId)
{
    ANS_LOGD("called");
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption(
         representativeBundle, DEFAULT_UID);
    if (bundleOption == nullptr) {
        ANS_LOGE("null bundleOption");
        return ERR_ANS_INNER_TASK_ERR;
    }
    return CancelAsBundle(bundleOption, notificationId, userId);
}

ErrCode AdvancedNotificationService::ResolveAgentUid(
    const sptr<NotificationBundleOption> &bundleOption, int32_t id, int32_t reason, int32_t &outUid)
{
    int32_t userId = -1;
    if (bundleOption->GetUid() != 0) {
        OHOS::AccountSA::OsAccountManager::GetOsAccountLocalIdFromUid(bundleOption->GetUid(), userId);
    } else {
        OHOS::AccountSA::OsAccountManager::GetOsAccountLocalIdFromUid(IPCSkeleton::GetCallingAppUid(), userId);
    }
    int32_t uid = -1;
    if (bundleOption->GetUid() == DEFAULT_UID) {
        std::shared_ptr<BundleManagerHelper> bundleManager = BundleManagerHelper::GetInstance();
        if (bundleManager != nullptr) {
            uid = BundleManagerHelper::GetInstance()->GetDefaultUidByBundleName(
                bundleOption->GetBundleName(), userId);
        }
    } else {
        uid = bundleOption->GetUid();
    }
    if (uid < 0) {
        std::string message = "uid error";
        OHOS::Notification::HaMetaMessage haMetaMessage = HaMetaMessage(2, 5)
            .ErrorCode(ERR_ANS_INNER_INVALID_UID).NotificationId(id);
        ReportDeleteFailedEventPush(haMetaMessage, reason, message);
        ANS_LOGE("%{public}s", message.c_str());
        return ERR_ANS_INNER_INVALID_UID;
    }
    outUid = uid;
    return ERR_OK;
}

ErrCode AdvancedNotificationService::CancelAsBundleWithAgent(
    const sptr<NotificationBundleOption> &bundleOption, const int32_t id)
{
    ANS_LOGD("Called.");
    if (bundleOption == nullptr) {
        ANS_LOGE("null bundleOption");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    int32_t reason = NotificationConstant::APP_CANCEL_AS_BUNELE_WITH_AGENT_REASON_DELETE;
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        std::string message = "not systemApp";
        OHOS::Notification::HaMetaMessage haMetaMessage = HaMetaMessage(2, 4)
            .ErrorCode(ERR_ANS_INNER_NON_SYSTEM_APP).NotificationId(id);
        ReportDeleteFailedEventPush(haMetaMessage, reason, message);
        ANS_LOGE("%{public}s", message.c_str());
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (IsAgentRelationship(GetClientBundleName(), bundleOption->GetBundleName())) {
        int32_t uid = -1;
        ErrCode ret = ResolveAgentUid(bundleOption, id, reason, uid);
        if (ret != ERR_OK) {
            return ret;
        }
        sptr<NotificationBundleOption> bundle = new (std::nothrow) NotificationBundleOption(
            bundleOption->GetBundleName(), uid);
        AnsStatus ansStatus = CancelPreparedNotification(id, "", bundle, reason);
        if (ansStatus.hasPoint()) {
            HaMetaMessage hateMessage = ansStatus.BuildMessage(true);
            hateMessage.NotificationId(id);
            ReportDeleteFailedEventPush(hateMessage, reason, ansStatus.GetMsg());
        }
        return ansStatus.GetErrCode();
    }
    std::string message = "no agent setting";
    OHOS::Notification::HaMetaMessage haMetaMessage = HaMetaMessage(2, 6)
        .ErrorCode(ERR_ANS_INNER_NO_AGENT_SETTING).NotificationId(id);
    ReportDeleteFailedEventPush(haMetaMessage, reason, message);
    ANS_LOGE("%{public}s", message.c_str());
    return ERR_ANS_INNER_NO_AGENT_SETTING;
}

ErrCode AdvancedNotificationService::CancelContinuousTaskNotification(const std::string &label, int32_t notificationId)
{
    ANS_LOGD("called");

    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem) {
        return ERR_ANS_INNER_NOT_SYSTEM_SERVICE;
    }

    int32_t uid = IPCSkeleton::GetCallingAppUid();
    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("called");
        CancelContinuousTaskNotificationFromTriggerNotificationList(label, notificationId, uid);

        sptr<Notification> notification = nullptr;
        for (auto record : notificationList_) {
            if ((record->bundleOption->GetBundleName().empty()) && (record->bundleOption->GetUid() == uid) &&
                (record->notification->GetId() == notificationId) && (record->notification->GetLabel() == label)) {
                notification = record->notification;
                NotificationClassificationMgr::GetInstance().Remove(record->notification->GetKey());
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
                PriorityNotificationDegradeManager::GetInstance()->Remove(record->notification->GetKey());
#endif
                notificationList_.remove(record);
                result = ERR_OK;
                break;
            }
        }
        if (notification != nullptr) {
            int32_t reason = NotificationConstant::APP_CANCEL_REASON_DELETE;
            UpdateRecentNotification(notification, true, reason);
            CancelTimer(notification->GetAutoDeletedTimer());
            NotificationSubscriberManager::GetInstance()->NotifyCanceled(notification, nullptr, reason);
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "CancelContinuousTaskNotification.");
    return result;
}

ErrCode AdvancedNotificationService::RemoveNotification(const sptr<NotificationBundleOption> &bundleOption,
    int32_t notificationId, const std::string &label, int32_t removeReason)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    ANS_LOGD("called");

    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        std::string message = "not systemApp.";
        OHOS::Notification::HaMetaMessage haMetaMessage = HaMetaMessage(4, 4)
            .ErrorCode(ERR_ANS_INNER_NON_SYSTEM_APP).NotificationId(notificationId);
        ReportDeleteFailedEventPush(haMetaMessage, removeReason, message);
        ANS_LOGE("%{public}s", message.c_str());
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    int32_t callingUid = IPCSkeleton::GetCallingAppUid();
    if (callingUid != NotificationConstant::BROKER_UID &&
        !AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        std::string message = "no acl controller permission.";
        OHOS::Notification::HaMetaMessage haMetaMessage = HaMetaMessage(4, 5)
            .ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).NotificationId(notificationId);
        ReportDeleteFailedEventPush(haMetaMessage, removeReason, message);
        ANS_LOGE("%{public}s", message.c_str());
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundle = GenerateValidBundleOption(bundleOption);
    if (bundle == nullptr) {
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    ErrCode result = ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        result = ExcuteRemoveNotification(bundle, notificationId, label, removeReason);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Excute remove notification.");
    if (result != ERR_OK) {
        std::string message = "remove notificaiton error";
        ANS_LOGE("%{public}s %{public}d", message.c_str(), result);
    }
    SendRemoveHiSysEvent(notificationId, label, bundleOption, result);
    return result;
}

ErrCode AdvancedNotificationService::ExcuteRemoveNotification(const sptr<NotificationBundleOption> &bundle,
    int32_t notificationId, const std::string &label, int32_t &removeReason)
{
    ErrCode result = ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
    ANS_LOGD("called");
    bool isThirdParty = true;
    sptr<Notification> notification = nullptr;
    sptr<NotificationRequest> notificationRequest = nullptr;

#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    std::string deviceId;
    std::string bundleName;
#endif
    ExecuteRemoveNotificationFromTriggerNotificationList(bundle, notificationId, label);

    for (auto record : notificationList_) {
        if ((record->bundleOption->GetBundleName() == bundle->GetBundleName()) &&
            (record->bundleOption->GetUid() == bundle->GetUid()) &&
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
            (record->deviceId.empty()) &&
#endif
            (record->notification->GetId() == notificationId) && (record->notification->GetLabel() == label)) {
            if (!record->notification->IsRemoveAllowed()) {
                result = ERR_ANS_INNER_NOTIFICATION_IS_UNALLOWED_REMOVEALLOWED;
                break;
            }
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
            deviceId = record->deviceId;
            bundleName = record->bundleName;
#endif
            notification = record->notification;
            notificationRequest = record->request;
            isThirdParty = record->isThirdparty;

            DeleteNotificationFromDb(record, removeReason, false);
            NotificationClassificationMgr::GetInstance().Remove(record->notification->GetKey());
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
            PriorityNotificationDegradeManager::GetInstance()->Remove(record->notification->GetKey());
#endif
            notificationList_.remove(record);
            result = ERR_OK;
            break;
        }
    }

    if (notification != nullptr) {
        UpdateRecentNotification(notification, true, removeReason);
        CancelTimer(notification->GetAutoDeletedTimer());
        NotificationSubscriberManager::GetInstance()->NotifyCanceled(notification, nullptr, removeReason);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
        DoDistributedDelete(deviceId, bundleName, notification);
#endif
    }
    if (!IsReasonClickDelete(removeReason)) {
        TriggerRemoveWantAgent(notificationRequest, removeReason, isThirdParty);
    }
    return result;
}

bool AdvancedNotificationService::IsReasonClickDelete(const int32_t removeReason)
{
    return removeReason == NotificationConstant::CLICK_REASON_DELETE ||
        removeReason == NotificationConstant::DISTRIBUTED_COLLABORATIVE_CLICK_DELETE;
}

ErrCode AdvancedNotificationService::RemoveAllNotificationsForDisable(
    const sptr<NotificationBundleOption> &bundleOption)
{
    AnsStatus ansStatus = RemoveAllNotificationsInner(
        bundleOption, NotificationConstant::DISABLE_NOTIFICATION_REASON_DELETE);
    if (ansStatus.hasPoint()) {
        HaMetaMessage hateMessage = ansStatus.BuildMessage(true);
        ReportDeleteFailedEventPush(hateMessage,
            NotificationConstant::DISABLE_NOTIFICATION_REASON_DELETE, ansStatus.GetMsg());
    }
    return ansStatus.GetErrCode();
}

ErrCode AdvancedNotificationService::RemoveAllNotifications(const sptr<NotificationBundleOption> &bundleOption)
{
    AnsStatus ansStatus = RemoveAllNotificationsInner(bundleOption, NotificationConstant::APP_REMOVE_ALL_REASON_DELETE);
    if (ansStatus.hasPoint()) {
        HaMetaMessage hateMessage = ansStatus.BuildMessage(true);
        ReportDeleteFailedEventPush(hateMessage,
            NotificationConstant::APP_REMOVE_ALL_REASON_DELETE, ansStatus.GetMsg());
    }
    return ansStatus.GetErrCode();
}

AnsStatus AdvancedNotificationService::RemoveAllNotificationsInner(const sptr<NotificationBundleOption> &bundleOption,
    int32_t reason)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    ANS_LOGD("called");

    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()
        && !AccessTokenHelper::VerifyShellToken(IPCSkeleton::GetCallingTokenID())) {
        std::string message = "not system app.";
        ANS_LOGE("%{public}s", message.c_str());
        return AnsStatus::NonSystemApp(message, EventSceneId::SCENE_6, EventBranchId::BRANCH_1);
    }

    int32_t callingUid = IPCSkeleton::GetCallingAppUid();
    if (callingUid != NotificationConstant::ANS_UID &&
        !AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        std::string message = "no acl permission.";
        ANS_LOGE("%{public}s", message.c_str());
        return AnsStatus::PermissionDeny(message, EventSceneId::SCENE_6, EventBranchId::BRANCH_2);
    }

    sptr<NotificationBundleOption> bundle = GenerateValidBundleOption(bundleOption);
    if (bundle == nullptr) {
        std::string message = "budle is nullptr.";
        ANS_LOGE("%{public}s", message.c_str());
        return AnsStatus::InvalidBundle(message, EventSceneId::SCENE_6, EventBranchId::BRANCH_3);
    }

    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ExcuteRemoveAllNotificationsInner(bundleOption, bundle, reason);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK,
        return AnsStatus(submitResult, "submit task error", EventSceneId::SCENE_6, EventBranchId::BRANCH_4),
        "Remove all notifications inner.");

    return AnsStatus();
}

void AdvancedNotificationService::ExcuteRemoveAllNotificationsInner(const sptr<NotificationBundleOption> &bundleOption,
    const sptr<NotificationBundleOption> &bundle, int32_t &reason)
{
    std::vector<std::shared_ptr<NotificationRecord>> removeList;
    ANS_LOGD("called");
    GetRemoveListForRemoveAll(bundleOption, bundle, removeList);
    std::vector<sptr<Notification>> notifications;
    std::vector<uint64_t> timerIds;
    for (auto record : removeList) {
        ProcForDeleteNotificationFromDb(record);
        NotificationClassificationMgr::GetInstance().Remove(record->notification->GetKey());
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
        PriorityNotificationDegradeManager::GetInstance()->Remove(record->notification->GetKey());
#endif
        notificationList_.remove(record);
        UpdateRecentNotification(record->notification, true, reason);
        notifications.emplace_back(record->notification);
        timerIds.emplace_back(record->notification->GetAutoDeletedTimer());
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
        DoDistributedDelete(record->deviceId, record->bundleName, record->notification);
#endif
        if (notifications.size() >= MAX_CANCELED_PARCELABLE_VECTOR_NUM) {
            SendNotificationsOnCanceled(notifications, nullptr, reason);
        }

        TriggerRemoveWantAgent(record->request, reason, record->isThirdparty);
    }
    if (reason == NotificationConstant::DISABLE_NOTIFICATION_REASON_DELETE) {
        RemoveAllFromSnoozeDelayList(bundle);
    }
    if (!notifications.empty()) {
        NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(notifications, nullptr, reason);
    }
    BatchCancelTimer(timerIds);
}

ErrCode AdvancedNotificationService::RemoveNotificationAsAdmin(const std::string &hashCode)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    ANS_LOGD("called");

    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem) {
        ANS_LOGE("Client is not a native SA");
        return ERR_ANS_INNER_NOT_SYSTEM_SERVICE;
    }
    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_MANAGE_EDM_POLICY) ||
        !AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        ANS_LOGE("Client lacks EDM policy or notification controller permission");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    if (hashCode.empty()) {
        ANS_LOGE("Invalid hashCode");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    ErrCode result = ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        result = ExcuteRemoveNotificationAsAdmin(hashCode);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Excute remove notification as admin.");
    if (result != ERR_OK) {
        ANS_LOGE("remove notification as admin error: %{public}d", result);
    }
    return result;
}

ErrCode AdvancedNotificationService::CheckAdminRemoveProtected(
    const std::shared_ptr<NotificationRecord> &record, int32_t notificationId)
{
    if (record->request->IsSystemLiveView()) {
        ANS_LOGE("Notification %{public}d is system live view, not removable as admin", notificationId);
        return ERR_ANS_INNER_ADMIN_SYSTEM_LIVE_VIEW_NOT_REMOVABLE;
    }
    if (record->request->IsUserDeletableOnly()) {
        ANS_LOGE("Notification %{public}d is user deletable only, not removable as admin", notificationId);
        return ERR_ANS_INNER_ADMIN_NOTIFICATION_USER_DELETABLE_ONLY;
    }
    return ERR_OK;
}

ErrCode AdvancedNotificationService::ExcuteRemoveNotificationAsAdmin(const std::string &hashCode)
{
    ErrCode result = ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
    ANS_LOGD("called");
    bool isThirdParty = true;
    sptr<Notification> notification = nullptr;
    sptr<NotificationRequest> notificationRequest = nullptr;
    sptr<NotificationBundleOption> bundleOption = nullptr;
    const int32_t removeReason = NotificationConstant::ADMIN_REMOVE_REASON_DELETE;

#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    std::string deviceId;
    std::string bundleName;
#endif
    RemoveFromTriggerNotificationList(hashCode);

    for (auto record : notificationList_) {
        if (record->notification->GetKey() == hashCode) {
            ErrCode protectedResult = CheckAdminRemoveProtected(record, record->notification->GetId());
            if (protectedResult != ERR_OK) {
                return protectedResult;
            }
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
            deviceId = record->deviceId;
            bundleName = record->bundleName;
#endif
            notification = record->notification;
            notificationRequest = record->request;
            bundleOption = record->bundleOption;
            isThirdParty = record->isThirdparty;

            DeleteNotificationFromDb(record, removeReason, false);
            NotificationClassificationMgr::GetInstance().Remove(record->notification->GetKey());
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
            PriorityNotificationDegradeManager::GetInstance()->Remove(record->notification->GetKey());
#endif
            notificationList_.remove(record);
            result = ERR_OK;
            break;
        }
    }

    if (result == ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS) {
        result = RemoveFromSnoozeDelayListAsAdmin(hashCode);
    }

    if (notification != nullptr) {
        CancelWantAgent(notification);
        UpdateRecentNotification(notification, true, removeReason);
        CancelTimer(notification->GetAutoDeletedTimer());
        NotificationSubscriberManager::GetInstance()->NotifyCanceled(notification, nullptr, removeReason);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
        DoDistributedDelete(deviceId, bundleName, notification);
#endif
        SendRemoveHiSysEvent(notification->GetId(), notification->GetLabel(), bundleOption, ERR_OK);
    }
    TriggerRemoveWantAgent(notificationRequest, removeReason, isThirdParty);
    return result;
}

static std::string WithoutSnoozeTime(const std::string &key)
{
    size_t pos = key.rfind('_');
    if (pos == std::string::npos) {
        return key;
    }
    std::string tail = key.substr(pos + 1);
    const size_t int32MaxDigits = 10;
    if (tail.size() <= int32MaxDigits || tail.find_first_not_of("0123456789") != std::string::npos) {
        return key;
    }
    return key.substr(0, pos);
}

static bool IsSnoozeRecordKeyMatched(const std::string &snoozeKey, const std::string &hashCode)
{
    return WithoutSnoozeTime(snoozeKey) == WithoutSnoozeTime(hashCode);
}

ErrCode AdvancedNotificationService::RemoveFromSnoozeDelayListAsAdmin(const std::string &key)
{
    bool removed = false;
    {
        std::lock_guard<ffrt::mutex> locker(snoozeNotificationMutex_);
        for (auto it = snoozeDelayTimerList_.begin(); it != snoozeDelayTimerList_.end();) {
            if ((*it) == nullptr || (*it)->notification == nullptr || (*it)->request == nullptr ||
                !IsSnoozeRecordKeyMatched((*it)->notification->GetKey(), key)) {
                ++it;
                continue;
            }
            ErrCode protectedResult = CheckAdminRemoveProtected(*it, (*it)->notification->GetId());
            if (protectedResult != ERR_OK) {
                return protectedResult;
            }
            DeleteSnoozeNotificationFromDB(*it);
            it = snoozeDelayTimerList_.erase(it);
            removed = true;
        }
        if (!removed) {
            return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
        }
    }
    ANS_LOGI("AdminRemove-Snooze-%{public}s", key.c_str());
    CheckSnoozeTimer();
    return ERR_OK;
}

ErrCode AdvancedNotificationService::RemoveAllNotificationsAsAdmin(int32_t userId)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    ANS_LOGD("called");

    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem) {
        ANS_LOGE("Client is not a native SA");
        return ERR_ANS_INNER_NOT_SYSTEM_SERVICE;
    }
    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_MANAGE_EDM_POLICY) ||
        !AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        ANS_LOGE("Client lacks EDM policy or notification controller permission");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    ErrCode errCode = CheckUserIdParams(userId);
    if (errCode != ERR_OK) {
        ANS_LOGE("Input userId is invalid: %{public}d", userId);
        return errCode;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        result = ExcuteRemoveAllNotificationsAsAdmin(userId);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Excute remove all notifications as admin.");

    return result;
}

void AdvancedNotificationService::RemoveFromTriggerNotificationListByUserAsAdmin(int32_t userId)
{
    std::lock_guard<ffrt::mutex> lock(triggerNotificationMutex_);
    for (auto it = triggerNotificationList_.begin(); it != triggerNotificationList_.end();) {
        if ((*it) == nullptr || (*it)->notification == nullptr || (*it)->request == nullptr) {
            ++it;
            continue;
        }
        if ((*it)->notification->GetUserId() == userId && !(*it)->request->IsSystemLiveView() &&
            !(*it)->request->IsUserDeletableOnly()) {
            ProcForDeleteGeofenceLiveView(*it);
            it = triggerNotificationList_.erase(it);
        } else {
            ++it;
        }
    }
}

void AdvancedNotificationService::GetRemoveListForRemoveAllAsAdmin(
    int32_t userId, std::vector<std::shared_ptr<NotificationRecord>> &removeList)
{
    for (auto record : notificationList_) {
        if (record == nullptr || record->notification == nullptr || record->request == nullptr) {
            continue;
        }
        if (record->notification->GetUserId() != userId) {
            continue;
        }
        if (record->request->IsSystemLiveView()) {
            ANS_LOGI("AdminRemoveAll-FILTER-SystemLiveView-%{public}s", record->notification->GetKey().c_str());
            continue;
        }
        if (record->request->IsUserDeletableOnly()) {
            ANS_LOGI("AdminRemoveAll-FILTER-UserDeletableOnly-%{public}s", record->notification->GetKey().c_str());
            continue;
        }
        removeList.emplace_back(record);
    }
}

ErrCode AdvancedNotificationService::ExcuteRemoveAllNotificationsAsAdmin(const int32_t userId)
{
    const int32_t reason = NotificationConstant::ADMIN_REMOVE_ALL_REASON_DELETE;
    RemoveFromTriggerNotificationListByUserAsAdmin(userId);

    std::vector<std::shared_ptr<NotificationRecord>> removeList;
    GetRemoveListForRemoveAllAsAdmin(userId, removeList);

    std::vector<sptr<Notification>> notifications;
    std::vector<uint64_t> timerIds;
    for (auto record : removeList) {
        ProcForDeleteNotificationFromDb(record);
        NotificationClassificationMgr::GetInstance().Remove(record->notification->GetKey());
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
        PriorityNotificationDegradeManager::GetInstance()->Remove(record->notification->GetKey());
#endif
        notificationList_.remove(record);
        CancelWantAgent(record->notification);
        UpdateRecentNotification(record->notification, true, reason);
        notifications.emplace_back(record->notification);
        timerIds.emplace_back(record->notification->GetAutoDeletedTimer());
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
        DoDistributedDelete(record->deviceId, record->bundleName, record->notification);
#endif
        TriggerRemoveWantAgent(record->request, reason, record->isThirdparty);
        if (notifications.size() >= MAX_CANCELED_PARCELABLE_VECTOR_NUM) {
            SendNotificationsOnCanceled(notifications, nullptr, reason);
        }
    }
    RemoveAllFromSnoozeDelayListByUser(userId);
    if (!notifications.empty()) {
        NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(notifications, nullptr, reason);
    }
    BatchCancelTimer(timerIds);
    return ERR_OK;
}

void AdvancedNotificationService::GetRemoveListForRemoveAll(const sptr<NotificationBundleOption> &bundleOption,
    const sptr<NotificationBundleOption> &bundle, std::vector<std::shared_ptr<NotificationRecord>> &removeList)
{
    for (auto record : notificationList_) {
        if (record == nullptr || record->notification == nullptr ||
            record->bundleOption == nullptr || record->request == nullptr) {
            continue;
        }
        bool isAllowedNotification = true;
        if (IsAllowedNotifyForBundle(bundleOption, isAllowedNotification) != ERR_OK) {
            ANSR_LOGW("The application does not request enable notification.");
        }
        if (!record->notification->IsRemoveAllowed() && isAllowedNotification) {
            ANS_LOGI("BatchRemove-FILTER-RemoveNotAllowed-%{public}s", record->notification->GetKey().c_str());
            continue;
        }
        if (record->slot != nullptr && record->slot->GetForceControl() && record->slot->GetEnable()) {
            ANS_LOGI("BatchRemove-FILTER-ForceControl-%{public}s", record->notification->GetKey().c_str());
            continue;
        }
        if (record->bundleOption->GetBundleName() != bundle->GetBundleName() ||
            record->bundleOption->GetUid() != bundle->GetUid()
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
            || !record->deviceId.empty()
#endif
            ) {
            continue;
        }
        auto notificationRequest = record->request;
        auto bundleMgr = BundleManagerHelper::GetInstance();
        if (bundleMgr != nullptr && !bundleMgr->IsSystemApp(bundle->GetUid()) &&
            notificationRequest->IsSystemLiveView()) {
            auto content = notificationRequest->GetContent();
            if (content == nullptr || content->GetNotificationContent() == nullptr) {
                continue;
            }
            auto localLiveviewContent = std::static_pointer_cast<NotificationLocalLiveViewContent>(
                content->GetNotificationContent());
            if (localLiveviewContent == nullptr || localLiveviewContent->GetType() == 0) {
                continue;
            }
        }
        removeList.push_back(record);
    }
}

ErrCode AdvancedNotificationService::RemoveNotifications(
    const std::vector<std::string> &keys, int32_t removeReason)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    ANS_LOGD("called");

    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()
        && !AccessTokenHelper::VerifyShellToken(IPCSkeleton::GetCallingTokenID())) {
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }
    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ExcuteRemoveNotifications(keys, removeReason);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Remove notifications.");

    return ERR_OK;
}

void AdvancedNotificationService::ExcuteRemoveNotifications(const std::vector<std::string> &keys, int32_t removeReason)
{
    std::vector<sptr<Notification>> notifications;
    std::vector<uint64_t> timerIds;
    for (auto key : keys) {
        sptr<Notification> notification = nullptr;
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
        std::string deviceId;
        std::string bundleName;
        GetDistributedInfo(key, deviceId, bundleName);
#endif
        ErrCode result = RemoveFromNotificationList(key, notification, false, removeReason);
        if (result != ERR_OK) {
            continue;
        }
        if (notification != nullptr) {
            UpdateRecentNotification(notification, true, removeReason);
            notifications.emplace_back(notification);
            timerIds.emplace_back(notification->GetAutoDeletedTimer());
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
            DoDistributedDelete(deviceId, bundleName, notification);
#endif
        }
        if (notifications.size() >= MAX_CANCELED_PARCELABLE_VECTOR_NUM) {
            std::vector<sptr<Notification>> currNotificationList = notifications;
            NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(
                currNotificationList, nullptr, removeReason);
            notifications.clear();
        }
    }

    if (!notifications.empty()) {
        NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(notifications, nullptr, removeReason);
    }
    BatchCancelTimer(timerIds);
}

ErrCode AdvancedNotificationService::RemoveNotificationBySlot(const sptr<NotificationBundleOption> &bundleOption,
    const sptr<NotificationSlot> &slot, const int reason)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    ANS_LOGD("called");

    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    sptr<NotificationBundleOption> bundle = GenerateValidBundleOption(bundleOption);
    if (bundle == nullptr) {
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }
    ErrCode result = ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
    std::vector<std::shared_ptr<NotificationRecord>> removeList;
    GetRemoveListForRemoveNtfBySlot(bundle, reason, slot, removeList);

    std::vector<sptr<Notification>> notifications;
    std::vector<uint64_t> timerIds;
    for (auto record : removeList) {
        if (record == nullptr) {
            ANS_LOGE("null record");
            continue;
        }
        ProcForDeleteNotificationFromDb(record);
        NotificationClassificationMgr::GetInstance().Remove(record->notification->GetKey());
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
        PriorityNotificationDegradeManager::GetInstance()->Remove(record->notification->GetKey());
#endif
        notificationList_.remove(record);
        if (record->notification != nullptr) {
            ANS_LOGD("record->notification is not nullptr.");
            UpdateRecentNotification(record->notification, true, reason);
            notifications.emplace_back(record->notification);
            timerIds.emplace_back(record->notification->GetAutoDeletedTimer());
        }
        if (notifications.size() >= MAX_CANCELED_PARCELABLE_VECTOR_NUM) {
            SendNotificationsOnCanceled(notifications, nullptr, reason);
        }

        TriggerRemoveWantAgent(record->request, reason, record->isThirdparty);
        result = ERR_OK;
    }

    if (!notifications.empty()) {
        NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(notifications, nullptr, reason);
    }
    BatchCancelTimer(timerIds);
    return result;
}

void AdvancedNotificationService::GetRemoveListForRemoveNtfBySlot(const sptr<NotificationBundleOption> &bundle,
    int32_t reason, const sptr<NotificationSlot> &slot, std::vector<std::shared_ptr<NotificationRecord>> &removeList)
{
    RemoveNtfBySlotFromTriggerNotificationList(bundle, slot);

    const std::string bundleName = bundle->GetBundleName();
    const int32_t uid = bundle->GetUid();
    const NotificationConstant::SlotType slotType = slot->GetType();
    const bool isSlotDisableReason = (reason == NotificationConstant::DISABLE_SLOT_REASON_DELETE);

    for (const auto &record : notificationList_) {
        if (record == nullptr) {
            ANS_LOGE("null record");
            continue;
        }
        if ((record->bundleOption->GetBundleName() != bundleName) ||
            (record->bundleOption->GetUid() != uid) ||
            (record->request->GetSlotType() != slotType)) {
            continue;
        }
        if (record->request->IsSystemLiveView() &&
            (isSlotDisableReason || record->request->GetAgentBundle() != nullptr)) {
            ANS_LOGW("Systemliveview no need remove.");
            continue;
        }
        removeList.push_back(record);
    }
}

ErrCode AdvancedNotificationService::RemoveNotificationFromRecordList(
    const std::vector<std::shared_ptr<NotificationRecord>>& recordList)
{
    ErrCode result = ERR_OK;
        std::vector<sptr<Notification>> notifications;
        std::vector<uint64_t> timerIds;
        for (auto& record : recordList) {
            if (record == nullptr || record->notification == nullptr) {
                continue;
            }
            std::string key = record->notification->GetKey();
            sptr<Notification> notification = nullptr;
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
            std::string deviceId;
            std::string bundleName;
            GetDistributedInfo(key, deviceId, bundleName);
#endif
            result = RemoveFromNotificationList(key, notification, true,
                NotificationConstant::USER_STOPPED_REASON_DELETE);
            if (result != ERR_OK) {
                continue;
            }
            if (notification != nullptr) {
                int32_t reason = NotificationConstant::USER_STOPPED_REASON_DELETE;
                UpdateRecentNotification(notification, true, reason);
                notifications.emplace_back(notification);
                timerIds.emplace_back(notification->GetAutoDeletedTimer());
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
            DoDistributedDelete(deviceId, bundleName, notification);
#endif
            }
            if (notifications.size() >= MAX_CANCELED_PARCELABLE_VECTOR_NUM) {
                std::vector<sptr<Notification>> currNotificationList = notifications;
                NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(
                    currNotificationList, nullptr, NotificationConstant::USER_STOPPED_REASON_DELETE);
                notifications.clear();
            }
        }
        if (!notifications.empty()) {
            NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(
                notifications, nullptr, NotificationConstant::USER_STOPPED_REASON_DELETE);
        }
        BatchCancelTimer(timerIds);
        return result;
}

ErrCode AdvancedNotificationService::Delete(const std::string &key, int32_t removeReason)
{
    ANS_LOGD("called");
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        std::string message = "not systemApp. key:" + key + ".";
        OHOS::Notification::HaMetaMessage haMetaMessage = HaMetaMessage(4, 1)
            .ErrorCode(ERR_ANS_INNER_NON_SYSTEM_APP);
        ReportDeleteFailedEventPush(haMetaMessage, removeReason, message);
        ANS_LOGE("%{public}s", message.c_str());
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        std::string message = "no acl permission. key:" + key + ".";
        OHOS::Notification::HaMetaMessage haMetaMessage = HaMetaMessage(4, 2)
            .ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED);
        ReportDeleteFailedEventPush(haMetaMessage, removeReason, message);
        ANS_LOGE("%{public}s", message.c_str());
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    return ExcuteDelete(key, removeReason);
}

ErrCode AdvancedNotificationService::ExcuteDelete(const std::string &key, const int32_t removeReason)
{
    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("called");
        sptr<Notification> notification = nullptr;
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
        std::string deviceId;
        std::string bundleName;
        GetDistributedInfo(key, deviceId, bundleName);
#endif
        result = RemoveFromNotificationList(key, notification, false, removeReason);
        if (result != ERR_OK) {
            return;
        }

        if (notification != nullptr) {
            UpdateRecentNotification(notification, true, removeReason);
            CancelTimer(notification->GetAutoDeletedTimer());
            NotificationSubscriberManager::GetInstance()->NotifyCanceled(notification, nullptr, removeReason);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
            DoDistributedDelete(deviceId, bundleName, notification);
#endif
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Excute delete.");

    return result;
}

ErrCode AdvancedNotificationService::DeleteByBundle(const sptr<NotificationBundleOption> &bundleOption)
{
    ANS_LOGD("called");

    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()
        && !AccessTokenHelper::VerifyShellToken(IPCSkeleton::GetCallingTokenID())) {
        ANS_LOGD("VerifyNativeToken is false.");
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundle = GenerateValidBundleOption(bundleOption);
    if (bundle == nullptr) {
        ANS_LOGD("null bundle");
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        std::vector<std::string> keys = GetNotificationKeys(bundle);
        for (auto key : keys) {
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
            std::string deviceId;
            std::string bundleName;
            GetDistributedInfo(key, deviceId, bundleName);
#endif
            sptr<Notification> notification = nullptr;

            result = RemoveFromNotificationList(key, notification, false, NotificationConstant::CANCEL_REASON_DELETE);
            if (result != ERR_OK) {
                continue;
            }

            if (notification != nullptr) {
                int32_t reason = NotificationConstant::CANCEL_REASON_DELETE;
                UpdateRecentNotification(notification, true, reason);
                CancelTimer(notification->GetAutoDeletedTimer());
                NotificationSubscriberManager::GetInstance()->NotifyCanceled(notification, nullptr, reason);
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
                DoDistributedDelete(deviceId, bundleName, notification);
#endif
            }
        }

        result = ERR_OK;
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Delete by bundle.");

    return result;
}

ErrCode AdvancedNotificationService::DeleteAll()
{
    ANS_LOGD("called");

    const int32_t reason = NotificationConstant::CANCEL_ALL_REASON_DELETE;
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        std::string message = "not system app.";
        OHOS::Notification::HaMetaMessage haMetaMessage = HaMetaMessage(6, 8)
            .ErrorCode(ERR_ANS_INNER_NON_SYSTEM_APP);
        ReportDeleteFailedEventPush(haMetaMessage, reason, message);
        ANS_LOGE("%{public}s", message.c_str());
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        std::string message = "no acl permission.";
        OHOS::Notification::HaMetaMessage haMetaMessage = HaMetaMessage(6, 9)
            .ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED);
        ReportDeleteFailedEventPush(haMetaMessage, reason, message);
        ANS_LOGE("%{public}s", message.c_str());
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ExcuteDeleteAll(result, reason);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Delete all.");

    return result;
}

void AdvancedNotificationService::ExcuteDeleteAll(ErrCode &result, const int32_t reason)
{
    ANS_LOGD("called");
    int32_t activeUserId = SUBSCRIBE_USER_INIT;
    if (OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(activeUserId) != ERR_OK) {
        return;
    }
    std::vector<std::string> keys = GetNotificationKeys(nullptr);
    std::vector<sptr<Notification>> notifications;
    std::vector<uint64_t> timerIds;
    for (auto key : keys) {
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
        std::string deviceId;
        std::string bundleName;
        GetDistributedInfo(key, deviceId, bundleName);
#endif
        sptr<Notification> notification = nullptr;

        result = RemoveFromNotificationListForDeleteAll(key, activeUserId, notification);
        if ((result != ERR_OK) || (notification == nullptr)) {
            continue;
        }

        if (notification->GetUserId() == activeUserId) {
            UpdateRecentNotification(notification, true, reason);
            notifications.emplace_back(notification);
            timerIds.emplace_back(notification->GetAutoDeletedTimer());
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
            DoDistributedDelete(deviceId, bundleName, notification);
#endif
        }
        if (notifications.size() >= MAX_CANCELED_PARCELABLE_VECTOR_NUM) {
            ANS_LOGD("Notifications size greater than or equal to MAX_CANCELED_PARCELABLE_VECTOR_NUM.");
            SendNotificationsOnCanceled(notifications, nullptr, reason);
        }
    }
    if (!notifications.empty()) {
        NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(
            notifications, nullptr, reason);
    }
    BatchCancelTimer(timerIds);
    result = ERR_OK;
}

ErrCode AdvancedNotificationService::RemoveDistributedNotifications(
    const std::vector<std::string>& hashcodes, const int32_t slotTypeInt,
    const int32_t deleteTypeInt, const int32_t removeReason, const std::string& deviceId)
{
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        ANS_LOGE("IsSystemApp is false.");
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        ANS_LOGE("app no controller");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }
    NotificationConstant::SlotType slotType = static_cast<NotificationConstant::SlotType>(slotTypeInt);
    NotificationConstant::DistributedDeleteType deleteType =
        static_cast<NotificationConstant::DistributedDeleteType>(deleteTypeInt);

    switch (deleteType) {
        case NotificationConstant::DistributedDeleteType::ALL:
            return RemoveAllDistributedNotifications(removeReason);
        case NotificationConstant::DistributedDeleteType::SLOT:
        case NotificationConstant::DistributedDeleteType::EXCLUDE_ONE_SLOT:
            return RemoveDistributedNotifications(slotType, removeReason, deleteType, deviceId);
        case NotificationConstant::DistributedDeleteType::HASHCODES:
            return RemoveDistributedNotifications(hashcodes, removeReason);
        case NotificationConstant::DistributedDeleteType::DEVICE_ID:
            return RemoveDistributedNotificationsByDeviceId(deviceId, removeReason);
        default:
            ANS_LOGW("no deleteType");
            break;
    }
    return ERR_OK;
}

ErrCode AdvancedNotificationService::RemoveDistributedNotificationsByDeviceId(
    const std::string& deviceId, const int32_t removeReason)
{
    auto submitResult = notificationSvrQueue_.Submit(std::bind([=]() {
        std::vector<sptr<Notification>> notifications;
        std::list<std::shared_ptr<NotificationRecord>> deleteRecords;
        for (auto record : notificationList_) {
            auto notification = record->notification;
            if (notification == nullptr) {
                continue;
            }
            auto request = notification->GetNotificationRequestPoint();
            if (request == nullptr) {
                continue;
            }
            auto extendInfo = request->GetExtendInfo();
            if (extendInfo == nullptr) {
                continue;
            }
            auto key = ANS_EXTENDINFO_INFO_PRE + ANS_EXTENDINFO_DEVICE_ID;
            auto id = extendInfo->GetStringParam(key);
            if (id.empty()) {
                continue;
            }
            if (id != deviceId) {
                continue;
            }

            if (ExecuteDeleteDistributedNotification(record, notifications, removeReason)) {
                deleteRecords.push_back(record);
            }
            if (notifications.size() >= MAX_CANCELED_PARCELABLE_VECTOR_NUM) {
                std::vector<sptr<Notification>> currNotificationList = notifications;
                NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(
                    currNotificationList, nullptr, removeReason);
                notifications.clear();
            }
        }

        if (!notifications.empty()) {
            NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(
                notifications, nullptr, removeReason);
        }
        for (auto deleteRecord : deleteRecords) {
            NotificationClassificationMgr::GetInstance().Remove(deleteRecord->notification->GetKey());
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
            PriorityNotificationDegradeManager::GetInstance()->Remove(deleteRecord->notification->GetKey());
#endif
            notificationList_.remove(deleteRecord);
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Remove notifications by deviceId.");
    return ERR_OK;
}

ErrCode AdvancedNotificationService::RemoveDistributedNotifications(
    const std::vector<std::string>& hashcodes, const int32_t removeReason)
{
    auto submitResult = notificationSvrQueue_.Submit(std::bind([=]() {
        std::vector<sptr<Notification>> notifications;
        std::list<std::shared_ptr<NotificationRecord>> deleteRecords;
        for (auto record : notificationList_) {
            auto notification = record->notification;
            if (notification == nullptr) {
                continue;
            }

            auto key = notification->GetKey();
            if (std::find(hashcodes.begin(), hashcodes.end(), key) == hashcodes.end()) {
                continue;
            }
            if (ExecuteDeleteDistributedNotification(record, notifications, removeReason)) {
                deleteRecords.push_back(record);
            }
            if (notifications.size() >= MAX_CANCELED_PARCELABLE_VECTOR_NUM) {
                std::vector<sptr<Notification>> currNotificationList = notifications;
                NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(
                    currNotificationList, nullptr, removeReason);
                notifications.clear();
            }
        }

        if (!notifications.empty()) {
            NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(
                notifications, nullptr, removeReason);
        }
        for (auto deleteRecord : deleteRecords) {
            NotificationClassificationMgr::GetInstance().Remove(deleteRecord->notification->GetKey());
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
            PriorityNotificationDegradeManager::GetInstance()->Remove(deleteRecord->notification->GetKey());
#endif
            notificationList_.remove(deleteRecord);
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Remove distributed notifications.");
    return ERR_OK;
}

void AdvancedNotificationService::RemoveDistributedNotificationsByBundle(
    const sptr<NotificationBundleOption> &bundleOption, const bool& notification)
{
    auto submitResult = notificationSvrQueue_.Submit(std::bind([this, bundleOption, notification]() {
        if (bundleOption == nullptr) {
            ANS_LOGW("Remove distributed notifications by bundle failed.");
            return;
        }

        ANS_LOGI("Remove notification %{public}d %{public}d %{public}s", notification, bundleOption->GetUid(),
            bundleOption->GetBundleName().c_str());
        std::vector<sptr<Notification>> notifications;
        std::list<std::shared_ptr<NotificationRecord>> deleteRecords;
        for (auto record : notificationList_) {
            if (record->bundleOption == nullptr) {
                continue;
            }

            auto info = record->bundleOption;
            if (info->GetUid() != bundleOption->GetUid() || info->GetBundleName() != bundleOption->GetBundleName()) {
                ANS_LOGW("Request bundele %{public}s %{public}d.", info->GetBundleName().c_str(), info->GetUid());
                continue;
            }

            if (record->notification == nullptr || record->notification->GetNotificationRequestPoint() == nullptr) {
                continue;
            }

            auto request = record->notification->GetNotificationRequestPoint();
            auto slotType = request->GetSlotType();
            if (IsDistributedNotification(request) &&
                (slotType == NotificationConstant::SlotType::LIVE_VIEW) == !notification) {
                notifications.emplace_back(record->notification);
                CancelTimer(record->notification->GetAutoDeletedTimer());
                ProcForDeleteLiveView(record);
                deleteRecords.push_back(record);
            }

            if (notifications.size() >= MAX_CANCELED_PARCELABLE_VECTOR_NUM) {
                std::vector<sptr<Notification>> currNotificationList = notifications;
                NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(
                    currNotificationList, nullptr, NotificationConstant::DISTRIBUTED_APPLICATION_ENABLE_REASON_DELETE);
                notifications.clear();
            }
        }

        if (!notifications.empty()) {
            NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(
                notifications, nullptr, NotificationConstant::DISTRIBUTED_APPLICATION_ENABLE_REASON_DELETE);
        }
        for (auto deleteRecord : deleteRecords) {
            NotificationClassificationMgr::GetInstance().Remove(deleteRecord->notification->GetKey());
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
            PriorityNotificationDegradeManager::GetInstance()->Remove(deleteRecord->notification->GetKey());
#endif
            notificationList_.remove(deleteRecord);
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return, "Remove distributed notifications.");
}

ErrCode AdvancedNotificationService::RemoveDistributedNotifications(
    const NotificationConstant::SlotType& slotType, const int32_t removeReason,
    const NotificationConstant::DistributedDeleteType& deleteType, const std::string& deviceId)
{
    auto submitResult = notificationSvrQueue_.Submit(std::bind([=]() {
        std::vector<sptr<Notification>> notifications;
        std::list<std::shared_ptr<NotificationRecord>> deleteRecords;
        for (auto record : notificationList_) {
            auto notification = record->notification;
            if (notification == nullptr) {
                continue;
            }
            auto request = notification->GetNotificationRequestPoint();
            if (request == nullptr) {
                continue;
            }
            if (!ShouldRemoveDistributedNotification(request, slotType, deleteType, deviceId)) {
                continue;
            }

            if (ExecuteDeleteDistributedNotification(record, notifications, removeReason)) {
                deleteRecords.push_back(record);
            }
            if (notifications.size() >= MAX_CANCELED_PARCELABLE_VECTOR_NUM) {
                std::vector<sptr<Notification>> currNotificationList = notifications;
                NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(
                    currNotificationList, nullptr, removeReason);
                notifications.clear();
            }
        }

        if (!notifications.empty()) {
            NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(
                notifications, nullptr, removeReason);
        }
        for (auto deleteRecord : deleteRecords) {
            NotificationClassificationMgr::GetInstance().Remove(deleteRecord->notification->GetKey());
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
            PriorityNotificationDegradeManager::GetInstance()->Remove(deleteRecord->notification->GetKey());
#endif
            notificationList_.remove(deleteRecord);
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Remove distributed notifications.");
    return ERR_OK;
}

ErrCode AdvancedNotificationService::RemoveAllDistributedNotifications(
    const int32_t removeReason)
{
    auto submitResult = notificationSvrQueue_.Submit(std::bind([=]() {
        std::vector<sptr<Notification>> notifications;
        std::list<std::shared_ptr<NotificationRecord>> deleteRecords;
        for (auto record : notificationList_) {
            if (ExecuteDeleteDistributedNotification(record, notifications, removeReason)) {
                deleteRecords.push_back(record);
            }
            if (notifications.size() >= MAX_CANCELED_PARCELABLE_VECTOR_NUM) {
                std::vector<sptr<Notification>> currNotificationList = notifications;
                NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(
                    currNotificationList, nullptr, removeReason);
                notifications.clear();
            }
        }

        if (!notifications.empty()) {
            NotificationSubscriberManager::GetInstance()->BatchNotifyCanceled(
                notifications, nullptr, removeReason);
        }

        for (auto deleteRecord : deleteRecords) {
            NotificationClassificationMgr::GetInstance().Remove(deleteRecord->notification->GetKey());
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
            PriorityNotificationDegradeManager::GetInstance()->Remove(deleteRecord->notification->GetKey());
#endif
            notificationList_.remove(deleteRecord);
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Remove all distributed notifications.");
    return ERR_OK;
}

bool AdvancedNotificationService::ExecuteDeleteDistributedNotification(
    std::shared_ptr<NotificationRecord>& record,
    std::vector<sptr<Notification>>& notifications,
    const int32_t removeReason)
{
    if (record == nullptr) {
        ANS_LOGE("delete record is null");
        return false;
    }

    auto notification = record->notification;
    if (notification == nullptr) {
        ANS_LOGE("delete notification is null");
        return false;
    }

    auto request = notification->GetNotificationRequestPoint();
    if (request == nullptr) {
        ANS_LOGE("delete request is null");
        return false;
    }
    if (IsDistributedNotification(request)) {
        notifications.emplace_back(notification);
        CancelTimer(notification->GetAutoDeletedTimer());
        ProcForDeleteNotificationFromDb(record);
        TriggerRemoveWantAgent(request, removeReason, record->isThirdparty);
        CancelWantAgent(notification);
        return true;
    }
    ANS_LOGD("delete not distributed, key:%{public}s", request->GetKey().c_str());
    return false;
}

bool AdvancedNotificationService::IsDistributedNotification(sptr<NotificationRequest> request)
{
    if (request == nullptr) {
        return false;
    }

    if (request->GetDistributedCollaborate()) {
        return true;
    }
    return false;
}
}  // namespace Notification
}  // namespace OHOS
