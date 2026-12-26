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
#include "advanced_notification_reminder_flags_service.h"

#include <filesystem>
#include <vector>

#include "accesstoken_kit.h"
#include "access_token_helper.h"
#include "advanced_notification_flow_control_service.h"
#include "advanced_notification_inline.h"
#include "ans_const_define.h"
#include "ans_service_errors.h"
#include "ans_log_wrapper.h"
#include "ans_trace_wrapper.h"
#include "ans_status.h"

#include "notification_analytics_util.h"
#include "notification_mode_mgr.h"
#include "notification_preferences.h"
#include "os_account_manager.h"
#include "os_account_manager_helper.h"
#include "bool_wrapper.h"
#include "long_wrapper.h"
#include "string_wrapper.h"
#include "int_wrapper.h"
#include "hitrace_util.h"
#include "uri.h"
#include "uri_permission_manager_client.h"
#include "notification_extension_wrapper.h"
#include "all_scenarios_extension_wrapper.h"
#include "live_view_user_reply/live_view_user_reply_utils.h"
#include "notification_live_view_content.h"

namespace OHOS {
namespace Notification {
constexpr char FOUNDATION_BUNDLE_NAME[] = "ohos.global.systemres";
constexpr int32_t RESSCHED_UID = 1096;
constexpr int32_t ANCO_UID = 5557;
constexpr int32_t OPERATION_TYPE_COMMON_EVENT = 4;
constexpr int32_t TYPE_CODE_DOWNLOAD = 8;

ErrCode AdvancedNotificationService::PublishWithMaxCapacity(
    const std::string& label, const sptr<NotificationRequest>& request)
{
    return Publish(label, request);
}

void AdvancedNotificationService::SetControlFlagsByFlags(const sptr<NotificationRequest> &request)
{
    if (request == nullptr || request->GetFlags() == nullptr ||
        request->GetSlotType() == NotificationConstant::SlotType::LIVE_VIEW) {
        return;
    }
    std::shared_ptr<NotificationFlags> flags = request->GetFlags();
    uint32_t notificationControlFlags = request->GetNotificationControlFlags();
    if (flags->IsSoundEnabled() == NotificationConstant::FlagStatus::CLOSE &&
        (notificationControlFlags & NotificationConstant::ReminderFlag::SOUND_FLAG) == 0) {
        notificationControlFlags |= NotificationConstant::ReminderFlag::SOUND_FLAG;
    }

    if (flags->IsVibrationEnabled() == NotificationConstant::FlagStatus::CLOSE &&
        (notificationControlFlags & NotificationConstant::ReminderFlag::VIBRATION_FLAG) == 0) {
        notificationControlFlags |= NotificationConstant::ReminderFlag::VIBRATION_FLAG;
    }

    if (flags->IsLockScreenEnabled() == NotificationConstant::FlagStatus::CLOSE &&
        (notificationControlFlags & NotificationConstant::ReminderFlag::LOCKSCREEN_FLAG) == 0) {
        notificationControlFlags |= NotificationConstant::ReminderFlag::LOCKSCREEN_FLAG;
    }

    if (flags->IsBannerEnabled() == NotificationConstant::FlagStatus::CLOSE &&
        (notificationControlFlags & NotificationConstant::ReminderFlag::BANNER_FLAG) == 0) {
        notificationControlFlags |= NotificationConstant::ReminderFlag::BANNER_FLAG;
    }
    request->SetNotificationControlFlags(notificationControlFlags);
}

std::string NormalizePath(const std::string& path) {
    std::filesystem::path fsPath(path);
    std::filesystem::path normalizedPath = fsPath.lexically_normal();
    return normalizedPath.string();
}

bool AdvancedNotificationService::GrantSoundPermission(const sptr<NotificationRequest> request,
    sptr<NotificationBundleOption> bundleOption)
{
    if (!request || !bundleOption) {
        return false;
    }
    std::string soundPath = request->GetSound();
    if (soundPath.empty()) {
        return false;
    }
    std::string uriPath = "";
    const std::string prefix = "uri::", sceneboard = "com.ohos.sceneboard";
    if (soundPath.compare(0, prefix.length(), prefix) == 0 && soundPath.find("../") == std::string::npos &&
        soundPath.find("/..") == std::string::npos) {
        uriPath = soundPath.substr(prefix.length());
    } else {
        ANS_LOGE("Format check failed");
        return false;
    }
    auto uid = bundleOption->GetUid();
    auto bundleName = bundleOption->GetBundleName();
    // Reuse the appIndex resolved in the publish main chain (PrepareNotificationRequest
    // fills request->SetAppIndex with the same owner uid key); avoids a duplicate
    // cross-process BMS query per publish (design ADR-4 D2, AC-2.4).
    auto appIndex = request->GetAppIndex();
    int32_t userId = -1;
    if (OsAccountManagerHelper::GetInstance().GetOsAccountLocalIdFromUid(uid, userId) != ERR_OK || userId < 0) {
        return false;
    }
    Security::AccessToken::AccessTokenID appTokenId = Security::AccessToken::AccessTokenKit::GetHapTokenID(
        userId, bundleName, appIndex);
    bool appHasPermission = AAFwk::UriPermissionManagerClient::GetInstance().CheckUriAuthorization({uriPath},
        AAFwk::Want::FLAG_AUTH_READ_URI_PERMISSION, appTokenId).at(0);
    if (!appHasPermission) {
        ANS_LOGE("App does not have read permission for uri");
        return false;
    }
    Security::AccessToken::AccessTokenID sceneboardTokenId = Security::AccessToken::AccessTokenKit::GetHapTokenID(
        userId, sceneboard, 0);
    bool isGranted = AAFwk::UriPermissionManagerClient::GetInstance().CheckUriAuthorization({uriPath},
        AAFwk::Want::FLAG_AUTH_READ_URI_PERMISSION, sceneboardTokenId).at(0);
    if (isGranted) {
        ANS_LOGI("check sound uri granted");
        return true;
    }
    std::string sandboxDataDir = "";
    if (!BundleManagerHelper::GetInstance()->GetSandboxDataDir(bundleName, appIndex, sandboxDataDir)) {
        ANS_LOGE("GetSandboxDataDir failed");
        return false;
    }
    const std::string FILE_URI_PREFIX = "uri::file://";
    const std::string SANDBOX_BASE_PATH = "/data/storage/el1/base/files/";
    std::string sandboxPath = FILE_URI_PREFIX + sandboxDataDir + SANDBOX_BASE_PATH;
    auto normSoundPath = NormalizePath(soundPath), normSandboxPath = NormalizePath(sandboxPath);
    if (normSoundPath.find(normSandboxPath) != 0) {
        ANS_LOGE("Path format failed");
        return false;
    }
    auto uri = OHOS::Uri(uriPath);
    auto result = AAFwk::UriPermissionManagerClient::GetInstance().GrantUriPermission(
        uri, AAFwk::Want::FLAG_AUTH_READ_URI_PERMISSION, sceneboard, 0, appTokenId);
    if (result != ERR_OK) {
        ANS_LOGE("GrantUriPermission failed. %{public}d", result);
    }
    return result == ERR_OK;
}

bool AdvancedNotificationService::IsAtomicServiceCreateOrUpdateByUninstall(
    const sptr<NotificationRequest> &request)
{
    int32_t atomicInstallStatus = PKG_INSTALL_STATUS_UNKMOWN;
    request->GetAtomicServiceInstallStatus(atomicInstallStatus);
    if (atomicInstallStatus == PKG_INSTALL_STATUS_UNKMOWN) {
        return false;
    }

    if (request->IsAtomicServiceNotification()) {
        ANS_LOGI("IsAtomicServiceNotification");
        return true;
    }

    if (atomicInstallStatus == PKG_INSTALL_STATUS_INSTALL) {
        std::shared_ptr<NotificationRecord> atomicRecord = nullptr;
        bool needUpdateAtomicRecord = false;
        auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
            atomicRecord = GetFromNotificationListByAtomicServiceKey(request);
            if (atomicRecord != nullptr) {
                ANS_LOGI("atomicRecord Exist");
                auto extendInfo = request->GetExtendInfo();
                if (extendInfo != nullptr) {
                    extendInfo->SetParam("autoServiceInstallStatus", AAFwk::Integer::Box(PKG_INSTALL_STATUS_UNINSTALL));
                }
                needUpdateAtomicRecord = true;
            }
            return;
        }));
        ANS_COND_DO_ERR(submitResult != ERR_OK, return false, "GetFromNotificationListByAtomicServiceKey.");
        return needUpdateAtomicRecord;
    }
    return false;
}

ErrCode AdvancedNotificationService::Publish(const std::string &label, const sptr<NotificationRequest> &request)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    TraceChainUtil traceChain = TraceChainUtil();
    OHOS::HiviewDFX::HiTraceId traceId = OHOS::HiviewDFX::HiTraceChain::GetId();
    ANS_LOGD("called");

    auto fullTokenID = IPCSkeleton::GetCallingFullTokenID();
    if (Security::AccessToken::AccessTokenKit::IsAtomicServiceByFullTokenID(fullTokenID)) {
        ANS_LOGE("AtomicService is not allowed to publish notification");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    SetControlFlagsByFlags(request);
    // The request is still client-controlled here and must be sanitized before anything reads it for
    // analytics: CheckNotificationRequest rejects invalid input, drops the extendInfo supplied by a
    // non-system caller and resets a forged owner/creator identity. SetIsFromSAToExtendInfo inspects
    // extendInfo and may report a publish-failed event, so it has to run afterwards; otherwise a
    // non-system app could push a forged bundle name into per-bundle statistics via isFromAccount.
    const auto checkResult = CheckNotificationRequest(request);
    if (checkResult != ERR_OK) {
        return checkResult;
    }

    SetIsFromSAToExtendInfo(request);
    SetLiveViewShareSwitchToExtendInfo(request);

    SetChainIdToExtraInfo(request, traceId);
    if (request->GetDistributedCollaborate()) {
        ErrCode collaborateResult = CollaboratePublish(request);
        ReportSystemLiveViewPublish(request, collaborateResult);
        return collaborateResult;
    }

    if (IsAtomicServiceCreateOrUpdateByUninstall(request)) {
        AnsStatus ansStatus = AtomicServicePublish(request);
        if (!ansStatus.Ok()) {
            NotificationAnalyticsUtil::ReportPublishFailedEvent(request, ansStatus.BuildMessage(true));
        }
        ReportSystemLiveViewPublish(request, ansStatus.GetErrCode());
        return ansStatus.GetErrCode();
    }

    request->SetCreateTime(GetCurrentTime());

    bool isUpdateByOwnerAllowed = IsUpdateSystemLiveviewByOwner(request);
    auto publishProcess = GetPublishProcess(request->GetSlotType());
    if (publishProcess == nullptr) {
        return ERR_ANS_INNER_NO_MEMORY;
    }
    AnsStatus ansStatus = publishProcess->PublishPreWork(request, isUpdateByOwnerAllowed);
    if (!ansStatus.Ok()) {
        ansStatus.AppendSceneBranch(EventSceneId::SCENE_1, EventBranchId::BRANCH_0, "publish prework failed");
        NotificationAnalyticsUtil::ReportPublishFailedEvent(request, ansStatus.BuildMessage(true));
        return ansStatus.GetErrCode();
    }

    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_1, EventBranchId::BRANCH_1);
    ErrCode result = CheckUserIdParams(request->GetReceiverUserId());
    if (result != ERR_OK) {
        message.SceneId(EventSceneId::SCENE_3).ErrorCode(result).Message("User is invalid", true);
        NotificationAnalyticsUtil::ReportPublishFailedEvent(request, message);
        return result;
    }
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    request->SetIsSystemApp(AccessTokenHelper::IsSystemApp() || isSubsystem);
    if (isSubsystem) {
        ansStatus = PublishNotificationBySa(request);
        if (!ansStatus.Ok()) {
            NotificationAnalyticsUtil::ReportPublishFailedEvent(request, ansStatus.BuildMessage(true));
        }
        ReportLiveViewSlotWithNonLiveViewContent(request, ansStatus.GetErrCode());
        ReportSystemLiveViewPublish(request, ansStatus.GetErrCode());
        return ansStatus.GetErrCode();
    }
    CheckRemovalWantAgent(request);
    SetPublishByNonSystemAppToExtendInfo(request);
    do {
        ansStatus = publishProcess->PublishNotificationByApp(request);
        if (!ansStatus.Ok()) {
            NotificationAnalyticsUtil::ReportPublishFailedEvent(request, ansStatus.BuildMessage(true));
            break;
        }

        sptr<NotificationBundleOption> bundleOption;
        ansStatus = PrepareNotificationInfo(request, bundleOption);
        if (!ansStatus.Ok()) {
            ansStatus.AppendSceneBranch(EventSceneId::SCENE_1, EventBranchId::BRANCH_1,
                "PrepareNotificationInfo failed.");
            NotificationAnalyticsUtil::ReportPublishFailedEvent(request, ansStatus.BuildMessage(true));
            break;
        }

        result = CheckSoundPermission(request, bundleOption);
        if (result != ERR_OK) {
            message.ErrorCode(result).Message("Check sound failed.");
            NotificationAnalyticsUtil::ReportPublishFailedEvent(request, message);
            ansStatus = AnsStatus(result, "CheckSoundPermission fail.");
            break;
        }
        std::string identity = IPCSkeleton::ResetCallingIdentity();
        GrantSoundPermission(request, bundleOption);
        IPCSkeleton::SetCallingIdentity(identity);

        if (IsNeedPushCheck(request)) {
#ifndef IS_EMULATOR
            ansStatus = PushCheck(request);
            if (!ansStatus.Ok()) {
                NotificationAnalyticsUtil::ReportPublishFailedEvent(request, ansStatus.BuildMessage(true));
                break;
            }
#endif
            ErrCode rightsResult = CheckCommonLiveViewRights(request);
            if (rightsResult != ERR_OK) {
                ANS_LOGE("CheckLiveViewRights failed, result: %{public}d", rightsResult);
                ansStatus = AnsStatus(rightsResult, "CheckLiveViewRights failed.");
                NotificationAnalyticsUtil::ReportPublishFailedEvent(request, ansStatus.BuildMessage(true));
                break;
            }
        }
        ansStatus = PublishPreparedNotification(request, bundleOption, isUpdateByOwnerAllowed);
        if (!ansStatus.Ok()) {
            NotificationAnalyticsUtil::ReportPublishFailedEvent(request, ansStatus.BuildMessage(true));
            break;
        }
        std::string observerIdentity = IPCSkeleton::ResetCallingIdentity();
        AddAppObserver(request);
        IPCSkeleton::SetCallingIdentity(observerIdentity);
    } while (0);

    NotificationAnalyticsUtil::ReportAllBundlesSlotEnabled();
    SendPublishHiSysEvent(request, ansStatus.GetErrCode());
    ReportSystemLiveViewPublish(request, ansStatus.GetErrCode());
    ReportLiveViewSlotWithNonLiveViewContent(request, ansStatus.GetErrCode());
    return ansStatus.GetErrCode();
}

void AdvancedNotificationService::ResetIdentityInfoForNonSystemApp(
    const sptr<NotificationRequest> &request, bool isSystemApp, bool isSubsystem)
{
    if (request == nullptr) {
        return;
    }
    // Owner and creator identity info must both be controlled by the server side: both fields are
    // restored from IPC parcels and can be forged by a non-system client. The reset happens before
    // any analytics reporting so that a forged creator cannot pollute per-bundle statistics.
    // System apps and subsystems are trusted to specify owner/creator on behalf of other bundles,
    // so identity info is only reset for non-system callers.
    // ownerUserId/creatorUserId are not reset: a non-system app may legitimately set the userId,
    // and the userId alone does not identify another bundle.
    if (isSystemApp || isSubsystem) {
        return;
    }
    if (request->GetOwnerUid() != DEFAULT_UID) {
        ANS_LOGW("Non-system app set ownerUid %{public}d, reset it to default", request->GetOwnerUid());
        request->SetOwnerUid(DEFAULT_UID);
    }
    if (!request->GetOwnerBundleName().empty()) {
        ANS_LOGW("Non-system app set ownerBundleName, reset it to default");
        request->SetOwnerBundleName("");
    }
    if (request->GetCreatorUid() != DEFAULT_UID) {
        ANS_LOGW("Non-system app set creatorUid %{public}d, reset it to default", request->GetCreatorUid());
        request->SetCreatorUid(DEFAULT_UID);
    }
    if (!request->GetCreatorBundleName().empty()) {
        ANS_LOGW("Non-system app set creatorBundleName, reset it to default");
        request->SetCreatorBundleName("");
    }
}

void AdvancedNotificationService::SetIsFromSAToExtendInfo(const sptr<NotificationRequest> &request)
{
    // Precondition: the request has passed CheckNotificationRequest. isFromAccount comes from the
    // client-controlled extendInfo, and the failure report below must only see a sanitized request.
    if (!request) {
        return;
    }
    std::shared_ptr<AAFwk::WantParams> extendInfo = request->GetExtendInfo();
    if (!extendInfo) {
        extendInfo = std::make_shared<AAFwk::WantParams>();
    }
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    extendInfo->SetParam(EXTENDINFO_PUBLISH_BY_SA, AAFwk::String::Box(std::to_string(isSubsystem)));
    extendInfo->SetParam(EXTENDINFO_PUBLISH_BY_DIRECT_AGENCY, AAFwk::String::Box("0"));
    request->SetExtendInfo(extendInfo);
    if (!IsFromAccountNotification(request)) {
        return;
    }
    bool isSystemApp = AccessTokenHelper::IsSystemApp();
    if (isSystemApp && AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_AGENT_CONTROLLER)) {
        return;
    }
    request->GetExtendInfo()->SetParam(EXTENDINFO_IS_FROM_ACCOUNT, AAFwk::Boolean::Box(false));
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_35, EventBranchId::BRANCH_0)
        .ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED)
        .Message("isFromAccount reset: caller is not systemApp or has no agent permission");
    NotificationAnalyticsUtil::ReportPublishFailedEvent(request, message);
    ANS_LOGI("Caller is not systemApp or has no agent permission, reset isFromAccount to false.");
}

void AdvancedNotificationService::SetIsFromIndirectProxyToExtendInfo(
    const sptr<NotificationRequest> &request)
{
    if (!request) {
        return;
    }
    std::shared_ptr<AAFwk::WantParams> extendInfo = request->GetExtendInfo();
    if (!extendInfo) {
        extendInfo = std::make_shared<AAFwk::WantParams>();
    }
    extendInfo->SetParam(EXTENDINFO_PUBLISH_FOR_INDIRECT_PROXY, AAFwk::String::Box("1"));
    request->SetExtendInfo(extendInfo);
}

void AdvancedNotificationService::SetIsAgentControllerToExtendInfo(
    const sptr<NotificationRequest> &request, bool isAgentController)
{
    if (!request) {
        return;
    }
    std::shared_ptr<AAFwk::WantParams> extendInfo = request->GetExtendInfo();
    if (!extendInfo) {
        extendInfo = std::make_shared<AAFwk::WantParams>();
    }
    extendInfo->SetParam(EXTENDINFO_PUBLISH_BY_AGENT_CONTROLLER,
        AAFwk::String::Box(std::to_string(isAgentController)));
    request->SetExtendInfo(extendInfo);
}

void AdvancedNotificationService::SetPublishByNonSystemAppToExtendInfo(const sptr<NotificationRequest> &request)
{
    // Precondition: IsSystemApp of the request has been set from the calling token. The flag tells the
    // distributed jump to trigger the want agent as its creator instead of starting the want with the
    // service identity.
    if (!request || request->IsSystemApp()) {
        return;
    }
    std::shared_ptr<AAFwk::WantParams> extendInfo = request->GetExtendInfo();
    if (!extendInfo) {
        extendInfo = std::make_shared<AAFwk::WantParams>();
    }
    extendInfo->SetParam(EXTENDINFO_PUBLISH_BY_NON_SYSTEM_APP, AAFwk::Boolean::Box(true));
    request->SetExtendInfo(extendInfo);
}

bool AdvancedNotificationService::IsLiveViewSlotWithNonLiveViewContent(const sptr<NotificationRequest> &request)
{
    if (request == nullptr) {
        return false;
    }
    auto contentType = request->GetNotificationType();
    return request->GetSlotType() == NotificationConstant::SlotType::LIVE_VIEW &&
        contentType != NotificationContent::Type::LIVE_VIEW &&
        contentType != NotificationContent::Type::LOCAL_LIVE_VIEW;
}

void AdvancedNotificationService::ReportLiveViewSlotWithNonLiveViewContent(
    const sptr<NotificationRequest> &request, ErrCode errCode)
{
    // Only a notification that was published successfully is reported: a mismatched request rejected
    // by the publish flow is already covered by the publish-failed events.
    if (errCode != ERR_OK || !IsLiveViewSlotWithNonLiveViewContent(request)) {
        return;
    }
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_1, EventBranchId::BRANCH_5)
        .SlotType(static_cast<int32_t>(request->GetSlotType()))
        .Message("type unmatch, cuid:" + std::to_string(IPCSkeleton::GetCallingUid()) +
            ", ct:" + std::to_string(static_cast<int32_t>(request->GetNotificationType())) +
            ", id:" + std::to_string(request->GetNotificationId()) +
            ", crUid:" + std::to_string(request->GetCreatorUid()) +
            ", crBn:" + request->GetCreatorBundleName() +
            ", owUid:" + std::to_string(request->GetOwnerUid()) +
            ", owBn:" + request->GetOwnerBundleName());
    NotificationAnalyticsUtil::ReportModifyEvent(message);
}

void AdvancedNotificationService::ReportSystemLiveViewPublish(
    const sptr<NotificationRequest> &request, ErrCode errCode)
{
    // Only a system live view (LOCAL_LIVE_VIEW content) that was published successfully is reported:
    // a failed publish is not a published live view and is already covered by the publish-failed events.
    if (errCode != ERR_OK || request == nullptr ||
        request->GetNotificationType() != NotificationContent::Type::LOCAL_LIVE_VIEW) {
        return;
    }

    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_1, EventBranchId::BRANCH_33)
        .SlotType(static_cast<int32_t>(request->GetSlotType()))
        .Message("sysLiveView published, cuid:" + std::to_string(IPCSkeleton::GetCallingUid()) +
            ", ct:" + std::to_string(static_cast<int32_t>(request->GetNotificationType())) +
            ", id:" + std::to_string(request->GetNotificationId()) +
            ", crUid:" + std::to_string(request->GetCreatorUid()) +
            ", crBn:" + request->GetCreatorBundleName() +
            ", owUid:" + std::to_string(request->GetOwnerUid()) +
            ", owBn:" + request->GetOwnerBundleName());
    NotificationAnalyticsUtil::ReportModifyEvent(message);
}

void AdvancedNotificationService::SetVersionCodeToExtendInfo(const sptr<NotificationRequest> &request)
{
    if (request == nullptr) {
        return;
    }

    std::string bundleName = request->GetOwnerBundleName();
    int32_t uid = request->GetOwnerUid();
    if (bundleName.empty()) {
        bundleName = request->GetCreatorBundleName();
        uid = request->GetCreatorUid();
    }
    if (bundleName.empty() || uid <= 0) {
        ANS_LOGW("Invalid bundle %{public}s or uid %{public}d, skip versionCode",
            bundleName.empty() ? "empty" : bundleName.c_str(), uid);
        return;
    }
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption(bundleName, uid);
    if (bundleOption == nullptr) {
        ANS_LOGE("Failed to create bundleOption");
        return;
    }
    uint32_t versionCode = 0;
    if (GetBundleVersionCode(bundleOption, versionCode) != ERR_OK) {
        ANS_LOGW("Failed to get versionCode for bundle %{public}s", bundleName.c_str());
        return;
    }
    std::shared_ptr<AAFwk::WantParams> extendInfo = request->GetExtendInfo();
    if (!extendInfo) {
        extendInfo = std::make_shared<AAFwk::WantParams>();
    }
    extendInfo->SetParam("versionCode", AAFwk::Long::Box(static_cast<long>(versionCode)));
    request->SetExtendInfo(extendInfo);
}

void AdvancedNotificationService::SetLiveViewShareSwitchToExtendInfo(const sptr<NotificationRequest> &request)
{
    if (!request) {
        ANS_LOGE("request is null");
        return;
    }
    if (!request->IsCommonLiveView()) {
        ANS_LOGD("SetLiveViewShareSwitchToExtendInfo not liveView");
        return;
    }

    std::string switchValue;
    ErrCode result = NotificationPreferences::GetInstance()->GetKvFromDb(
        LIVE_VIEW_SHARE_FUNC_SWITCH_KEY, switchValue, SUBSCRIBE_USER_INIT);
    if (result != ERR_OK) {
        ANS_LOGD("GetKvFromDb LIVE_VIEW_SHARE_FUNC_SWITCH_KEY failed, errCode=%{public}d", result);
        return;
    }
    std::shared_ptr<AAFwk::WantParams> extendInfo = request->GetExtendInfo();
    if (!extendInfo) {
        extendInfo = std::make_shared<AAFwk::WantParams>();
    }
    extendInfo->SetParam(LIVE_VIEW_SHARE_FUNC_SWITCH_KEY, AAFwk::String::Box(switchValue));
    request->SetExtendInfo(extendInfo);
    ANS_LOGD("set LIVE_VIEW_SHARE_FUNC_SWITCH_KEY to extendInfo, value = %{public}s", switchValue.c_str());
}

void AdvancedNotificationService::SetChainIdToExtraInfo
    (const sptr<NotificationRequest> &request, OHOS::HiviewDFX::HiTraceId traceId)
{
    std::shared_ptr<AAFwk::WantParams> additionalData = request->GetAdditionalData();
    if (!additionalData) {
        additionalData = std::make_shared<AAFwk::WantParams>();
    }
    std::stringstream chainId;
    chainId << std::hex << traceId.GetChainId();
    std::string hexTransId;
    chainId >> std::hex >> hexTransId;
    additionalData->SetParam("_oh_ans_sys_traceid", AAFwk::String::Box(hexTransId));
    request->SetAdditionalData(additionalData);
}

ErrCode AdvancedNotificationService::PublishNotificationForIndirectProxyWithMaxCapacity(
    const sptr<NotificationRequest>& request)
{
    return PublishNotificationForIndirectProxy(request);
}

ErrCode AdvancedNotificationService::PublishNotificationForIndirectProxy(const sptr<NotificationRequest> &request)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    TraceChainUtil traceChain = TraceChainUtil();
    OHOS::HiviewDFX::HiTraceId traceId = OHOS::HiviewDFX::HiTraceChain::GetId();
    ANS_LOGD("called");

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        ANS_LOGE("Permission denied.");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }
    bool isSubSystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    int32_t callingUid = IPCSkeleton::GetCallingAppUid();
    if (!isSubSystem || callingUid != ANCO_UID) {
        ANS_LOGE("not subsystem or wrong callingUid. callingUid = %{public}d", callingUid);
        return ERR_ANS_INNER_NOT_SYSTEM_SERVICE;
    }

    auto fullTokenID = IPCSkeleton::GetCallingFullTokenID();
    if (Security::AccessToken::AccessTokenKit::IsAtomicServiceByFullTokenID(fullTokenID)) {
        ANS_LOGE("AtomicService is not allowed to publish notification");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_9, EventBranchId::BRANCH_0);
    if (!request) {
        ANS_LOGE("null request");
        message.ErrorCode(ERR_ANS_INNER_INVALID_PARAM).Message("Request object is nullptr");
        NotificationAnalyticsUtil::ReportPublishFailedEvent(request, message);
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    SetIsFromIndirectProxyToExtendInfo(request);
    SetChainIdToExtraInfo(request, traceId);
    ErrCode result = ERR_OK;
    AnsStatus ansStatus = PrePublishRequest(request);
    if (!ansStatus.Ok()) {
        NotificationAnalyticsUtil::ReportPublishFailedEvent(request, ansStatus.BuildMessage(true));
        return ansStatus.GetErrCode();
    }
    auto tokenCaller = IPCSkeleton::GetCallingTokenID();
    bool isAgentController = AccessTokenHelper::VerifyCallerPermission(tokenCaller,
        OHOS_PERMISSION_NOTIFICATION_AGENT_CONTROLLER);
    SetIsAgentControllerToExtendInfo(request, isAgentController);
    // SA not support sound
    if (!request->GetSound().empty()) {
        request->SetSound("");
    }
    std::string bundle = request->GetCreatorBundleName();
    int32_t uid = request->GetCreatorUid();
    request->SetOwnerUid(uid);
    request->SetOwnerBundleName(bundle);
    request->SetAppName(BundleManagerHelper::GetInstance()->GetBundleLabel(request->GetOwnerBundleName()));
    request->SetAppIndex(BundleManagerHelper::GetInstance()->GetAppIndexByUid(request->GetOwnerUid()));

    int32_t userId = SUBSCRIBE_USER_INIT;
    if (OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(userId) != ERR_OK) {
        ANS_LOGE("GetActiveUserId is false");
        return ERR_ANS_INNER_GET_ACTIVE_USER_FAILED;
    }
    if (!EXTENTION_WRAPPER->NotificationContentControl(request, userId)) {
        ANS_LOGE("NotificationContentControl fail, bundle: %{public}s, userId: %{public}d", bundle.c_str(), userId);
        return ERR_ANS_INNER_NOT_ALLOWED;
    }
    std::shared_ptr<NotificationRecord> record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->isThirdparty = false;
    record->bundleOption = new (std::nothrow) NotificationBundleOption(bundle, uid);
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption(bundle, uid);
    if (record->bundleOption == nullptr || bundleOption == nullptr) {
        ANS_LOGE("null bundleOption");
        message.ErrorCode(ERR_ANS_INNER_NO_MEMORY).Message("Failed to create bundleOption");
        NotificationAnalyticsUtil::ReportPublishFailedEvent(request, message);
        return ERR_ANS_INNER_NO_MEMORY;
    }
    record->bundleOption->SetAppInstanceKey(request->GetAppInstanceKey());
    record->notification = new (std::nothrow) Notification(request);
    if (record->notification == nullptr) {
        ANS_LOGE("null notification");
        message.ErrorCode(ERR_ANS_INNER_NO_MEMORY).Message("Failed to create notification");
        NotificationAnalyticsUtil::ReportPublishFailedEvent(request, message);
        return ERR_ANS_INNER_NO_MEMORY;
    }

    sptr<NotificationSlot> slot = PrepareNotificationSlot(record->request, bundleOption);
    AdvancedNotificationReminderFlagsService::GetInstance()->SetRequestBySlotType(record->request, bundleOption, slot);
    SetVersionCodeToExtendInfo(request);
    auto ipcUid = IPCSkeleton::GetCallingAppUid();
    auto submitResult = notificationSvrQueue_.SyncSubmit([&]() {
#ifdef NOTIFICATION_MULTI_FOREGROUND_USER
        if (IsDisableNotification(bundle, record->notification->GetRecvUserId())) {
            ANS_LOGE("bundle in Disable Notification list, bundleName=%{public}s", bundle.c_str());
            result = ERR_ANS_INNER_REJECTED_WITH_DISABLE_NOTIFICATION;
            message.BranchId(EventBranchId::BRANCH_1)
                .ErrorCode(result).Message("bundle in Disable Notification list, bundleName=" + bundle);
            return;
        }
#else
        if (IsDisableNotification(bundle)) {
            ANS_LOGE("bundle in Disable Notification list, bundleName=%{public}s", bundle.c_str());
            result = ERR_ANS_INNER_REJECTED_WITH_DISABLE_NOTIFICATION;
            message.BranchId(EventBranchId::BRANCH_1)
                .ErrorCode(result).Message("bundle in Disable Notification list, bundleName=" + bundle);
            return;
        }
#endif
        auto blockStatus = NotificationModeMgr::GetInstance()->CheckPublishBlocked(bundle,
            record->notification->GetRecvUserId(), uid);
        if (!blockStatus.Ok()) {
            ANS_LOGE("bundle(%{public}s) not in trust list.", bundle.c_str());
            result = blockStatus.GetErrCode();
            message.ErrorCode(blockStatus.GetErrCode()).Message(blockStatus.GetMsg());
            return;
        }
        AnsStatus status = AssignValidNotificationSlot(record, bundleOption);
        if (!status.Ok()) {
            ANS_LOGE("Can not assign valid slot!");
            NotificationAnalyticsUtil::ReportPublishFailedEvent(request, status.BuildMessage(true));
        }

        if (!request->IsDoNotDisturbByPassed()) {
            CheckDoNotDisturbProfile(record);
        }
        AdvancedNotificationReminderFlagsService::GetInstance()->ChangeNotificationByControlFlags(record,
            isAgentController);
        if (IsSaCreateSystemLiveViewAsBundle(record, ipcUid) &&
        (std::static_pointer_cast<OHOS::Notification::NotificationLocalLiveViewContent>(
            record->request->GetContent()->GetNotificationContent())->GetType() == TYPE_CODE_DOWNLOAD)) {
            result = SaPublishSystemLiveViewAsBundle(record);
            if (result == ERR_OK) {
                SendLiveViewUploadHiSysEvent(record, UploadStatus::CREATE);
            }
            return;
        }

        bool isNotificationExists = IsNotificationExists(record->notification->GetKey());
        ansStatus= FlowControlService::GetInstance().FlowControl(record, ipcUid, isNotificationExists);
        if (!ansStatus.Ok()) {
            ansStatus.AppendSceneBranch(EventSceneId::SCENE_9,
                EventBranchId::BRANCH_5, "publish failed with FlowControl");
            return;
        }
        result = AssignToNotificationList(record);
        if (result != ERR_OK) {
            ANS_LOGE("Failed to assign notification list");
            message.BranchId(EventBranchId::BRANCH_5).ErrorCode(result).Message("Failed to assign notification list");
            return;
        }
        NotificationRequestDb requestDb = { .request = record->request, .bundleOption = bundleOption};
        result = SetNotificationRequestToDbCommon(requestDb);
        if (result != ERR_OK) {
            ansStatus = AnsStatus(result, "SetNotificationRequestToDb fail.");
            return;
        }
#ifdef ANS_FEATURE_NOTIFICATION_STATISTICS
        SetNotificationStatisticsToDB(record, bundleOption, isNotificationExists);
#endif
        sptr<NotificationSortingMap> sortingMap = GenerateSortingMap();
        NotificationSubscriberManager::GetInstance()->NotifyConsumed(record->notification, sortingMap);
        if ((record->request->GetAutoDeletedTime() > GetCurrentTime()) && !record->request->IsCommonLiveView()) {
            StartAutoDeletedTimer(record);
        }
    });
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Publish for indirect proxy.");
    if (!ansStatus.Ok()) {
        NotificationAnalyticsUtil::ReportPublishFailedEvent(request, ansStatus.BuildMessage(true));
        return ansStatus.GetErrCode();
    }
    if (result != ERR_OK) {
        NotificationAnalyticsUtil::ReportPublishFailedEvent(request, message);
        return result;
    }
    ReportSystemLiveViewPublish(request, ERR_OK);
    return ERR_OK;
}

ErrCode AdvancedNotificationService::PublishAsBundle(
    const sptr<NotificationRequest>& notification, const std::string &representativeBundle)
{
    return ERR_ANS_INNER_INVALID_OPERATION;
}

ErrCode AdvancedNotificationService::PublishAsBundleWithMaxCapacity(
    const sptr<NotificationRequest>& notification, const std::string &representativeBundle)
{
    return PublishAsBundle(notification, representativeBundle);
}

ErrCode AdvancedNotificationService::PublishContinuousTaskNotification(const sptr<NotificationRequest> &request)
{
    ANS_LOGD("called");

    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem) {
        return ERR_ANS_INNER_NOT_SYSTEM_SERVICE;
    }
    SetIsFromSAToExtendInfo(request);

    int32_t uid = IPCSkeleton::GetCallingAppUid();
    int32_t userId = SUBSCRIBE_USER_INIT;
    if (OsAccountManagerHelper::GetInstance().GetOsAccountLocalIdFromUid(uid, userId) != ERR_OK || userId < 0) {
        ANS_LOGE("Failed to get valid userId from uid, function: %{public}s, uid: %{public}d", __FUNCTION__, uid);
        return ERR_ANS_INNER_GET_ACTIVE_USER_FAILED;
    }
    request->SetCreatorUserId(userId);
    ANS_LOGD("%{public}s, uid=%{public}d userId=%{public}d", __FUNCTION__, uid, userId);

    if (request->GetCreatorBundleName().empty()) {
        request->SetCreatorBundleName(FOUNDATION_BUNDLE_NAME);
    }

    if (request->GetOwnerBundleName().empty()) {
        request->SetOwnerBundleName(FOUNDATION_BUNDLE_NAME);
    }

    sptr<NotificationBundleOption> bundleOption = nullptr;
    bundleOption = new (std::nothrow) NotificationBundleOption(std::string(), uid);
    if (bundleOption == nullptr) {
        ANS_LOGE("null bundleOption");
        return ERR_NO_MEMORY;
    }

    AnsStatus ansStatus = PrepareContinuousTaskNotificationRequest(request, uid);
    if (!ansStatus.Ok()) {
        NotificationAnalyticsUtil::ReportPublishFailedEvent(request, ansStatus.BuildMessage(true));
        return ansStatus.GetErrCode();
    }
    request->SetUnremovable(true);
    std::shared_ptr<NotificationRecord> record = std::make_shared<NotificationRecord>();
    record->request = request;
    record->bundleOption = bundleOption;
    record->notification = new (std::nothrow) Notification(request);
    if (record->notification == nullptr) {
        ANS_LOGE("null notification");
        return ERR_NO_MEMORY;
    }
    record->notification->SetSourceType(NotificationConstant::SourceType::TYPE_CONTINUOUS);
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("called");
        if (!IsNotificationExists(record->notification->GetKey())) {
            AddToNotificationList(record);
        } else {
            if (record->request->IsAlertOneTime()) {
                AdvancedNotificationReminderFlagsService::GetInstance()->CloseAlert(record);
            }
            UpdateInNotificationList(record);
        }

        sptr<NotificationSortingMap> sortingMap = GenerateSortingMap();
        NotificationSubscriberManager::GetInstance()->NotifyConsumed(record->notification, sortingMap);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Publish continuous task.");

    return ERR_OK;
}

ErrCode AdvancedNotificationService::UpdateNotificationTimerByUid(const int32_t uid, const bool isPaused)
{
    bool isSubSystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    int32_t callingUid = IPCSkeleton::GetCallingAppUid();
    if (!isSubSystem || callingUid != RESSCHED_UID) {
        ANS_LOGE(" callingUid: %{public}d", callingUid);
        return ERR_ANS_INNER_NOT_SYSTEM_SERVICE;
    }

    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        HandleUpdateLiveViewNotificationTimer(uid, isPaused);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Update notification timer by uid.");
    return ERR_OK;
}

ErrCode AdvancedNotificationService::CheckNotificationRequest(const sptr<NotificationRequest> &request)
{
    if (!request) {
        ANSR_LOGE("null request");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    if (request->GetPublishDelayTime() > MAX_PUBLISH_DELAY_TIME) {
        ANSR_LOGE("Invalid publishDelayTime: %{public}u", request->GetPublishDelayTime());
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    auto tokenCaller = IPCSkeleton::GetCallingTokenID();
    bool isSystemApp = AccessTokenHelper::IsSystemApp();
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(tokenCaller);
    bool isAgentController = AccessTokenHelper::VerifyCallerPermission(tokenCaller,
        OHOS_PERMISSION_NOTIFICATION_AGENT_CONTROLLER);

    if (request->IsUserDeletableOnly()) {
        bool hasAdminPrivilege = isSubsystem &&
            AccessTokenHelper::CheckPermission(OHOS_PERMISSION_MANAGE_EDM_POLICY) &&
            AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER);
        if (!hasAdminPrivilege) {
            ANS_LOGW("userDeletableOnly is not allowed for this caller, reset to false");
            request->SetUserDeletableOnly(false);
        }
    }

    auto content = request->GetContent();
    if (content != nullptr && content->GetContentType() == NotificationContent::Type::MULTILINE) {
        ErrCode checkCode = CheckNotificationRequestLineWantAgents(content, isAgentController,
            isSystemApp || isSubsystem);
        if (checkCode != ERR_OK) {
            return checkCode;
        }
    }

    // Bottom-line check for C++ publishers (2.1): the SDK already caps reply buttons at three.
    size_t replyButtonCount = LiveViewUserReply::GetReplyButtonCount(request);
    if (replyButtonCount > NotificationLiveViewContent::MAX_REPLY_BUTTONS) {
        ANS_LOGE("too many reply buttons %{public}zu", replyButtonCount);
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    if (!isSystemApp  && !isSubsystem && request->GetExtendInfo() != nullptr) {
        request->SetExtendInfo(nullptr);
    }

    if (!isAgentController || !request->IsCommonLiveView() || !request->IsAgentNotification()) {
        std::shared_ptr<AAFwk::WantParams> sharedExtendInfo = request->GetExtendInfo();
        if (sharedExtendInfo != nullptr && sharedExtendInfo->HasParam("isShared")) {
            sharedExtendInfo->Remove("isShared");
            ANS_LOGD("isShared removed from extendInfo");
        }
    }

    if (!isSystemApp && !isSubsystem && request->GetGroupInfo() != nullptr) {
        request->SetGroupInfo(nullptr);
    }

    ResetIdentityInfoForNonSystemApp(request, isSystemApp, isSubsystem);

    return ERR_OK;
}

ErrCode AdvancedNotificationService::CheckNotificationRequestLineWantAgents(
    const std::shared_ptr<NotificationContent> &content, bool isAgentController, bool isSystemComp)
{
    auto multiLineContent =
        std::static_pointer_cast<NotificationMultiLineContent>(content->GetNotificationContent());
    if (multiLineContent != nullptr) {
        auto lineWantAgents = multiLineContent->GetLineWantAgents();
        if (lineWantAgents.size() > 0) {
            if (!isSystemComp) {
                ANS_LOGE("Local wantAgent does not support non system app");
                return ERR_ANS_INNER_NON_SYSTEM_APP;
            }
            if (!isAgentController) {
                ANS_LOGE("LineWantAgents does not support permission denied");
                return ERR_ANS_INNER_PERMISSION_DENIED;
            }
        }
    }
    return ERR_OK;
}
} // Notification
} // OHOS
