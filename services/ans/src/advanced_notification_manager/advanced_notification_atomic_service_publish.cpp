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

#include "accesstoken_kit.h"
#include "access_token_helper.h"
#include "advanced_notification_flow_control_service.h"
#include "advanced_notification_inline.h"
#include "all_scenarios_extension_wrapper.h"
#include "ans_const_define.h"
#include "ans_service_errors.h"
#include "ans_log_wrapper.h"
#include "ans_status.h"

#include "hitrace_meter_adapter.h"
#include "notification_analytics_util.h"
#include "notification_mode_mgr.h"
#include "notification_preferences.h"
#include "os_account_manager.h"
#include "os_account_manager_helper.h"
#include "string_wrapper.h"
#include "hitrace_util.h"

namespace OHOS {
namespace Notification {
AnsStatus AdvancedNotificationService::AtomicServicePublish(const sptr<NotificationRequest> &request)
{
    if (NotificationModeMgr::GetInstance()->IsModeActive(NotificationModeMgr::Mode::SAFE)) {
        ANS_LOGE("Safe Mode is on.");
        return AnsStatus(ERR_ANS_INNER_REJECTED_WITH_DISABLE_NOTIFICATION,
            "Safe Mode is on, atomic service notification rejected.");
    }

    ErrCode result = PermissionVerification();
    if (result != ERR_OK) {
        return AnsStatus(result, "PermissionVerification fail.");
    }

    AnsStatus ansStatus = ExecutePublishProcess(request, true);
    if (!ansStatus.Ok()) {
        ansStatus.AppendSceneBranch(EventSceneId::SCENE_1, EventBranchId::BRANCH_0, "Execute PublishProcess failed");
        return ansStatus;
    }

    sptr<NotificationBundleOption> bundleOption;
    ansStatus = CheckAndPrepareNotificationInfoWithAtomicService(request, bundleOption);
    if (!ansStatus.Ok()) {
        ansStatus.AppendSceneBranch(EventSceneId::SCENE_1, EventBranchId::BRANCH_0,
            "CheckAndPrepareNotificationInfoWithAtomicService failed");
        SendPublishHiSysEvent(request, result);
        return ansStatus;
    }

    ansStatus = PublishPreparedNotification(request, bundleOption, false);
    if (!ansStatus.Ok()) {
        SendPublishHiSysEvent(request, result);
        return ansStatus;
    }
    return AnsStatus();
}

ErrCode AdvancedNotificationService::SetCreatorInfoWithAtomicService(const sptr<NotificationRequest> &request)
{
    // set agentBundle
    std::string agentBundleName = "";
    if (!AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID())) {
        agentBundleName = GetClientBundleName();
        if (agentBundleName.empty()) {
            ANS_LOGE("Failed to GetClientBundleName");
            return ERR_ANS_INNER_INVALID_BUNDLE;
        }
    }

    int32_t uid = IPCSkeleton::GetCallingAppUid();
    std::shared_ptr<NotificationBundleOption> agentBundle =
        std::make_shared<NotificationBundleOption>(agentBundleName, uid);
    if (agentBundle == nullptr) {
        ANS_LOGE("Failed to create agentBundle instance");
        return ERR_ANS_INNER_INVALID_BUNDLE;
    }
    request->SetAgentBundle(agentBundle);
    int32_t pid = IPCSkeleton::GetCallingPid();
    request->SetCreatorUid(uid);
    request->SetCreatorPid(pid);
    int userId = -1;
    if (OsAccountManagerHelper::GetInstance().GetOsAccountLocalIdFromUid(uid, userId) != ERR_OK || userId < 0) {
        ANS_LOGE("Failed to get valid userId from uid, function: %{public}s, uid: %{public}d", __FUNCTION__, uid);
        return ERR_ANS_INNER_GET_ACTIVE_USER_FAILED;
    }
    request->SetCreatorUserId(userId);
    request->SetCreatorBundleName(agentBundleName);
    return ERR_OK;
}

AnsStatus AdvancedNotificationService::CheckAndPrepareNotificationInfoWithAtomicService(
    const sptr<NotificationRequest> &request, sptr<NotificationBundleOption> &bundleOption)
{
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    request->SetIsSystemApp(AccessTokenHelper::IsSystemApp() ||
        AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID()));
    ErrCode result = CheckUserIdParams(request->GetReceiverUserId());
    if (result != ERR_OK) {
        return AnsStatus(result, "User is invalid");
    }
    if (request->GetOwnerUserId() <= SUBSCRIBE_USER_INIT || request->GetOwnerBundleName().empty()) {
        return AnsStatus(ERR_ANS_INNER_INVALID_PARAM, "OwnerUserId or OwnerBundleName invalid");
    }
    CheckRemovalWantAgent(request);
    request->SetCreateTime(GetCurrentTime());
    if (request->GetDeliveryTime() <= 0) {
        request->SetDeliveryTime(GetCurrentTime());
    }
    AnsStatus ansStatus = CheckPictureSize(request);
    if (!ansStatus.Ok()) {
        return ansStatus;
    }
    SetCreatorInfoWithAtomicService(request);
    request->SetOwnerUid(0);

    FillActionButtons(request);

    bundleOption = new (std::nothrow) NotificationBundleOption(request->GetOwnerBundleName(),
        request->GetOwnerUid());
    if (bundleOption == nullptr) {
        return AnsStatus(ERR_ANS_INNER_INVALID_BUNDLE, "create bundleOption failed");
    }
    SetClassificationWithVoip(request);
    request->SetNotDistributed(true);
    sptr<NotificationSlot> slot = PrepareNotificationSlot(request, bundleOption);
    AdvancedNotificationReminderFlagsService::GetInstance()->SetRequestBySlotType(request, bundleOption, slot);

    result = CheckSoundPermission(request, bundleOption);
    if (result != ERR_OK) {
        return AnsStatus(result, "CheckSoundPermission failed");
    }
    if (IsNeedPushCheck(request)) {
        AnsStatus ansStatus = PushCheck(request);
        if (!ansStatus.Ok()) {
            return ansStatus;
        }
        ErrCode rightsResult = CheckCommonLiveViewRights(request);
        if (rightsResult != ERR_OK) {
            ANS_LOGE("CheckLiveViewRights failed in atomic service, result: %{public}d", rightsResult);
            return AnsStatus(rightsResult, "CheckLiveViewRights failed.");
        }
    }
    return AnsStatus();
}

AnsStatus AdvancedNotificationService::ExecutePublishProcess(
    const sptr<NotificationRequest> &request, bool isUpdateByOwnerAllowed)
{
    auto publishProcess = GetPublishProcess(request->GetSlotType());
    if (publishProcess == nullptr) {
        return AnsStatus(ERR_ANS_INNER_NO_MEMORY, "GetPublishProcess failed");
    }

    AnsStatus ansStatus = publishProcess->PublishPreWork(request, isUpdateByOwnerAllowed);
    if (!ansStatus.Ok()) {
        return ansStatus;
    }

    SetPublishByNonSystemAppToExtendInfo(request);
    ansStatus = publishProcess->PublishNotificationByApp(request);
    if (!ansStatus.Ok()) {
        return ansStatus;
    }
    return AnsStatus();
}

}
}
