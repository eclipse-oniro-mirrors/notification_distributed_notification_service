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

#include "advanced_notification_service.h"

#include <algorithm>
#include <array>
#include <cinttypes>
#include <functional>
#include <memory>
#include <string>

#include "access_token_helper.h"
#include "ans_const_define.h"
#include "ans_log_wrapper.h"
#include "ans_permission_def.h"
#include "ans_service_errors.h"
#include "ipc_skeleton.h"
#include "notification_action_button.h"
#include "notification_analytics_util.h"
#include "notification_record.h"
#include "app_operation/app_operation_runner_holder.h"
#include "user_reply_constants.h"
#include "user_reply_service.h"
#include "want.h"
#include "want_agent.h"

namespace OHOS {
namespace Notification {
namespace {
// Server-side mirror of the SDK limits (OPEN-034); the SDK check only guards ArkTS callers early.
constexpr size_t MAX_SHORT_STRING_LEN = static_cast<size_t>(USER_REPLY_MAX_SHORT_STRING_LEN);
constexpr size_t MAX_USER_INPUT_LEN = static_cast<size_t>(USER_REPLY_MAX_USER_INPUT_LEN);

constexpr std::array<const char *, 1> SUPPORTED_OPERATIONS { USER_REPLY_OPERATION_NAME };

bool IsSupportedOperation(const std::string &operationName)
{
    return std::any_of(SUPPORTED_OPERATIONS.begin(), SUPPORTED_OPERATIONS.end(),
        [&operationName](const char *supported) { return operationName == supported; });
}

// The SDK gives up (1600021) after USER_REPLY_SDK_TIMEOUT_MS, so the service must report the total
// deadline before that; both layers compile here, so the static_assert checks it at build time.
static_assert(USER_REPLY_SDK_TIMEOUT_MS > Domain::UserReply::TOTAL_TIMEOUT_MS,
    "the SDK timeout of triggerUserReply must outlast the service-side total deadline");

ErrCode CheckUserReplyParameters(const std::string& operationName,
    const sptr<NotificationOperationInfo>& info, const sptr<IAnsOperationCallback>& callback)
{
    if (!IsSupportedOperation(operationName)) {
        ANS_LOGE("unsupported operationName, length %{public}zu.", operationName.size());
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    if (info == nullptr) {
        ANS_LOGE("operationInfo is null.");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    if (info->GetHashCode().empty() || info->GetHashCode().size() > MAX_SHORT_STRING_LEN) {
        ANS_LOGE("hashCode is empty or too long, length %{public}zu.", info->GetHashCode().size());
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    if (info->GetActionName().size() > MAX_SHORT_STRING_LEN) {
        ANS_LOGE("actionName is too long, length %{public}zu.", info->GetActionName().size());
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    if (info->GetUserInput().size() > MAX_USER_INPUT_LEN) {
        // The length is logged, never the content: user input is user data.
        ANS_LOGE("userInput is too long, length %{public}zu.", info->GetUserInput().size());
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    if (callback == nullptr) {
        ANS_LOGE("callback is null.");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    return ERR_OK;
}

ErrCode CheckUserReplyPermission()
{
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        ANS_LOGE("is not system app.");
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }
    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        ANS_LOGE("not have permission.");
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }
    return ERR_OK;
}

void ReportReplyEvent(const std::string& hashcode, ErrCode result)
{
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_8, EventBranchId::BRANCH_32);
    message.Message("key:" + hashcode, false);
    NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(result));
}
} // namespace

ErrCode AdvancedNotificationService::TriggerUserReply(const std::string& operationName,
    const sptr<NotificationOperationInfo>& operationInfo, const sptr<IAnsOperationCallback>& callback)
{
    ErrCode result = CheckUserReplyParameters(operationName, operationInfo, callback);
    if (result != ERR_OK) {
        return result;
    }
    result = CheckUserReplyPermission();
    if (result != ERR_OK) {
        return result;
    }
    const std::string hashcode = operationInfo->GetHashCode();
    ANS_LOGI("TriggerUserReply hashcode %{public}s", hashcode.c_str());

    auto recordSource = [this](const std::string& key, Domain::UserReplyRecord& record) -> bool {
        std::shared_ptr<NotificationRecord> item = GetFromNotificationList(key);
        if (item == nullptr || item->notification == nullptr) {
            return false;
        }
        record.request = item->notification->GetNotificationRequestPoint();
        // The reply target is the record owner from NotificationRecord::bundleOption, not the
        // request's ownerUid (a proxy can set it); the result channel authenticates by uid.
        record.ownerBundleName = (item->bundleOption != nullptr) ? item->bundleOption->GetBundleName() : "";
        record.ownerUid = (item->bundleOption != nullptr) ? item->bundleOption->GetUid() : -1;
        return record.request != nullptr;
    };
    auto runOnRecordQueue = [this](std::function<void()> task) {
        return notificationSvrQueue_.SyncSubmit(task);
    };
    // Resolving the want is a synchronous ability manager call (WantAgentClient ->
    // GET_PENDING_REQUEST_WANT) on the IPC thread, never on the record queue, so a slow ability
    // manager cannot stall it; only the button's ref-counted want agent leaves the queue.
    auto wantResolver = [](const std::shared_ptr<NotificationActionButton>& button,
        std::shared_ptr<AAFwk::Want>& want) -> ErrCode {
        if (button == nullptr) {
            return ERR_ANS_INNER_INVALID_PARAM;
        }
        std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> wantAgent = button->GetWantAgent();
        if (wantAgent != nullptr && wantAgent->GetPendingWant() != nullptr) {
            want = wantAgent->GetPendingWant()->GetWant(wantAgent->GetPendingWant()->GetTarget());
        }
        return ERR_OK;
    };
    sptr<IAnsOperationCallback> clientCallback = callback;
    auto resultCallback = [clientCallback, hashcode](ErrCode innerCode) {
        ANS_LOGI("user reply hashcode %{public}s finished with %{public}d", hashcode.c_str(), innerCode);
        ReportReplyEvent(hashcode, innerCode);
        if (clientCallback != nullptr) {
            clientCallback->OnOperationCallback(innerCode);
        } else {
            ANS_LOGW("trigger callback gone, drop result %{public}d", innerCode);
        }
    };

    // The process running the ability is not asked for here: the runner resolves its pid once the call
    // connection is up, so no bundle manager query is made on the IPC thread.
    result = Domain::UserReplyService::Trigger(operationInfo,
        std::move(recordSource), std::move(wantResolver), std::move(runOnRecordQueue),
        []() { return Domain::GetAppOperationRunner(); }, std::move(resultCallback));
    if (result != ERR_OK) {
        ReportReplyEvent(hashcode, result);
    }
    return result;
}
} // namespace Notification
} // namespace OHOS
