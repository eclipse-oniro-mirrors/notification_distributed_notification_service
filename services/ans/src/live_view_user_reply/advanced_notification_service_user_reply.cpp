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
#include <vector>

#include "access_token_helper.h"
#include "ans_const_define.h"
#include "ans_log_wrapper.h"
#include "ans_permission_def.h"
#include "ans_service_errors.h"
#include "bundle_manager_helper.h"
#include "ipc_skeleton.h"
#include "notification_analytics_util.h"
#include "notification_record.h"
#include "app_operation/app_operation_runner_holder.h"
#include "user_reply_constants.h"
#include "user_reply_service.h"
#include "want.h"
#include "want_agent.h"
#include "want_agent_helper.h"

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

    auto recordSource = [this, operationInfo](const std::string& key, Domain::UserReplyRecord& record) -> ErrCode {
        std::shared_ptr<NotificationRecord> item = GetFromNotificationList(key);
        if (item == nullptr || item->notification == nullptr) {
            return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
        }
        // Queue-local: the request is validated and copied into the value snapshot right here, then
        // the pointer goes out of scope. It is never handed back to the IPC thread.
        sptr<NotificationRequest> request = item->notification->GetNotificationRequestPoint();
        if (request == nullptr) {
            return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
        }
        // The reply target is the record owner from NotificationRecord::bundleOption, not the
        // request's ownerUid (a proxy can set it); the result channel authenticates by uid.
        record.ownerBundleName = (item->bundleOption != nullptr) ? item->bundleOption->GetBundleName() : "";
        record.ownerUid = (item->bundleOption != nullptr) ? item->bundleOption->GetUid() : -1;
        return Domain::UserReplyService::PrepareRecord(operationInfo, *request, record);
    };
    auto runOnRecordQueue = [this](std::function<void()> task) {
        return notificationSvrQueue_.SyncSubmit(task);
    };
    // Resolving the want is a synchronous ability manager call on the IPC thread, never on the
    // record queue, so a slow ability manager cannot stall it; only the button's ref-counted
    // want agent leaves the queue. GetWantsFromProxy reads the wants stored in the PendingWant
    // record itself and keeps working after an application upgrade removed the AMS-side record.
    // A want agent may carry multiple wants; use the first one as specified.
    auto wantResolver = [](const std::shared_ptr<AbilityRuntime::WantAgent::WantAgent>& wantAgent,
        std::shared_ptr<AAFwk::Want>& want) -> ErrCode {
        if (wantAgent == nullptr) {
            return ERR_OK;
        }
        std::vector<std::shared_ptr<AAFwk::Want>> wants;
        ErrCode result = AbilityRuntime::WantAgent::WantAgentHelper::GetWantsFromProxy(wantAgent, wants);
        if (result != ERR_OK) {
            ANS_LOGE("GetWantsFromProxy failed %{public}d", result);
            return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
        }
        if (!wants.empty()) {
            want = wants.front();
        } else {
            ANS_LOGW("GetWantsFromProxy returned empty wants list");
            want = nullptr;
        }
        return ERR_OK;
    };
    // A recovered live view may carry appIndex -1. The owner uid is authoritative, so the bundle
    // manager can map it back to the real index (including a clone index).
    auto appIndexResolver = [](int32_t uid) -> int32_t {
        return BundleManagerHelper::GetInstance()->GetAppIndexByUid(uid);
    };
    // An implicit button want carries action/uri/entities/type but no abilityName. Resolve it only
    // inside the notification owner bundle: the stored record, not the publisher-controlled want,
    // decides which application may be started in the background.
    auto targetResolver = [](const std::shared_ptr<AAFwk::Want>& want, const Domain::UserReplyRecord& record,
        Domain::ResolvedTarget& target) -> ErrCode {
        if (want == nullptr || record.ownerBundleName.empty()) {
            return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
        }
        AAFwk::Want queryWant = *want;
        queryWant.SetElementName(record.ownerBundleName, "");
        std::vector<AppExecFwk::AbilityInfo> abilityInfos;
        int32_t flags = static_cast<int32_t>(AppExecFwk::GetAbilityInfoFlag::GET_ABILITY_INFO_DEFAULT);
        int32_t userId = record.receiverUserId;
        if (!BundleManagerHelper::GetInstance()->QueryAbilityInfosV9(queryWant, flags, userId, abilityInfos)) {
            ANS_LOGE("resolve implicit reply target failed, bundle %{public}s", record.ownerBundleName.c_str());
            return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
        }
        std::vector<AppExecFwk::AbilityInfo> matches;
        for (const auto& info : abilityInfos) {
            if (info.bundleName != record.ownerBundleName || info.name.empty() || info.moduleName.empty() ||
                info.type != AppExecFwk::AbilityType::PAGE) {
                continue;
            }
            bool duplicated = std::any_of(matches.begin(), matches.end(), [&info](const auto& matched) {
                return matched.bundleName == info.bundleName && matched.moduleName == info.moduleName &&
                    matched.name == info.name;
            });
            if (!duplicated) {
                matches.push_back(info);
            }
        }
        if (matches.size() != 1) {
            // Zero or ambiguous: never guess a background target.
            ANS_LOGE("implicit reply target count %{public}zu, bundle %{public}s", matches.size(),
                record.ownerBundleName.c_str());
            return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
        }
        target.bundleName = matches.front().bundleName;
        target.moduleName = matches.front().moduleName;
        target.abilityName = matches.front().name;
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
        std::move(appIndexResolver), std::move(targetResolver),
        []() { return Domain::GetAppOperationRunner(); }, std::move(resultCallback));
    if (result != ERR_OK) {
        ReportReplyEvent(hashcode, result);
    }
    return result;
}
} // namespace Notification
} // namespace OHOS
