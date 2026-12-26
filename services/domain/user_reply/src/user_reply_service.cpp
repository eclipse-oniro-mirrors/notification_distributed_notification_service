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

#include "user_reply_service.h"

#include <cinttypes>
#include <utility>
#include <vector>

#include "ans_log_wrapper.h"
#include "notification_action_button.h"
#include "notification_content.h"
#include "notification_live_view_content.h"
#include "want.h"

#include "app_operation/app_operation_runner.h"
#include "user_reply_constants.h"

namespace OHOS {
namespace Notification {
namespace Domain {
namespace {
ErrCode CheckRecordReplyable(const NotificationRequest& request,
    std::vector<std::shared_ptr<NotificationActionButton>>& buttons)
{
    // Local live view with reply buttons, no collaboration or share. The live view status is not
    // checked: a reply continues a click the user already saw, the application handles the result.
    if (!request.IsCommonLiveView()) {
        ANS_LOGE("notification is not a common live view, reply not supported.");
        return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
    }
    if (request.GetDistributedCollaborate()) {
        ANS_LOGE("notification is a collaboration live view, reply not supported.");
        return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
    }
    if (request.IsSharedThirdpartyLiveView()) {
        ANS_LOGE("notification is a shared live view, reply not supported.");
        return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
    }
    auto content = request.GetContent();
    if (content == nullptr || content->GetNotificationContent() == nullptr) {
        ANS_LOGE("notification content is null.");
        return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
    }
    auto liveView = std::static_pointer_cast<NotificationLiveViewContent>(content->GetNotificationContent());
    if (liveView == nullptr) {
        ANS_LOGE("notification content is not a live view.");
        return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
    }
    buttons = liveView->GetReplyButtons();
    if (buttons.empty()) {
        ANS_LOGE("notification carries no reply buttons.");
        return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
    }
    return ERR_OK;
}

ErrCode ValidateWantSecurity(const std::shared_ptr<AAFwk::Want>& want, const std::string& ownerBundleName)
{
    if (want == nullptr) {
        ANS_LOGE("reply button has no want.");
        return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
    }
    if (!want->GetDeviceIdRef().empty()) {
        // Local device only (OPEN-005).
        ANS_LOGE("reply button want targets another device.");
        return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
    }
    const std::string& wantBundleName = want->GetBundleNameRef();
    if (!wantBundleName.empty() && wantBundleName != ownerBundleName) {
        // The record owner is the only application the reply may call. An explicit target for
        // another application is a configuration error, never silently redirected.
        ANS_LOGE("reply button want bundle %{public}s differs from owner bundle %{public}s.",
            wantBundleName.c_str(), ownerBundleName.c_str());
        return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
    }
    return ERR_OK;
}
} // namespace

ErrCode UserReplyService::Trigger(const sptr<NotificationOperationInfo>& operationInfo, RecordSource recordSource,
    WantResolver wantResolver, RecordQueueRunner runOnRecordQueue, AppIndexResolver appIndexResolver,
    TargetResolver targetResolver, RunnerSource runnerSource, ResultCallback callback)
{
    if (operationInfo == nullptr || !recordSource || !wantResolver || !runOnRecordQueue || !appIndexResolver ||
        !targetResolver || !runnerSource || !callback) {
        ANS_LOGE("user reply input is incomplete.");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    AppOperationRequest request;
    UserReplyRecord record;
    const std::string hashcode = operationInfo->GetHashCode();
    ErrCode resolveResult = ERR_OK;
    int32_t queueResult = runOnRecordQueue([&]() {
        // RecordSource owns the queue-local request handling; only the value snapshot leaves here.
        resolveResult = recordSource(hashcode, record);
    });
    if (queueResult != ERR_OK) {
        ANS_LOGE("record queue unavailable %{public}d", queueResult);
        return ERR_ANS_INNER_REPLY_SCHEDULE_FAILED;
    }
    if (resolveResult != ERR_OK) {
        return resolveResult;
    }
    // Everything below is a copied value or a reference-counted WantAgent handle; the stored
    // request and its content never leave the record queue.
    request.target.bundleName = record.ownerBundleName;
    request.target.appIndex = record.appIndex;
    request.target.userId = record.receiverUserId;
    request.target.uid = record.ownerUid;
    // A recovered live view may carry an invalid appIndex (an old persisted row can store -1). The
    // owner uid is still authoritative, so ask the bundle manager for the real index. This is a
    // synchronous IPC and therefore runs here, on the IPC thread, never on the record queue.
    if (request.target.appIndex < 0) {
        request.target.appIndex = appIndexResolver(record.ownerUid);
        ANS_LOGI("user reply resolved appIndex %{public}d by owner uid %{public}d", request.target.appIndex,
            record.ownerUid);
    }
    if (request.target.appIndex < 0) {
        ANS_LOGE("user reply appIndex is still invalid, owner uid %{public}d", record.ownerUid);
        return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
    }

    // Off the record owner's queue: want resolution is a synchronous ability manager call.
    std::shared_ptr<AAFwk::Want> want;
    resolveResult = wantResolver(record.wantAgent, want);
    if (resolveResult != ERR_OK) {
        return resolveResult;
    }
    resolveResult = ResolveTarget(want, record, request, targetResolver);
    if (resolveResult != ERR_OK) {
        return resolveResult;
    }
    // The body is the button's Want as resolved; the application reads its own parameters.
    request.method = UserReply::METHOD;
    request.body = want;

    // Resolve the runner after the record passed validation: record errors (1600007/1600010) stay
    // observable even without a runner, and 1600001 remains a submission-stage error.
    std::shared_ptr<AppOperationRunner> runner = runnerSource();
    if (runner == nullptr) {
        ANS_LOGE("app operation runner is not running.");
        return ERR_ANS_INNER_REPLY_SCHEDULE_FAILED;
    }
    request.requestId = runner->AllocateRequestId();
    request.timeout = AppOperationTimeoutPolicy {UserReply::CONNECT_TIMEOUT_MS, UserReply::PROCESS_TIMEOUT_MS,
        UserReply::TOTAL_TIMEOUT_MS};
    request.keepAlive = AppOperationKeepAlivePolicy {true, UserReply::CONNECTION_IDLE_TTL_MS,
        UserReply::LEASE_IDLE_TTL_MS, true, true, UserReply::WAKE_LOCK_IDLE_TTL_MS,
        UserReply::WAKE_LOCK_TIMEOUT_MS};
    request.call = Infra::CallOptions {true, true, false};
    request.retryIfNotDispatched = 1;

    // Which process runs the ability is not decided here: the runner looks it up once connected,
    // from what the system reports as running (ProcessRunGuard).
    AppOperationSubmitStatus status = runner->Submit(request,
        [callback](int64_t, AppOperationResult result) { callback(ToErrorCode(result)); });
    return status == AppOperationSubmitStatus::OK ? ERR_OK : ToSubmitErrorCode(status);
}

ErrCode UserReplyService::PrepareRecord(const sptr<NotificationOperationInfo>& operationInfo,
    const NotificationRequest& request, UserReplyRecord& record)
{
    std::vector<std::shared_ptr<NotificationActionButton>> buttons;
    ErrCode result = CheckRecordReplyable(request, buttons);
    if (result != ERR_OK) {
        return result;
    }
    int32_t index = operationInfo->GetBtnIndex();
    if (index < 0 || static_cast<size_t>(index) >= buttons.size() || buttons[index] == nullptr) {
        ANS_LOGE("buttonIndex %{public}d out of range [0, %{public}zu).", index, buttons.size());
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    // Only the reference-counted WantAgent handle leaves the record queue; the button belongs to
    // the stored notification content and must not be dereferenced after this call returns.
    record.wantAgent = buttons[index]->GetWantAgent();
    if (record.ownerBundleName.empty()) {
        ANS_LOGE("notification owner bundle is empty.");
        return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
    }
    // The target identity comes from the stored record; the want adds only ability/module names.
    record.appIndex = request.GetAppIndex();
    record.receiverUserId = request.GetReceiverUserId();
    if (record.ownerUid < 0) {
        // The result channel authenticates the application by uid; an invalid uid would only time out.
        ANS_LOGE("notification owner uid is invalid.");
        return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
    }
    ANS_LOGI("user reply selected button %{public}d, target bundle %{public}s uid %{public}d "
        "user %{public}d appIndex %{public}d", index, record.ownerBundleName.c_str(), record.ownerUid,
        record.receiverUserId, record.appIndex);
    return ERR_OK;
}

ErrCode UserReplyService::ResolveTarget(const std::shared_ptr<AAFwk::Want>& want, const UserReplyRecord& record,
    AppOperationRequest& request, const TargetResolver& targetResolver)
{
    ErrCode result = ValidateWantSecurity(want, record.ownerBundleName);
    if (result != ERR_OK) {
        return result;
    }
    std::string abilityName = want->GetAbilityNameRef();
    std::string moduleName = want->GetModuleNameRef();
    if (abilityName.empty()) {
        // The want carries no explicit ability: resolve it from action/uri/entities/type. The query
        // is constrained to the notification owner bundle by the service-provided resolver, and the
        // result is validated again here before it can reach the call connection.
        ResolvedTarget resolved;
        result = targetResolver(want, record, resolved);
        if (result != ERR_OK) {
            return result;
        }
        if (resolved.bundleName != record.ownerBundleName || resolved.abilityName.empty() ||
            resolved.moduleName.empty()) {
            ANS_LOGE("resolved reply target is invalid, bundle %{public}s ability %{public}s",
                resolved.bundleName.c_str(), resolved.abilityName.c_str());
            return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
        }
        abilityName = resolved.abilityName;
        moduleName = resolved.moduleName;
    }
    request.target.moduleName = moduleName;
    request.target.abilityName = abilityName;
    ANS_LOGI("user reply target ability %{public}s/%{public}s", request.target.bundleName.c_str(),
        request.target.abilityName.c_str());
    return ERR_OK;
}

ErrCode UserReplyService::ToErrorCode(AppOperationResult result)
{
    switch (result) {
        case AppOperationResult::OK:
            return ERR_OK;
        case AppOperationResult::TIMEOUT:
            return ERR_ANS_INNER_OPERATION_TIMEOUT;
        case AppOperationResult::FAILED:
        default:
            return ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED;
    }
}

ErrCode UserReplyService::ToSubmitErrorCode(AppOperationSubmitStatus status)
{
    switch (status) {
        case AppOperationSubmitStatus::OK:
            return ERR_OK;
        case AppOperationSubmitStatus::STOPPED:
            return ERR_ANS_INNER_REPLY_SCHEDULE_FAILED;
        case AppOperationSubmitStatus::DEADLINE_UNAVAILABLE:
            return ERR_ANS_INNER_REPLY_TIMER_FAILED;
        case AppOperationSubmitStatus::INVALID_REQUEST:
        case AppOperationSubmitStatus::DUPLICATE_REQUEST:
            return ERR_ANS_INNER_INVALID_PARAM;
        default:
            return ERR_ANS_INNER_REPLY_SCHEDULE_FAILED;
    }
}
} // namespace Domain
} // namespace Notification
} // namespace OHOS
