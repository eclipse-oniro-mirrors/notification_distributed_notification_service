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

#include "user_reply_callback.h"

#include <memory>
#include <new>

#include "ans_const_define.h"
#include "ans_inner_errors.h"
#include "ans_log_wrapper.h"
#include "ans_notification.h"
#include "notification_operation_info.h"

namespace OHOS::NotificationNapi {
namespace {
constexpr const char* RESOURCE_NAME = "triggerUserReply";

/** @brief Heap slot carrying the result from the binder thread to the JS thread. */
struct UserReplyUvWork {
    std::shared_ptr<UserReplyContext> context;
    int32_t code {0};
};

using ContextSlot = std::shared_ptr<UserReplyContext>*;

void StopTimer(const std::shared_ptr<UserReplyContext>& context)
{
    if (context->timer == nullptr) {
        return;
    }
    uv_timer_t* timer = context->timer;
    context->timer = nullptr;
    uv_timer_stop(timer);
    delete static_cast<ContextSlot>(timer->data);
    timer->data = nullptr;
    uv_close(reinterpret_cast<uv_handle_t*>(timer), [](uv_handle_t* handle) {
        delete reinterpret_cast<uv_timer_t*>(handle);
    });
}

void OnUserReplyEnvCleanup(void* data)
{
    auto* holder = static_cast<ContextSlot>(data);
    if (holder == nullptr) {
        return;
    }
    (*holder)->envValid.store(false);
    (*holder)->settled.store(true);
    delete holder;
}

void AddEnvCleanupHook(const std::shared_ptr<UserReplyContext>& context)
{
    auto* holder = new (std::nothrow) std::shared_ptr<UserReplyContext>(context);
    if (holder == nullptr) {
        return;
    }
    if (napi_add_env_cleanup_hook(context->env, OnUserReplyEnvCleanup, holder) != napi_ok) {
        ANS_LOGW("triggerUserReply cannot add env cleanup hook");
        delete holder;
        return;
    }
    context->envHookHolder = holder;
}

void RemoveEnvCleanupHook(const std::shared_ptr<UserReplyContext>& context)
{
    void* holder = context->envHookHolder;
    if (holder == nullptr) {
        return;
    }
    context->envHookHolder = nullptr;
    napi_remove_env_cleanup_hook(context->env, OnUserReplyEnvCleanup, holder);
    delete static_cast<ContextSlot>(holder);
}

bool SettleUserReply(const std::shared_ptr<UserReplyContext>& context, int32_t innerCode)
{
    if (context->settled.exchange(true)) {
        ANS_LOGI("triggerUserReply already settled, drop late result %{public}d", innerCode);
        return false;
    }
    StopTimer(context);
    RemoveEnvCleanupHook(context);
    ANS_LOGI("triggerUserReply settled with %{public}d", innerCode);
    Common::SetPromise(context->env, context->deferred, innerCode, Common::NapiGetNull(context->env), false);
    return true;
}

void SettleUserReplyScoped(const std::shared_ptr<UserReplyContext>& context, int32_t innerCode)
{
    napi_handle_scope scope = nullptr;
    napi_status status = napi_open_handle_scope(context->env, &scope);
    if (status != napi_ok || scope == nullptr) {
        // The env cannot be used: still mark the call settled so late sources are dropped.
        ANS_LOGE("triggerUserReply cannot open handle scope %{public}d", static_cast<int32_t>(status));
        context->settled.store(true);
        StopTimer(context);
        RemoveEnvCleanupHook(context);
        return;
    }
    SettleUserReply(context, innerCode);
    napi_close_handle_scope(context->env, scope);
}

void OnUserReplyTimer(uv_timer_t* timer)
{
    auto* slot = static_cast<ContextSlot>(timer->data);
    std::shared_ptr<UserReplyContext> context = slot ? *slot : nullptr;
    if (!context) {
        return;
    }
    // The notification service is unreachable or too slow: reject locally with 1600021.
    SettleUserReplyScoped(context, ERR_ANS_INNER_OPERATION_TIMEOUT);
}

void OnUserReplyUvWork(uv_work_t* work, int32_t status)
{
    std::unique_ptr<UserReplyUvWork> data(static_cast<UserReplyUvWork*>(work->data));
    delete work;
    if (!data || !data->context) {
        return;
    }
    SettleUserReplyScoped(data->context, data->code);
}

void NapiTriggerUserReplyExecute(napi_env env, void* data)
{
    auto* slot = static_cast<ContextSlot>(data);
    if (slot == nullptr || !*slot) {
        return;
    }
    std::shared_ptr<UserReplyContext> context = *slot;
    sptr<OHOS::Notification::NotificationOperationInfo> operationInfo =
        new (std::nothrow) OHOS::Notification::NotificationOperationInfo();
    if (operationInfo == nullptr) {
        context->syncResult = ERR_ANS_INNER_NO_MEMORY;
        return;
    }
    // Only actionName, userInput and buttonIndex are taken; operationType is not read (遗留 1).
    operationInfo->SetHashCode(context->params.hashCode);
    operationInfo->SetActionName(context->params.actionName);
    operationInfo->SetUserInput(context->params.userInput);
    operationInfo->SetBtnIndex(context->params.buttonIndex);
    operationInfo->SetOperationType(OHOS::Notification::OperationType::DISTRIBUTE_OPERATION_REPLY);
    sptr<OHOS::Notification::IAnsOperationCallback> callback = new (std::nothrow) UserReplyCallback(context);
    if (callback == nullptr) {
        context->syncResult = ERR_ANS_INNER_NO_MEMORY;
        return;
    }
    OHOS::Notification::InnerErrorCode result =
        OHOS::Notification::AnsNotification::GetInstance()->TriggerUserReply(context->params.operationName,
            operationInfo, callback);
    context->syncResult = static_cast<int32_t>(result);
}

void NapiTriggerUserReplyComplete(napi_env env, napi_status status, void* data)
{
    auto* slot = static_cast<ContextSlot>(data);
    std::shared_ptr<UserReplyContext> context = slot ? *slot : nullptr;
    delete slot;
    if (!context) {
        return;
    }
    if (context->asyncWork != nullptr && env != nullptr) {
        napi_delete_async_work(env, context->asyncWork);
        context->asyncWork = nullptr;
    }
    if (status != napi_ok) {
        // Environment torn down or work cancelled: skip JS work, the context is released with its owners.
        ANS_LOGW("triggerUserReply work finished with status %{public}d", static_cast<int32_t>(status));
        context->settled.store(true);
        StopTimer(context);
        return;
    }
    if (context->syncResult != ERR_OK) {
        // Synchronous failure from the service: reject with that code (the server never calls back).
        SettleUserReply(context, context->syncResult);
    }
}
}  // namespace

ErrCode UserReplyCallback::OnOperationCallback(const int32_t operationResult)
{
    std::shared_ptr<UserReplyContext> context = context_;
    if (!context) {
        return ERR_INVALID_DATA;
    }
    if (!context->envValid.load()) {
        ANS_LOGW("triggerUserReply env is gone, drop result %{public}d", operationResult);
        return ERR_OK;
    }
    if (context->settled.load()) {
        ANS_LOGI("triggerUserReply already settled, ignore server result %{public}d", operationResult);
        return ERR_OK;
    }
    uv_loop_s* loop = nullptr;
    napi_get_uv_event_loop(context->env, &loop);
    if (loop == nullptr) {
        ANS_LOGE("null loop");
        return ERR_INVALID_DATA;
    }
    uv_work_t* work = new (std::nothrow) uv_work_t();
    auto* data = new (std::nothrow) UserReplyUvWork {context, operationResult};
    if (work == nullptr || data == nullptr) {
        delete work;
        delete data;
        return ERR_ANS_INNER_NO_MEMORY;
    }
    work->data = data;
    if (uv_queue_work_with_qos(loop, work, [](uv_work_t*) {}, OnUserReplyUvWork, uv_qos_user_initiated) != 0) {
        delete work;
        delete data;
        return ERR_INVALID_DATA;
    }
    return ERR_OK;
}

napi_value NapiTriggerUserReply(napi_env env, napi_callback_info info)
{
    UserReplyParams params;
    if (ParseTriggerUserReplyParameters(env, info, params) == nullptr) {
        Common::NapiThrow(env, ERR_ANS_INNER_INVALID_PARAM);
        return Common::NapiGetUndefined(env);
    }
    napi_value promise = nullptr;
    napi_deferred deferred = nullptr;
    if (napi_create_promise(env, &deferred, &promise) != napi_ok) {
        Common::NapiThrow(env, ERR_ANS_INNER_TASK_ERR);
        return Common::NapiGetNull(env);
    }
    auto context = std::make_shared<UserReplyContext>();
    context->env = env;
    context->deferred = deferred;
    context->params = params;
    AddEnvCleanupHook(context);
    auto* slot = new (std::nothrow) std::shared_ptr<UserReplyContext>(context);
    if (slot == nullptr) {
        Common::SetPromise(env, deferred, ERR_ANS_INNER_NO_MEMORY, Common::NapiGetNull(env), false);
        return promise;
    }
    napi_value resourceName = nullptr;
    napi_create_string_latin1(env, RESOURCE_NAME, NAPI_AUTO_LENGTH, &resourceName);
    napi_status status = napi_create_async_work(env, nullptr, resourceName, NapiTriggerUserReplyExecute,
        NapiTriggerUserReplyComplete, slot, &context->asyncWork);
    if (status != napi_ok) {
        delete slot;
        Common::SetPromise(env, deferred, ERR_ANS_INNER_TASK_ERR, Common::NapiGetNull(env), false);
        return promise;
    }
    uv_loop_s* loop = nullptr;
    napi_get_uv_event_loop(env, &loop);
    if (loop != nullptr) {
        auto* timer = new (std::nothrow) uv_timer_t();
        auto* timerSlot = new (std::nothrow) std::shared_ptr<UserReplyContext>(context);
        if (timer != nullptr && timerSlot != nullptr && uv_timer_init(loop, timer) == 0) {
            timer->data = timerSlot;
            context->timer = timer;
            uv_timer_start(timer, OnUserReplyTimer,
                static_cast<uint64_t>(OHOS::Notification::USER_REPLY_SDK_TIMEOUT_MS), 0);
        } else {
            delete timer;
            delete timerSlot;
        }
    }
    status = napi_queue_async_work_with_qos(env, context->asyncWork, napi_qos_user_initiated);
    if (status != napi_ok) {
        NapiTriggerUserReplyComplete(env, status, slot);
        NAPI_CALL(env, status);
    }
    return promise;
}
}  // namespace OHOS::NotificationNapi
