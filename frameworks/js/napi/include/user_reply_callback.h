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

#ifndef BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_FRAMEWORKS_JS_NAPI_USER_REPLY_CALLBACK_H
#define BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_FRAMEWORKS_JS_NAPI_USER_REPLY_CALLBACK_H

#include <atomic>
#include <memory>

#include "ans_operation_callback_stub.h"
#include "uv.h"

#include "subscribe.h"

namespace OHOS::NotificationNapi {
/**
 * @brief Everything needed to settle one triggerUserReply promise exactly once.
 *
 * @note  Settled by the first of three JS-thread sources: server callback, SDK local timeout
 *        (OPEN-022) or the async work completion; the context lives while any owner holds it.
 */
struct UserReplyContext : public std::enable_shared_from_this<UserReplyContext> {
    napi_env env {nullptr};
    napi_deferred deferred {nullptr};
    napi_async_work asyncWork {nullptr};
    uv_timer_t* timer {nullptr};
    std::atomic<bool> settled {false};
    /** Cleared by the env cleanup hook: the service may still hold the callback after the env died. */
    std::atomic<bool> envValid {true};
    /** Heap slot (shared_ptr<UserReplyContext>*) handed to the env cleanup hook; owned by the context. */
    void* envHookHolder {nullptr};
    int32_t syncResult {0};
    UserReplyParams params;
};

/**
 * @brief Receives the asynchronous result from the notification service. The inner code is handed to
 * the error constructor unchanged (ARCH-DEC-009) so 1600010/1600021 keep their specific messages.
 */
class UserReplyCallback : public OHOS::Notification::AnsOperationCallbackStub {
public:
    explicit UserReplyCallback(std::shared_ptr<UserReplyContext> context) : context_(std::move(context)) {}
    ~UserReplyCallback() override = default;

    ErrCode OnOperationCallback(const int32_t operationResult) override;

private:
    std::shared_ptr<UserReplyContext> context_;
};

/** @brief triggerUserReply(operationName, hashcode, operationInfo): Promise<void> */
napi_value NapiTriggerUserReply(napi_env env, napi_callback_info info);
}  // namespace OHOS::NotificationNapi
#endif  // BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_FRAMEWORKS_JS_NAPI_USER_REPLY_CALLBACK_H
