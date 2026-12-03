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
#include "ani_subscribe.h"

#include <thread>
#include <iostream>
#include "ans_const_define.h"
#include "ans_notification.h"
#include "ans_service_errors.h"
#include "ani_remove.h"
#include "ans_log_wrapper.h"
#include "sts_subscribe.h"
#include "sts_throw_erro.h"

namespace OHOS {
namespace NotificationSubScribeSts {
using OHOS::Notification::AnsNotification;
static const char *REMOVE_FOR_BUNDLE_SIGNATURE =
    "C{notification.NotificationCommonDef.BundleOption}"
    "C{@ohos.notificationSubscribe.notificationSubscribe.NotificationKey}"
    "C{@ohos.notificationSubscribe.notificationSubscribe.RemoveReason}:";
static const char *REMOVE_FOR_HASHCODE_SIGNATURE =
    "C{std.core.String}C{@ohos.notificationSubscribe.notificationSubscribe.RemoveReason}:";
static const char *REMOVE_FOR_HASHCODES_SIGNATURE =
    "C{std.core.Array}C{@ohos.notificationSubscribe.notificationSubscribe.RemoveReason}:";
static const char *DISTRIBUTE_OPERATION_SIGNATURE =
    "C{std.core.String}C{@ohos.notificationSubscribe.notificationSubscribe.OperationInfo}:C{std.core.Promise}";
static const char *TRIGGER_USER_REPLY_SIGNATURE =
    "C{std.core.String}C{std.core.String}"
    "C{@ohos.notificationSubscribe.notificationSubscribe.OperationInfo}:C{std.core.Promise}";
static const char *SUBSCRIBE_SIGNATURE =
   "C{notification.notificationSubscriber.NotificationSubscriber}"
   "C{notification.notificationSubscribeInfo.NotificationSubscribeInfo}:";
static const char *SUBSCRIBE_NOTIFICATION =
   "C{notification.notificationSubscriber.NotificationSubscriber}:";
static const char *UNSUBSCRIBE_SIGNATURE =
   "C{notification.notificationSubscriber.NotificationSubscriber}:";
static const char *REMOVEALL_FOR_BUNDLEOPTION_SIGNATURE =
   "C{notification.NotificationCommonDef.BundleOption}:";
static const char *REMOVEALL_FOR_USERID_STGNATURE = "i:";
static const char *REMOVEALL_SIGNATURE = ":";

ani_object AniTriggerUserReply(ani_env *env, ani_string operationName, ani_string hashcode, ani_object operationInfo)
{
    std::string operationNameStr;
    auto info = NotificationSts::GetOperationInfoForTriggerUserReply(env, operationName, hashcode, operationInfo,
        operationNameStr);
    if (info == nullptr) {
        ANS_LOGE("triggerUserReply: invalid parameters");
        NotificationSts::ThrowErrorWithInvalidParam(env);
        return nullptr;
    }
    ani_object aniPromise {};
    ani_resolver aniResolver {};
    if (ANI_OK != env->Promise_New(&aniResolver, &aniPromise)) {
        ANS_LOGE("Promise_New failed");
        return nullptr;
    }
    ani_vm *vm = nullptr;
    if (ANI_OK != env->GetVM(&vm)) {
        ANS_LOGE("env GetVM failed");
        ani_error rejection = static_cast<ani_error>(
            NotificationSts::CreateError(env, OHOS::Notification::ERR_ANS_INNER_TASK_ERR));
        env->PromiseResolver_Reject(aniResolver, rejection);
        return aniPromise;
    }
    sptr<NotificationSts::StsUserReplyCallback> callback =
        new (std::nothrow) NotificationSts::StsUserReplyCallback(aniPromise, aniResolver);
    if (callback == nullptr) {
        ANS_LOGE("create callback object failed");
        ani_error rejection = static_cast<ani_error>(
            NotificationSts::CreateError(env, OHOS::Notification::ERR_ANS_INNER_NO_MEMORY));
        env->PromiseResolver_Reject(aniResolver, rejection);
        return aniPromise;
    }
    callback->SetVm(vm);
    OHOS::Notification::InnerErrorCode result =
        AnsNotification::GetInstance()->TriggerUserReply(operationNameStr, info, callback);
    if (result != ERR_OK) {
        callback->OnStsOperationCallback(env, result);
        return aniPromise;
    }
    callback->StartLocalTimeout(OHOS::Notification::USER_REPLY_SDK_TIMEOUT_MS);
    return aniPromise;
}

ani_object AniDistributeOperation(ani_env *env, ani_string hashcode, ani_object operationInfo)
{
    ANS_LOGD("StsDistributeOperation enter");
    ani_object aniPromise {};
    ani_resolver aniResolver {};
    if (ANI_OK != env->Promise_New(&aniResolver, &aniPromise)) {
        ANS_LOGE("Promise_New faild");
        return nullptr;
    }
    bool noWithOperationInfo = false;
    auto info = NotificationSts::GetOperationInfoForDistributeOperation(
        env, hashcode, operationInfo, noWithOperationInfo);
    if (info == nullptr) {
        ANS_LOGE("get distributeOperation object fail");
        return nullptr;
    }
    sptr<NotificationSts::StsDistributedOperationCallback> callback
        = new (std::nothrow) NotificationSts::StsDistributedOperationCallback(aniPromise, aniResolver);
    if (callback == nullptr) {
        ANS_LOGE("create callback object fail");
        return nullptr;
    }

    ani_vm *vm = nullptr;
    if (ANI_OK != env->GetVM(&vm)) {
        ANS_LOGE("env GetVM faild");
        return nullptr;
    }
    callback->SetVm(vm);
    OHOS::Notification::InnerErrorCode result =
        AnsNotification::GetInstance()->DistributeOperation(info, callback);
    ANS_LOGD("result: %{public}d", result);
    if (result != ERR_OK || noWithOperationInfo) {
        callback->OnStsOperationCallback(env, result);
    }
    return aniPromise;
}

void AniSubscribe(ani_env *env, ani_object obj, ani_object info)
{
    ANS_LOGD("StsSubscribe enter");
    OHOS::NotificationSts::SubscriberInstanceManager::GetInstance()->Subscribe(env, obj, info);
}

void AniSubscribeNotificationWithInfo(ani_env *env, ani_object obj, ani_object info)
{
    ANS_LOGD("StsSubscribeNotificationWithInfo enter");
    OHOS::NotificationSts::SubscriberInstanceManager::GetInstance()->SubscribeNotificationWithInfo(env, obj, info);
}

void AniSubscribeNotification(ani_env *env, ani_object obj)
{
    ANS_LOGD("StsSubscribeNotification enter");
    OHOS::NotificationSts::SubscriberInstanceManager::GetInstance()->SubscribeNotification(env, obj);
}

void AniUnSubscribe(ani_env *env, ani_object obj)
{
    ANS_LOGD("StsUnSubscribe enter");
    OHOS::NotificationSts::SubscriberInstanceManager::GetInstance()->UnSubscribe(env, obj);
}

void AniSubscribeSelf(ani_env *env, ani_object obj)
{
    ANS_LOGD("StsSubscribeSelf enter");
    OHOS::NotificationSts::SubscriberInstanceManager::GetInstance()->SubscribeSelf(env, obj);
}

void AniSubScribeRegistryInit(ani_env *env)
{
    ANS_LOGD("AniSubScribeRegistryInit call");
    static const char *npName = "@ohos.notificationSubscribe.notificationSubscribe";
    ani_namespace np;
    if (ANI_OK != env->FindNamespace(npName, &np)) {
        ANS_LOGE("Not found '%{public}s'", npName);
        return;
    }

    std::array methods = {
        ani_native_function {"nativeRemove",
            REMOVE_FOR_BUNDLE_SIGNATURE, reinterpret_cast<void *>(AniRemoveForBundle)},
        ani_native_function {"nativeRemove",
            REMOVE_FOR_HASHCODE_SIGNATURE, reinterpret_cast<void *>(AniRemoveForHashCode)},
        ani_native_function {"nativeRemove",
            REMOVE_FOR_HASHCODES_SIGNATURE, reinterpret_cast<void *>(AniRemoveForHashCodes)},
        ani_native_function {"nativeDistributeOperation",
            DISTRIBUTE_OPERATION_SIGNATURE, reinterpret_cast<void *>(AniDistributeOperation)},
        ani_native_function {"nativeTriggerUserReply",
            TRIGGER_USER_REPLY_SIGNATURE, reinterpret_cast<void *>(AniTriggerUserReply)},
        ani_native_function {"nativeSubscribe", SUBSCRIBE_SIGNATURE, reinterpret_cast<void *>(AniSubscribe)},
        ani_native_function {"nativeSubscribeNotification", SUBSCRIBE_NOTIFICATION,
            reinterpret_cast<void *>(AniSubscribeNotification)},
        ani_native_function {"nativeSubscribeNotificationWithInfo", SUBSCRIBE_SIGNATURE,
            reinterpret_cast<void *>(AniSubscribeNotificationWithInfo)},
        ani_native_function {"nativeUnSubscribe", UNSUBSCRIBE_SIGNATURE, reinterpret_cast<void *>(AniUnSubscribe)},
        ani_native_function {"nativeSubscribeSelf", UNSUBSCRIBE_SIGNATURE, reinterpret_cast<void *>(AniSubscribeSelf)},
        ani_native_function {"nativeRemoveAllForBundle",
            REMOVEALL_FOR_BUNDLEOPTION_SIGNATURE, reinterpret_cast<void *>(AniRemoveAllForBundle)},
        ani_native_function {"nativeRemoveAllForUserId",
            REMOVEALL_FOR_USERID_STGNATURE, reinterpret_cast<void *>(AniRemoveAllForUserId)},
        ani_native_function {"nativeRemoveAll", REMOVEALL_SIGNATURE, reinterpret_cast<void *>(AniRemoveAll)},
    };

    ANS_LOGD("Start bind native methods to '%{public}s'", npName);
    ani_status status = env->Namespace_BindNativeFunctions(np, methods.data(), methods.size());
    if (ANI_OK != status) {
        ANS_LOGE("Cannot bind native methods to '%{public}s'. status %{public}d", npName, status);
        return;
    };
    ANS_LOGD("Finish bind native methods to '%{public}s'", npName);

    if (env->ResetError() != ANI_OK) {
        ANS_LOGE("ResetError failed");
    }
    ANS_LOGD("AniSubScribeRegistryInit end");
}
} // namespace NotificationSubScribeSts
} // namespace OHOS

extern "C" {
ANI_EXPORT ani_status ANI_Constructor(ani_vm *vm, uint32_t *result)
{
    ANS_LOGD("ANI_Constructor enter");
    ani_env *env;
    if (ANI_OK != vm->GetEnv(ANI_VERSION_1, &env)) {
        ANS_LOGE("Unsupported ANI_VERSION_1");
        return ANI_ERROR;
    }

    OHOS::NotificationSubScribeSts::AniSubScribeRegistryInit(env);
    ANS_LOGD("ANI_Constructor OK");
    *result = ANI_VERSION_1;
    return ANI_OK;
}
}
