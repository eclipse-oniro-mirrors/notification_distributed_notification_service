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
#include "sts_subscribe.h"

#include "pixelmap_cache_manager.h"
#include "subscriber_image_util.h"
#include "ans_const_define.h"
#include "ans_log_wrapper.h"
#include "ans_notification.h"
#include "ans_service_errors.h"
#include "sts_throw_erro.h"
#include "sts_common.h"
#include "sts_sorting_map.h"
#include "sts_subscribe_info.h"
#include "ani_common_util.h"
#include <ani_signature_builder.h>

namespace OHOS {
namespace NotificationSts {
using namespace arkts::ani_signature;

namespace {
void SettleOperationResult(ani_env *env, ani_resolver resolver, int32_t operationResult)
{
    ani_status status = ANI_OK;
    if (operationResult == ERR_OK) {
        ani_object ret = OHOS::AppExecFwk::CreateInt(env, operationResult);
        if (ANI_OK != (status = env->PromiseResolver_Resolve(resolver, static_cast<ani_ref>(ret)))) {
            ANS_LOGE("PromiseResolver_Resolve failed. status %{public}d", status);
        }
        return;
    }
    ani_error rejection = static_cast<ani_error>(OHOS::NotificationSts::CreateError(env, operationResult));
    if (ANI_OK != (status = env->PromiseResolver_Reject(resolver, rejection))) {
        ANS_LOGE("PromiseResolver_Reject failed. status %{public}d", status);
    }
}
} // namespace

StsDistributedOperationCallback::StsDistributedOperationCallback(ani_object promise, ani_resolver resolver)
    : etsVm_(nullptr), resolver_(resolver)
{
}

ErrCode StsDistributedOperationCallback::OnOperationCallback(const int32_t operationResult)
{
    std::lock_guard<std::mutex> l(lock_);
    if (isCall_) {
        return ERR_OK;
    }
    if (etsVm_ == nullptr) {
        ANS_LOGE("etsVm_ is null");
        return ANI_ERROR;
    }
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = etsVm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGE("StsDistributedOperationCallback AttachCurrentThread error. result: %{public}d.", aniResult);
        return aniResult;
    }
    OnStsOperationCallback(etsEnv, operationResult);
    aniResult = etsVm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGE("StsDistributedOperationCallback DetachCurrentThread error. result: %{public}d.", aniResult);
        return aniResult;
    }
    isCall_ = true;
    return ERR_OK;
}

void StsDistributedOperationCallback::OnStsOperationCallback(ani_env *env, const int32_t operationResult)
{
    ANS_LOGD("ENTER");
    if (env == nullptr) {
        ANS_LOGD("env is nullptr");
        return;
    }
    ANS_LOGD("operationResult %{public}d", operationResult);
    SettleOperationResult(env, resolver_, operationResult);
}

void StsDistributedOperationCallback::SetVm(ani_vm *vm)
{
    std::lock_guard<std::mutex> l(lock_);
    etsVm_ = vm;
}

void StsSubscriberInstance::OnCanceled(
    const std::shared_ptr<OHOS::Notification::Notification> &request,
    const std::shared_ptr<NotificationSortingMap> &sortingMap,
    int32_t deleteReason)
{
    ANS_LOGD("enter");
    auto cacheManager = PixelMapCacheManager::GetInstance();
    if (request != nullptr) {
        cacheManager->RemoveCache(request->GetNotificationRequest().GetKey());
    }
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGE("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    std::vector<ani_ref> vec;
    ani_object obj;
    if (WarpSubscribeCallbackData(etsEnv, request, sortingMap, deleteReason, obj)) {
        vec.push_back(obj);
        CallFunction(etsEnv, "onCancel", vec);
    } else {
        ANS_LOGE("WarpSubscribeCallbackData faild");
    }
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGE("DetachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    ANS_LOGD("done");
}

void StsSubscriberInstance::OnNotificationSwitchChanged(
    const std::shared_ptr<NotificationSwitchChangedCallbackData> &callbackData)
{
    ANS_LOGD("OnNotificationSwitchChanged enter");
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGE("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    std::vector<ani_ref> vec;
    ani_object obj;
    if (WrapNotificationSwitchChangedCallbackData(etsEnv, callbackData, obj)) {
        vec.push_back(obj);
        CallFunction(etsEnv, "onNotificationSwitchChanged", vec);
    } else {
        ANS_LOGE("WrapNotificationSwitchChangedCallbackData failed");
    }
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGE("DetachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    ANS_LOGD("OnNotificationSwitchChanged done");
}

void StsSubscriberInstance::OnConsumed(
    const std::shared_ptr<OHOS::Notification::Notification> &request,
    const std::shared_ptr<NotificationSortingMap> &sortingMap)
{
    ANS_LOGD("enter");
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGE("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    SubscriberImageUtil::ProcessPictureOption(request, GetPictureOption());
    std::vector<ani_ref> vec;
    ani_object obj;
    if (WarpSubscribeCallbackData(etsEnv, request, sortingMap, -1, obj)) {
        vec.push_back(obj);
        CallFunction(etsEnv, "onConsume", vec);
    } else {
        ANS_LOGD("WarpSubscribeCallbackData faild");
    }
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGE("DetachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    ANS_LOGD("done");
}
void StsSubscriberInstance::OnUpdate(const std::shared_ptr<NotificationSortingMap> &sortingMap)
{
    ANS_LOGD("enter");
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGE("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    std::vector<ani_ref> vec;
    ani_object obj;
    if (WarpNotificationSortingMap(etsEnv, sortingMap, obj)) {
        vec.push_back(obj);
        CallFunction(etsEnv, "onUpdate", vec);
    } else {
        ANS_LOGD("WarpNotificationSortingMap faild");
    }
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGE("DetachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    ANS_LOGD("done");
}
void StsSubscriberInstance::OnConnected()
{
    ANS_LOGD("enter");
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGD("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    std::vector<ani_ref> vec;
    CallFunction(etsEnv, "onConnect", vec);
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGD("DetachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    ANS_LOGD("done");
}
void StsSubscriberInstance::OnDisconnected()
{
    ANS_LOGD("enter");
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGD("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    std::vector<ani_ref> vec;
    CallFunction(etsEnv, "onDisconnect", vec);
    if (!SubscriberInstanceManager::GetInstance()->DelSubscriberInstancesInfo(etsEnv, ref_)) {
        ANS_LOGD("DelSubscriberInstancesInfo faild");
    } else {
        ANS_LOGD("DelSubscriberInstancesInfo suc..");
    }
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGD("DetachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    ANS_LOGD("done");
}
void StsSubscriberInstance::OnDied()
{
    ANS_LOGD("enter");
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGD("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    std::vector<ani_ref> vec;
    CallFunction(etsEnv, "onDestroy", vec);
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGD("DetachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    ANS_LOGD("done");
}
void StsSubscriberInstance::OnDoNotDisturbDateChange(const std::shared_ptr<NotificationDoNotDisturbDate> &date)
{
    ANS_LOGD("enter");
    onDoNotDisturbChanged(date);
}
void StsSubscriberInstance::onDoNotDisturbChanged(const std::shared_ptr<NotificationDoNotDisturbDate> &date)
{
    ANS_LOGD("enter");
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGD("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    std::vector<ani_ref> vec;
    ani_object obj;
    if (WarpNotificationDoNotDisturbDate(etsEnv, date, obj)) {
        vec.push_back(obj);
        CallFunction(etsEnv, "onDoNotDisturbChanged", vec);
    } else {
        ANS_LOGD("WarpNotificationDoNotDisturbDate faild");
    }
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGD("DetachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    ANS_LOGD("done");
}
void StsSubscriberInstance::OnEnabledNotificationChanged(
    const std::shared_ptr<EnabledNotificationCallbackData> &callbackData)
{
    ANS_LOGD("enter");
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGD("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    std::vector<ani_ref> vec;
    ani_object obj;
    if (WarpEnabledNotificationCallbackData(etsEnv, callbackData, obj)) {
        vec.push_back(obj);
        CallFunction(etsEnv, "onEnabledNotificationChanged", vec);
    } else {
        ANS_LOGD("WarpEnabledNotificationCallbackData faild");
    }
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGD("DetachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    ANS_LOGD("done");
}

void StsSubscriberInstance::OnEnabledSilentReminderChanged(
    const std::shared_ptr<EnabledSilentReminderCallbackData> &callbackData)
{
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGE("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    std::vector<ani_ref> vec;
    ani_object obj;
    if (WrapEnabledSilentReminderCallbackData(etsEnv, callbackData, obj)) {
        vec.push_back(obj);
        CallFunction(etsEnv, "onEnabledSilentReminderChanged", vec);
    } else {
        ANS_LOGE("WrapEnabledSilentReminderCallbackData faild");
    }
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGE("DetachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    ANS_LOGD("done");
}

void StsSubscriberInstance::OnEnabledPriorityChanged(
    const std::shared_ptr<EnabledNotificationCallbackData> &callbackData)
{
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGD("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    std::vector<ani_ref> vec;
    ani_object obj;
    if (WrapEnabledPriorityNotificationCallbackData(etsEnv, callbackData, obj)) {
        vec.push_back(obj);
        CallFunction(etsEnv, "onEnabledPriorityChanged", vec);
    } else {
        ANS_LOGE("WrapEnabledPriorityNotificationCallbackData faild");
    }
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGE("DetachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
}

void StsSubscriberInstance::OnEnabledPriorityByBundleChanged(
    const std::shared_ptr<EnabledPriorityNotificationByBundleCallbackData> &callbackData)
{
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGD("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    std::vector<ani_ref> vec;
    ani_object obj;
    if (WrapEnabledPriorityNotificationByBundleCallbackData(etsEnv, callbackData, obj)) {
        vec.push_back(obj);
        CallFunction(etsEnv, "onEnabledPriorityByBundleChanged", vec);
    } else {
        ANS_LOGE("WrapEnabledPriorityNotificationByBundleCallbackData faild");
    }
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGE("DetachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
}

void StsSubscriberInstance::OnBadgeChanged(const std::shared_ptr<BadgeNumberCallbackData> &badgeData)
{
    ANS_LOGD("enter");
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGD("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    std::vector<ani_ref> vec;
    ani_object obj;
    if (WarpBadgeNumberCallbackData(etsEnv, badgeData, obj)) {
        vec.push_back(obj);
        CallFunction(etsEnv, "onBadgeChanged", vec);
    } else {
        ANS_LOGD("WarpBadgeNumberCallbackData faild");
    }
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGD("DetachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    ANS_LOGD("done");
}
void StsSubscriberInstance::OnBadgeEnabledChanged(const sptr<EnabledNotificationCallbackData> &callbackData)
{
    ANS_LOGD("enter");
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGD("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    std::vector<ani_ref> vec;
    ani_object obj;
    std::shared_ptr<EnabledNotificationCallbackData> data = std::make_shared<EnabledNotificationCallbackData>();
    data->SetBundle(callbackData->GetBundle());
    data->SetUid(callbackData->GetUid());
    data->SetEnable(callbackData->GetEnable());
    if (WarpEnabledNotificationCallbackData(etsEnv, data, obj)) {
        vec.push_back(obj);
        CallFunction(etsEnv, "onBadgeEnabledChanged", vec);
    } else {
        ANS_LOGD("WarpEnabledNotificationCallbackData faild");
    }
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGD("DetachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    ANS_LOGD("done");
}
void StsSubscriberInstance::OnBatchCanceled(
    const std::vector<std::shared_ptr<OHOS::Notification::Notification>> &requestList,
    const std::shared_ptr<NotificationSortingMap> &sortingMap, int32_t deleteReason)
{
    ANS_LOGD("enter");
    auto cacheManager = PixelMapCacheManager::GetInstance();
    for (auto& notification : requestList) {
        if (notification != nullptr) {
            cacheManager->RemoveCache(notification->GetNotificationRequest().GetKey());
        }
    }
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGD("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    std::vector<ani_ref> vec;
    ani_array obj;
    if (WarpSubscribeCallbackDataArray(etsEnv, requestList, sortingMap, deleteReason, obj)) {
        vec.push_back(obj);
        CallFunction(etsEnv, "onBatchCancel", vec);
    } else {
        ANS_LOGD("WarpSubscribeCallbackDataArray faild");
    }
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGD("DetachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    ANS_LOGD("done");
}
void StsSubscriberInstance::OnSystemUpdate(const std::shared_ptr<OHOS::Notification::Notification> &request)
{
    ANS_LOGD("enter");
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGE("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    std::vector<ani_ref> vec;
    ani_object obj;
    if (WarpSubscribeCallbackData(etsEnv, request, nullptr, -1, obj)) {
        vec.push_back(obj);
        CallFunction(etsEnv, "onSystemUpdate", vec);
    } else {
        ANS_LOGD("WarpSubscribeCallbackData faild");
    }
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGE("DetachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    ANS_LOGD("done");
}
bool StsSubscriberInstance::HasOnBatchCancelCallback()
{
    ANS_LOGD("enter");
    ani_env* etsEnv;
    ani_status aniResult = ANI_ERROR;
    ani_options aniArgs { 0, nullptr };
    aniResult = vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &etsEnv);
    if (aniResult != ANI_OK) {
        ANS_LOGD("AttachCurrentThread error. result: %{public}d.", aniResult);
        return false;
    }

    ani_ref fn_ref;
    aniResult = etsEnv->Object_GetPropertyByName_Ref(static_cast<ani_object>(ref_), "onBatchCancel", &fn_ref);
    if (ANI_OK != aniResult) {
        ANS_LOGD("Object_GetFieldByName_Ref 'onBatchCancel' error. result: %{public}d.", aniResult);
        ani_status status = vm_->DetachCurrentThread();
        if (status != ANI_OK) {
            ANS_LOGW("DetachCurrentThread failed, status: %{public}d", status);
        }
        return false;
    }
    ani_boolean isUndefined = true;
    if (ANI_OK != etsEnv->Reference_IsUndefined(fn_ref, &isUndefined)) {
        ANS_LOGD("Reference_IsUndefined  faild");
        ani_status status = vm_->DetachCurrentThread();
        if (status != ANI_OK) {
            ANS_LOGW("DetachCurrentThread failed, status: %{public}d", status);
        }
        return false;
    }
    aniResult = vm_->DetachCurrentThread();
    if (aniResult != ANI_OK) {
        ANS_LOGD("StsDistributedOperationCallback DetachCurrentThread error. result: %{public}d.", aniResult);
    }
    if (isUndefined == ANI_FALSE) {
        return true;
    }
    return false;
}
bool StsSubscriberInstance::SetObject(ani_env *env, ani_object obj)
{
    ANS_LOGD("enter");
    if (env == nullptr || obj == nullptr) {
        return false;
    }
    if (ANI_OK != env->GetVM(&vm_)) {
        ANS_LOGD("GetVM faild");
        return false;
    }
    if (ANI_OK != env->GlobalReference_Create(obj, &ref_)) {
        ANS_LOGD("GlobalReference_Create faild");
        return false;
    }
    obj_ = obj;
    return true;
}
bool StsSubscriberInstance::IsInit()
{
    ANS_LOGD("enter");
    return (ref_ != nullptr && vm_ != nullptr);
}
bool StsSubscriberInstance::Compare(ani_env *env, ani_object obj)
{
    ANS_LOGD("enter");
    if (!IsInit()) {
        return false;
    }
    if (obj == nullptr || env == nullptr) {
        return false;
    }
    ani_ref ref;
    if (env->GlobalReference_Create(obj, &ref) != ANI_OK) {
        return false;
    }
    ani_boolean result = ANI_FALSE;
    ani_status status = env->Reference_StrictEquals(ref, ref_, &result);
    if (status != ANI_OK) {
        ANS_LOGW("Reference_StrictEquals failed, status: %{public}d", status);
    }
    status = env->GlobalReference_Delete(ref);
    if (status != ANI_OK) {
        ANS_LOGW("GlobalReference_Delete failed, status: %{public}d", status);
    }
    return (result == ANI_TRUE) ? true : false;
}
bool StsSubscriberInstance::Compare(ani_env *env, ani_ref ref)
{
    ANS_LOGD("enter");
    if (!IsInit()) {
        return false;
    }
    if (ref == nullptr || env == nullptr) {
        return false;
    }
    ani_boolean result = ANI_FALSE;
    ani_status status = env->Reference_StrictEquals(ref, ref_, &result);
    if (status != ANI_OK) {
        ANS_LOGW("Reference_StrictEquals failed, status: %{public}d", status);
    }
    return (result == ANI_TRUE) ? true : false;
}
bool StsSubscriberInstance::CallFunction(ani_env *env, const char *func, std::vector<ani_ref> &parm)
{
    ANS_LOGD("enter");
    if (env == nullptr) {
        return false;
    }
    ani_ref fn_ref;
    ani_status aniResult = env->Object_GetPropertyByName_Ref(static_cast<ani_object>(ref_), func, &fn_ref);
    if (ANI_OK != aniResult) {
        ANS_LOGD("Object_GetPropertyByName_Ref '%{public}s' error. result: %{public}d.", func, aniResult);
        return false;
    }
    ani_boolean IsUndefined = ANI_FALSE;
    if (ANI_OK != env->Reference_IsUndefined(fn_ref, &IsUndefined) || IsUndefined == ANI_TRUE) {
        ANS_LOGD("Reference_IsUndefined  faild. or IsUndefined");
        return false;
    }
    ani_ref fnReturnVal;
    aniResult = env->FunctionalObject_Call(
        static_cast<ani_fn_object>(fn_ref), parm.size(), parm.data(), &fnReturnVal);
    if (ANI_OK != aniResult) {
        ANS_LOGD("FunctionalObject_Call error. result: %{public}d.", aniResult);
        return false;
    }
    ANS_LOGD("done");
    return true;
}

bool StsSubscriberInstance::HasFunctionImplemented(ani_env *env, const char *func)
{
    ANS_LOGD("enter");
    if (env == nullptr) {
        return false;
    }
    ani_ref fn_ref;
    ani_status aniResult = env->Object_GetPropertyByName_Ref(static_cast<ani_object>(ref_), func, &fn_ref);
    if (ANI_OK != aniResult) {
        ANS_LOGD("Object_GetPropertyByName_Ref '%{public}s' error. result: %{public}d.", func, aniResult);
        return false;
    }
    ani_boolean IsUndefined = ANI_FALSE;
    if (ANI_OK != env->Reference_IsUndefined(fn_ref, &IsUndefined) || IsUndefined == ANI_TRUE) {
        ANS_LOGD("Reference_IsUndefined  faild. or IsUndefined");
        return false;
    }
    return true;
}

bool SubscriberInstanceManager::HasNotificationSubscriber(
    ani_env *env, ani_object value, std::shared_ptr<StsSubscriberInstance> &subscriberInfo)
{
    ANS_LOGD("enter");
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto &iter : subscriberInstances_) {
        if (iter->Compare(env, value)) {
            subscriberInfo = iter;
            return true;
        }
    }
    return false;
}
bool SubscriberInstanceManager::AddSubscriberInstancesInfo(
    ani_env *env, std::shared_ptr<StsSubscriberInstance> &subscriberInfo)
{
    ANS_LOGD("enter");
    if (!subscriberInfo->IsInit()) {
        ANS_LOGE("subscriberInfo not init");
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    subscriberInstances_.emplace_back(subscriberInfo);
    return true;
}
bool SubscriberInstanceManager::DelSubscriberInstancesInfo(ani_env *env, ani_ref ref)
{
    ANS_LOGD("enter");
    if (ref == nullptr) {
        ANS_LOGE("ref is null");
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = subscriberInstances_.begin(); it != subscriberInstances_.end(); ++it) {
        if ((*it)->Compare(env, ref)) {
            DelDeletingSubscriber((*it));
            subscriberInstances_.erase(it);
            return true;
        }
    }
    return false;
}
bool SubscriberInstanceManager::GetNotificationSubscriber(
    ani_env *env, ani_object value, std::shared_ptr<StsSubscriberInstance> &subscriberInfo)
{
    ANS_LOGD("enter");
    subscriberInfo = std::make_shared<StsSubscriberInstance>();
    if (!subscriberInfo->SetObject(env, value)) {
        ANS_LOGD("SetObject faild");
        return false;
    }
    uint32_t subscribedFlags = 0;
    FillSubscribedFlags(env, subscriberInfo, subscribedFlags);
    subscriberInfo->SetSubscribedFlags(subscribedFlags);
    return true;
}

void SubscriberInstanceManager::FillSubscribedFlags(
    ani_env *env, std::shared_ptr<StsSubscriberInstance> &subscriberInfo, uint32_t &subscribedFlags)
{
    if (subscriberInfo->HasFunctionImplemented(env, "onConsume")) {
        subscribedFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_CONSUMED;
    }
    if (subscriberInfo->HasFunctionImplemented(env, "onUpdate")) {
        subscribedFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_UPDATE;
    }
    if (subscriberInfo->HasFunctionImplemented(env, "onCancel")) {
        subscribedFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_CANCELED;
    }
    if (subscriberInfo->HasFunctionImplemented(env, "onConnect")) {
        subscribedFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_CONNECTED;
    }
    if (subscriberInfo->HasFunctionImplemented(env, "onDisconnect")) {
        subscribedFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_DISCONNECTED;
    }
    if (subscriberInfo->HasFunctionImplemented(env, "onDestroy")) {
        subscribedFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_DIED;
    }
    if (subscriberInfo->HasFunctionImplemented(env, "onDoNotDisturbChanged")) {
        subscribedFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_DONOTDISTURBDATA_CHANGED;
    }
    if (subscriberInfo->HasFunctionImplemented(env, "onEnabledNotificationChanged")) {
        subscribedFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_ENABLENOTIFICATION_CHANGED;
    }
    if (subscriberInfo->HasFunctionImplemented(env, "onEnabledSilentReminderChanged")) {
        subscribedFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_ENABLEDSILENTREMINDER_CHANGED;
    }
    if (subscriberInfo->HasFunctionImplemented(env, "onBadgeChanged")) {
        subscribedFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_BADGE_CHANGED;
    }
    if (subscriberInfo->HasFunctionImplemented(env, "onBadgeEnabledChanged")) {
        subscribedFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_BADGEENABLE_CHANGED;
    }
    if (subscriberInfo->HasFunctionImplemented(env, "onBatchCancel")) {
        subscribedFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_BATCHCANCELED;
    }
    if (subscriberInfo->HasFunctionImplemented(env, "onEnabledPriorityChanged")) {
        subscribedFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_ENABLEPRIORITY_CHANGED;
    }
    if (subscriberInfo->HasFunctionImplemented(env, "onEnabledPriorityByBundleChanged")) {
        subscribedFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_ENABLEPRIORITYBYBUNDLE_CHANGED;
    }
    if (subscriberInfo->HasFunctionImplemented(env, "onSystemUpdate")) {
        subscribedFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_SYSTEM_UPDATE;
    }
    if (subscriberInfo->HasFunctionImplemented(env, "onNotificationSwitchChanged")) {
        subscribedFlags |= NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_NOTIFICATION_SWITCH_CHANGED;
    }
}

bool SubscriberInstanceManager::AddDeletingSubscriber(std::shared_ptr<StsSubscriberInstance> subscriber)
{
    ANS_LOGD("enter");
    std::lock_guard<std::mutex> lock(delMutex_);
    if (subscriber == nullptr) {
        return false;
    }
    auto iter = std::find(DeletingSubscriber.begin(), DeletingSubscriber.end(), subscriber);
    if (iter != DeletingSubscriber.end()) {
        return false;
    }
    DeletingSubscriber.push_back(subscriber);
    return true;
}
void SubscriberInstanceManager::DelDeletingSubscriber(std::shared_ptr<StsSubscriberInstance> subscriber)
{
    ANS_LOGD("enter");
    std::lock_guard<std::mutex> lock(delMutex_);
    auto iter = std::find(DeletingSubscriber.begin(), DeletingSubscriber.end(), subscriber);
    if (iter != DeletingSubscriber.end()) {
        DeletingSubscriber.erase(iter);
    }
}

bool SubscriberInstanceManager::SubscribeNotification(ani_env *env, ani_object subscriber)
{
    return SubscribeNotificationWithInfo(env, subscriber, nullptr);
}

bool SubscriberInstanceManager::ParseSubscriberInfo(ani_env *env, ani_object subscriber,
    ani_object info, sptr<OHOS::Notification::NotificationSubscribeInfo> SubscribeInfo)
{
    bool isInfoUndefine = IsUndefine(env, info);
    bool isSubscribeUndefine = IsUndefine(env, subscriber);
    if (isSubscribeUndefine) {
        ANS_LOGD("subscriber notification is undefine");
        OHOS::NotificationSts::ThrowErrorWithCode(env, ERR_ANS_INNER_INVALID_PARAM,
            "subscriber notification is undefine");
        return false;
    }
    if (!isInfoUndefine) {
        if (!UnwarpNotificationSubscribeInfo(env, info, *SubscribeInfo)) {
            ANS_LOGD("SubscribeNotification UnwarpNotificationSubscribeInfo faild");
            OHOS::NotificationSts::ThrowErrorWithCode(env, ERR_ANS_INNER_INVALID_PARAM,
                "UnwarpNotificationSubscribeInfo faild");
            return false;
        }
    }
    return true;
}

bool SubscriberInstanceManager::SubscribeNotificationWithInfo(ani_env *env, ani_object subscriber, ani_object info)
{
    sptr<OHOS::Notification::NotificationSubscribeInfo> SubscribeInfo =
        new (std::nothrow) OHOS::Notification::NotificationSubscribeInfo();
    if (SubscribeInfo == nullptr) {
        return false;
    }
    bool isUndefine = ParseSubscriberInfo(env, subscriber, info, SubscribeInfo);
    if (!isUndefine) {
        return false;
    }
    std::shared_ptr<StsSubscriberInstance> stsSubscriber = nullptr;
    if (!HasNotificationSubscriber(env, subscriber, stsSubscriber)) {
        if (!GetNotificationSubscriber(env, subscriber, stsSubscriber)) {
            ANS_LOGD("SubscribeNotification GetNotificationSubscriber faild");
            OHOS::NotificationSts::ThrowErrorWithCode(env, ERR_ANS_INNER_TASK_ERR, "GetNotificationSubscriber faild");
            return false;
        }
        if (!AddSubscriberInstancesInfo(env, stsSubscriber)) {
            ANS_LOGD("SubscribeNotification AddSubscriberInstancesInfo faild");
            OHOS::NotificationSts::ThrowErrorWithCode(env, ERR_ANS_INNER_TASK_ERR, "AddSubscriberInstancesInfo faild");
            return false;
        }
    }
    OHOS::Notification::InnerErrorCode status = OHOS::Notification::ERR_ANS_INNER_OK;
    if (info == nullptr) {
        status = OHOS::Notification::AnsNotification::GetInstance()->SubscribeNotificationV26(
            stsSubscriber);
    } else {
        status = OHOS::Notification::AnsNotification::GetInstance()->SubscribeNotificationV26(
            stsSubscriber, SubscribeInfo);
    }
    if (status != OHOS::Notification::ERR_ANS_INNER_OK) {
        ANS_LOGE("SubscribeNotification faild. status %{public}d", status);
        if (status == OHOS::Notification::ERR_ANS_INNER_GET_ACTIVE_USER_FAILED) {
            OHOS::NotificationSts::ThrowErrorWithCode(env, OHOS::Notification::ERR_ANS_INNER_GET_ACTIVE_USER_FAILED);
        } else if (status == OHOS::Notification::ERR_ANS_INNER_NO_MEMORY) {
            std::string msg = OHOS::NotificationSts::FindAnsErrMsg(static_cast<int32_t>(status));
            OHOS::NotificationSts::ThrowErrorWithCode(env, OHOS::Notification::ERR_ANS_INNER_TASK_ERR, msg);
        } else {
            OHOS::NotificationSts::ThrowErrorWithCode(env, static_cast<int32_t>(status));
        }
        return false;
    }
    return true;
}

bool SubscriberInstanceManager::Subscribe(ani_env *env, ani_object subscriber, ani_object info)
{
    bool isSubscribeUndefine = IsUndefine(env, subscriber);
    bool isInfoUndefine = IsUndefine(env, info);
    if (isSubscribeUndefine) {
        ANS_LOGD("subscriber is undefine");
        OHOS::NotificationSts::ThrowErrorWithCode(env, ERR_ANS_INNER_INVALID_PARAM, "subscriber is undefine");
        return false;
    }
    sptr<OHOS::Notification::NotificationSubscribeInfo> SubscribeInfo =
        new (std::nothrow) OHOS::Notification::NotificationSubscribeInfo();
    if (SubscribeInfo == nullptr) {
        return false;
    }
    if (!isInfoUndefine) {
        if (!UnwarpNotificationSubscribeInfo(env, info, *SubscribeInfo)) {
            ANS_LOGD("UnwarpNotificationSubscribeInfo faild");
            OHOS::NotificationSts::ThrowErrorWithCode(env, ERR_ANS_INNER_INVALID_PARAM,
                "UnwarpNotificationSubscribeInfo faild");
            return false;
        }
    }
    std::shared_ptr<StsSubscriberInstance> stsSubscriber = nullptr;
    if (!HasNotificationSubscriber(env, subscriber, stsSubscriber)) {
        if (!GetNotificationSubscriber(env, subscriber, stsSubscriber)) {
            ANS_LOGD("GetNotificationSubscriber faild");
            OHOS::NotificationSts::ThrowErrorWithCode(env, ERR_ANS_INNER_TASK_ERR, "GetNotificationSubscriber faild");
            return false;
        }
        if (!AddSubscriberInstancesInfo(env, stsSubscriber)) {
            ANS_LOGD("AddSubscriberInstancesInfo faild");
            OHOS::NotificationSts::ThrowErrorWithCode(env, ERR_ANS_INNER_TASK_ERR, "AddSubscriberInstancesInfo faild");
            return false;
        }
    }
    OHOS::Notification::InnerErrorCode status = OHOS::Notification::ERR_ANS_INNER_OK;
    if (!isInfoUndefine) {
        status = OHOS::Notification::AnsNotification::GetInstance()->SubscribeNotification(
            stsSubscriber, SubscribeInfo);
    } else {
        status = OHOS::Notification::AnsNotification::GetInstance()->SubscribeNotification(
            stsSubscriber);
    }
    if (status != OHOS::Notification::ERR_ANS_INNER_OK) {
        ANS_LOGD("SubscribeNotification faild. status %{public}d", status);
        OHOS::NotificationSts::ThrowErrorWithCode(env, static_cast<int32_t>(status));
        return false;
    }
    return true;
}

bool SubscriberInstanceManager::UnSubscribe(ani_env *env, ani_object subscriber)
{
    ANS_LOGD("enter");
    if (IsUndefine(env, subscriber)) {
        ANS_LOGD("Subscriber is undefine");
        OHOS::NotificationSts::ThrowErrorWithCode(env, ERR_ANS_INNER_INVALID_PARAM);
        return false;
    }
    std::shared_ptr<StsSubscriberInstance> stsSubscriber = nullptr;
    if (!HasNotificationSubscriber(env, subscriber, stsSubscriber)) {
        ANS_LOGD("Subscriber not found");
        OHOS::NotificationSts::ThrowErrorWithCode(env, ERR_ANS_INNER_INVALID_PARAM);
        return false;
    }
    bool ret = AddDeletingSubscriber(stsSubscriber);
    if (ret) {
        OHOS::Notification::InnerErrorCode status =
            OHOS::Notification::AnsNotification::GetInstance()->UnSubscribeNotification(
                stsSubscriber);
        if (status != OHOS::Notification::ERR_ANS_INNER_OK) {
            ANS_LOGD("UnSubscribe faild. status %{public}d", status);
            OHOS::NotificationSts::ThrowErrorWithCode(env, static_cast<int32_t>(status));
            DelDeletingSubscriber(stsSubscriber);
        }
    } else {
        OHOS::NotificationSts::ThrowErrorWithCode(env, ERR_ANS_INNER_TASK_ERR, "Subscriber is deleting");
        return false;
    }
    return true;
}

bool SubscriberInstanceManager::SubscribeSelf(ani_env *env, ani_object subscriber)
{
    ANS_LOGD("enter");
    bool isSubscribeUndefine = IsUndefine(env, subscriber);
    if (isSubscribeUndefine) {
        ANS_LOGD("subscriber is undefine");
        OHOS::NotificationSts::ThrowErrorWithCode(env, ERR_ANS_INNER_INVALID_PARAM, "subscriber is undefine");
        return false;
    }
    std::shared_ptr<StsSubscriberInstance> stsSubscriber = nullptr;
    if (!HasNotificationSubscriber(env, subscriber, stsSubscriber)) {
        if (!GetNotificationSubscriber(env, subscriber, stsSubscriber)) {
            ANS_LOGD("GetNotificationSubscriber faild");
            OHOS::NotificationSts::ThrowErrorWithCode(env, ERR_ANS_INNER_TASK_ERR, "GetNotificationSubscriber faild");
            return false;
        }
        if (!AddSubscriberInstancesInfo(env, stsSubscriber)) {
            ANS_LOGD("AddSubscriberInstancesInfo faild");
            OHOS::NotificationSts::ThrowErrorWithCode(env, ERR_ANS_INNER_TASK_ERR, "GetNotificationSubscriber faild");
            return false;
        }
    }
    OHOS::Notification::InnerErrorCode status = OHOS::Notification::ERR_ANS_INNER_OK;
    status = OHOS::Notification::AnsNotification::GetInstance()->SubscribeNotificationSelf(
        stsSubscriber);
    if (status != OHOS::Notification::ERR_ANS_INNER_OK) {
        ANS_LOGD("SubscribeNotificationSelf faild. status %{public}d", status);
        OHOS::NotificationSts::ThrowErrorWithCode(env, static_cast<int32_t>(status));
        return false;
    }
    return true;
}

bool GetDoubleValueByClassName(
    ani_env *env, ani_object param, const char *className, const char *name, ani_double &value)
{
    ani_class cls;
    if (ANI_OK != env->FindClass(className, &cls)) {
        ANS_LOGD("FindClass faild. %{public}s", className);
        return false;
    }
    ani_method idGetter;
    if (ANI_OK != env->Class_FindMethod(cls, name, nullptr, &idGetter)) {
        ANS_LOGD("Class_FindMethod faild. %{public}s", className);
        return false;
    }
    if (ANI_OK != env->Object_CallMethod_Double(param, idGetter, &value)) {
        ANS_LOGD("Object_CallMethod_Double faild. %{public}s", className);
        return false;
    }
    return true;
}

bool GetIntValueByClassName(
    ani_env *env, ani_object param, const char *className, const char *name, ani_int &value)
{
    ani_class cls;
    if (ANI_OK != env->FindClass(className, &cls)) {
        ANS_LOGD("FindClass faild. %{public}s", className);
        return false;
    }
    ani_method idGetter;
    if (ANI_OK != env->Class_FindMethod(cls, name, nullptr, &idGetter)) {
        ANS_LOGD("Class_FindMethod faild. %{public}s", className);
        return false;
    }
    if (ANI_OK != env->Object_CallMethod_Int(param, idGetter, &value)) {
        ANS_LOGD("Object_CallMethod_Int faild. %{public}s", className);
        return false;
    }
    return true;
}

bool UnWarpReasonEnum(ani_env *env, const ani_object enumItem, int32_t &outEnum)
{
    ani_status status = ANI_ERROR;
    ani_int intValue{};
    status = env->EnumItem_GetValue_Int(static_cast<ani_enum_item>(enumItem), &intValue);
    if (ANI_OK != status) {
        ANS_LOGD("EnumItem_GetValue_Int failed, status : %{public}d", status);
        return false;
    }
    outEnum = static_cast<int32_t>(intValue);
    return true;
}

bool IsValidRemoveReason(int32_t reasonType)
{
    if (reasonType == OHOS::Notification::NotificationConstant::CLICK_REASON_DELETE ||
        reasonType == OHOS::Notification::NotificationConstant::CANCEL_REASON_DELETE) {
        return true;
    }
    ANS_LOGD("Reason %{public}d is an invalid value", reasonType);
    return false;
}

bool UnWarpNotificationKey(ani_env *env, const ani_object obj, NotificationKey &OutObj)
{
    ani_boolean isUndefined = ANI_TRUE;
    ani_int idInt = 0;
    if (!GetIntValueByClassName(env, obj,
        "@ohos.notificationSubscribe.notificationSubscribe.NotificationKeyInner",
        Builder::BuildGetterName("id").c_str(), idInt)) {
        ANS_LOGD("GetIntValueByClassName id fail");
        return false;
    }
    OutObj.id = static_cast<int32_t>(idInt);
    std::string label;
    if (GetPropertyString(env, obj, "label", isUndefined, label) != ANI_OK) {
        ANS_LOGD("UnWarpNotificationKey GetPropertyString label fail");
        return false;
    }
    if (isUndefined == ANI_TRUE) {
        return true;
    }
    OutObj.label = GetResizeStr(label, STR_MAX_SIZE);
    ANS_LOGD("UnWarpNotificationKey id: %{public}d, label: %{public}s", OutObj.id, OutObj.label.c_str());
    return true;
}

bool UnwarpOperationInfo(ani_env *env, const ani_object obj, StsNotificationOperationInfo &outObj)
{
    ani_boolean isUndefined = ANI_TRUE;
    std::string actionName;
    std::string userInput;
    ani_int operationType = 0;
    ani_int buttonIndex = 0;
    if (GetPropertyString(env, obj, "actionName", isUndefined, actionName) != ANI_OK) {
        ANS_LOGD("ConvertOperationInfoToNative GetStringOrUndefined actionName fail");
    }
    if (GetPropertyString(env, obj, "userInput", isUndefined, userInput) != ANI_OK) {
        ANS_LOGD("ConvertOperationInfoToNative GetStringOrUndefined userInput fail");
    }
    if (GetPropertyInt(env, obj, "buttonIndex", isUndefined, buttonIndex) != ANI_OK) {
        ANS_LOGD("GetPropertyInt buttonIndex faild");
    }
    if (GetPropertyInt(env, obj, "operationType", isUndefined, operationType) != ANI_OK) {
        ANS_LOGD("GetPropertyInt operationType faild");
    } else {
        if (operationType == NotificationConstant::DISTRIBUTE_JUMP_INVALID) {
            outObj.SetOperationType(OperationType::DISTRIBUTE_OPERATION_REPLY);
            outObj.SetActionName(GetResizeStr(actionName, STR_MAX_SIZE));
            outObj.SetUserInput(GetResizeStr(userInput, LONG_STR_MAX_SIZE));
        } else if (operationType >= NotificationConstant::DISTRIBUTE_JUMP_BY_LIVE_VIEW ||
            operationType == NotificationConstant::DISTRIBUTE_JUMP_BY_NTF ||
            operationType == NotificationConstant::DISTRIBUTE_JUMP_BY_BTN) {
            outObj.SetOperationType(OperationType::DISTRIBUTE_OPERATION_JUMP_BY_TYPE);
            outObj.SetJumpType(operationType);
            outObj.SetBtnIndex(buttonIndex);
        } else {
            ANS_LOGE("invalid param, operationType: %{public}d", operationType);
            return false;
        }
    }

    return true;
}

sptr<StsNotificationOperationInfo> GetOperationInfoForDistributeOperation(
    ani_env *env, ani_string hashcode, ani_object operationInfo, bool &noWithOperationInfo)
{
    std::string hashCodeStd;
    sptr<StsNotificationOperationInfo> info = new (std::nothrow) StsNotificationOperationInfo();
    if (info == nullptr || ANI_OK != GetStringByAniString(env, hashcode, hashCodeStd)) {
        ANS_LOGD("hashCode is valid");
        return nullptr;
    }
    hashCodeStd = GetResizeStr(hashCodeStd, STR_MAX_SIZE);
    if (hashCodeStd.empty()) {
        ANS_LOGD("hashCode is empty");
        return nullptr;
    }
    info->SetHashCode(hashCodeStd);
    noWithOperationInfo = IsUndefine(env, operationInfo);
    if (!noWithOperationInfo) {
        if (!UnwarpOperationInfo(env, operationInfo, *info)) {
            ANS_LOGD("operationInfo is valid");
            return nullptr;
        }
        ANS_LOGD("OperationInfo %{public}s, %{public}d, %{public}d",
            info->GetActionName().c_str(),
            info->GetOperationType(), info->GetBtnIndex());
    } else {
        info->SetOperationType(OperationType::DISTRIBUTE_OPERATION_JUMP);
    }
    return info;
}

namespace {
bool SettleStsUserReply(const std::shared_ptr<StsUserReplyContext>& context, ani_env *env, int32_t operationResult)
{
    if (context->settled.exchange(true)) {
        ANS_LOGI("triggerUserReply already settled, drop result %{public}d", operationResult);
        return false;
    }
    {
        std::lock_guard<std::mutex> l(context->lock);
        StsTimeoutScheduler::Cancel(context->timeoutTask);
    }
    if (env == nullptr) {
        return true;
    }
    SettleOperationResult(env, context->resolver, operationResult);
    return true;
}

void SettleStsUserReplyAttached(const std::shared_ptr<StsUserReplyContext>& context, int32_t operationResult)
{
    ani_vm *vm = nullptr;
    {
        std::lock_guard<std::mutex> l(context->lock);
        vm = context->vm;
    }
    if (vm == nullptr) {
        ANS_LOGE("etsVm is null");
        return;
    }
    if (context->settled.load()) {
        ANS_LOGI("triggerUserReply already settled, ignore result %{public}d", operationResult);
        return;
    }
    ani_env *env = nullptr;
    ani_options aniArgs { 0, nullptr };
    ani_status aniResult = vm->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &env);
    if (aniResult != ANI_OK) {
        ANS_LOGE("AttachCurrentThread error. result: %{public}d.", aniResult);
        return;
    }
    SettleStsUserReply(context, env, operationResult);
    vm->DetachCurrentThread();
}

void OnStsUserReplyTimeout(const std::shared_ptr<StsUserReplyContext>& context)
{
    SettleStsUserReplyAttached(context, ERR_ANS_INNER_OPERATION_TIMEOUT);
}
} // namespace

StsUserReplyCallback::StsUserReplyCallback(ani_object promise, ani_resolver resolver)
{
    (void)promise;
    context_ = std::make_shared<StsUserReplyContext>();
    context_->resolver = resolver;
}

bool StsUserReplyCallback::OnStsOperationCallback(ani_env *env, const int32_t operationResult)
{
    return SettleStsUserReply(context_, env, operationResult);
}

ErrCode StsUserReplyCallback::OnOperationCallback(const int32_t operationResult)
{
    SettleStsUserReplyAttached(context_, operationResult);
    return ERR_OK;
}

void StsUserReplyCallback::SetVm(ani_vm *vm)
{
    std::lock_guard<std::mutex> l(context_->lock);
    context_->vm = vm;
}

void StsUserReplyCallback::StartLocalTimeout(int64_t timeoutMs)
{
    std::shared_ptr<StsUserReplyContext> context = context_;
    auto task = StsTimeoutScheduler::Schedule([context]() { OnStsUserReplyTimeout(context); }, timeoutMs,
        "ans_triggerUserReply_timeout");
    std::lock_guard<std::mutex> l(context->lock);
    if (context->settled.load()) {
        // The server result raced in before the timer was armed: nothing left to time out.
        StsTimeoutScheduler::Cancel(task);
        return;
    }
    context->timeoutTask = std::move(task);
}

namespace {
constexpr size_t USER_REPLY_MAX_SHORT_STRING_LEN =
    static_cast<size_t>(OHOS::Notification::USER_REPLY_MAX_SHORT_STRING_LEN);
constexpr size_t USER_REPLY_MAX_USER_INPUT_LEN =
    static_cast<size_t>(OHOS::Notification::USER_REPLY_MAX_USER_INPUT_LEN);

ani_status ReadBoundedString(ani_env *env, ani_string str, size_t maxLen, std::string& out)
{
    ani_size size = 0;
    ani_status status = ANI_OK;
    if (ANI_OK != (status = env->String_GetUTF8Size(str, &size))) {
        return status;
    }
    if (static_cast<size_t>(size) > maxLen) {
        return ANI_INVALID_ARGS;
    }
    return GetStringByAniString(env, str, out);
}
} // namespace

sptr<StsNotificationOperationInfo> GetOperationInfoForTriggerUserReply(ani_env *env, ani_string operationName,
    ani_string hashcode, ani_object operationInfo, std::string &operationNameOut)
{
    std::string name;
    std::string code;
    if (ReadBoundedString(env, operationName, USER_REPLY_MAX_SHORT_STRING_LEN, name) != ANI_OK ||
        ReadBoundedString(env, hashcode, USER_REPLY_MAX_SHORT_STRING_LEN, code) != ANI_OK) {
        ANS_LOGE("triggerUserReply: operationName or hashcode is not a readable string within the limit");
        return nullptr;
    }
    if (name.empty() || code.empty()) {
        ANS_LOGE("triggerUserReply: operationName or hashcode is empty");
        return nullptr;
    }
    if (IsUndefine(env, operationInfo)) {
        ANS_LOGE("triggerUserReply: operationInfo is undefined");
        return nullptr;
    }
    sptr<StsNotificationOperationInfo> info = new (std::nothrow) StsNotificationOperationInfo();
    if (info == nullptr) {
        return nullptr;
    }
    info->SetHashCode(code);
    info->SetBtnIndex(-1);
    ani_boolean isUndefined = ANI_TRUE;
    std::string actionName;
    std::string userInput;
    ani_status status = GetPropertyString(env, operationInfo, "actionName", isUndefined, actionName);
    if (status != ANI_OK && isUndefined != ANI_TRUE) {
        ANS_LOGE("triggerUserReply: actionName is not a string");
        return nullptr;
    }
    if (status == ANI_OK && isUndefined != ANI_TRUE) {
        if (actionName.size() > USER_REPLY_MAX_SHORT_STRING_LEN) {
            ANS_LOGE("triggerUserReply: actionName is too long");
            return nullptr;
        }
        info->SetActionName(actionName);
    }
    isUndefined = ANI_TRUE;
    status = GetPropertyString(env, operationInfo, "userInput", isUndefined, userInput);
    if (status != ANI_OK && isUndefined != ANI_TRUE) {
        ANS_LOGE("triggerUserReply: userInput is not a string");
        return nullptr;
    }
    if (status == ANI_OK && isUndefined != ANI_TRUE) {
        if (userInput.size() > USER_REPLY_MAX_USER_INPUT_LEN) {
            ANS_LOGE("triggerUserReply: userInput is too long");
            return nullptr;
        }
        info->SetUserInput(userInput);
    }
    isUndefined = ANI_TRUE;
    ani_int buttonIndex = -1;
    if (GetPropertyInt(env, operationInfo, "buttonIndex", isUndefined, buttonIndex) == ANI_OK &&
        isUndefined != ANI_TRUE) {
        info->SetBtnIndex(buttonIndex);
    }
    info->SetOperationType(OperationType::DISTRIBUTE_OPERATION_REPLY);
    operationNameOut = name;
    return info;
}
} // namespace NotificationSts
} // OHOS
