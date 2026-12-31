/*
 * Copyright (C) 2024 Huawei Device Co., Ltd.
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

#include "distributed_operation_helper.h"

#include <memory>

#include "ans_const_define.h"
#include "ans_service_errors.h"
#include "bool_wrapper.h"
#include "want_agent_helper.h"

#ifdef SCREENLOCK_MGR_ENABLE
#include "ipc_skeleton.h"
#include "screenlock_common.h"
#endif
#include "in_process_call_wrapper.h"
#include "distributed_service.h"
#include "analytics_util.h"

namespace OHOS {
namespace Notification {

#ifdef SCREENLOCK_MGR_ENABLE
namespace {
constexpr uid_t FOUNDATION_UID = 5523;
}

UnlockScreenCallback::UnlockScreenCallback(const std::string& eventId) : eventId_(eventId) {}

UnlockScreenCallback::~UnlockScreenCallback() {}

int32_t UnlockScreenCallback::OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply,
    MessageOption &option)
{
    auto descriptorToken = data.ReadInterfaceToken();
    if (descriptorToken != GetDescriptor()) {
        ANS_LOGE("Remote descriptor not the same as local descriptor.");
        return ScreenLock::E_SCREENLOCK_TRANSACT_ERROR;
    }
    if (IPCSkeleton::GetCallingAppUid() != FOUNDATION_UID) {
        ANS_LOGE("Callback caller is not the screenlock service.");
        return ScreenLock::E_SCREENLOCK_TRANSACT_ERROR;
    }
    switch (code) {
        case ScreenLock::ScreenLockCallbackInterface::ON_CALLBACK: {
            int32_t screenLockResult = 0;
            if (!data.ReadInt32(screenLockResult)) {
                ANS_LOGE("Read screen lock result failed.");
                return ScreenLock::E_SCREENLOCK_READ_PARCEL_ERROR;
            }
            OnCallBack(screenLockResult);
            break;
        }
        default:
            return OHOS::UNKNOWN_TRANSACTION;
    }
    return OHOS::NO_ERROR;
}

void UnlockScreenCallback::OnCallBack(int32_t screenLockResult)
{
    ANS_LOGI("Unlock Screen result: %{public}d", screenLockResult);
    if (screenLockResult == ScreenLock::ScreenChange::SCREEN_SUCC) {
        OperationService::GetInstance().TriggerOperation(eventId_);
    } else {
        AnalyticsUtil::GetInstance().SendEventReport(0, -1, "unlock screen failed");
        AnalyticsUtil::GetInstance().SendHaReport(MODIFY_ERROR_EVENT_CODE, -1, BRANCH7_ID,
            "unlock screen failed");
        OperationService::GetInstance().RemoveOperation(eventId_);
    }
}
#endif

bool IsPublishedByNonSystemApp(const sptr<NotificationRequest> &request)
{
    if (request == nullptr) {
        return false;
    }
    std::shared_ptr<AAFwk::WantParams> extendInfo = request->GetExtendInfo();
    if (extendInfo == nullptr) {
        return false;
    }
    auto boolean = AAFwk::IBoolean::Query(extendInfo->GetParam(EXTENDINFO_PUBLISH_BY_NON_SYSTEM_APP));
    return boolean != nullptr && AAFwk::Boolean::Unbox(boolean);
}

int32_t LaunchJumpTarget(const OperationInfo &operationInfo)
{
    if (operationInfo.triggerWantAgent) {
        if (operationInfo.wantAgent == nullptr) {
            ANS_LOGE("Check wantAgent is null.");
            return ERR_ANS_INNER_INVALID_PARAM;
        }
        // Trigger the want agent as its creator, the same way as a local notification click does.
        std::shared_ptr<AAFwk::Want> want = std::make_shared<AAFwk::Want>();
        AbilityRuntime::WantAgent::TriggerInfo triggerInfo("", nullptr, want, 0);
        sptr<AbilityRuntime::WantAgent::CompletedDispatcher> data;
        return AbilityRuntime::WantAgent::WantAgentHelper::TriggerWantAgent(
            operationInfo.wantAgent, nullptr, triggerInfo, data, nullptr);
    }
    return IN_PROCESS_CALL(AAFwk::AbilityManagerClient::GetInstance()->StartAbility(operationInfo.want));
}

OperationService& OperationService::GetInstance()
{
    static OperationService operationService;
    return operationService;
}

void OperationService::AddOperation(OperationInfo operationInfo)
{
    std::lock_guard<ffrt::mutex> lock(operationMutex_);
    auto iter = operationInfoMaps_.find(operationInfo.eventId);
    if (iter != operationInfoMaps_.end()) {
        ANS_LOGW("OperationService operation exist %{public}s.", operationInfo.eventId.c_str());
        return;
    }
    ANS_LOGI("OperationService add operation %{public}s %{public}d.",
        operationInfo.eventId.c_str(), operationInfo.type);
    operationInfoMaps_[operationInfo.eventId] = operationInfo;
}

void OperationService::HandleScreenEvent()
{
    std::lock_guard<ffrt::mutex> lock(operationMutex_);
    for (auto iter = operationInfoMaps_.begin(); iter != operationInfoMaps_.end();) {
        ANS_LOGI("OperationService erase operation %{public}s %{public}d.",
            iter->second.eventId.c_str(), iter->second.type);
        iter = operationInfoMaps_.erase(iter);
    }
}

void OperationService::TriggerOperation(std::string eventId)
{
    std::lock_guard<ffrt::mutex> lock(operationMutex_);
    auto iter = operationInfoMaps_.find(eventId);
    if (iter == operationInfoMaps_.end()) {
        ANS_LOGW("Operation not exist %{public}s.", eventId.c_str());
        return;
    }
    if (iter->second.type == OperationType::DISTRIBUTE_OPERATION_JUMP) {
        auto ret = LaunchJumpTarget(iter->second);
        std::string errorReason = "pull up success";
        if (ret == ERR_OK) {
            AnalyticsUtil::GetInstance().OperationalReporting(iter->second.deviceTypeId,
                HaOperationType::COLLABORATE_JUMP, NotificationConstant::SlotType::LIVE_VIEW);
            AnalyticsUtil::GetInstance().SendHaReport(MODIFY_ERROR_EVENT_CODE,
                NotificationConstant::SlotType::LIVE_VIEW, BRANCH3_ID, errorReason, ANS_CUSTOMIZE_CODE);
        } else {
            AnalyticsUtil::GetInstance().SendEventReport(0, ret, "pull up failed");
        }
        AnalyticsUtil::GetInstance().SendHaReport(MODIFY_ERROR_EVENT_CODE, ret, BRANCH8_ID, errorReason);
        operationInfoMaps_.erase(iter);
        ANS_LOGI("StartAbility result:%{public}s %{public}d", eventId.c_str(), ret);
        return;
    }
}

void OperationService::RemoveOperation(std::string eventId)
{
    std::lock_guard<ffrt::mutex> lock(operationMutex_);
    auto iter = operationInfoMaps_.find(eventId);
    if (iter == operationInfoMaps_.end()) {
        ANS_LOGI("Operation not exist %{public}s.", eventId.c_str());
        return;
    }
    ANS_LOGI("OperationService timeout operation %{public}s %{public}d.",
        iter->second.eventId.c_str(), iter->second.type);
    operationInfoMaps_.erase(iter);
}
}
}
