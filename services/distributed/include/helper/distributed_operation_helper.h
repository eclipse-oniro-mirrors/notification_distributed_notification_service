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

#ifndef BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_OPERATION_SERVICE_H
#define BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_OPERATION_SERVICE_H

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include "iremote_stub.h"
#include "ans_log_wrapper.h"
#include "ability_manager_client.h"
#include "power_mgr_client.h"
#include "notification_request.h"
#ifdef SCREENLOCK_MGR_ENABLE
#include "screenlock_callback_interface.h"
#endif
#include "notification_operation_info.h"
#include "ffrt.h"

namespace OHOS {
namespace Notification {

struct OperationInfo {
    int32_t deviceTypeId;
    OperationType type;
    std::string eventId;
    // When triggerWantAgent is true the jump launches wantAgent as its creator, otherwise want is started with
    // the service identity.
    bool triggerWantAgent {false};
    AAFwk::Want want;
    std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> wantAgent;
};

#ifdef SCREENLOCK_MGR_ENABLE
class UnlockScreenCallback : public IRemoteStub<ScreenLock::ScreenLockCallbackInterface> {
public:
    explicit UnlockScreenCallback(const std::string& eventId);
    ~UnlockScreenCallback() override;
    void OnCallBack(int32_t screenLockResult) override;
    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply,
        MessageOption &option) override;

private:
    std::string eventId_;
};
#endif

class OperationService {
public:
    static OperationService& GetInstance();
    void AddOperation(OperationInfo operationInfo);
    void HandleScreenEvent();
    void TriggerOperation(std::string eventId);
    void RemoveOperation(std::string eventId);

private:
    OperationService() = default;
    ~OperationService() = default;
    ffrt::mutex operationMutex_;
    std::map<std::string, OperationInfo> operationInfoMaps_;
};

/**
 * @brief Checks whether a notification was published by a non-system app through PublishNotificationByApp.
 *
 * @param request Indicates the notification request to check.
 * @return Returns true if the notification carries the flag, otherwise false.
 */
bool IsPublishedByNonSystemApp(const sptr<NotificationRequest> &request);

/**
 * @brief Launches the jump target stored in operationInfo.
 *
 * @param operationInfo Indicates the operation whose target is launched.
 * @return Returns the launch result.
 */
int32_t LaunchJumpTarget(const OperationInfo &operationInfo);
}
}
#endif // BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_OPERATION_SERVICE_H
