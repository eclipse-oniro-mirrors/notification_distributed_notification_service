/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "distributed_device_status.h"

#include "distributed_data_define.h"
#ifdef ALL_SCENARIO_COLLABORATION
#include "distributed_extension_service.h"
#endif
#include "ans_service_errors.h"
#include "notification_subscriber_manager.h"

namespace OHOS {
namespace Notification {
namespace {
const static std::string WEARABLE = "wearable";
const static std::string LITEWEARABLE = "liteWearable";
}

DistributedDeviceStatus::DistributedDeviceStatus() = default;

DistributedDeviceStatus::~DistributedDeviceStatus() = default;

ErrCode DistributedDeviceStatus::SetDeviceStatus(const std::string &deviceType, const uint32_t status,
    const uint32_t controlFlag)
{
    std::lock_guard<ffrt::mutex> lock(mapLock_);
    uint32_t oldStatus = deviceStatus_.ReadVal(deviceType);
    for (uint32_t i = 0; i < STATUS_SIZE; i++) {
        if (((1 << i) & controlFlag) && ((1 << i) & status)) {
            oldStatus |= (1 << i);
        }
        if (((1 << i) & controlFlag) && !((1 << i) & status)) {
            oldStatus &= ~(1 << i);
        }
    }
    if (deviceType == LITEWEARABLE) {
        uint32_t wearableStatus = deviceStatus_.ReadVal(WEARABLE);
        for (uint32_t i = 0; i < STATUS_SIZE; i++) {
            if (((1 << i) & controlFlag) && ((1 << i) & status)) {
                wearableStatus |= (1 << i);
            }
            if (((1 << i) & controlFlag) && !((1 << i) & status)) {
                wearableStatus &= ~(1 << i);
            }
        }
        deviceStatus_.EnsureInsert(WEARABLE, wearableStatus);
        ANS_LOGI("liteWearStat:%{public}u", wearableStatus);
    }
    deviceStatus_.EnsureInsert(deviceType, oldStatus);

    if (deviceType == NotificationConstant::CURRENT_DEVICE_TYPE) {
        uint32_t watchState = oldStatus & (1 << DistributedDeviceStatus::OWNER_FLAG);
        NotificationSubscriberManager::GetInstance()->NotifyEnabledWatchChanged(watchState);
    }

    ANS_LOGI("devStUpdate %{public}s %{public}u %{public}u", deviceType.c_str(), oldStatus, status);
    return ERR_OK;
}

void ChangeStatus(DeviceStatus& device, const std::string &deviceType, const uint32_t status,
    const uint32_t controlFlag, int32_t userId)
{
    uint32_t beforeStatus = device.status;
    if ((1 << DistributedDeviceStatus::USERID_FLAG) & controlFlag) {
        device.userId = userId;
    }
    for (uint32_t i = 0; i < DistributedDeviceStatus::STATUS_SIZE; i++) {
        if (((1 << i) & controlFlag) && ((1 << i) & status)) {
            device.status |= (1 << i);
        }
        if (((1 << i) & controlFlag) && !((1 << i) & status)) {
            device.status &= ~(1 << i);
        }
    }

#ifdef ALL_SCENARIO_COLLABORATION
    if (deviceType == NotificationConstant::PAD_DEVICE_TYPE ||
        deviceType == NotificationConstant::PC_DEVICE_TYPE) {
        DeviceStatueChangeInfo changeInfo;
        changeInfo.deviceId = device.deviceId;
        if (((1 << DistributedDeviceStatus::USING_FLAG) & controlFlag) &&
            ((1 << DistributedDeviceStatus::USING_FLAG) & device.status)) {
            changeInfo.changeType = DeviceStatueChangeType::DEVICE_USING_ONLINE;
            DistributedExtensionService::GetInstance().DeviceStatusChange(changeInfo);
            ANS_LOGI("notify %{public}s %{public}s using change.", device.deviceType.c_str(),
                StringAnonymous(device.deviceId).c_str());
        } else if (((1 << DistributedDeviceStatus::USING_FLAG) & controlFlag) &&
            ((1 << DistributedDeviceStatus::USING_FLAG) & device.status) == 0) {
            changeInfo.changeType = DeviceStatueChangeType::DEVICE_USING_CLOSE;
            DistributedExtensionService::GetInstance().DeviceStatusChange(changeInfo);
        }
    }
#endif

    ANS_LOGI("update %{public}s %{public}s %{public}d status %{public}d %{public}u %{public}u",
        device.deviceType.c_str(), StringAnonymous(device.deviceId).c_str(), userId, controlFlag,
        beforeStatus, device.status);
}

ErrCode DistributedDeviceStatus::SetDeviceStatus(const std::string &deviceType, const uint32_t status,
    const uint32_t controlFlag, const std::string deviceId, int32_t userId)
{
    bool existFlag = false;
    std::string deviceStatusId = deviceId;
    uint32_t finalStatus = 0;
    bool allConnect = ((1 << NETWORKID_FLAG) & controlFlag);
#ifdef ALL_SCENARIO_COLLABORATION
    if (allConnect) {
        if (deviceType == NotificationConstant::SLAVE_DEVICE_TYPE) {
            DeviceStatueChangeInfo changeInfo;
            changeInfo.deviceId = deviceId;
            changeInfo.changeType = DeviceStatueChangeType::DEVICE_USING_CLOSE;
            DistributedExtensionService::GetInstance().DeviceStatusChange(changeInfo);
            ANS_LOGI("notify %{public}s network change.", StringAnonymous(deviceId).c_str());
            return ERR_OK;
        }
        std::string udid;
        if (DistributedExtensionService::GetInstance().TransDeviceIdToUdid(deviceId, udid) != ERR_OK) {
            ANS_LOGI("Get udid failed %{public}s %{public}s", deviceType.c_str(),
                StringAnonymous(deviceStatusId).c_str());
            return ERR_ANS_INNER_TASK_ERR;
        }
        deviceStatusId = udid;
    }
#endif

    std::lock_guard<ffrt::mutex> lock(mapLock_);
    for (auto device = deviceInfo_.begin(); device != deviceInfo_.end(); device++) {
        if (device->deviceType != deviceType || device->deviceId != deviceStatusId) {
            continue;
        }

        if (allConnect && ((1 << DistributedDeviceStatus::USING_FLAG) & device->status) == 0) {
            ANS_LOGI("No change %{public}s %{public}s", deviceType.c_str(), StringAnonymous(deviceStatusId).c_str());
            continue;
        }
        ChangeStatus(*device, deviceType, status, controlFlag, userId);
        ANS_LOGI("update sttuas %{public}s %{public}u", StringAnonymous(device->deviceId).c_str(), device->status);
        existFlag = true;
        break;
    }

    // for allconnect release device
    if (allConnect) {
        ANS_LOGI("Not need %{public}s %{public}s", deviceType.c_str(), StringAnonymous(deviceStatusId).c_str());
        return ERR_OK;
    }

    if (!existFlag) {
        deviceInfo_.emplace_back(DeviceStatus(deviceType, deviceStatusId));
        ChangeStatus(deviceInfo_.back(), deviceType, status, controlFlag, userId);
        ANS_LOGI("Add device %{public}s %{public}s", deviceType.c_str(), StringAnonymous(deviceStatusId).c_str());
    }
    return ERR_OK;
}

uint32_t DistributedDeviceStatus::GetDeviceStatus(const std::string &deviceType)
{
    std::lock_guard<ffrt::mutex> lock(mapLock_);
    return deviceStatus_.ReadVal(deviceType);
}

DeviceStatus DistributedDeviceStatus::GetMultiDeviceStatus(
    const std::string &deviceType, const uint32_t status)
{
    std::lock_guard<ffrt::mutex> lock(mapLock_);
    for (DeviceStatus device : deviceInfo_) {
        if (device.deviceType == deviceType && (device.status & status) == status) {
            return device;
        }
    }
    return DeviceStatus("", "");
}

bool DistributedDeviceStatus::IsDeviceUsing(const std::string &deviceType, const std::string &deviceId)
{
    std::lock_guard<ffrt::mutex> lock(mapLock_);
    for (const auto &device : deviceInfo_) {
        if (device.deviceType == deviceType && device.deviceId == deviceId &&
            (device.status & (1 << USING_FLAG)) != 0) {
            return true;
        }
    }
    return false;
}

bool DistributedDeviceStatus::RecoverUsingStatus(const std::string &deviceType, const std::string &deviceId,
    const std::function<void()> &onUsing)
{
    std::lock_guard<ffrt::mutex> lock(mapLock_);
    bool usingDevice = false;
    for (const auto &device : deviceInfo_) {
        if (device.deviceType == deviceType && device.deviceId == deviceId &&
            (device.status & (1 << USING_FLAG)) != 0) {
            usingDevice = true;
            break;
        }
    }
    if (usingDevice && onUsing != nullptr) {
        onUsing();
    }
    return usingDevice;
}
} // namespace Notification
} // namespace OHOS
