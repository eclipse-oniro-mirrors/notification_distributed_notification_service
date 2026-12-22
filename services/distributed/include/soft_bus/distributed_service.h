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

#ifndef BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_H
#define BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_H

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <unordered_set>

#include "ffrt_queue_impl.h"
#include "socket.h"
#include "distributed_subscriber.h"
#include "distributed_device_data.h"
#include "request_box.h"
#include "match_box.h"
#include "distributed_data_define.h"
#include "response_box.h"

namespace OHOS {
namespace Notification {

class DistributedService {
public:
    DistributedService();
    static DistributedService& GetInstance();
    void DestroyService();
    int32_t InitService(const std::string &deviceId, uint16_t deviceType);
    void AddDevice(DistributedDeviceInfo device, const std::string &extraData);
    void ReleaseDevice(const std::string &deviceId, uint16_t deviceType);
    void DeviceStatusChange(const DeviceStatueChangeInfo& changeInfo);
    void OnConsumed(const std::shared_ptr<Notification> &request,
        const DistributedDeviceInfo& device);
    void OnApplicationInfnChanged(const std::shared_ptr<NotificationApplicationChangeInfo>& applicationChangeInfo);
    int32_t OnOperationResponse(const std::shared_ptr<NotificationOperationInfo>& operationInfo,
        const DistributedDeviceInfo& device);
    void OnCanceled(const std::shared_ptr<Notification>& notification, const DistributedDeviceInfo& peerDevice);
    void OnBatchCanceled(const std::vector<std::shared_ptr<Notification>>& notifications,
        const DistributedDeviceInfo& peerDevice);
    void OnReceiveMsg(const void *data, uint32_t dataLen);
#ifdef DISTRIBUTED_FEATURE_MASTER
    void HandleDeviceUsingChange(const DeviceStatueChangeInfo& changeInfo);
    bool CheckDeviceReminderFlagsExist(const std::shared_ptr<Notification> &request,
        const DistributedDeviceInfo& peerDevice);
#else
    void SyncDeviceStatus(int32_t status);
    void SyncInstalledBundle(const std::string& bundleName, bool isAdd);
#endif
    std::string GetNotificationKey(const std::shared_ptr<Notification>& notification);
    constexpr static const char* WEARABLE_DEVICE_TYPE = "wearable";
    constexpr static const char* LITEWEARABLE_DEVICE_TYPE = "liteWearable";
    constexpr static const char* PAD_DEVICE_TYPE = "tablet";
    constexpr static const char* PC_DEVICE_TYPE = "2in1";
    constexpr static const char* PHONE_DEVICE_TYPE = "phone";
private:
    void OnHandleMsg(std::shared_ptr<TlvBox>& box);
    void ConnectPeerDevice(DistributedDeviceInfo device);
    void HandleStatusChange(const DeviceStatueChangeInfo& changeInfo);
    void HandleMatchSync(const std::shared_ptr<TlvBox>& boxMessage);
    void HandleMatchByType(const int32_t matchType, const DistributedDeviceInfo& device);
    bool CheckCollaborationAbility(const DistributedDeviceInfo device, const std::string &extraData);
#ifdef DISTRIBUTED_FEATURE_MASTER
    void HandleSwitchChange(const DeviceStatueChangeInfo &changeInfo);
    void TryResetPeerNotifications(const DistributedDeviceInfo& device);
#else
    void RecoverPadSubscriptionBeforeSync(int32_t type);
#endif

private:
    Infra::FfrtQueueImpl serviceQueue_;
    std::atomic<bool> isDestroyed_ {false};
#ifdef DISTRIBUTED_FEATURE_MASTER
    ffrt::mutex peerResetMutex_;
    uint64_t peerResetGeneration_ = 0;
    std::map<std::string, uint64_t> peerResetDeviceGen_;
    std::set<std::string> peerResetDevices_;
    std::set<std::string> peerResettingDevices_;
#endif
};
}
}
#endif // BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_H
