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
#include "distributed_service.h"
#include "singleton.h"

#include <thread>
#include "notification_helper.h"
#include "distributed_client.h"
#include "request_box.h"
#include "state_box.h"
#include "in_process_call_wrapper.h"
#include "distributed_observer_service.h"
#include "os_account_manager.h"
#include "distributed_server.h"
#include "common_event_support.h"
#include "distributed_device_data.h"
#include "distributed_bundle_service.h"
#include "distributed_device_service.h"
#include "distributed_operation_service.h"
#include "distributed_publish_service.h"
#include "distributed_subscribe_service.h"
#include "bundle_resource_helper.h"
#include "distributed_liveview_all_scenarios_extension_wrapper.h"

namespace OHOS {
namespace Notification {

static const std::string DISTRIBUTED_LABEL = "ans_distributed";
static const std::string LABEL_PLACEHOLDER = "label";
static const int32_t OHOS_TYPE = 10;

namespace {
static const int32_t ADD_DEVICE_SLEEP_TIMES_MS = 1000;  // 1s
static const uint64_t SYNC_TASK_DELAY = 7 * 1000 * 1000;
// FFRT task_attr().delay() takes MICROSECONDS. 1000ms * 1000us/ms = 1,000,000us = 1s:
// the same wall-clock delay as the previous sleep_for(ADD_DEVICE_SLEEP_TIMES_MS).
static const uint64_t ADD_DEVICE_CONNECT_DELAY_US =
    static_cast<uint64_t>(ADD_DEVICE_SLEEP_TIMES_MS) * 1000;
#ifdef DISTRIBUTED_FEATURE_MASTER
static void EnsurePadSubscribedForMatch(const DistributedDeviceInfo& device)
{
    if (!device.IsPadOrPc() ||
        DistributedSubscribeService::GetInstance().HasSubscriber(device.deviceId_)) {
        return;
    }
    DistributedSubscribeService::GetInstance().SubscribeNotification(device);
}
#else
static void EnablePadDistributedSwitchOnFirstMatch(const DistributedDeviceInfo& device)
{
    std::vector<std::string> deviceTypes;
    ErrCode result = NotificationHelper::GetDistributedDevicelist(deviceTypes);
    if (result != ERR_OK) {
        ANS_LOGI("GetDistributedDevicelist fail %{public}d, try set", result);
    }
    result = NotificationHelper::UpdateDistributedDeviceList(
        DistributedDeviceService::DeviceTypeToTypeString(device.deviceType_));
    if (result != ERR_OK || deviceTypes.size() > 0) {
        return;
    }
    auto localDevice = DistributedDeviceService::GetInstance().GetLocalDevice();
    std::string localType = DistributedDeviceService::DeviceTypeToTypeString(localDevice.deviceType_);
    ANS_LOGI("Enable switch first matching");
    // AuthStatus followed phone And turn on distributed switch
    NotificationHelper::SetDistributedEnabled(localType, true);
    NotificationHelper::SetDistributedEnabledBySlot(
        NotificationConstant::SlotType::LIVE_VIEW, localType,
        localDevice.deviceType_ == DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD);
}
#endif
}

DistributedService& DistributedService::GetInstance()
{
    static DistributedService distributedService;
    return distributedService;
}

DistributedService::DistributedService() : serviceQueue_("ans_distributed")
{
    ANS_LOGI("Distributed service init successfully.");
}

std::string DistributedService::GetNotificationKey(const std::shared_ptr<Notification>& notification)
{
    if (notification == nullptr || notification->GetNotificationRequestPoint() == nullptr) {
        ANS_LOGE("notification or GetNotificationRequestPoint is nullptr");
        return "";
    }
    std::string notificationKey = notification->GetKey();
    if (notification->GetNotificationRequestPoint()->GetDistributedCollaborate()) {
        size_t pos = notificationKey.find(DISTRIBUTED_LABEL);
        if (pos != std::string::npos) {
            notificationKey.erase(pos, DISTRIBUTED_LABEL.length());
        }
    } else {
        notificationKey = DISTRIBUTED_LABEL + notificationKey;
    }
    return notificationKey;
}

int32_t DistributedService::InitService(const std::string &deviceId, uint16_t deviceType)
{
    DistributedDeviceService::GetInstance().InitLocalDevice(deviceId, deviceType);
    if (DistributedServer::GetInstance().InitServer(deviceId, deviceType) != 0) {
        ANS_LOGI("Distributed service init server failed.");
        return -1;
    }
    OberverService::GetInstance().Init(deviceType);
    return 0;
}

void DistributedService::DestroyService()
{
    isDestroyed_.store(true);
    serviceQueue_.SyncSubmit([&]() {
        ANS_LOGI("Start destory service.");
        DistributedClient::GetInstance().ReleaseClient();
        DistributedServer::GetInstance().ReleaseServer();
        OberverService::GetInstance().Destory();
#ifdef DISTRIBUTED_FEATURE_MASTER
        DISTRIBUTED_LIVEVIEW_ALL_SCENARIOS_EXTENTION_WRAPPER->UnSubscribeAllConnect();
        {
            std::lock_guard<ffrt::mutex> lock(peerResetMutex_);
            peerResetDevices_.clear();
            peerResettingDevices_.clear();
            peerResetDeviceGen_.clear();
        }
#endif
        DistributedSubscribeService::GetInstance().UnSubscribeAllNotification();
    });
}

void DistributedService::ConnectPeerDevice(DistributedDeviceInfo device)
{
    if (isDestroyed_.load()) {
        ANS_LOGI("Service is destroyed, skip ConnectPeerDevice.");
        return;
    }
    if (!DistributedDeviceService::GetInstance().CheckDeviceNeedSync(device.deviceId_)) {
        ANS_LOGI("ConnectPeerDevice device is failed.");
        return;
    }

    DistributedDeviceService::GetInstance().SyncDeviceMatch(device, MatchType::MATCH_SYN);
    DistributedDeviceService::GetInstance().IncreaseDeviceSyncCount(device.deviceId_);
    int32_t ret = serviceQueue_.Submit([this, device]() {
            if (isDestroyed_.load()) {
                return;
            }
            ConnectPeerDevice(device);
        },
        SYNC_TASK_DELAY, "sync");
    ANS_COND_DO_ERR(ret != ERR_OK, return, "DistributedService::ConnectPeerDevice: Submit task failed");
}

bool DistributedService::CheckCollaborationAbility(const DistributedDeviceInfo device, const std::string &extraData)
{
    if (extraData.empty() || !nlohmann::json::accept(extraData)) {
        return true;
    }

    auto local = DistributedDeviceService::GetInstance().GetLocalDevice();
    if (device.deviceType_ == DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH &&
        local.deviceType_ == DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE) {
        nlohmann::json jsonObject = nlohmann::json::parse(extraData, nullptr, false);
        if (jsonObject.is_null() || !jsonObject.is_object()) {
            ANS_LOGW("Invalid extra data");
            return true;
        }

        if (jsonObject.is_discarded()) {
            ANS_LOGW("Fail to parse extra data");
            return true;
        }

        const auto &jsonEnd = jsonObject.cend();
        if (jsonObject.find("OS_TYPE") == jsonEnd || !jsonObject.at("OS_TYPE").is_number()) {
            ANS_LOGW("Invalid extra data type.");
            return true;
        }
        int32_t osType = jsonObject.at("OS_TYPE").get<int32_t>();
        ANS_LOGI("Get extra data %{public}d %{public}s.", osType, StringAnonymous(device.deviceId_).c_str());
        return osType == OHOS_TYPE;
    }

    return true;
}

void DistributedService::AddDevice(DistributedDeviceInfo device, const std::string &extraData)
{
    int32_t ret = serviceQueue_.Submit([&, device, extraData]() {
        ANS_LOGI("Dans AddDevice %{public}s %{public}d, %{public}s.", StringAnonymous(device.deviceId_).c_str(),
            device.deviceType_, extraData.c_str());
        if (!CheckCollaborationAbility(device, extraData)) {
            ANS_LOGI("Dans not support peer %{public}s.", StringAnonymous(device.deviceId_).c_str());
            return;
        }
        DistributedDeviceInfo deviceItem = device;
        deviceItem.peerState_ = DeviceState::STATE_SYNC;
        DistributedDeviceService::GetInstance().AddDeviceInfo(deviceItem);
        if (device.IsPadOrPc() || DistributedDeviceService::GetInstance().IsLocalPadOrPC()) {
            ANS_LOGI("Dans wait peer %{public}s.", StringAnonymous(device.deviceId_).c_str());
            return;
        }
        // Delay linking to avoid bind failure, There is a delay in reporting of device online.
        // Unit of FFRT task_attr.delay is microseconds.
        int32_t delayRet = serviceQueue_.Submit([this, device]() { ConnectPeerDevice(device); },
            static_cast<uint64_t>(ADD_DEVICE_SLEEP_TIMES_MS) * 1000, "addDeviceConnect");
        ANS_COND_DO_ERR(delayRet != ERR_OK, return, "DistributedService::AddDevice: delayed Submit failed");
    });
    ANS_COND_DO_ERR(ret != ERR_OK, return, "DistributedService::AddDevice: Submit task failed");
}

void DistributedService::ReleaseDevice(const std::string &deviceId, uint16_t deviceType)
{
#ifdef DISTRIBUTED_FEATURE_MASTER
    {
        std::lock_guard<ffrt::mutex> lock(peerResetMutex_);
        peerResetDevices_.erase(deviceId);
        peerResettingDevices_.erase(deviceId);
        peerResetDeviceGen_.erase(deviceId);
    }
#endif
    std::function<void()> subscribeTask = std::bind([deviceId, deviceType]() {
        DistributedDeviceInfo device;
        if (!DistributedDeviceService::GetInstance().GetDeviceInfo(deviceId, device)) {
            ANS_LOGW("Dans bundle get device info failed %{public}s.", StringAnonymous(deviceId).c_str());
            return;
        }
        DistributedSubscribeService::GetInstance().UnSubscribeNotification(deviceId, deviceType);
        auto localDevice = DistributedDeviceService::GetInstance().GetLocalDevice();
        if (localDevice.deviceType_ == DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH) {
            ANS_LOGD("watch not delete notifications");
            return;
        }
        if (deviceType == DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE) {
            std::vector<std::string> hashcodes;
            NotificationHelper::RemoveDistributedNotifications(hashcodes,
                NotificationConstant::SlotType::SOCIAL_COMMUNICATION,
                NotificationConstant::DistributedDeleteType::DEVICE_ID,
                NotificationConstant::DISTRIBUTED_RELEASE_DELETE,
                device.udid_);
        }
    });
    int32_t ret = serviceQueue_.Submit(subscribeTask);
    ANS_COND_DO_ERR(ret != ERR_OK, return, "DistributedService::ReleaseDevice: Submit task failed");
}

#ifdef DISTRIBUTED_FEATURE_MASTER
void DistributedService::HandleStatusChange(const DeviceStatueChangeInfo& changeInfo)
{
    if (changeInfo.changeType == DeviceStatueChangeType::DEVICE_USING_ONLINE) {
        HandleDeviceUsingChange(changeInfo);
    }

    if (changeInfo.changeType == DeviceStatueChangeType::ALL_CONNECT_STATUS_CHANGE) {
        if (DistributedDeviceService::GetInstance().CheckNeedSubscribeAllConnect()) {
            DISTRIBUTED_LIVEVIEW_ALL_SCENARIOS_EXTENTION_WRAPPER->SubscribeAllConnect(false);
            DistributedDeviceService::GetInstance().SetSubscribeAllConnect(true);
        }
    }

    if (changeInfo.changeType == DeviceStatueChangeType::DEVICE_USING_CLOSE) {
        DistributedDeviceInfo device;
        if (!DistributedDeviceService::GetInstance().GetDeviceInfoByUdid(changeInfo.deviceId, device)) {
            ANS_LOGW("get deviceId err");
            return;
        }
        DistributedSubscribeService::GetInstance().UnSubscribeNotification(device.deviceId_,
            device.deviceType_, false);
        std::string deviceType = DistributedDeviceService::DeviceTypeToTypeString(device.deviceType_);
        if (!deviceType.empty()) {
            NotificationHelper::SetTargetDeviceAbility(deviceType, 0);
            auto ret = NotificationHelper::SetTargetDeviceBundleList(deviceType, device.udid_,
                BundleListOperationType::RELEASE_BUNDLES, std::vector<std::string>(), std::vector<std::string>());
            ANS_LOGI("Remove bundle %{public}s %{public}s %{public}d.", deviceType.c_str(),
                StringAnonymous(device.deviceId_).c_str(), ret);
        }

        DistributedClient::GetInstance().ReleaseDevice(device.deviceId_, device.deviceType_, false);
        DistributedDeviceService::GetInstance().ResetDeviceInfo(device.deviceId_, DeviceState::STATE_OFFLINE);
    }
    if (changeInfo.changeType == DeviceStatueChangeType::NOTIFICATION_ENABLE_CHANGE) {
        HandleSwitchChange(changeInfo);
    }
}

void DistributedService::HandleSwitchChange(const DeviceStatueChangeInfo &changeInfo)
{
    for (const auto& peer : DistributedDeviceService::GetInstance().GetDeviceList()) {
        // for master node, close switch only remove pc/pad collaborated notifictaion.
        if (changeInfo.deviceType != NotificationConstant::CURRENT_DEVICE_TYPE || !peer.second.IsPadOrPc() ||
            peer.second.peerState_ != DeviceState::STATE_ONLINE) {
            continue;
        }
        ANS_LOGI(
            "Remove from Device %{public}u %{public}s, notificationEnable: %{public}d, liveViewEnable: %{public}d.",
            peer.second.deviceType_, StringAnonymous(peer.second.deviceId_).c_str(),
            changeInfo.enableChange, changeInfo.liveViewChange);
        DistributedDeviceInfo deviceInfo = peer.second;
        if (!changeInfo.enableChange) {
            DistributedPublishService::GetInstance().RemoveAllDistributedNotifications(deviceInfo,
                NotificationConstant::DistributedDeleteType::EXCLUDE_ONE_SLOT,
                NotificationConstant::DISTRIBUTED_MASTER_ENABLE_CLOSE_DELETE,
                NotificationConstant::SlotType::LIVE_VIEW);
        }
        if (!changeInfo.liveViewChange) {
            DistributedPublishService::GetInstance().RemoveAllDistributedNotifications(deviceInfo,
                NotificationConstant::DistributedDeleteType::SLOT,
                NotificationConstant::DISTRIBUTED_MASTER_ENABLE_CLOSE_DELETE,
                NotificationConstant::SlotType::LIVE_VIEW);
        }
    }
}

#else
void DistributedService::HandleStatusChange(const DeviceStatueChangeInfo& changeInfo)
{
    if (DistributedDeviceService::GetInstance().IsLocalPadOrPC() &&
        changeInfo.changeType == DeviceStatueChangeType::ALL_CONNECT_STATUS_CHANGE) {
        DISTRIBUTED_LIVEVIEW_ALL_SCENARIOS_EXTENTION_WRAPPER->SubscribeAllConnect(true);
        DistributedDeviceService::GetInstance().SetSubscribeAllConnect(true);
    }

    // for slave node, collaborated switch only for pc/pad needs send to master node.
    if (changeInfo.changeType == DeviceStatueChangeType::NOTIFICATION_ENABLE_CHANGE &&
        (changeInfo.deviceType == NotificationConstant::PAD_DEVICE_TYPE ||
        changeInfo.deviceType == NotificationConstant::PC_DEVICE_TYPE)) {
        DistributedDeviceService::GetInstance().SyncDeviceStatus(DistributedDeviceService::STATE_TYPE_SWITCH,
            false, changeInfo.enableChange, changeInfo.liveViewChange);
    }

    if (changeInfo.changeType == DeviceStatueChangeType::DEVICE_USING_CLOSE) {
        DistributedDeviceInfo device;
        if (!DistributedDeviceService::GetInstance().GetDeviceInfoByNetworkId(changeInfo.deviceId, device)) {
            ANS_LOGW("get deviceId err");
            return;
        }
        std::vector<std::string> hashcodes;
        DistributedSubscribeService::GetInstance().UnSubscribeNotification(device.deviceId_,
            device.deviceType_, false);
        std::string deviceType = DistributedDeviceService::DeviceTypeToTypeString(device.deviceType_);
        NotificationHelper::SetTargetDeviceAbility(deviceType, 0);
        NotificationHelper::RemoveDistributedNotifications(hashcodes,
            NotificationConstant::SlotType::SOCIAL_COMMUNICATION,
            NotificationConstant::DistributedDeleteType::DEVICE_ID,
            NotificationConstant::DISTRIBUTED_RELEASE_DELETE, device.udid_);
        DistributedClient::GetInstance().ReleaseDevice(device.deviceId_, device.deviceType_, false);
        DistributedDeviceService::GetInstance().ResetDeviceInfo(device.deviceId_, DeviceState::STATE_OFFLINE);
        NotificationHelper::SetDeviceDistributedBundleList(DistributedBundleChangeType::END_DEVICE_CONNECT, {});
    }
}
#endif

void DistributedService::DeviceStatusChange(const DeviceStatueChangeInfo& changeInfo)
{
    std::function<void()> task = std::bind([&, changeInfo]() {
        ANS_LOGI("Device change %{public}d %{public}d %{public}d", changeInfo.changeType,
            changeInfo.enableChange, changeInfo.liveViewChange);
        HandleStatusChange(changeInfo);
    });
    int32_t ret = serviceQueue_.Submit(task);
    ANS_COND_DO_ERR(ret != ERR_OK, return, "DistributedService::DeviceStatusChange: Submit task failed");
}

void DistributedService::OnCanceled(const std::shared_ptr<Notification>& notification,
    const DistributedDeviceInfo& peerDevice)
{
    if (notification == nullptr || notification->GetNotificationRequestPoint() == nullptr) {
        ANS_LOGE("notification or GetNotificationRequestPoint is nullptr");
        return;
    }
    std::string notificationKey = GetNotificationKey(notification);
    auto slotType = notification->GetNotificationRequestPoint()->GetSlotType();
    std::function<void()> task = std::bind([peerDevice, notificationKey, slotType]() {
        DistributedPublishService::GetInstance().OnRemoveNotification(peerDevice,
            notificationKey, slotType);
    });
    int32_t ret = serviceQueue_.Submit(task);
    ANS_COND_DO_ERR(ret != ERR_OK, return, "DistributedService::OnCanceled: Submit task failed");
}

void DistributedService::OnBatchCanceled(const std::vector<std::shared_ptr<Notification>>& notifications,
    const DistributedDeviceInfo& peerDevice)
{
    std::ostringstream keysStream;
    std::ostringstream slotTypesStream;
    for (auto notification : notifications) {
        if (notification == nullptr || notification->GetNotificationRequestPoint() == nullptr) {
            ANS_LOGE("notification or GetNotificationRequestPoint is nullptr");
            continue;
        }
        keysStream << GetNotificationKey(notification) << ' ';
        slotTypesStream << std::to_string(notification->GetNotificationRequestPoint()->GetSlotType()) << ' ';
    }
    std::string notificationKeys = keysStream.str();
    std::string slotTypes = slotTypesStream.str();
    std::function<void()> task = std::bind([peerDevice, notificationKeys, slotTypes]() {
        DistributedPublishService::GetInstance().OnRemoveNotifications(peerDevice,
            notificationKeys, slotTypes);
    });
    int32_t ret = serviceQueue_.Submit(task);
    ANS_COND_DO_ERR(ret != ERR_OK, return, "DistributedService::OnBatchCanceled: Submit task failed");
}

void DistributedService::OnApplicationInfnChanged(
    const std::shared_ptr<NotificationApplicationChangeInfo>& applicationChangeInfo)
{
    std::function<void()> task = std::bind([applicationChangeInfo]() {
        if (applicationChangeInfo == nullptr) {
            ANS_LOGE("Change info is null.");
            return;
        }
        ANS_LOGI("On application info change: %{public}s.", applicationChangeInfo->Dump().c_str());
        DistributedBundleService::GetInstance().HandleLocalApplicationChanged(applicationChangeInfo);
    });
    int32_t ret = serviceQueue_.Submit(task);
    ANS_COND_DO_ERR(ret != ERR_OK, return, "DistributedService::OnApplicationInfnChanged: Submit task failed");
}

#ifdef DISTRIBUTED_FEATURE_MASTER
int32_t DistributedService::OnOperationResponse(const std::shared_ptr<NotificationOperationInfo> & operationInfo,
    const DistributedDeviceInfo& device)
{
    return ERR_OK;
}

void DistributedService::OnConsumed(const std::shared_ptr<Notification> &request,
    const DistributedDeviceInfo& peerDevice)
{
    std::function<void()> task = std::bind([request, peerDevice, this]() {
        if (request == nullptr) {
            ANS_LOGE("DistributedService::OnConsumed: null request");
            return;
        }
        if (!CheckDeviceReminderFlagsExist(request, peerDevice)) {
            return;
        }
        DistributedPublishService::GetInstance().SendNotifictionRequest(request, peerDevice);
    });
    int32_t ret = serviceQueue_.Submit(task);
    ANS_COND_DO_ERR(ret != ERR_OK, return, "DistributedService::OnConsumed: Submit task failed");
}

void DistributedService::HandleDeviceUsingChange(const DeviceStatueChangeInfo& changeInfo)
{
    DistributedDeviceInfo device;
    if (!DistributedDeviceService::GetInstance().GetDeviceInfoByUdid(changeInfo.deviceId, device)) {
        return;
    }
    DistributedDeviceService::GetInstance().SetDeviceSyncData(device.deviceId_,
        DistributedDeviceService::DEVICE_USAGE, true);
    if (!DistributedDeviceService::GetInstance().IsSubscribeAllConnect()) {
        DISTRIBUTED_LIVEVIEW_ALL_SCENARIOS_EXTENTION_WRAPPER->SubscribeAllConnect(false);
        DistributedDeviceService::GetInstance().SetSubscribeAllConnect(true);
    }
    // sync to peer device
    DistributedDeviceService::GetInstance().SetDeviceState(device.deviceId_, DeviceState::STATE_SYNC);
    ConnectPeerDevice(device);
}

bool DistributedService::CheckDeviceReminderFlagsExist(const std::shared_ptr<Notification> &request,
    const DistributedDeviceInfo& peerDevice)
{
    if (request == nullptr || request->GetNotificationRequestPoint() == nullptr) {
        ANS_LOGE("CheckDeviceReminderFlagsExist request or notification request point is null");
        return false;
    }
    std::string deviceType = DistributedDeviceService::DeviceTypeToTypeString(peerDevice.deviceType_);
    sptr<NotificationRequest> requestPoint = request->GetNotificationRequestPoint();
    auto flagsMap = requestPoint->GetDeviceFlags();
    if (flagsMap == nullptr || flagsMap->size() <= 0) {
        return false;
    }
    auto flagIter = flagsMap->find(deviceType);
    if (flagIter != flagsMap->end() && flagIter->second != nullptr) {
        return true;
    }
    return false;
}

#else
void DistributedService::OnConsumed(const std::shared_ptr<Notification> &request,
    const DistributedDeviceInfo& peerDevice)
{
    return;
}

int32_t DistributedService::OnOperationResponse(const std::shared_ptr<NotificationOperationInfo> & operationInfo,
    const DistributedDeviceInfo& device)
{
    return DistributedOperationService::GetInstance().OnOperationResponse(operationInfo, device);
}

void DistributedService::SyncDeviceStatus(int32_t status)
{
    std::function<void()> task = std::bind([&, status]() {
        DistributedDeviceService::GetInstance().SyncDeviceStatus(DistributedDeviceService::STATE_TYPE_LOCKSCREEN,
            status, false, false);
    });
    int32_t ret = serviceQueue_.Submit(task);
    ANS_COND_DO_ERR(ret != ERR_OK, return, "DistributedService::SyncDeviceStatus: Submit task failed");
}

void DistributedService::SyncInstalledBundle(const std::string& bundleName, bool isAdd)
{
    int32_t userId = DistributedSubscribeService::GetCurrentActiveUserId();
    std::function<void()> task = std::bind([&, userId, bundleName, isAdd]() {
        std::vector<std::pair<std::string, std::string>> bundles;
        auto localDevice = DistributedDeviceService::GetInstance().GetLocalDevice();
        auto peerDevices = DistributedDeviceService::GetInstance().GetDeviceList();
        bool isPad = DistributedDeviceService::GetInstance().IsLocalPadOrPC();
        if (isAdd) {
            if (DelayedSingleton<BundleResourceHelper>::GetInstance()->CheckSystemApp(bundleName, userId)) {
                ANS_LOGI("Bundle no sycn %{public}d %{public}s.", userId, bundleName.c_str());
                return;
            }
            AppExecFwk::BundleResourceInfo resourceInfo;
            if (DelayedSingleton<BundleResourceHelper>::GetInstance()->GetBundleInfo(bundleName, resourceInfo)
                != ERR_OK) {
                ANS_LOGW("Dans get bundle failed %{public}s.", bundleName.c_str());
                return;
            }
            bundles.push_back({bundleName, resourceInfo.label});
        } else {
            AppExecFwk::BundleInfo bundleInfo;
            if (DelayedSingleton<BundleResourceHelper>::GetInstance()->GetBundleInfoV9(bundleName,
                userId, bundleInfo) == ERR_OK) {
                ANS_LOGI("Sync same bundle %{public}d %{public}s.", bundleInfo.applicationInfo.appUid,
                    bundleName.c_str());
                return;
            }
            bundles.push_back({bundleName, LABEL_PLACEHOLDER});
        }
        int32_t syncType = isAdd ? BundleListOperationType::ADD_BUNDLES : BundleListOperationType::REMOVE_BUNDLES;
        for (auto& device : peerDevices) {
            if (isPad && device.second.peerState_ != DeviceState::STATE_ONLINE) {
                ANS_LOGI("DeviceState bundle %{public}d %{public}d %{public}s.", syncType, device.second.deviceType_,
                    StringAnonymous(device.second.deviceId_).c_str());
                continue;
            }
            DistributedBundleService::GetInstance().SendInstalledBundles(device.second, localDevice.deviceId_,
                bundles, syncType);
        }
        ANS_LOGI("Sync bundle %{public}d %{public}s %{public}zu.", syncType, bundleName.c_str(), peerDevices.size());
    });
    int32_t ret = serviceQueue_.Submit(task);
    ANS_COND_DO_ERR(ret != ERR_OK, return, "DistributedService::SyncInstalledBundle: Submit task failed");
}
#endif

void DistributedService::HandleMatchSync(const std::shared_ptr<TlvBox>& boxMessage)
{
    DistributedDeviceInfo peerDevice;
    NotifticationMatchBox matchBox = NotifticationMatchBox(boxMessage);
    if (!matchBox.GetLocalDeviceId(peerDevice.deviceId_)) {
        ANS_LOGI("Dans handle match device id failed.");
        return;
    }
    int32_t matchType = 0;
    if (!matchBox.GetMatchType(matchType)) {
        ANS_LOGI("Dans handle match sync failed.");
        return;
    }
    if (matchType != MatchType::MATCH_SYN && matchType != MatchType::MATCH_ACK) {
        ANS_LOGW("Dans invalid match type %{public}d %{public}s.", matchType,
            StringAnonymous(peerDevice.deviceId_).c_str());
        return;
    }
    int32_t abilityId = 0;
    matchBox.GetLocalAbility(abilityId);
    ANS_LOGI("Device match %{public}d %{public}d, %{public}s.", matchType, abilityId,
        StringAnonymous(peerDevice.deviceId_).c_str());
    DistributedDeviceInfo device;
    if (!DistributedDeviceService::GetInstance().GetDeviceInfo(peerDevice.deviceId_, device)) {
        return;
    }
    std::string deviceType = DistributedDeviceService::DeviceTypeToTypeString(device.deviceType_);
    DistributedDeviceService::GetInstance().SetDeviceAbility(device.deviceId_, abilityId);
    NotificationHelper::SetTargetDeviceAbility(deviceType, abilityId);
    HandleMatchByType(matchType, device);
}

#ifdef DISTRIBUTED_FEATURE_MASTER
void DistributedService::HandleMatchByType(const int32_t matchType, const DistributedDeviceInfo& device)
{
    if (matchType != MatchType::MATCH_SYN && matchType != MatchType::MATCH_ACK) {
        ANS_LOGW("Dans invalid match type %{public}d %{public}s.", matchType,
            StringAnonymous(device.deviceId_).c_str());
        return;
    }
    TryResetPeerNotifications(device);
    if (matchType == MatchType::MATCH_SYN) {
        EnsurePadSubscribedForMatch(device);
        DistributedDeviceService::GetInstance().SyncDeviceMatch(device, MatchType::MATCH_ACK);
        DistributedPublishService::GetInstance().SyncLiveViewNotification(device, true);
    } else if (matchType == MatchType::MATCH_ACK) {
        DistributedSubscribeService::GetInstance().SubscribeNotification(device);
        DistributedPublishService::GetInstance().SyncLiveViewNotification(device, false);
    }
}

void DistributedService::TryResetPeerNotifications(const DistributedDeviceInfo& device)
{
    bool needReset = false;
    uint64_t generation = 0;
    {
        std::lock_guard<ffrt::mutex> lock(peerResetMutex_);
        if (!isDestroyed_.load() &&
            peerResetDevices_.count(device.deviceId_) == 0 &&
            peerResettingDevices_.count(device.deviceId_) == 0) {
            needReset = true;
            generation = ++peerResetGeneration_;
            peerResetDeviceGen_[device.deviceId_] = generation;
            peerResettingDevices_.insert(device.deviceId_);
        }
    }
    if (!needReset) {
        return;
    }
    ANS_LOGI("Dans reset peer stale notifications %{public}s.", StringAnonymous(device.deviceId_).c_str());
    std::string deviceId = device.deviceId_;
    DistributedPublishService::GetInstance().RemoveAllDistributedNotifications(device,
        NotificationConstant::DistributedDeleteType::EXCLUDE_ONE_SLOT,
        NotificationConstant::DISTRIBUTED_RELEASE_DELETE,
        NotificationConstant::SlotType::LIVE_VIEW,
        [this, deviceId, generation](int32_t result) {
            std::lock_guard<ffrt::mutex> lock(peerResetMutex_);
            if (isDestroyed_.load()) {
                return;
            }
            auto iter = peerResetDeviceGen_.find(deviceId);
            if (iter == peerResetDeviceGen_.end() || iter->second != generation) {
                return;
            }
            peerResettingDevices_.erase(deviceId);
            if (result != ERR_OK) {
                ANS_LOGW("Dans reset send failed %{public}s %{public}d.",
                    StringAnonymous(deviceId).c_str(), result);
                return;
            }
            peerResetDevices_.insert(deviceId);
        });
}

#else
void DistributedService::HandleMatchByType(const int32_t matchType, const DistributedDeviceInfo& device)
{
    if (matchType != MatchType::MATCH_SYN && matchType != MatchType::MATCH_ACK) {
        ANS_LOGW("Dans invalid match type %{public}d %{public}s.", matchType,
            StringAnonymous(device.deviceId_).c_str());
        return;
    }
    if (DistributedDeviceService::GetInstance().IsLocalPadOrPC()) {
        if (matchType == MatchType::MATCH_SYN) {
            DistributedSubscribeService::GetInstance().SubscribeNotification(device);
            EnablePadDistributedSwitchOnFirstMatch(device);
            DistributedDeviceService::GetInstance().InitCurrentDeviceStatus();
            DistributedBundleService::GetInstance().SyncInstalledBundles(device, true);
            DistributedDeviceService::GetInstance().SyncDeviceMatch(device, MatchType::MATCH_ACK);
            if (!DistributedDeviceService::GetInstance().IsSubscribeAllConnect()) {
                DISTRIBUTED_LIVEVIEW_ALL_SCENARIOS_EXTENTION_WRAPPER->SubscribeAllConnect(true);
                DistributedDeviceService::GetInstance().SetSubscribeAllConnect(true);
            }
            return;
        }
    }

    if (matchType == MatchType::MATCH_SYN) {
        DistributedDeviceService::GetInstance().SyncDeviceMatch(device, MatchType::MATCH_ACK);
    } else if (matchType == MatchType::MATCH_ACK) {
        DistributedDeviceService::GetInstance().InitCurrentDeviceStatus();
        DistributedSubscribeService::GetInstance().SubscribeNotification(device);
    }
}
#endif

#ifndef DISTRIBUTED_FEATURE_MASTER
void DistributedService::RecoverPadSubscriptionBeforeSync(int32_t type)
{
    if (type != NotificationEventType::PUBLISH_NOTIFICATION &&
        type != NotificationEventType::SYNC_NOTIFICATION &&
        type != NotificationEventType::REMOVE_NOTIFICATION &&
        type != NotificationEventType::REMOVE_ALL_NOTIFICATIONS) {
        return;
    }
    if (!DistributedDeviceService::GetInstance().IsLocalPadOrPC()) {
        return;
    }
    std::map<std::string, DistributedDeviceInfo> peerDevices;
    DistributedDeviceService::GetInstance().GetDeviceList(peerDevices);
    for (const auto& peer : peerDevices) {
        if (peer.second.deviceType_ != DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE ||
            (peer.second.peerState_ != DeviceState::STATE_SYNC &&
            peer.second.peerState_ != DeviceState::STATE_ONLINE) ||
            DistributedSubscribeService::GetInstance().HasSubscriber(peer.second.deviceId_)) {
            continue;
        }
        ANS_LOGI("Dans recover pad subscription before sync %{public}s.",
            StringAnonymous(peer.second.deviceId_).c_str());
        DistributedSubscribeService::GetInstance().SubscribeNotification(peer.second);
    }
}
#endif

void DistributedService::OnHandleMsg(std::shared_ptr<TlvBox>& box)
{
    if (box == nullptr) {
        return;
    }
    std::function<void()> task = std::bind([&, box]() {
        int32_t type;
        if (!box->GetMessageType(type)) {
            ANS_LOGW("Dans invalid message type failed.");
            return;
        }
        ANS_LOGI("Dans handle message type %{public}d.", type);
#ifndef DISTRIBUTED_FEATURE_MASTER
        RecoverPadSubscriptionBeforeSync(type);
#endif
        switch (type) {
            case NotificationEventType::NOTIFICATION_MATCH_SYNC:
                HandleMatchSync(box);
                break;
            case NotificationEventType::REMOVE_NOTIFICATION:
                DistributedPublishService::GetInstance().RemoveNotification(box);
                break;
            case NotificationEventType::REMOVE_ALL_NOTIFICATIONS:
                DistributedPublishService::GetInstance().RemoveNotifications(box);
                break;
            case NotificationEventType::NOTIFICATION_RESPONSE_SYNC:
            case NotificationEventType::NOTIFICATION_RESPONSE_REPLY_SYNC:
                DistributedOperationService::GetInstance().HandleNotificationOperation(box);
                break;
            case NotificationEventType::APPLICATION_INFO_SYNC:
                DistributedBundleService::GetInstance().HandleRemoteApplicationChanged(box);
                break;
#ifdef DISTRIBUTED_FEATURE_MASTER
            case NotificationEventType::NOTIFICATION_STATE_SYNC:
                DistributedDeviceService::GetInstance().SetDeviceStatus(box);
                break;
            case NotificationEventType::INSTALLED_BUNDLE_SYNC:
                DistributedBundleService::GetInstance().SetDeviceBundleList(box);
                break;
#else
            case NotificationEventType::PUBLISH_NOTIFICATION:
                DistributedPublishService::GetInstance().PublishNotification(box);
                break;
            case NotificationEventType::SYNC_NOTIFICATION:
                DistributedPublishService::GetInstance().PublishSynchronousLiveView(box);
                break;
            case NotificationEventType::REMOVE_ALL_DISTRIBUTED_NOTIFICATIONS:
                DistributedPublishService::GetInstance().RemoveAllDistributedNotifications(box);
                break;
#endif
            default:
                break;
        }
    });
    int32_t ret = serviceQueue_.Submit(task);
    ANS_COND_DO_ERR(ret != ERR_OK, return, "DistributedService::OnHandleMsg: Submit task failed");
}

void DistributedService::OnReceiveMsg(const void *data, uint32_t dataLen)
{
    if (!TlvBox::CheckMessageCRC((const unsigned char*)data, dataLen)) {
        ANS_LOGW("Dans check message crc failed.");
        return;
    }
    std::shared_ptr<TlvBox> box = std::make_shared<TlvBox>();
    if (!box->Parse((const unsigned char*)data, dataLen - sizeof(uint32_t))) {
        ANS_LOGW("Dans parse message failed.");
        return;
    }
    OnHandleMsg(box);
}
}
}
