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

#include "distributeddeviceservice_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>

#include "distributed_device_service.h"

#include <memory>
#include <map>
#include <string>
#include <vector>

#include "match_box.h"
#include "state_box.h"
#include "tlv_box.h"

namespace OHOS {
namespace Notification {
namespace {
constexpr size_t MAX_STRING_LENGTH = 64;
constexpr size_t DEVICE_TEXT_LENGTH = 24;
constexpr size_t DEVICE_ID_LENGTH = 16;
constexpr size_t DEVICE_ID_SUFFIX_LENGTH = 8;
constexpr int32_t MAX_SYNC_RETRY = 5;
constexpr int32_t EXTRA_SYNC_RETRY_ALLOWANCE = 2;
constexpr int32_t READY_SYNC_COUNT = 4;

std::string ConsumeString(FuzzedDataProvider &fdp, size_t maxLength = MAX_STRING_LENGTH)
{
    return fdp.ConsumeRandomLengthString(maxLength);
}

std::string ConsumeNonEmptyString(FuzzedDataProvider &fdp, size_t maxLength = MAX_STRING_LENGTH)
{
    std::string value = ConsumeString(fdp, maxLength);
    if (value.empty()) {
        value = "seed_device";
    }
    return value;
}

uint16_t ConsumeKnownDeviceType(FuzzedDataProvider &fdp)
{
    static const std::vector<uint16_t> deviceTypes = {
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE,
        DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH,
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD,
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PC,
        DistributedHardware::DmDeviceType::DEVICE_TYPE_2IN1,
    };
    return deviceTypes[fdp.ConsumeIntegralInRange<size_t>(0, deviceTypes.size() - 1)];
}

std::map<std::string, DistributedDeviceInfo> &GetPeerDevices(DistributedDeviceService &service)
{
    return service.GetDeviceList();
}

DistributedDeviceInfo BuildDeviceInfo(FuzzedDataProvider &fdp, const std::string &deviceId, uint16_t deviceType)
{
    DistributedDeviceInfo device(deviceType, deviceId, ConsumeNonEmptyString(fdp, DEVICE_TEXT_LENGTH));
    device.udid_ = ConsumeNonEmptyString(fdp, DEVICE_TEXT_LENGTH);
    device.abilityId_ = fdp.ConsumeIntegral<int32_t>();
    device.peerState_ = fdp.ConsumeIntegralInRange<int32_t>(DeviceState::STATE_INIT, DeviceState::STATE_IDEL);
    device.connectedTry_ = fdp.ConsumeIntegralInRange<int32_t>(0, MAX_SYNC_RETRY + EXTRA_SYNC_RETRY_ALLOWANCE);
    device.deviceUsage = fdp.ConsumeBool();
    device.liveViewSync = fdp.ConsumeBool();
    device.iconSync = fdp.ConsumeBool();
    device.installedBundlesSync = fdp.ConsumeBool();
    return device;
}

void PrepareService(DistributedDeviceService &service, FuzzedDataProvider &fdp)
{
    auto &peerDevices = GetPeerDevices(service);
    peerDevices.clear();
    service.SetSubscribeAllConnect(false);
    service.InitLocalDevice(ConsumeNonEmptyString(fdp, DEVICE_TEXT_LENGTH), ConsumeKnownDeviceType(fdp));

    std::vector<uint16_t> peerTypes = {
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE,
        DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH,
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD,
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PC,
        DistributedHardware::DmDeviceType::DEVICE_TYPE_2IN1,
    };

    for (size_t index = 0; index < peerTypes.size(); ++index) {
        std::string deviceId =
            "peer_" + std::to_string(index) + "_" + ConsumeNonEmptyString(fdp, DEVICE_ID_SUFFIX_LENGTH);
        auto device = BuildDeviceInfo(fdp, deviceId, peerTypes[index]);
        peerDevices[deviceId] = device;
    }
}

void FuzzDeviceTypeToTypeString(FuzzedDataProvider &fdp)
{
    (void)DistributedDeviceService::DeviceTypeToTypeString(
        DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH);
    (void)DistributedDeviceService::DeviceTypeToTypeString(
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD);
    (void)DistributedDeviceService::DeviceTypeToTypeString(
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PC);
    (void)DistributedDeviceService::DeviceTypeToTypeString(
        DistributedHardware::DmDeviceType::DEVICE_TYPE_2IN1);
    (void)DistributedDeviceService::DeviceTypeToTypeString(
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE);
    (void)DistributedDeviceService::DeviceTypeToTypeString(fdp.ConsumeIntegral<uint16_t>());
}

void FuzzIsSyncFunctions(DistributedDeviceService &service)
{
    auto &peerDevices = GetPeerDevices(service);
    const std::string unknownId = "unknown_device";
    (void)service.IsSyncLiveView(unknownId, false);
    (void)service.IsSyncIcons(unknownId, true);
    (void)service.IsSyncInstalledBundle(unknownId, false);

    DistributedDeviceInfo pc(DistributedHardware::DmDeviceType::DEVICE_TYPE_PC, "pc_device", "pc_network");
    pc.peerState_ = DeviceState::STATE_ONLINE;
    peerDevices[pc.deviceId_] = pc;
    (void)service.IsSyncLiveView(pc.deviceId_, true);

    DistributedDeviceInfo twoInOne(DistributedHardware::DmDeviceType::DEVICE_TYPE_2IN1, "2in1_device",
        "2in1_network");
    twoInOne.peerState_ = DeviceState::STATE_ONLINE;
    peerDevices[twoInOne.deviceId_] = twoInOne;
    (void)service.IsSyncLiveView(twoInOne.deviceId_, false);

    DistributedDeviceInfo padNoUsage(DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD, "pad_no_usage",
        "pad_network_a");
    padNoUsage.peerState_ = DeviceState::STATE_ONLINE;
    padNoUsage.deviceUsage = false;
    peerDevices[padNoUsage.deviceId_] = padNoUsage;
    (void)service.IsSyncLiveView(padNoUsage.deviceId_, true);

    DistributedDeviceInfo padSync(DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD, "pad_sync", "pad_network_b");
    padSync.peerState_ = DeviceState::STATE_SYNC;
    padSync.deviceUsage = true;
    peerDevices[padSync.deviceId_] = padSync;
    (void)service.IsSyncLiveView(padSync.deviceId_, true);

    DistributedDeviceInfo padReady(DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD, "pad_ready", "pad_network_c");
    padReady.peerState_ = DeviceState::STATE_ONLINE;
    padReady.deviceUsage = true;
    padReady.liveViewSync = true;
    peerDevices[padReady.deviceId_] = padReady;
    (void)service.IsSyncLiveView(padReady.deviceId_, false);
    (void)service.IsSyncLiveView(padReady.deviceId_, true);

    DistributedDeviceInfo watch(DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH, "watch_device",
        "watch_network");
    watch.iconSync = true;
    peerDevices[watch.deviceId_] = watch;
    (void)service.IsSyncIcons(watch.deviceId_, false);
    (void)service.IsSyncIcons(watch.deviceId_, true);

    DistributedDeviceInfo phone(DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE, "phone_device",
        "phone_network");
    phone.installedBundlesSync = true;
    peerDevices[phone.deviceId_] = phone;
    (void)service.IsSyncIcons(phone.deviceId_, true);
    (void)service.IsSyncInstalledBundle(watch.deviceId_, true);
    (void)service.IsSyncInstalledBundle(phone.deviceId_, false);
    (void)service.IsSyncInstalledBundle(phone.deviceId_, true);
}

void FuzzSetDeviceSyncData(DistributedDeviceService &service)
{
    auto &peerDevices = GetPeerDevices(service);
    const std::string deviceId = "sync_target";
    DistributedDeviceInfo device(DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE, deviceId, "sync_network");
    peerDevices[deviceId] = device;

    service.SetDeviceSyncData("missing_sync_target", DistributedDeviceService::SYNC_BUNDLE_ICONS, true);
    service.SetDeviceSyncData(deviceId, DistributedDeviceService::SYNC_BUNDLE_ICONS, true);
    service.SetDeviceSyncData(deviceId, DistributedDeviceService::SYNC_LIVE_VIEW, true);
    service.SetDeviceSyncData(deviceId, DistributedDeviceService::SYNC_INSTALLED_BUNDLE, true);
    service.SetDeviceSyncData(deviceId, DistributedDeviceService::DEVICE_USAGE, true);
    service.SetDeviceSyncData(deviceId, -1, false);
}

void FuzzCommonDeviceOperations(DistributedDeviceService &service, FuzzedDataProvider &fdp)
{
    service.SetSubscribeAllConnect(fdp.ConsumeBool());
    (void)service.IsSubscribeAllConnect();
    (void)service.GetLocalDevice();
    (void)service.IsLocalPadOrPC();
    (void)service.IsReportDataByHa();
    (void)service.CheckNeedSubscribeAllConnect();

    DistributedDeviceInfo added(
        ConsumeKnownDeviceType(fdp), "added_device", ConsumeNonEmptyString(fdp, DEVICE_ID_LENGTH));
    added.udid_ = "added_udid";
    service.AddDeviceInfo(added);

    service.SetDeviceState("missing_state", DeviceState::STATE_ONLINE);
    service.SetDeviceAbility("missing_ability", fdp.ConsumeIntegral<int32_t>());
    (void)service.CheckDeviceExist("missing_exists");

    service.SetDeviceState(added.deviceId_, DeviceState::STATE_SYNC);
    service.SetDeviceAbility(added.deviceId_, fdp.ConsumeIntegral<int32_t>());
    (void)service.CheckDeviceExist(added.deviceId_);

    DistributedDeviceInfo queried;
    (void)service.GetDeviceInfo("missing_info", queried);
    (void)service.GetDeviceInfo(added.deviceId_, queried);
    (void)service.GetDeviceInfoByUdid("missing_udid", queried);
    (void)service.GetDeviceInfoByUdid(added.udid_, queried);

    service.IncreaseDeviceSyncCount("missing_count");
    service.IncreaseDeviceSyncCount(added.deviceId_);

    std::map<std::string, DistributedDeviceInfo> copiedDevices;
    service.GetDeviceList(copiedDevices);
    (void)service.GetDeviceList();

    service.DeleteDeviceInfo("missing_delete");
    service.DeleteDeviceInfo(added.deviceId_);
}

void FuzzResetAndCheckSync(DistributedDeviceService &service)
{
    auto &peerDevices = GetPeerDevices(service);
    service.ResetDeviceInfo("missing_reset", DeviceState::STATE_OFFLINE);

    DistributedDeviceInfo resetDevice(DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH, "reset_device",
        "reset_network");
    resetDevice.abilityId_ = 1;
    resetDevice.connectedTry_ = READY_SYNC_COUNT;
    resetDevice.deviceUsage = true;
    resetDevice.liveViewSync = true;
    resetDevice.iconSync = true;
    resetDevice.installedBundlesSync = true;
    peerDevices[resetDevice.deviceId_] = resetDevice;
    service.ResetDeviceInfo(resetDevice.deviceId_, DeviceState::STATE_OFFLINE);

    (void)service.CheckDeviceNeedSync("missing_check");

    DistributedDeviceInfo retryLimit(DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE, "retry_limit",
        "retry_network");
    retryLimit.peerState_ = DeviceState::STATE_SYNC;
    retryLimit.connectedTry_ = MAX_SYNC_RETRY;
    peerDevices[retryLimit.deviceId_] = retryLimit;
    (void)service.CheckDeviceNeedSync(retryLimit.deviceId_);

    DistributedDeviceInfo wrongState(DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE, "wrong_state",
        "wrong_network");
    wrongState.peerState_ = DeviceState::STATE_ONLINE;
    wrongState.connectedTry_ = 1;
    peerDevices[wrongState.deviceId_] = wrongState;
    (void)service.CheckDeviceNeedSync(wrongState.deviceId_);

    DistributedDeviceInfo ready(DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE, "ready_sync", "ready_network");
    ready.peerState_ = DeviceState::STATE_SYNC;
    ready.connectedTry_ = READY_SYNC_COUNT;
    peerDevices[ready.deviceId_] = ready;
    (void)service.CheckDeviceNeedSync(ready.deviceId_);
}

void FuzzSyncDeviceMatch(FuzzedDataProvider &fdp)
{
    auto matchBox = std::make_shared<NotifticationMatchBox>();
    (void)matchBox->SetVersion(fdp.ConsumeIntegral<int32_t>());
    (void)matchBox->SetMatchType(fdp.ConsumeIntegralInRange<int32_t>(MatchType::MATCH_SYN, MatchType::MATCH_OFFLINE));
    (void)matchBox->SetLocalDeviceId(ConsumeNonEmptyString(fdp, DEVICE_ID_LENGTH));
    (void)matchBox->SetLocalDeviceType(ConsumeKnownDeviceType(fdp));
    (void)matchBox->SetLocalAbility(fdp.ConsumeIntegral<int32_t>());
    if (fdp.ConsumeBool()) {
        (void)matchBox->SetPeerDeviceId(ConsumeNonEmptyString(fdp, DEVICE_ID_LENGTH));
        (void)matchBox->SetPeerDeviceType(ConsumeKnownDeviceType(fdp));
    }
    if (!matchBox->Serialize()) {
        return;
    }

    NotifticationMatchBox parsed(matchBox->box_);
    int32_t intValue = 0;
    std::string stringValue;
    (void)parsed.GetVersion(intValue);
    (void)parsed.GetMatchType(intValue);
    (void)parsed.GetLocalDeviceId(stringValue);
    (void)parsed.GetLocalDeviceType(intValue);
    (void)parsed.GetLocalAbility(intValue);
    (void)parsed.GetPeerDeviceId(stringValue);
    (void)parsed.GetPeerDeviceType(intValue);
}

#ifdef DISTRIBUTED_FEATURE_MASTER
std::shared_ptr<TlvBox> BuildStateMessage(const std::string &deviceId, bool withState, int32_t stateValue,
    bool withSwitch, bool notificationEnable, bool liveViewEnable)
{
    auto box = std::make_shared<TlvBox>();
    (void)box->SetMessageType(NOTIFICATION_STATE_SYNC);
    if (!deviceId.empty()) {
        (void)box->PutValue(std::make_shared<TlvItem>(LOCAL_DEVICE_ID, deviceId));
    }
    if (withState) {
        (void)box->PutValue(std::make_shared<TlvItem>(LOCAL_DEVICE_STATUS, stateValue));
    }
    if (withSwitch) {
        (void)box->PutValue(std::make_shared<TlvItem>(LIVEVIEW_SYNC_ENABLE, liveViewEnable));
        (void)box->PutValue(std::make_shared<TlvItem>(NOTIFICATION_SYNC_ENABLE, notificationEnable));
    }
    return box;
}

void FuzzSetDeviceStatus(DistributedDeviceService &service, FuzzedDataProvider &fdp)
{
    auto &peerDevices = GetPeerDevices(service);
    service.SetDeviceStatus(std::make_shared<TlvBox>());

    service.SetDeviceStatus(BuildStateMessage("unknown_device", true, fdp.ConsumeIntegral<int32_t>(),
        true, fdp.ConsumeBool(), fdp.ConsumeBool()));

    DistributedDeviceInfo known(
        ConsumeKnownDeviceType(fdp), "status_device", ConsumeNonEmptyString(fdp, DEVICE_ID_LENGTH));
    known.udid_ = ConsumeNonEmptyString(fdp, DEVICE_ID_LENGTH);
    peerDevices[known.deviceId_] = known;

    service.SetDeviceStatus(BuildStateMessage(known.deviceId_, false, 0, false, false, false));
}
#else
void FuzzSyncDeviceStatus(DistributedDeviceService &service, FuzzedDataProvider &fdp)
{
    auto &peerDevices = GetPeerDevices(service);
    DistributedDeviceInfo byNetwork(DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH, "network_peer",
        "network_target");
    peerDevices[byNetwork.deviceId_] = byNetwork;
    DistributedDeviceInfo queried;
    (void)service.GetDeviceInfoByNetworkId("missing_network", queried);
    (void)service.GetDeviceInfoByNetworkId(byNetwork.networkId_, queried);

    auto stateBox = std::make_shared<NotifticationStateBox>();
    (void)stateBox->SetDeviceType(DistributedDeviceService::DeviceTypeToTypeString(ConsumeKnownDeviceType(fdp)));
    (void)stateBox->SetDeviceId(ConsumeNonEmptyString(fdp, DEVICE_ID_LENGTH));
    (void)stateBox->SetState(fdp.ConsumeIntegral<int32_t>());
    (void)stateBox->SetLiveViewEnable(fdp.ConsumeBool());
    (void)stateBox->SetNotificationEnable(fdp.ConsumeBool());
    (void)stateBox->Serialize();
}
#endif

void FuzzDistributedDeviceService(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    auto &service = DistributedDeviceService::GetInstance();

    PrepareService(service, fdp);
    FuzzDeviceTypeToTypeString(fdp);
    FuzzIsSyncFunctions(service);
    FuzzSetDeviceSyncData(service);
    FuzzCommonDeviceOperations(service, fdp);
    FuzzResetAndCheckSync(service);
    FuzzSyncDeviceMatch(fdp);
#ifdef DISTRIBUTED_FEATURE_MASTER
    FuzzSetDeviceStatus(service, fdp);
#else
    FuzzSyncDeviceStatus(service, fdp);
#endif
}
} // namespace
} // namespace Notification
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::Notification::FuzzDistributedDeviceService(data, size);
    return 0;
}
