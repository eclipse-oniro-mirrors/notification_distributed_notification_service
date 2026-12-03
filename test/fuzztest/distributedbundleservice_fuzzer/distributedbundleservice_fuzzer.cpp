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

#include "distributedbundleservice_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>

#include "distributed_bundle_service.h"
#include "distributed_device_service.h"

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "application_change_box.h"
#include "bundle_icon_box.h"
#include "distributed_data_define.h"
#include "notification_application_change_info.h"
#include "notification_bundle_option.h"

namespace OHOS {
namespace Notification {
namespace {
constexpr size_t MAX_STRING_LENGTH = 48;
constexpr size_t MAX_BUNDLE_COUNT = 24;
constexpr size_t BUNDLE_NAME_LENGTH = 32;
constexpr size_t BUNDLE_LABEL_LENGTH = 24;
constexpr size_t APP_NAME_LENGTH = 16;
constexpr size_t DEVICE_ID_LENGTH = 16;
constexpr size_t INSTALLED_BUNDLE_NAME_LENGTH = 20;
constexpr size_t INSTALLED_BUNDLE_LABEL_LENGTH = 20;
constexpr size_t REMOTE_BUNDLE_PAIR_COUNT = 2;

std::string ConsumeString(FuzzedDataProvider &fdp, size_t maxLength = MAX_STRING_LENGTH)
{
    return fdp.ConsumeRandomLengthString(maxLength);
}

std::string ConsumeNonEmptyString(FuzzedDataProvider &fdp, size_t maxLength = MAX_STRING_LENGTH)
{
    std::string value = ConsumeString(fdp, maxLength);
    if (value.empty()) {
        value = "seed.bundle";
    }
    return value;
}

NotificationConstant::SWITCH_STATE ConsumeSwitchState(FuzzedDataProvider &fdp)
{
    return static_cast<NotificationConstant::SWITCH_STATE>(
        fdp.ConsumeIntegralInRange<int32_t>(
            static_cast<int32_t>(NotificationConstant::SWITCH_STATE::USER_MODIFIED_OFF),
            static_cast<int32_t>(NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON)));
}

std::map<std::string, DistributedDeviceInfo> &GetPeerDevices(DistributedDeviceService &deviceService)
{
    return deviceService.GetDeviceList();
}

NotificationDistributedBundle BuildDistributedBundle(FuzzedDataProvider &fdp, bool nonEmptyName)
{
    NotificationDistributedBundle bundle;
    bundle.SetBundleName(nonEmptyName ? ConsumeNonEmptyString(fdp, BUNDLE_NAME_LENGTH) : "");
    bundle.SetBundleUid(fdp.ConsumeIntegral<int32_t>());
    bundle.SetBundleLabel(ConsumeString(fdp, BUNDLE_LABEL_LENGTH));
    bundle.SetAppIndex(fdp.ConsumeIntegral<int32_t>());
    bundle.SetAncoBundle(fdp.ConsumeBool());
    bundle.SetLiveViewEnable(ConsumeSwitchState(fdp));
    bundle.SetNotificationEnable(ConsumeSwitchState(fdp));
    return bundle;
}

std::shared_ptr<NotificationApplicationChangeInfo> BuildChangeInfo(FuzzedDataProvider &fdp,
    DistributedBundleChangeType changeType, bool nonEmptyBundleName, bool enable)
{
    auto changeInfo = std::make_shared<NotificationApplicationChangeInfo>();
    auto bundle = std::make_shared<NotificationBundleOption>(
        nonEmptyBundleName ? ConsumeNonEmptyString(fdp, BUNDLE_NAME_LENGTH) : "", fdp.ConsumeIntegral<int32_t>());
    bundle->SetAppName(ConsumeString(fdp, APP_NAME_LENGTH));
    bundle->SetInstanceKey(fdp.ConsumeIntegral<int32_t>());
    bundle->SetAppIndex(fdp.ConsumeIntegral<int32_t>());
    changeInfo->SetBundle(bundle);
    changeInfo->SetChangeType(changeType);
    changeInfo->SetEnable(enable);
    return changeInfo;
}

void PrepareDeviceService(DistributedDeviceService &deviceService)
{
    GetPeerDevices(deviceService).clear();
    deviceService.InitLocalDevice("local_device", DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE);
}

struct PeerDeviceConfig {
    std::string deviceId;
    uint16_t deviceType;
    int32_t peerState;
    int32_t abilityId;
    std::string networkId;
};

DistributedDeviceInfo BuildPeerDevice(const PeerDeviceConfig &config)
{
    DistributedDeviceInfo device(config.deviceType, config.deviceId, config.networkId);
    device.peerState_ = config.peerState;
    device.abilityId_ = config.abilityId;
    device.udid_ = config.deviceId + "_udid";
    return device;
}

std::shared_ptr<TlvBox> BuildRemoteApplicationBox(FuzzedDataProvider &fdp, int32_t changeType,
    bool withDeviceId, bool withList, size_t listSize)
{
    auto applicationChange = std::make_shared<ApplicationChangeBox>();
    applicationChange->SetApplicationSyncType(changeType);
    if (withDeviceId) {
        applicationChange->SetLocalDeviceId(ConsumeNonEmptyString(fdp, DEVICE_ID_LENGTH));
    }
    if (withList) {
        std::vector<NotificationDistributedBundle> bundles;
        for (size_t i = 0; i < listSize; ++i) {
            bundles.emplace_back(BuildDistributedBundle(fdp, true));
        }
        applicationChange->SetApplicationChangeList(bundles);
    }
    return applicationChange->box_;
}

#ifdef DISTRIBUTED_FEATURE_MASTER
void FuzzMasterSendBundleInfo(DistributedBundleService &bundleService)
{
    DistributedDeviceInfo watch(DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH, "watch_peer", "watch_network");
    bundleService.SendDistributedBundleInfo(watch);

    DistributedDeviceInfo pad(DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD, "pad_peer", "pad_network");
    pad.peerState_ = DeviceState::STATE_ONLINE;
    pad.abilityId_ = DistributedAbilityType::APPLICATION_SWITCH;
    bundleService.SendDistributedBundleInfo(pad);
}

void FuzzMasterHandleEnableChanges(DistributedBundleService &bundleService, FuzzedDataProvider &fdp)
{
    NotificationDistributedBundle emptyBundle = BuildDistributedBundle(fdp, false);
    (void)bundleService.GetApplicationResource(emptyBundle);

    NotificationDistributedBundle resourceBundle = BuildDistributedBundle(fdp, true);
    (void)bundleService.GetApplicationResource(resourceBundle);

    auto notificationOff = BuildChangeInfo(fdp, DistributedBundleChangeType::MASTER_NOTIFICATION_ENABLE,
        true, false);
    bundleService.HandleApplicationEnableChange(notificationOff, BuildDistributedBundle(fdp, true),
        DistributedBundleChangeType::MASTER_NOTIFICATION_ENABLE);

    auto liveViewOff = BuildChangeInfo(fdp, DistributedBundleChangeType::MASTER_LIVEVIEW_ENABLE,
        true, false);
    bundleService.HandleApplicationEnableChange(liveViewOff, BuildDistributedBundle(fdp, true),
        DistributedBundleChangeType::MASTER_LIVEVIEW_ENABLE);

    auto enableOn = BuildChangeInfo(fdp, DistributedBundleChangeType::MASTER_NOTIFICATION_ENABLE,
        true, true);
    bundleService.HandleApplicationEnableChange(enableOn, BuildDistributedBundle(fdp, true),
        DistributedBundleChangeType::MASTER_NOTIFICATION_ENABLE);
}

void FuzzMasterHandleApplicationChanges(DistributedBundleService &bundleService, FuzzedDataProvider &fdp)
{
    auto emptyInfo = std::make_shared<NotificationApplicationChangeInfo>();
    bundleService.HandleLocalApplicationChanged(emptyInfo);

    bundleService.HandleLocalApplicationChanged(BuildChangeInfo(fdp,
        DistributedBundleChangeType::MASTER_BUNDLE_REMOVE, true, fdp.ConsumeBool()));
    bundleService.HandleLocalApplicationChanged(BuildChangeInfo(fdp,
        DistributedBundleChangeType::MASTER_NOTIFICATION_ENABLE, true, fdp.ConsumeBool()));
    bundleService.HandleLocalApplicationChanged(BuildChangeInfo(fdp,
        DistributedBundleChangeType::MASTER_LIVEVIEW_ENABLE, true, fdp.ConsumeBool()));
    bundleService.HandleLocalApplicationChanged(BuildChangeInfo(fdp,
        DistributedBundleChangeType::INIT_DEVICE_CONNECT, true, fdp.ConsumeBool()));
}

void FuzzMasterHandleRemoteChanges(DistributedBundleService &bundleService, DistributedDeviceService &deviceService,
    FuzzedDataProvider &fdp)
{
    bundleService.HandleRemoteApplicationChanged(BuildRemoteApplicationBox(fdp, -1, false, false, 0));
    bundleService.HandleRemoteApplicationChanged(BuildRemoteApplicationBox(
        fdp, DistributedBundleChangeType::COLLABORATION_NOTIFICATION_ENABLE, false, true, 1));

    deviceService.AddDeviceInfo(BuildPeerDevice({
        "known_master_phone",
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE,
        DeviceState::STATE_ONLINE,
        DistributedAbilityType::APPLICATION_SWITCH,
        "master_network",
    }));
    auto knownBox = std::make_shared<ApplicationChangeBox>();
    knownBox->SetApplicationSyncType(DistributedBundleChangeType::COLLABORATION_LIVEVIEW_ENABLE);
    knownBox->SetLocalDeviceId("known_master_phone");
    knownBox->SetApplicationChangeList({ BuildDistributedBundle(fdp, true), BuildDistributedBundle(fdp, true) });
    bundleService.HandleRemoteApplicationChanged(knownBox->box_);

    auto invalidDeviceBox = std::make_shared<ApplicationChangeBox>();
    invalidDeviceBox->SetApplicationSyncType(DistributedBundleChangeType::COLLABORATION_NOTIFICATION_ENABLE);
    invalidDeviceBox->SetLocalDeviceId("missing_master_peer");
    invalidDeviceBox->SetApplicationChangeList({ BuildDistributedBundle(fdp, true) });
    bundleService.HandleRemoteApplicationChanged(invalidDeviceBox->box_);
}

void FuzzMasterSetDeviceBundles(DistributedBundleService &bundleService, DistributedDeviceService &deviceService,
    FuzzedDataProvider &fdp)
{
    auto iconBox = std::make_shared<BundleIconBox>();
    bundleService.SetDeviceBundleList(iconBox->box_);

    auto unknownDeviceBox = std::make_shared<BundleIconBox>();
    unknownDeviceBox->SetLocalDeviceId("missing_master_peer");
    unknownDeviceBox->SetIconSyncType(BundleListOperationType::ADD_BUNDLES);
    unknownDeviceBox->SetBundlesInfo({ { ConsumeNonEmptyString(fdp, DEVICE_ID_LENGTH),
        ConsumeString(fdp, DEVICE_ID_LENGTH) } });
    bundleService.SetDeviceBundleList(unknownDeviceBox->box_);

    deviceService.AddDeviceInfo(BuildPeerDevice({
        "known_master_pad",
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD,
        DeviceState::STATE_ONLINE,
        DistributedAbilityType::APPLICATION_SWITCH,
        "known_pad_network",
    }));
    auto validIconBox = std::make_shared<BundleIconBox>();
    validIconBox->SetLocalDeviceId("known_master_pad");
    validIconBox->SetIconSyncType(BundleListOperationType::ADD_BUNDLES);
    validIconBox->SetBundlesInfo({
        { ConsumeNonEmptyString(fdp, DEVICE_ID_LENGTH), ConsumeString(fdp, DEVICE_ID_LENGTH) },
        { ConsumeNonEmptyString(fdp, DEVICE_ID_LENGTH), ConsumeString(fdp, DEVICE_ID_LENGTH) },
    });
    bundleService.SetDeviceBundleList(validIconBox->box_);
}

void FuzzMasterBranch(FuzzedDataProvider &fdp)
{
    auto &bundleService = DistributedBundleService::GetInstance();
    auto &deviceService = DistributedDeviceService::GetInstance();
    PrepareDeviceService(deviceService);

    FuzzMasterSendBundleInfo(bundleService);
    FuzzMasterHandleEnableChanges(bundleService, fdp);
    FuzzMasterHandleApplicationChanges(bundleService, fdp);
    FuzzMasterHandleRemoteChanges(bundleService, deviceService, fdp);
    FuzzMasterSetDeviceBundles(bundleService, deviceService, fdp);
}
#else
void FuzzSlaveHandleLocalChanges(DistributedBundleService &bundleService, FuzzedDataProvider &fdp)
{
    auto emptyInfo = std::make_shared<NotificationApplicationChangeInfo>();
    bundleService.HandleLocalApplicationChanged(emptyInfo);

    bundleService.HandleLocalApplicationChanged(BuildChangeInfo(fdp,
        DistributedBundleChangeType::COLLABORATION_NOTIFICATION_ENABLE, true, true));
    bundleService.HandleLocalApplicationChanged(BuildChangeInfo(fdp,
        DistributedBundleChangeType::COLLABORATION_LIVEVIEW_ENABLE, true, false));
    bundleService.HandleLocalApplicationChanged(BuildChangeInfo(fdp,
        DistributedBundleChangeType::MASTER_BUNDLE_ADD, true, true));
}

void FuzzSlaveHandleRemoteChanges(DistributedBundleService &bundleService, FuzzedDataProvider &fdp)
{
    bundleService.HandleRemoteApplicationChanged(BuildRemoteApplicationBox(fdp, -1, false, false, 0));
    bundleService.HandleRemoteApplicationChanged(BuildRemoteApplicationBox(
        fdp, DistributedBundleChangeType::MASTER_BUNDLE_ADD, false, false, 0));
    bundleService.HandleRemoteApplicationChanged(BuildRemoteApplicationBox(
        fdp, DistributedBundleChangeType::MASTER_NOTIFICATION_ENABLE, false, true, REMOTE_BUNDLE_PAIR_COUNT));
}

void FuzzSlavePrepareSyncDevices(DistributedDeviceService &deviceService)
{
    deviceService.AddDeviceInfo(BuildPeerDevice({
        "sync_phone",
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE,
        DeviceState::STATE_SYNC,
        DistributedAbilityType::APPLICATION_SWITCH,
        "sync_network",
    }));
    deviceService.AddDeviceInfo(BuildPeerDevice({
        "watch_peer",
        DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH,
        DeviceState::STATE_SYNC,
        DistributedAbilityType::APPLICATION_SWITCH,
        "watch_network",
    }));
    deviceService.AddDeviceInfo(BuildPeerDevice({
        "bundle_phone",
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE,
        DeviceState::STATE_ONLINE,
        DistributedAbilityType::APPLICATION_SWITCH,
        "bundle_network",
    }));
}

void FuzzSlaveSyncInstalledBundles(DistributedBundleService &bundleService, DistributedDeviceService &deviceService,
    FuzzedDataProvider &fdp)
{
    DistributedDeviceInfo missing(DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE, "missing_peer", "missing");
    bundleService.SyncInstalledBundles(missing, fdp.ConsumeBool());

    auto &peerDevices = GetPeerDevices(deviceService);
    bundleService.SyncInstalledBundles(peerDevices["watch_peer"], false);
    bundleService.SyncInstalledBundles(peerDevices["sync_phone"], false);
    bundleService.SyncInstalledBundles(peerDevices["sync_phone"], true);
}

void FuzzSlaveSendInstalledBundles(DistributedBundleService &bundleService, DistributedDeviceService &deviceService,
    FuzzedDataProvider &fdp)
{
    auto &peerDevices = GetPeerDevices(deviceService);
    std::vector<std::pair<std::string, std::string>> bundles;
    size_t bundleCount = fdp.ConsumeIntegralInRange<size_t>(0, MAX_BUNDLE_COUNT);
    for (size_t i = 0; i < bundleCount; ++i) {
        bundles.emplace_back(
            ConsumeNonEmptyString(fdp, INSTALLED_BUNDLE_NAME_LENGTH),
            ConsumeString(fdp, INSTALLED_BUNDLE_LABEL_LENGTH));
    }
    bundleService.SendInstalledBundles(peerDevices["bundle_phone"], "local_device", bundles,
        BundleListOperationType::ADD_BUNDLES);
    bundleService.SendInstalledBundles(peerDevices["bundle_phone"], "local_device", {},
        BundleListOperationType::REMOVE_BUNDLES);
}

void FuzzSlaveBranch(FuzzedDataProvider &fdp)
{
    auto &bundleService = DistributedBundleService::GetInstance();
    auto &deviceService = DistributedDeviceService::GetInstance();
    PrepareDeviceService(deviceService);

    FuzzSlaveHandleLocalChanges(bundleService, fdp);
    FuzzSlaveHandleRemoteChanges(bundleService, fdp);
    FuzzSlavePrepareSyncDevices(deviceService);
    FuzzSlaveSyncInstalledBundles(bundleService, deviceService, fdp);
    FuzzSlaveSendInstalledBundles(bundleService, deviceService, fdp);
}
#endif

void FuzzDistributedBundleService(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
#ifdef DISTRIBUTED_FEATURE_MASTER
    FuzzMasterBranch(fdp);
#else
    FuzzSlaveBranch(fdp);
#endif
}
} // namespace
} // namespace Notification
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::Notification::FuzzDistributedBundleService(data, size);
    return 0;
}
