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

#define private public
#define protected public
#include "distributed_bundle_service.h"
#include "distributed_device_service.h"
#undef private
#undef protected

#include <cstdint>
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

NotificationDistributedBundle BuildDistributedBundle(FuzzedDataProvider &fdp, bool nonEmptyName)
{
    NotificationDistributedBundle bundle;
    bundle.SetBundleName(nonEmptyName ? ConsumeNonEmptyString(fdp, 32) : "");
    bundle.SetBundleUid(fdp.ConsumeIntegral<int32_t>());
    bundle.SetBundleLabel(ConsumeString(fdp, 24));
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
        nonEmptyBundleName ? ConsumeNonEmptyString(fdp, 32) : "", fdp.ConsumeIntegral<int32_t>());
    bundle->SetAppName(ConsumeString(fdp, 16));
    bundle->SetInstanceKey(fdp.ConsumeIntegral<int32_t>());
    bundle->SetAppIndex(fdp.ConsumeIntegral<int32_t>());
    changeInfo->SetBundle(bundle);
    changeInfo->SetChangeType(changeType);
    changeInfo->SetEnable(enable);
    return changeInfo;
}

void PrepareDeviceService(DistributedDeviceService &deviceService)
{
    deviceService.peerDevice_.clear();
    deviceService.localDevice_ = DistributedDeviceInfo();
    deviceService.localDevice_.deviceId_ = "local_device";
    deviceService.localDevice_.deviceType_ = DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE;
}

void AddPeerDevice(DistributedDeviceService &deviceService, const std::string &deviceId, uint16_t deviceType,
    int32_t peerState, int32_t abilityId, const std::string &networkId)
{
    DistributedDeviceInfo device(deviceType, deviceId, networkId);
    device.peerState_ = peerState;
    device.abilityId_ = abilityId;
    device.udid_ = deviceId + "_udid";
    deviceService.peerDevice_[deviceId] = device;
}

std::shared_ptr<TlvBox> BuildRemoteApplicationBox(FuzzedDataProvider &fdp, int32_t changeType,
    bool withDeviceId, bool withList, size_t listSize)
{
    auto applicationChange = std::make_shared<ApplicationChangeBox>();
    applicationChange->SetApplicationSyncType(changeType);
    if (withDeviceId) {
        applicationChange->SetLocalDeviceId(ConsumeNonEmptyString(fdp, 16));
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
void FuzzMasterBranch(FuzzedDataProvider &fdp)
{
    auto &bundleService = DistributedBundleService::GetInstance();
    auto &deviceService = DistributedDeviceService::GetInstance();
    PrepareDeviceService(deviceService);

    DistributedDeviceInfo watch(DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH, "watch_peer", "watch_network");
    bundleService.SendDistributedBundleInfo(watch);

    DistributedDeviceInfo pad(DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD, "pad_peer", "pad_network");
    pad.peerState_ = DeviceState::STATE_ONLINE;
    pad.abilityId_ = DistributedAbilityType::APPLICATION_SWITCH;
    bundleService.SendDistributedBundleInfo(pad);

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

    bundleService.HandleRemoteApplicationChanged(BuildRemoteApplicationBox(fdp, -1, false, false, 0));
    bundleService.HandleRemoteApplicationChanged(BuildRemoteApplicationBox(
        fdp, DistributedBundleChangeType::COLLABORATION_NOTIFICATION_ENABLE, false, true, 1));

    AddPeerDevice(deviceService, "known_master_phone", DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE,
        DeviceState::STATE_ONLINE, DistributedAbilityType::APPLICATION_SWITCH, "master_network");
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

    auto iconBox = std::make_shared<BundleIconBox>();
    bundleService.SetDeviceBundleList(iconBox->box_);

    auto unknownDeviceBox = std::make_shared<BundleIconBox>();
    unknownDeviceBox->SetLocalDeviceId("missing_master_peer");
    unknownDeviceBox->SetIconSyncType(BundleListOperationType::ADD_BUNDLES);
    unknownDeviceBox->SetBundlesInfo({ { ConsumeNonEmptyString(fdp, 16), ConsumeString(fdp, 16) } });
    bundleService.SetDeviceBundleList(unknownDeviceBox->box_);

    AddPeerDevice(deviceService, "known_master_pad", DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD,
        DeviceState::STATE_ONLINE, DistributedAbilityType::APPLICATION_SWITCH, "known_pad_network");
    auto validIconBox = std::make_shared<BundleIconBox>();
    validIconBox->SetLocalDeviceId("known_master_pad");
    validIconBox->SetIconSyncType(BundleListOperationType::ADD_BUNDLES);
    validIconBox->SetBundlesInfo({
        { ConsumeNonEmptyString(fdp, 16), ConsumeString(fdp, 16) },
        { ConsumeNonEmptyString(fdp, 16), ConsumeString(fdp, 16) },
    });
    bundleService.SetDeviceBundleList(validIconBox->box_);
}
#else
void FuzzSlaveBranch(FuzzedDataProvider &fdp)
{
    auto &bundleService = DistributedBundleService::GetInstance();
    auto &deviceService = DistributedDeviceService::GetInstance();
    PrepareDeviceService(deviceService);

    auto emptyInfo = std::make_shared<NotificationApplicationChangeInfo>();
    bundleService.HandleLocalApplicationChanged(emptyInfo);

    bundleService.HandleLocalApplicationChanged(BuildChangeInfo(fdp,
        DistributedBundleChangeType::COLLABORATION_NOTIFICATION_ENABLE, true, true));
    bundleService.HandleLocalApplicationChanged(BuildChangeInfo(fdp,
        DistributedBundleChangeType::COLLABORATION_LIVEVIEW_ENABLE, true, false));
    bundleService.HandleLocalApplicationChanged(BuildChangeInfo(fdp,
        DistributedBundleChangeType::MASTER_BUNDLE_ADD, true, true));

    bundleService.HandleRemoteApplicationChanged(BuildRemoteApplicationBox(fdp, -1, false, false, 0));
    bundleService.HandleRemoteApplicationChanged(BuildRemoteApplicationBox(
        fdp, DistributedBundleChangeType::MASTER_BUNDLE_ADD, false, false, 0));
    bundleService.HandleRemoteApplicationChanged(BuildRemoteApplicationBox(
        fdp, DistributedBundleChangeType::MASTER_NOTIFICATION_ENABLE, false, true, 2));

    AddPeerDevice(deviceService, "sync_phone", DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE,
        DeviceState::STATE_SYNC, DistributedAbilityType::APPLICATION_SWITCH, "sync_network");
    AddPeerDevice(deviceService, "watch_peer", DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH,
        DeviceState::STATE_SYNC, DistributedAbilityType::APPLICATION_SWITCH, "watch_network");
    AddPeerDevice(deviceService, "bundle_phone", DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE,
        DeviceState::STATE_ONLINE, DistributedAbilityType::APPLICATION_SWITCH, "bundle_network");

    DistributedDeviceInfo missing(DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE, "missing_peer", "missing");
    bundleService.SyncInstalledBundles(missing, fdp.ConsumeBool());

    bundleService.SyncInstalledBundles(deviceService.peerDevice_["watch_peer"], false);
    bundleService.SyncInstalledBundles(deviceService.peerDevice_["sync_phone"], false);
    bundleService.SyncInstalledBundles(deviceService.peerDevice_["sync_phone"], true);

    std::vector<std::pair<std::string, std::string>> bundles;
    size_t bundleCount = fdp.ConsumeIntegralInRange<size_t>(0, MAX_BUNDLE_COUNT);
    for (size_t i = 0; i < bundleCount; ++i) {
        bundles.emplace_back(ConsumeNonEmptyString(fdp, 20), ConsumeString(fdp, 20));
    }
    bundleService.SendInstalledBundles(deviceService.peerDevice_["bundle_phone"], "local_device", bundles,
        BundleListOperationType::ADD_BUNDLES);
    bundleService.SendInstalledBundles(deviceService.peerDevice_["bundle_phone"], "local_device", {},
        BundleListOperationType::REMOVE_BUNDLES);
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
