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

#include "gtest/gtest.h"

#include <functional>
#include <thread>

#define private public
#include "ans_inner_errors.h"
#include "distributed_data_define.h"
#include "distributed_extension_service.h"
#include "distributed_device_manager.h"
#include "distributed_device_status.h"
#include "mock_device_manager_impl.h"
#include "securec.h"
#include "singleton.h"

namespace OHOS {
namespace Notification {

using namespace testing::ext;
using namespace DistributedHardware;

class DistributedExtensionServiceTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() {};
    void TearDown() {};
};

void DistributedExtensionServiceTest::SetUpTestCase()
{
    GTEST_LOG_(INFO) << "SetUp Case start";
    GTEST_LOG_(INFO) << "SetUp end";
}

void DistributedExtensionServiceTest::TearDownTestCase()
{
    GTEST_LOG_(INFO) << "TearDown case";
}

static void DrainDistributedQueue(DistributedExtensionService &extension)
{
    if (extension.distributedQueue_ == nullptr) {
        return;
    }
    for (int32_t i = 0; i < 2; i++) {
        std::function<void()> task = []() {};
        ffrt::task_handle handler = extension.distributedQueue_->submit_h(task);
        extension.distributedQueue_->wait(handler);
    }
}

static int32_t CountUsingOnlineRecords(const std::string &udid)
{
    int32_t count = 0;
    for (const auto &record : DeviceCheck::GetStatusChangeRecords()) {
        if (record.changeType == DeviceStatueChangeType::DEVICE_USING_ONLINE && record.deviceId == udid) {
            count++;
        }
    }
    return count;
}

/**
 * @tc.name: Distributed extension service config check
 * @tc.desc: Test device data service
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DistributedExtensionServiceTest, extension_00001, Function | SmallTest | Level1)
{
    // init extension conifg.
    bool result = DistributedExtensionService::GetInstance().initConfig();
    ASSERT_EQ(result, true);
    DistributedDeviceConfig config = DistributedExtensionService::GetInstance().deviceConfig_;
    if (config.localType == "Phone") {
        ASSERT_EQ(config.supportPeerDevice.count("Watch"), 1);
    }
}

/**
 * @tc.name: Distributed extension service
 * @tc.desc: Check device Type Convert
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DistributedExtensionServiceTest, extension_00002, Function | SmallTest | Level1)
{
    std::string deviceType;
    deviceType = DistributedExtensionService::TransDeviceTypeToName(DmDeviceType::DEVICE_TYPE_WATCH);
    ASSERT_EQ(deviceType, "Watch");
    deviceType = DistributedExtensionService::TransDeviceTypeToName(DmDeviceType::DEVICE_TYPE_PAD);
    ASSERT_EQ(deviceType, "Tablet");
    deviceType = DistributedExtensionService::TransDeviceTypeToName(DmDeviceType::DEVICE_TYPE_PHONE);
    ASSERT_EQ(deviceType, "Phone");
    deviceType = DistributedExtensionService::TransDeviceTypeToName(DmDeviceType::DEVICE_TYPE_2IN1);
    ASSERT_EQ(deviceType, "Pc");
    deviceType = DistributedExtensionService::TransDeviceTypeToName(DmDeviceType::DEVICE_TYPE_PC);
    ASSERT_EQ(deviceType, "Pc");
    deviceType = DistributedExtensionService::TransDeviceTypeToName(DmDeviceType::DEVICE_TYPE_WIFI_CAMERA);
    ASSERT_EQ(deviceType, "");
    deviceType = DistributedExtensionService::DeviceTypeToTypeString(DmDeviceType::DEVICE_TYPE_PAD);
    ASSERT_EQ(deviceType, "tablet");
    deviceType = DistributedExtensionService::DeviceTypeToTypeString(DmDeviceType::DEVICE_TYPE_PC);
    ASSERT_EQ(deviceType, "2in1");
    deviceType = DistributedExtensionService::DeviceTypeToTypeString(DmDeviceType::DEVICE_TYPE_2IN1);
    ASSERT_EQ(deviceType, "2in1");
    deviceType = DistributedExtensionService::DeviceTypeToTypeString(DmDeviceType::DEVICE_TYPE_WATCH);
    ASSERT_EQ(deviceType, "");
}

/**
 * @tc.name: Distributed extension service
 * @tc.desc: Check device Type Convert
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DistributedExtensionServiceTest, extension_00003, Function | SmallTest | Level1)
{
    nlohmann::json operationJson;
    operationJson["operationReplyTimeout"] = 10;
    DistributedExtensionService::GetInstance().SetOperationReplyTimeout(operationJson);
    int32_t data = DistributedExtensionService::GetInstance().deviceConfig_.operationReplyTimeout;
    ASSERT_EQ(data, 10);
    nlohmann::json emptyTimeJson;
    DistributedExtensionService::GetInstance().SetOperationReplyTimeout(emptyTimeJson);
    data = DistributedExtensionService::GetInstance().deviceConfig_.operationReplyTimeout;
    ASSERT_EQ(data, 3);
    emptyTimeJson["operationReplyTimeout"] = "10";
    DistributedExtensionService::GetInstance().SetOperationReplyTimeout(emptyTimeJson);
    data = DistributedExtensionService::GetInstance().deviceConfig_.operationReplyTimeout;
    ASSERT_EQ(data, 3);


    nlohmann::json contentJson;
    contentJson["maxContentLength"] = 20;
    DistributedExtensionService::GetInstance().SetMaxContentLength(contentJson);
    data = DistributedExtensionService::GetInstance().deviceConfig_.maxContentLength;
    ASSERT_EQ(data, 20);
    nlohmann::json emptyJson;
    DistributedExtensionService::GetInstance().SetMaxContentLength(emptyJson);
    data = DistributedExtensionService::GetInstance().deviceConfig_.maxContentLength;
    ASSERT_EQ(data, 400);
    emptyJson["maxContentLength"] = "20";
    DistributedExtensionService::GetInstance().SetMaxContentLength(emptyJson);
    data = DistributedExtensionService::GetInstance().deviceConfig_.maxContentLength;
    ASSERT_EQ(data, 400);
}

/**
 * @tc.name: Distributed extension service
 * @tc.desc: Check the device status change
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DistributedExtensionServiceTest, extension_00004, Function | SmallTest | Level1)
{
    // register device manager.
    bool result = DistributedDeviceManager::GetInstance().RegisterDms(true);
    ASSERT_EQ(result, true);
    // register device manager.
    DeviceTrigger::TriggerOnRemoteDied();
    DistributedExtensionService::GetInstance().HADotCallback(0, 0, 0, "{\"deviceType\":\"pc\"}");
    DistributedExtensionService::GetInstance().HADotCallback(0, 0, 0, "{\"result\":\"ok\"}");
    DistributedDeviceManager::GetInstance().InitTrustList();
    // trigger device online with mocked udid translate failure; capture the map state
    // before clearing the mock so the async online task always observes the failure flag
    DeviceTrigger::MockTransDeviceIdToUdid(true);
    DeviceTrigger::TriggerDeviceOnline();
    bool isEmpty = DistributedExtensionService::GetInstance().deviceMap_.empty();
    DeviceTrigger::MockTransDeviceIdToUdid(false);
    ASSERT_EQ(isEmpty, true);

    DeviceTrigger::TriggerDeviceOnline();
    DistributedExtensionService::GetInstance().OnAllConnectOnline();
    sleep(1);
    // check online device
    DistributedExtensionService::GetInstance().HADotCallback(7, 0, BRANCH_3, "{\"result\":\"ok\"}");
    isEmpty = DistributedExtensionService::GetInstance().deviceMap_.empty();
    ASSERT_EQ(isEmpty, false);
    // trigger device ready
    DistributedExtensionService::GetInstance().HADotCallback(7, 0, BRANCH_4, "{\"result\":\"ok\"}");
    DeviceTrigger::TriggerDeviceReady();
    // trigger device change
    DistributedExtensionService::GetInstance().HADotCallback(7, 5, BRANCH_5, "{\"result\":\"ok\"}");
    DeviceTrigger::TriggerDeviceChanged();
    // trigger device offline
    DistributedExtensionService::GetInstance().HADotCallback(5, 0, BRANCH_5, "{\"result\":\"ok\"}");
    DeviceTrigger::TriggerDeviceOffline();
    sleep(1);
    DistributedExtensionService::GetInstance().HADotCallback(6, 0, 0, "{\"result\":\"ok\"}");
    DistributedExtensionService::GetInstance().SendReportCallback(7, 0, "ok");
    // check online device
    isEmpty = DistributedExtensionService::GetInstance().deviceMap_.empty();
    ASSERT_EQ(isEmpty, true);
}

/**
 * @tc.name: Distributed extension service
 * @tc.desc: Check branch when ffrt is null
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DistributedExtensionServiceTest, extension_00005, Function | SmallTest | Level1)
{
    // register device manager.
    DeviceTrigger::MockInitDeviceManager(true);
    bool result = DistributedDeviceManager::GetInstance().RegisterDms(true);
    ASSERT_EQ(result, false);
    DeviceTrigger::MockInitDeviceManager(false);

    DeviceTrigger::MockRegisterDevStateCallback(true);
    DistributedDeviceManager::GetInstance().hasInit.store(false);
    DistributedDeviceManager::GetInstance().InitTrustList(true);
    result = DistributedDeviceManager::GetInstance().RegisterDms(true);
    ASSERT_EQ(result, false);
    DistributedDeviceManager::GetInstance().hasInit.store(true);
    DeviceTrigger::MockGetTrustedDeviceList(true);
    DistributedDeviceManager::GetInstance().InitTrustList(true);
    DeviceTrigger::MockGetTrustedDeviceList(false);
    DeviceTrigger::MockRegisterDevStateCallback(false);
    result = DistributedDeviceManager::GetInstance().RegisterDms(true);
    ASSERT_EQ(result, true);
}

/**
 * @tc.name: Distributed extension service
 * @tc.desc: Check ccm config
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DistributedExtensionServiceTest, extension_00006, Function | SmallTest | Level1)
{
    DistributedDeviceConfig config;
    DistributedExtensionService::GetInstance().deviceConfig_ = config;
    // register device manager.
    DeviceTrigger::MockConfigScene(0);
    bool result = DistributedExtensionService::GetInstance().initConfig();
    ASSERT_EQ(result, false);

    DeviceTrigger::MockConfigScene(1);
    result = DistributedExtensionService::GetInstance().initConfig();
    ASSERT_EQ(result, false);

    DeviceTrigger::MockConfigScene(2);
    result = DistributedExtensionService::GetInstance().initConfig();
    ASSERT_EQ(result, false);

    DeviceTrigger::MockConfigScene(3);
    result = DistributedExtensionService::GetInstance().initConfig();
    ASSERT_EQ(result, false);

    DeviceTrigger::MockConfigScene(4);
    result = DistributedExtensionService::GetInstance().initConfig();
    ASSERT_EQ(result, true);
    std::string localType = DistributedExtensionService::GetInstance().deviceConfig_.localType;
    ASSERT_EQ(localType.empty(), true);
    auto peers = DistributedExtensionService::GetInstance().deviceConfig_.supportPeerDevice;
    ASSERT_EQ(peers.empty(), false);
    int len = DistributedExtensionService::GetInstance().deviceConfig_.maxTitleLength;
    ASSERT_EQ(len, 200);
    DeviceTrigger::MockConfigScene(-1);
    result = DistributedExtensionService::GetInstance().initConfig();
    ASSERT_EQ(result, true);
}

/**
 * @tc.name: Distributed extension service
 * @tc.desc: InitTrustList is idempotent, force refresh resets marker and failure allows retry.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DistributedExtensionServiceTest, extension_00007, Function | SmallTest | Level1)
{
    auto &manager = DistributedDeviceManager::GetInstance();
    auto &extension = DistributedExtensionService::GetInstance();
    extension.deviceConfig_.supportPeerDevice.insert("Watch");
    DeviceTrigger::MockInitDeviceManager(false);
    DeviceTrigger::MockRegisterDevStateCallback(false);
    DeviceTrigger::MockGetTrustedDeviceList(false);
    manager.OnDmsRemoteDied();
    ASSERT_EQ(manager.trustListInited_.load(), false);

    // not registered yet: InitTrustList skips
    manager.InitTrustList();
    ASSERT_EQ(manager.trustListInited_.load(), false);
    ASSERT_EQ(manager.RegisterDms(true), true);
    manager.InitTrustList();
    ASSERT_EQ(manager.trustListInited_.load(), true);

    // default call is a no-op after successful init even if trust list fetch would fail
    DeviceTrigger::MockGetTrustedDeviceList(true);
    manager.InitTrustList();
    ASSERT_EQ(manager.trustListInited_.load(), true);

    // force refresh failure resets marker and next non-force call retries
    manager.InitTrustList(true);
    ASSERT_EQ(manager.trustListInited_.load(), false);
    DeviceTrigger::MockGetTrustedDeviceList(false);
    manager.InitTrustList();
    ASSERT_EQ(manager.trustListInited_.load(), true);
}

/**
 * @tc.name: Distributed extension service
 * @tc.desc: DMS remote died resets init state so InitTrustList can re-register and re-init.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DistributedExtensionServiceTest, extension_00008, Function | SmallTest | Level1)
{
    auto &manager = DistributedDeviceManager::GetInstance();
    auto &extension = DistributedExtensionService::GetInstance();
    extension.deviceConfig_.supportPeerDevice.insert("Watch");
    DeviceTrigger::MockInitDeviceManager(false);
    DeviceTrigger::MockRegisterDevStateCallback(false);
    DeviceTrigger::MockGetTrustedDeviceList(false);
    manager.OnDmsRemoteDied();
    ASSERT_EQ(manager.RegisterDms(true), true);
    manager.InitTrustList();
    ASSERT_EQ(manager.trustListInited_.load(), true);

    DeviceTrigger::TriggerOnRemoteDied();
    ASSERT_EQ(manager.hasInit.load(), false);
    ASSERT_EQ(manager.trustListInited_.load(), false);
    ASSERT_EQ(manager.RegisterDms(true), true);
    manager.InitTrustList();
    ASSERT_EQ(manager.trustListInited_.load(), true);
}

/**
 * @tc.name: Distributed extension service
 * @tc.desc: Queue not ready keeps trust list un-inited so later call retries.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DistributedExtensionServiceTest, extension_00009, Function | SmallTest | Level1)
{
    auto &manager = DistributedDeviceManager::GetInstance();
    auto &extension = DistributedExtensionService::GetInstance();
    extension.deviceConfig_.supportPeerDevice.insert("Watch");
    DeviceTrigger::MockInitDeviceManager(false);
    DeviceTrigger::MockRegisterDevStateCallback(false);
    DeviceTrigger::MockGetTrustedDeviceList(false);
    manager.OnDmsRemoteDied();

    auto savedQueue = extension.distributedQueue_;
    extension.distributedQueue_ = nullptr;
    ASSERT_EQ(manager.RegisterDms(true), true);
    manager.InitTrustList();
    ASSERT_EQ(manager.trustListInited_.load(), false);
    extension.distributedQueue_ = savedQueue;
    manager.InitTrustList();
    ASSERT_EQ(manager.trustListInited_.load(), true);
}

/**
 * @tc.name: Distributed extension service
 * @tc.desc: Concurrent InitTrustList calls are safe.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DistributedExtensionServiceTest, extension_00010, Function | SmallTest | Level1)
{
    auto &manager = DistributedDeviceManager::GetInstance();
    auto &extension = DistributedExtensionService::GetInstance();
    extension.deviceConfig_.supportPeerDevice.insert("Watch");
    DeviceTrigger::MockInitDeviceManager(false);
    DeviceTrigger::MockRegisterDevStateCallback(false);
    DeviceTrigger::MockGetTrustedDeviceList(false);
    manager.OnDmsRemoteDied();
    ASSERT_EQ(manager.RegisterDms(true), true);

    std::thread t1([&manager]() { manager.InitTrustList(true); });
    std::thread t2([&manager]() { manager.InitTrustList(true); });
    t1.join();
    t2.join();
    ASSERT_EQ(manager.trustListInited_.load(), true);
}

/**
 * @tc.name: Distributed extension service
 * @tc.desc: Recover using status dropped before DANS loaded (issue #4584).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DistributedExtensionServiceTest, extension_00011, Function | SmallTest | Level1)
{
    auto &extension = DistributedExtensionService::GetInstance();
    // simulate restart: DANS not loaded
    extension.dansRunning_.store(false);
    extension.dansHandler_.reset();
    extension.deviceMap_.clear();
    DeviceCheck::ResetDeviceData();
    DeviceCheck::ResetStatusChangeRecords();

    const std::string udid = "remoteNetWorkIdUdid";
    auto deviceStatus = DelayedSingleton<DistributedDeviceStatus>::GetInstance();
    ASSERT_EQ(deviceStatus->SetDeviceStatus("tablet", 1, 1, udid, 100), ERR_OK);
    ASSERT_EQ(deviceStatus->IsDeviceUsing("tablet", udid), true);
    // drop the direct USING event emitted before DANS is ready
    DrainDistributedQueue(extension);
    DeviceCheck::ResetStatusChangeRecords();

    extension.deviceConfig_.supportPeerDevice.insert("Tablet");

    DmDeviceInfo padDevice;
    ASSERT_EQ(memset_s(&padDevice, sizeof(padDevice), 0, sizeof(padDevice)), EOK);
    ASSERT_EQ(strcpy_s(padDevice.deviceId, sizeof(padDevice.deviceId) - 1, "padDeviceId"), EOK);
    ASSERT_EQ(strcpy_s(padDevice.networkId, sizeof(padDevice.networkId) - 1, "remoteNetWorkId"), EOK);
    padDevice.deviceTypeId = DmDeviceType::DEVICE_TYPE_PAD;
    extension.OnDeviceOnline(padDevice);
    DrainDistributedQueue(extension);
    ASSERT_EQ(CountUsingOnlineRecords(udid), 1);

    // second online: using replayed again
    extension.OnDeviceOnline(padDevice);
    DrainDistributedQueue(extension);
    ASSERT_EQ(CountUsingOnlineRecords(udid), 2);

    // cleanup
    extension.deviceConfig_.supportPeerDevice.erase("Tablet");
    deviceStatus->SetDeviceStatus("tablet", 0, 1, udid, 100);
    extension.OnDeviceOffline(padDevice);
    DrainDistributedQueue(extension);
    DeviceCheck::ResetStatusChangeRecords();
    DeviceCheck::ResetDeviceData();
}

/**
 * @tc.name: Distributed extension service
 * @tc.desc: No recovery replay when no using state stored.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DistributedExtensionServiceTest, extension_00012, Function | SmallTest | Level1)
{
    auto &extension = DistributedExtensionService::GetInstance();
    extension.dansRunning_.store(false);
    extension.dansHandler_.reset();
    extension.deviceMap_.clear();
    DeviceCheck::ResetDeviceData();
    ASSERT_EQ(extension.InitDans(), 0);
    ASSERT_EQ(extension.dansRunning_.load(), true);
    DeviceCheck::ResetStatusChangeRecords();

    const std::string udid = "noUsingUdid";
    auto deviceStatus = DelayedSingleton<DistributedDeviceStatus>::GetInstance();
    ASSERT_EQ(deviceStatus->SetDeviceStatus("tablet", 0, 1, udid, 100), ERR_OK);
    // drop the CLOSE event emitted while clearing USING
    DrainDistributedQueue(extension);
    DeviceCheck::ResetStatusChangeRecords();

    DmDeviceInfo padDevice;
    ASSERT_EQ(memset_s(&padDevice, sizeof(padDevice), 0, sizeof(padDevice)), EOK);
    ASSERT_EQ(strcpy_s(padDevice.deviceId, sizeof(padDevice.deviceId) - 1, "padDeviceId"), EOK);
    ASSERT_EQ(strcpy_s(padDevice.networkId, sizeof(padDevice.networkId) - 1, "remoteNetWorkId"), EOK);
    padDevice.deviceTypeId = DmDeviceType::DEVICE_TYPE_PAD;
    extension.RecoverDeviceStatus(padDevice, udid);
    DrainDistributedQueue(extension);
    ASSERT_EQ(CountUsingOnlineRecords(udid), 0);

    // cleanup
    DeviceCheck::ResetStatusChangeRecords();
    extension.dansRunning_.store(false);
    extension.dansHandler_.reset();
}
}
}
