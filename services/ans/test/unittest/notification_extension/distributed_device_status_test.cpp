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
#include "singleton.h"

#define private public

#include "ans_service_errors.h"
#include "distributed_data_define.h"
#include "distributed_device_status.h"
#include "distributed_extension_service.h"
#include "mock_device_manager_impl.h"

namespace OHOS {
namespace Notification {

using namespace testing::ext;

class DistributedDeviceStatusTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() {};
    void TearDown() {};
};

void DistributedDeviceStatusTest::SetUpTestCase()
{
    GTEST_LOG_(INFO) << "SetUp Case start";
    GTEST_LOG_(INFO) << "SetUp end";
}

void DistributedDeviceStatusTest::TearDownTestCase()
{
    GTEST_LOG_(INFO) << "TearDown case";
}

/**
 * @tc.name: Device status check
 * @tc.desc: Check device status config, change device status, and updat device status by networkid.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DistributedDeviceStatusTest, DeviceData_00001, Function | SmallTest | Level1)
{
    // set device status online
    int32_t result = DelayedSingleton<DistributedDeviceStatus>::GetInstance()->SetDeviceStatus(
        "pad", 1, 33, "udidNum", 100);
    ASSERT_EQ(result, 0);
    DeviceStatus deviceStatus = DelayedSingleton<DistributedDeviceStatus>::GetInstance()->GetMultiDeviceStatus(
        "pad", 1);
    ASSERT_EQ(deviceStatus.deviceType.empty(), false);
    result = DelayedSingleton<DistributedDeviceStatus>::GetInstance()->SetDeviceStatus(
        "pc", 1, 33, "udidNum", 100);
    ASSERT_EQ(result, 0);
    result = DelayedSingleton<DistributedDeviceStatus>::GetInstance()->SetDeviceStatus(
        "pad", 0, 33, "udidNum1", 100);
    ASSERT_EQ(result, 0);

    // set device status offline
    result = DelayedSingleton<DistributedDeviceStatus>::GetInstance()->SetDeviceStatus(
        "pad", 0, 33, "udidNum", 100);
    ASSERT_EQ(result, 0);
    deviceStatus = DelayedSingleton<DistributedDeviceStatus>::GetInstance()->GetMultiDeviceStatus(
        "pad", 1);
    ASSERT_EQ(deviceStatus.deviceType.empty(), true);

    result = DelayedSingleton<DistributedDeviceStatus>::GetInstance()->SetDeviceStatus(
        "pad", 1, 33, "udidNum", 100);
    ASSERT_EQ(result, 0);

#ifdef ALL_SCENARIO_COLLABORATION
    DeviceTrigger::MockTransDeviceIdToUdid(true);
    result = DelayedSingleton<DistributedDeviceStatus>::GetInstance()->SetDeviceStatus(
        "pad", 0, 65537, "netWorkId", 100);
    ASSERT_EQ(result, (int32_t)ERR_ANS_INNER_TASK_ERR);
    DeviceTrigger::MockTransDeviceIdToUdid(false);

    result = DelayedSingleton<DistributedDeviceStatus>::GetInstance()->SetDeviceStatus(
        "pad", 0, 65537, "netWorkId", 100);
    ASSERT_EQ(result, 0);
    deviceStatus = DelayedSingleton<DistributedDeviceStatus>::GetInstance()->GetMultiDeviceStatus(
        "pad", 1);
    ASSERT_EQ(deviceStatus.deviceType.empty(), false);
#endif
}

/**
 * @tc.name: Device status check
 * @tc.desc: Check IsDeviceUsing query and new device state visibility after SetDeviceStatus.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DistributedDeviceStatusTest, DeviceData_00002, Function | SmallTest | Level1)
{
    auto instance = DelayedSingleton<DistributedDeviceStatus>::GetInstance();
#ifdef ALL_SCENARIO_COLLABORATION
    auto &extension = DistributedExtensionService::GetInstance();
    bool observerTriggered = false;
    bool stateStoredAtEmit = false;
    extension.statusChangeObserver_ = [&](const DeviceStatueChangeInfo &info) {
        if (info.changeType != DeviceStatueChangeType::DEVICE_USING_ONLINE ||
            info.deviceId != "recoverUdid") {
            return;
        }
        observerTriggered = true;
        for (const auto &device : instance->deviceInfo_) {
            if (device.deviceType == "tablet" && device.deviceId == "recoverUdid" &&
                (device.status & (1 << DistributedDeviceStatus::USING_FLAG)) != 0) {
                stateStoredAtEmit = true;
            }
        }
    };
#endif
    // new device state visible after SetDeviceStatus
    int32_t result = instance->SetDeviceStatus("tablet", 1, 1, "recoverUdid", 100);
    ASSERT_EQ(result, 0);
#ifdef ALL_SCENARIO_COLLABORATION
    // state must be stored when the USING event is emitted
    ASSERT_EQ(observerTriggered, true);
    ASSERT_EQ(stateStoredAtEmit, true);
    extension.statusChangeObserver_ = nullptr;
#endif
    ASSERT_EQ(instance->IsDeviceUsing("tablet", "recoverUdid"), true);
    DeviceStatus deviceStatus = instance->GetMultiDeviceStatus("tablet", 1);
    ASSERT_EQ(deviceStatus.deviceId, "recoverUdid");

    // clear USING bit
    result = instance->SetDeviceStatus("tablet", 0, 1, "recoverUdid", 100);
    ASSERT_EQ(result, 0);
    ASSERT_EQ(instance->IsDeviceUsing("tablet", "recoverUdid"), false);

    // unknown type/id
    ASSERT_EQ(instance->IsDeviceUsing("tablet", "noSuchUdid"), false);
    ASSERT_EQ(instance->IsDeviceUsing("2in1", "recoverUdid"), false);
}

/**
 * @tc.name: Device status check
 * @tc.desc: RecoverUsingStatus invokes the callback only while the device USING bit is set.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DistributedDeviceStatusTest, DeviceData_00003, Function | SmallTest | Level1)
{
    auto instance = DelayedSingleton<DistributedDeviceStatus>::GetInstance();
    const std::string udid = "recoverUsingUdid";
    ASSERT_EQ(instance->SetDeviceStatus("tablet", 1, 1, udid, 100), 0);
    int32_t callbackCount = 0;
    ASSERT_EQ(instance->RecoverUsingStatus("tablet", udid, [&]() { callbackCount++; }), true);
    ASSERT_EQ(callbackCount, 1);

    ASSERT_EQ(instance->SetDeviceStatus("tablet", 0, 1, udid, 100), 0);
    callbackCount = 0;
    ASSERT_EQ(instance->RecoverUsingStatus("tablet", udid, [&]() { callbackCount++; }), false);
    ASSERT_EQ(callbackCount, 0);
}
}
}
