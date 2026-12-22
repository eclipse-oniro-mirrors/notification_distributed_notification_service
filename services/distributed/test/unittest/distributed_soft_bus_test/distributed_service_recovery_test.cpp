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

#include <chrono>
#include <thread>

#include <gtest/gtest.h>

#define private public
#define protected public
#include "distributed_device_service.h"
#include "distributed_service.h"
#include "distributed_subscribe_service.h"
#undef private
#undef protected
#include "distributed_send_adapter.h"
#include "match_box.h"
#include "mock_notification_helper.h"
#include "mock_send_recording.h"
#include "tlv_box.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {

class DistributedServiceRecoveryTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() {}
    void TearDown() {}
};

#ifndef DISTRIBUTED_FEATURE_MASTER
static bool HasMessageRecord(int32_t messageType)
{
    for (const auto &package : MockSendRecording::GetInstance().GetRecords()) {
        if (package->messageType_ == messageType) {
            return true;
        }
    }
    return false;
}

template <typename Predicate>
static bool WaitUntil(Predicate predicate, int32_t timeoutMs = 3000)
{
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (std::chrono::steady_clock::now() < deadline) {
        if (predicate()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return predicate();
}

static void InitPadPeer(const std::string &localId, const std::string &phoneId)
{
    DistributedDeviceService::GetInstance().InitLocalDevice(localId,
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD);
    DistributedService::GetInstance().isDestroyed_.store(false);
    DistributedSubscribeService::GetInstance().subscriberMap_.clear();
    DistributedDeviceService::GetInstance().SetSubscribeAllConnect(false);
    MockSendRecording::GetInstance().Reset();
    MockNotificationHelperRecord::GetInstance().Reset();

    DistributedDeviceInfo phone;
    phone.deviceId_ = phoneId;
    phone.deviceType_ = DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE;
    phone.peerState_ = DeviceState::STATE_SYNC;
    phone.networkId_ = "recoverNetwork";
    phone.udid_ = "recoverUdid";
    DistributedDeviceService::GetInstance().AddDeviceInfo(phone);
}

static void CleanupPadPeer(const std::string &phoneId)
{
    DistributedSubscribeService::GetInstance().subscriberMap_.clear();
    DistributedDeviceService::GetInstance().DeleteDeviceInfo(phoneId);
    MockSendRecording::GetInstance().Reset();
    MockNotificationHelperRecord::GetInstance().Reset();
}

/**
 * @tc.name: AddDevice_NoStartupRecovery_0100
 * @tc.desc: Pad AddDevice no longer initiates match at startup; recovery waits for first sync message.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedServiceRecoveryTest, AddDevice_NoStartupRecovery_0100, Function | SmallTest | Level1)
{
    DistributedDeviceService::GetInstance().InitLocalDevice("localPadAdd",
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PAD);
    DistributedService::GetInstance().isDestroyed_.store(false);
    DistributedSubscribeService::GetInstance().subscriberMap_.clear();
    MockSendRecording::GetInstance().Reset();

    DistributedDeviceInfo phone;
    phone.deviceId_ = "addDevicePhone";
    phone.deviceType_ = DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE;
    phone.networkId_ = "addDeviceNetwork";
    phone.udid_ = "addDeviceUdid";
    DistributedService::GetInstance().AddDevice(phone, "");
    ASSERT_EQ(WaitUntil([&]() {
        return DistributedDeviceService::GetInstance().CheckDeviceExist("addDevicePhone");
    }), true);

    ASSERT_EQ(HasMessageRecord(NotificationEventType::NOTIFICATION_MATCH_SYNC), false);
    ASSERT_EQ(DistributedSubscribeService::GetInstance().HasSubscriber("addDevicePhone"), false);
    CleanupPadPeer("addDevicePhone");
}

/**
 * @tc.name: FirstSyncMessage_SubscribeBeforePublish_0100
 * @tc.desc: First notification sync message recovers the pad subscription before publishing.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedServiceRecoveryTest, FirstSyncMessage_SubscribeBeforePublish_0100, Function | SmallTest | Level1)
{
    InitPadPeer("localPadSync", "syncPhone");

    std::shared_ptr<TlvBox> box = std::make_shared<TlvBox>();
    ASSERT_EQ(box->SetMessageType(NotificationEventType::PUBLISH_NOTIFICATION), true);
    DistributedService::GetInstance().OnHandleMsg(box);
    ASSERT_EQ(WaitUntil([]() {
        return MockNotificationHelperRecord::GetInstance().PublishCount() == 1;
    }), true);

    ASSERT_EQ(DistributedSubscribeService::GetInstance().HasSubscriber("syncPhone"), true);
    ASSERT_EQ(MockNotificationHelperRecord::GetInstance().SubscribeBeforePublish(), true);
    // only local subscription recovery: no proactive send/connection to the phone
    ASSERT_EQ(MockSendRecording::GetInstance().GetRecords().empty(), true);
    CleanupPadPeer("syncPhone");
}

/**
 * @tc.name: FirstSyncMessage_AllSyncTypes_0100
 * @tc.desc: All four notification sync message types trigger local subscription recovery before handling.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedServiceRecoveryTest, FirstSyncMessage_AllSyncTypes_0100, Function | SmallTest | Level1)
{
    const std::vector<int32_t> syncTypes = {
        NotificationEventType::PUBLISH_NOTIFICATION,
        NotificationEventType::SYNC_NOTIFICATION,
        NotificationEventType::REMOVE_NOTIFICATION,
        NotificationEventType::REMOVE_ALL_NOTIFICATIONS,
    };
    for (int32_t type : syncTypes) {
        InitPadPeer("localPadTypes", "syncPhone");
        std::shared_ptr<TlvBox> box = std::make_shared<TlvBox>();
        ASSERT_EQ(box->SetMessageType(type), true);
        DistributedService::GetInstance().OnHandleMsg(box);
        ASSERT_EQ(WaitUntil([]() {
            return MockNotificationHelperRecord::GetInstance().SubscribeCount() == 1;
        }), true);
        ASSERT_EQ(DistributedSubscribeService::GetInstance().HasSubscriber("syncPhone"), true);
        ASSERT_EQ(MockNotificationHelperRecord::GetInstance().SubscribeCount(), 1);
        ASSERT_EQ(MockSendRecording::GetInstance().GetRecords().empty(), true);
        CleanupPadPeer("syncPhone");
    }
}

/**
 * @tc.name: FirstSyncMessage_SkipOfflinePeer_0100
 * @tc.desc: Offline phone peers are not revived by the sync-message subscription recovery.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedServiceRecoveryTest, FirstSyncMessage_SkipOfflinePeer_0100, Function | SmallTest | Level1)
{
    InitPadPeer("localPadOffline", "syncPhone");
    DistributedDeviceInfo offline;
    offline.deviceId_ = "syncPhone";
    offline.deviceType_ = DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE;
    offline.peerState_ = DeviceState::STATE_OFFLINE;
    DistributedDeviceService::GetInstance().AddDeviceInfo(offline);

    std::shared_ptr<TlvBox> box = std::make_shared<TlvBox>();
    ASSERT_EQ(box->SetMessageType(NotificationEventType::PUBLISH_NOTIFICATION), true);
    DistributedService::GetInstance().OnHandleMsg(box);
    ASSERT_EQ(WaitUntil([]() {
        return MockNotificationHelperRecord::GetInstance().PublishCount() == 1;
    }), true);
    ASSERT_EQ(DistributedSubscribeService::GetInstance().HasSubscriber("syncPhone"), false);
    ASSERT_EQ(MockNotificationHelperRecord::GetInstance().SubscribeCount(), 0);
    CleanupPadPeer("syncPhone");
}

/**
 * @tc.name: FirstSyncMessage_NonPadOrNonPhone_0100
 * @tc.desc: Recovery only applies to pad local with phone peer.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedServiceRecoveryTest, FirstSyncMessage_NonPadOrNonPhone_0100, Function | SmallTest | Level1)
{
    InitPadPeer("localPhone", "syncPhone");
    DistributedDeviceService::GetInstance().InitLocalDevice("localPhone",
        DistributedHardware::DmDeviceType::DEVICE_TYPE_PHONE);
    std::shared_ptr<TlvBox> box = std::make_shared<TlvBox>();
    ASSERT_EQ(box->SetMessageType(NotificationEventType::PUBLISH_NOTIFICATION), true);
    DistributedService::GetInstance().OnHandleMsg(box);
    ASSERT_EQ(WaitUntil([]() {
        return MockNotificationHelperRecord::GetInstance().PublishCount() == 1;
    }), true);
    ASSERT_EQ(DistributedSubscribeService::GetInstance().HasSubscriber("syncPhone"), false);
    CleanupPadPeer("syncPhone");

    InitPadPeer("localPadWatch", "syncPhone");
    DistributedDeviceInfo watch;
    watch.deviceId_ = "syncPhone";
    watch.deviceType_ = DistributedHardware::DmDeviceType::DEVICE_TYPE_WATCH;
    watch.peerState_ = DeviceState::STATE_SYNC;
    DistributedDeviceService::GetInstance().AddDeviceInfo(watch);
    DistributedService::GetInstance().OnHandleMsg(box);
    ASSERT_EQ(WaitUntil([]() {
        return MockNotificationHelperRecord::GetInstance().PublishCount() == 1;
    }), true);
    ASSERT_EQ(DistributedSubscribeService::GetInstance().HasSubscriber("syncPhone"), false);
    CleanupPadPeer("syncPhone");
}

/**
 * @tc.name: FirstSyncMessage_ExistingSubscriber_0100
 * @tc.desc: Existing operation subscriber skips subscription recovery.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedServiceRecoveryTest, FirstSyncMessage_ExistingSubscriber_0100, Function | SmallTest | Level1)
{
    InitPadPeer("localPadExists", "syncPhone");
    DistributedSubscribeService::GetInstance().subscriberMap_["syncPhone"] =
        std::make_shared<DistribuedSubscriber>();
    MockNotificationHelperRecord::GetInstance().Reset();

    std::shared_ptr<TlvBox> box = std::make_shared<TlvBox>();
    ASSERT_EQ(box->SetMessageType(NotificationEventType::PUBLISH_NOTIFICATION), true);
    DistributedService::GetInstance().OnHandleMsg(box);
    ASSERT_EQ(WaitUntil([]() {
        return MockNotificationHelperRecord::GetInstance().PublishCount() == 1;
    }), true);
    ASSERT_EQ(MockNotificationHelperRecord::GetInstance().SubscribeCount(), 0);
    CleanupPadPeer("syncPhone");
}

/**
 * @tc.name: FirstSyncMessage_SubscribeFailureRetry_0100
 * @tc.desc: A failed subscribe attempt is retried on the next sync message.
 * @tc.type: FUNC
 */
HWTEST_F(DistributedServiceRecoveryTest, FirstSyncMessage_SubscribeFailureRetry_0100, Function | SmallTest | Level1)
{
    InitPadPeer("localPadFail", "syncPhone");
    MockNotificationHelperRecord::GetInstance().SetSubscribeResult(-1);
    std::shared_ptr<TlvBox> box = std::make_shared<TlvBox>();
    ASSERT_EQ(box->SetMessageType(NotificationEventType::PUBLISH_NOTIFICATION), true);
    DistributedService::GetInstance().OnHandleMsg(box);
    ASSERT_EQ(WaitUntil([]() {
        return MockNotificationHelperRecord::GetInstance().PublishCount() == 1;
    }), true);
    ASSERT_EQ(DistributedSubscribeService::GetInstance().HasSubscriber("syncPhone"), false);

    MockNotificationHelperRecord::GetInstance().SetSubscribeResult(0);
    DistributedService::GetInstance().OnHandleMsg(box);
    ASSERT_EQ(WaitUntil([]() {
        return MockNotificationHelperRecord::GetInstance().PublishCount() == 2 &&
            DistributedSubscribeService::GetInstance().HasSubscriber("syncPhone");
    }), true);
    ASSERT_EQ(DistributedSubscribeService::GetInstance().HasSubscriber("syncPhone"), true);
    CleanupPadPeer("syncPhone");
}
#endif
} // namespace Notification
} // namespace OHOS
