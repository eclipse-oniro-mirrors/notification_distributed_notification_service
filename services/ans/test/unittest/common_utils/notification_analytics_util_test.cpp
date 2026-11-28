/*
 * Copyright (c) 2021-2024 Huawei Device Co., Ltd.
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

#define private public

#include "ans_inner_errors.h"
#include "ans_service_errors.h"
#include "notification_analytics_util.h"
#include "mock_common_event_manager.h"
#include "mock_notification_config_parse_report.h"
#include "mock_time_service_client.h"
#include "string_wrapper.h"
#include "int_wrapper.h"
#include "want_params_wrapper.h"
#include "distributed_device_status.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {
std::string GetClientBundleName()
{
    return "test.bundle";
}

static void DrainReportCache()
{
    // ExecuteCacheList publishes only the front entry per call, so drain a bounded number of times.
    constexpr int32_t MAX_DRAIN_TIMES = 64;
    for (int32_t i = 0; i < MAX_DRAIN_TIMES; ++i) {
        NotificationAnalyticsUtil::ExecuteCacheList();
    }
}

class NotificationAnalyticsUtilTest : public testing::Test {
public:
    static void SetUpTestCase() {};
    static void TearDownTestCase() {};
    void SetUp() {};
    void TearDown()
    {
        NotificationAnalyticsUtil::ExecuteCacheList();
        NotificationAnalyticsUtil::ExecuteLiveViewReport();
        NotificationAnalyticsUtil::ExecuteSlotReportList();
        ResetTimeServiceMock();
    };
};

/**
 * @tc.name: NeedReport_100
 * @tc.desc: Test NeedReport when error code is ok and checkfailed is true.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, NeedReport_100, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.errorCode_ = ERR_OK;

    auto ret = message.NeedReport();

    ASSERT_FALSE(ret);
}

/**
 * @tc.name: NeedReport_200
 * @tc.desc: Test NeedReport.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, NeedReport_200, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.checkfailed_ = false;

    auto ret = message.NeedReport();

    ASSERT_TRUE(ret);
}

/**
 * @tc.name: Checkfailed_100
 * @tc.desc: Test Checkfailed when default is true.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, Checkfailed_100, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    bool checkfailed = false;

    message.Checkfailed(checkfailed);

    ASSERT_FALSE(message.checkfailed_);
}

/**
 * @tc.name: TypeCode_100
 * @tc.desc: Test TypeCode when default is -1.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, TypeCode_100, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    int32_t typeCode = 0;

    message.TypeCode(typeCode);

    ASSERT_EQ(message.typeCode_, 0);
}

/**
 * @tc.name: GetMessage_100
 * @tc.desc: Test GetMessage.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, GetMessage_100, Function | SmallTest | Level1)
{
    std::string expect = "test";
    HaMetaMessage message;
    message.message_ = expect;

    auto ret = message.GetMessage();

    ASSERT_EQ(ret, expect);
}

/**
 * @tc.name: DeleteReason_100
 * @tc.desc: Test DeleteReason when default is -1.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, DeleteReason_100, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    int32_t deleteReason = 0;

    message.DeleteReason(deleteReason);

    ASSERT_EQ(message.deleteReason_, deleteReason);
}

/**
 * @tc.name: ReportDeleteFailedEvent_100
 * @tc.desc: Test ReportDeleteFailedEvent.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportDeleteFailedEvent_100, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.errorCode_ = ERR_OK;
    message.checkfailed_ = false;
    std::string bundle = "bundle";
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto agentBundleOption = std::make_shared<NotificationBundleOption>(bundle, DEFAULT_UID);
    request->SetAgentBundle(agentBundleOption);

    NotificationAnalyticsUtil::ReportDeleteFailedEvent(request, message);

    ASSERT_EQ(message.agentBundleName_, bundle);
}

/**
 * @tc.name: ReportDeleteFailedEvent_200
 * @tc.desc: Test ReportDeleteFailedEvent when no need to report.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportDeleteFailedEvent_200, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.errorCode_ = ERR_OK;
    message.checkfailed_ = true;
    std::string bundle = "bundle";
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto agentBundleOption = std::make_shared<NotificationBundleOption>(bundle, DEFAULT_UID);
    request->SetAgentBundle(agentBundleOption);

    NotificationAnalyticsUtil::ReportDeleteFailedEvent(request, message);

    ASSERT_NE(message.agentBundleName_, bundle);
}

/**
 * @tc.name: Operation_100
 * @tc.desc: Test Operation.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, Operation_100, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(false);
    std::vector<std::string> deviceTypes;
    deviceTypes.push_back("abc");
    deviceTypes.push_back("2in1");
    deviceTypes.push_back("tablet");
    operationMessage.KeyNode(true).SyncPublish("notification_1", deviceTypes);
    operationMessage.ToJson();
    ASSERT_EQ(operationMessage.notificationData.countTime, 4);
    operationMessage.ResetData();
    operationMessage.KeyNode(true).SyncDelete("notification_1");

    operationMessage = HaOperationMessage(true);
    deviceTypes.clear();
    deviceTypes.push_back("abc");
    deviceTypes.push_back("wearable");
    deviceTypes.push_back("headset");
    operationMessage.KeyNode(false).SyncPublish("notification_1", deviceTypes);
    operationMessage.ToJson();
    ASSERT_EQ(operationMessage.liveViewData.countTime, 4);
    ASSERT_EQ(operationMessage.liveViewData.syncWatchHead, 1);
    operationMessage.KeyNode(false).SyncDelete("notification_1");
}

/**
 * @tc.name: Operation_200
 * @tc.desc: Test Operation.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, Operation_200, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(false);
    operationMessage.notificationData.countTime = 0;
    operationMessage.SyncDelete("2in1", std::string()).SyncClick("2in1").SyncReply("2in1");
    operationMessage.SyncDelete("pcb", std::string()).SyncClick("pcb").SyncReply("pcb");
    operationMessage.ToJson();

    ASSERT_EQ(operationMessage.notificationData.countTime, 3);
    operationMessage.ResetData();

    operationMessage.liveViewData.countTime = 0;
    operationMessage = HaOperationMessage(true);
    operationMessage.ResetData();
    operationMessage.SyncDelete("2in1", std::string()).SyncClick("2in1").SyncReply("2in1");
    operationMessage.SyncDelete("pcb", std::string()).SyncClick("pcb").SyncReply("pcb");
    operationMessage.ToJson();
    ASSERT_EQ(operationMessage.liveViewData.countTime, 3);
}

/**
 * @tc.name: Operation_300
 * @tc.desc: Test Operation.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, Operation_300, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(false);
    operationMessage.ResetData();
    ASSERT_EQ(operationMessage.DetermineWhetherToSend(), false);

    operationMessage.isLiveView_ = true;
    ASSERT_EQ(operationMessage.DetermineWhetherToSend(), false);

    operationMessage.isLiveView_ = false;
    operationMessage.liveViewData.keyNode++;
    ASSERT_EQ(operationMessage.DetermineWhetherToSend(), false);

    operationMessage.isLiveView_ = true;
    operationMessage.liveViewData.countTime = 10000;
    ASSERT_EQ(operationMessage.DetermineWhetherToSend(), true);

    operationMessage.liveViewData.countTime = 10;
    operationMessage.liveViewData.time = 0;
    ASSERT_EQ(operationMessage.DetermineWhetherToSend(), true);

    operationMessage.isLiveView_ = false;
    operationMessage.notificationData.countTime = 10000;
    ASSERT_EQ(operationMessage.DetermineWhetherToSend(), true);

    operationMessage.notificationData.countTime = 10;
    operationMessage.notificationData.time = 0;
    ASSERT_EQ(operationMessage.DetermineWhetherToSend(), true);
    operationMessage.ResetData();
}

/**
 * @tc.name: Operation_400
 * @tc.desc: Test Operation.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, Operation_400, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(true);
    operationMessage.liveViewData.keyNode++;
    NotificationAnalyticsUtil::ReportOperationsDotEvent(operationMessage);
    ASSERT_EQ(operationMessage.liveViewData.keyNode, 0);
}

/**
 * @tc.name: BuildAnsData_100
 * @tc.desc: Test BuildAnsData when including .
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, BuildAnsData_100, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto unifiedGroupInfo = std::make_shared<NotificationUnifiedGroupInfo>();
    auto extraInfo = std::make_shared<AAFwk::WantParams>();
    AAFwk::WantParams pushData;
    pushData.SetParam("msgId", AAFwk::String::Box("msgId"));
    pushData.SetParam("mcMsgId", AAFwk::String::Box("mcMsgId"));
    extraInfo->SetParam("pushData", AAFwk::WantParamWrapper::Box(pushData));
    unifiedGroupInfo->SetExtraInfo(extraInfo);
    request->SetUnifiedGroupInfo(unifiedGroupInfo);
    auto flags = std::make_shared<NotificationFlags>();
    request->SetFlags(flags);

    auto ret = NotificationAnalyticsUtil::BuildAnsData(request, message);

    ASSERT_TRUE(ret.find("msgId") != std::string::npos);
    ASSERT_TRUE(ret.find("mcMsgId") != std::string::npos);
}

/**
 * @tc.name: GetDeviceStatus_100
 * @tc.desc: Test GetDeviceStatus.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, GetDeviceStatus_100, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    std::string deviceType = "phone";
    std::bitset<DistributedDeviceStatus::STATUS_SIZE> bitStatus;
    request->AdddeviceStatu(deviceType, bitStatus.bitset<DistributedDeviceStatus::STATUS_SIZE>::to_string());

    auto ret = NotificationAnalyticsUtil::GetDeviceStatus(request);

    ASSERT_TRUE(ret.find("phone") != std::string::npos);
}

/**
 * @tc.name: SetControlFlags_100
 * @tc.desc: Test SetControlFlags when set controlFlags.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, SetControlFlags_100, Function | SmallTest | Level1)
{
    auto flags = std::make_shared<NotificationFlags>();
    uint32_t controlFlags = 0;
    flags->SetSoundEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetVibrationEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetLockScreenEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetBannerEnabled(NotificationConstant::FlagStatus::OPEN);

    auto ret = NotificationAnalyticsUtil::SetControlFlags(flags, controlFlags);

    ASSERT_EQ(ret, (0b1111 << 10));
}

/**
 * @tc.name: SetControlFlags_200
 * @tc.desc: Test SetControlFlags when clear controlFlags.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, SetControlFlags_200, Function | SmallTest | Level1)
{
    auto flags = std::make_shared<NotificationFlags>();
    uint32_t controlFlags = 0b1111 << 10;
    flags->SetSoundEnabled(NotificationConstant::FlagStatus::CLOSE);
    flags->SetVibrationEnabled(NotificationConstant::FlagStatus::CLOSE);
    flags->SetLockScreenEnabled(NotificationConstant::FlagStatus::CLOSE);
    flags->SetBannerEnabled(NotificationConstant::FlagStatus::CLOSE);

    auto ret = NotificationAnalyticsUtil::SetControlFlags(flags, controlFlags);

    ASSERT_EQ(ret, 0);
}

/**
 * @tc.name: AggregateLiveView_001
 * @tc.desc: Test AggregateLiveView
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, AggregateLiveView_001, Function | SmallTest | Level1)
{
    std::string bundle = "com.example.app#TAXI";
    int32_t status = 0;

    NotificationAnalyticsUtil::AddLiveViewFailedNum(bundle, status);
    NotificationAnalyticsUtil::AddLiveViewSuccessNum(bundle, status);
    bundle = "com.example.app2#-99";
    NotificationAnalyticsUtil::AddLocalLiveViewFailedNum(bundle);
    NotificationAnalyticsUtil::AddLocalLiveViewSuccessNum(bundle);
    ReportCache reportCache = NotificationAnalyticsUtil::AggregateLiveView();

    EXPECT_EQ(reportCache.eventCode, 7);
    std::string ansData = reportCache.want.GetStringParam("ansData");
    nlohmann::json jsonData = nlohmann::json::parse(ansData);
    EXPECT_TRUE(jsonData["data"].is_string());
    EXPECT_TRUE(jsonData["startTime"].is_number_integer());
    EXPECT_TRUE(jsonData["endTime"].is_number_integer());
}

/**
 * @tc.name: ReportFlowControl_001
 * @tc.desc: Test ReportFlowControl_001
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportFlowControl_001, Function | SmallTest | Level1)
{
    auto res = NotificationAnalyticsUtil::ReportFlowControl(0);
    EXPECT_TRUE(res);
}

/**
 * @tc.name: RemoveExpired_001
 * @tc.desc: Test RemoveExpired_001
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, RemoveExpired_001, Function | SmallTest | Level1)
{
    std::list<std::chrono::system_clock::time_point> list;
    auto now = std::chrono::system_clock::now();
    list.push_back(now);
    EXPECT_EQ(list.size(), 1);

    NotificationAnalyticsUtil::RemoveExpired(list, now, 100);
    EXPECT_EQ(list.size(), 1);

    NotificationAnalyticsUtil::RemoveExpired(list, now, -1);
    EXPECT_EQ(list.size(), 0);
}

/**
 * @tc.name: ReportSlotEnable_001
 * @tc.desc: Test ReportSlotEnable_001
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportSlotEnable_001, Function | SmallTest | Level1)
{
    NotificationAnalyticsUtil::GetAllSlotMessageCache(100);
    for (auto i = 0; i <= 20; ++i) {
        NotificationAnalyticsUtil::ReportSlotEnable();
    }
    auto res = NotificationAnalyticsUtil::ReportSlotEnable();
    EXPECT_FALSE(res);
}

/**
 * @tc.name: GetReportSlotMessage_001
 * @tc.desc: Test GetReportSlotMessage_001
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, GetReportSlotMessage_001, Function | SmallTest | Level1)
{
    std::string budleEntryKey = "1_1_1_1_1_1_1";
    std::string budleEntryValue = "1";
    ReportSlotMessage reportSlotMessage;
    int32_t userId = 1;
    NotificationAnalyticsUtil::ReportTriggerLiveView({"com.ohos.test"});
    auto res = NotificationAnalyticsUtil::GetReportSlotMessage(
        budleEntryKey, budleEntryValue, reportSlotMessage, userId);
    EXPECT_FALSE(res);
}

/**
 * @tc.name: GetReportSlotMessage_002
 * @tc.desc: Test GetReportSlotMessage_002 when match pattern successfully but not exists in database
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, GetReportSlotMessage_002, Function | SmallTest | Level1)
{
    std::string budleEntryKey = "ans_bundle_com.example.test20002000__slot_type_5_enabled";
    std::string budleEntryValue = "1";
    ReportSlotMessage reportSlotMessage;
    int32_t userId = 100;
    auto res = NotificationAnalyticsUtil::GetReportSlotMessage(
        budleEntryKey, budleEntryValue, reportSlotMessage, userId);
    EXPECT_FALSE(res);
}

/**
 * @tc.name: NeedReport_300
 * @tc.desc: Test NeedReport when errorCode is ERR_OK and checkfailed is true
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, NeedReport_300, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.errorCode_ = ERR_OK;
    message.checkfailed_ = true;

    auto ret = message.NeedReport();

    ASSERT_FALSE(ret);
}

/**
 * @tc.name: NeedReport_400
 * @tc.desc: Test NeedReport when errorCode is not ERR_OK and checkfailed is true
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, NeedReport_400, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.errorCode_ = ERR_ANS_INNER_INVALID_PARAM;
    message.checkfailed_ = true;

    auto ret = message.NeedReport();

    ASSERT_TRUE(ret);
}

/**
 * @tc.name: Message_001
 * @tc.desc: Test Message with print parameter true
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, Message_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    std::string testMessage = "Test message";
    message.errorCode_ = ERR_ANS_INNER_INVALID_PARAM;

    auto& ret = message.Message(testMessage, true);

    ASSERT_EQ(message.message_, testMessage);
}

/**
 * @tc.name: Message_002
 * @tc.desc: Test Message with print parameter false
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, Message_002, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    std::string testMessage = "Test message";
    message.errorCode_ = ERR_ANS_INNER_INVALID_PARAM;

    auto& ret = message.Message(testMessage, false);

    ASSERT_EQ(message.message_, testMessage);
}

/**
 * @tc.name: KeyNode_001
 * @tc.desc: Test KeyNode with true parameter
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, KeyNode_001, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(true);
    operationMessage.liveViewData.keyNode = 0;

    auto& ret = operationMessage.KeyNode(true);

    ASSERT_EQ(operationMessage.liveViewData.keyNode, 1);
}

/**
 * @tc.name: KeyNode_002
 * @tc.desc: Test KeyNode with false parameter
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, KeyNode_002, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(true);
    operationMessage.liveViewData.keyNode = 5;

    auto& ret = operationMessage.KeyNode(false);

    ASSERT_EQ(operationMessage.liveViewData.keyNode, 5);
}

/**
 * @tc.name: ToJson_001
 * @tc.desc: Test ToJson with isLiveView true
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ToJson_001, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(true);
    operationMessage.liveViewData.keyNode = 1;
    operationMessage.liveViewData.syncWatchHead = 1;

    auto jsonStr = operationMessage.ToJson();

    ASSERT_TRUE(jsonStr.find("liveview") != std::string::npos);
}

/**
 * @tc.name: ToJson_002
 * @tc.desc: Test ToJson with isLiveView false
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ToJson_002, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(false);
    operationMessage.notificationData.keyNode = 1;
    operationMessage.notificationData.syncWatchHead = 1;

    auto jsonStr = operationMessage.ToJson();

    ASSERT_TRUE(jsonStr.find("notification") != std::string::npos);
}

/**
 * @tc.name: SyncPublish_001
 * @tc.desc: Test SyncPublish with isLiveView true and headset device
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, SyncPublish_001, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(true);
    operationMessage.liveViewData.syncWatchHead = 0;
    std::vector<std::string> deviceTypes;
    deviceTypes.push_back("headset");
    deviceTypes.push_back("wearable");

    operationMessage.SyncPublish("test_hash", deviceTypes);

    ASSERT_EQ(operationMessage.liveViewData.syncWatchHead, 1);
}

/**
 * @tc.name: SyncPublish_002
 * @tc.desc: Test SyncPublish with isLiveView false
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, SyncPublish_002, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(false);
    operationMessage.notificationData.syncWatchHead = 0;
    std::vector<std::string> deviceTypes;
    deviceTypes.push_back("phone");

    operationMessage.SyncPublish("test_hash", deviceTypes);

    ASSERT_EQ(operationMessage.notificationData.syncWatchHead, 0);
}

/**
 * @tc.name: SyncDelete_001
 * @tc.desc: Test SyncDelete with isLiveView true
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, SyncDelete_001, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(true);
    std::vector<std::string> deviceTypes;
    deviceTypes.push_back("headset");
    operationMessage.SyncPublish("test_hash", deviceTypes);

    operationMessage.SyncDelete("test_hash");

    ASSERT_EQ(operationMessage.liveViewData.dataMap["headset"].hashCodes.size(), 0);
}

/**
 * @tc.name: SyncDelete_002
 * @tc.desc: Test SyncDelete with isLiveView false
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, SyncDelete_002, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(false);
    std::vector<std::string> deviceTypes;
    deviceTypes.push_back("phone");
    operationMessage.SyncPublish("test_hash", deviceTypes);

    operationMessage.SyncDelete("test_hash");

    ASSERT_EQ(operationMessage.notificationData.dataMap["phone"].hashCodes.size(), 0);
}

/**
 * @tc.name: SyncDeleteWithReason_001
 * @tc.desc: Test SyncDelete with deviceType and reason, isLiveView true
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, SyncDeleteWithReason_001, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(true);
    std::vector<std::string> deviceTypes;
    deviceTypes.push_back("headset");
    operationMessage.SyncPublish("test_hash", deviceTypes);

    operationMessage.SyncDelete("headset", "test_reason");

    ASSERT_EQ(operationMessage.liveViewData.dataMap["headset"].delTime, 1);
}

/**
 * @tc.name: SyncDeleteWithReason_002
 * @tc.desc: Test SyncDelete with deviceType and reason, isLiveView false
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, SyncDeleteWithReason_002, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(false);
    std::vector<std::string> deviceTypes;
    deviceTypes.push_back("phone");
    operationMessage.SyncPublish("test_hash", deviceTypes);

    operationMessage.SyncDelete("phone", "test_reason");

    ASSERT_EQ(operationMessage.notificationData.dataMap["phone"].delTime, 1);
}

/**
 * @tc.name: SyncClick_001
 * @tc.desc: Test SyncClick with isLiveView true
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, SyncClick_001, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(true);
    std::vector<std::string> deviceTypes;
    deviceTypes.push_back("headset");
    operationMessage.SyncPublish("test_hash", deviceTypes);

    operationMessage.SyncClick("headset");

    ASSERT_EQ(operationMessage.liveViewData.dataMap["headset"].clickTime, 1);
}

/**
 * @tc.name: SyncClick_002
 * @tc.desc: Test SyncClick with isLiveView false
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, SyncClick_002, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(false);
    std::vector<std::string> deviceTypes;
    deviceTypes.push_back("phone");
    operationMessage.SyncPublish("test_hash", deviceTypes);

    operationMessage.SyncClick("phone");

    ASSERT_EQ(operationMessage.notificationData.dataMap["phone"].clickTime, 1);
}

/**
 * @tc.name: SyncReply_001
 * @tc.desc: Test SyncReply with isLiveView true
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, SyncReply_001, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(true);
    std::vector<std::string> deviceTypes;
    deviceTypes.push_back("headset");
    operationMessage.SyncPublish("test_hash", deviceTypes);

    operationMessage.SyncReply("headset");

    ASSERT_EQ(operationMessage.liveViewData.dataMap["headset"].replyTime, 1);
}

/**
 * @tc.name: SyncReply_002
 * @tc.desc: Test SyncReply with isLiveView false
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, SyncReply_002, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(false);
    std::vector<std::string> deviceTypes;
    deviceTypes.push_back("phone");
    operationMessage.SyncPublish("test_hash", deviceTypes);

    operationMessage.SyncReply("phone");

    ASSERT_EQ(operationMessage.notificationData.dataMap["phone"].replyTime, 1);
}

/**
 * @tc.name: ReportTipsEvent_001
 * @tc.desc: Test ReportTipsEvent with nullptr request
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportTipsEvent_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    sptr<NotificationRequest> request = nullptr;

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportTipsEvent(request, message));
}

/**
 * @tc.name: ReportPublishFailedEvent_001
 * @tc.desc: Test ReportPublishFailedEvent with nullptr request
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportPublishFailedEvent_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    sptr<NotificationRequest> request = nullptr;

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportPublishFailedEvent(request, message));
}

/**
 * @tc.name: ReportPublishFailedEvent_002
 * @tc.desc: Test ReportPublishFailedEvent with INT32_MAX sceneId
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportPublishFailedEvent_002, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.sceneId_ = INT32_MAX;
    message.branchId_ = 1;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportPublishFailedEvent(request, message));
}

/**
 * @tc.name: ReportPublishFailedEvent_003
 * @tc.desc: Test ReportPublishFailedEvent with INT32_MAX branchId
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportPublishFailedEvent_003, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.sceneId_ = 1;
    message.branchId_ = INT32_MAX;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportPublishFailedEvent(request, message));
}

/**
 * @tc.name: ReportDeleteFailedEvent_003
 * @tc.desc: Test ReportDeleteFailedEvent with nullptr request
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportDeleteFailedEvent_003, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    sptr<NotificationRequest> request = nullptr;

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportDeleteFailedEvent(request, message));
}

/**
 * @tc.name: ReportDeleteFailedEvent_004
 * @tc.desc: Test ReportDeleteFailedEvent with null agent bundle
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportDeleteFailedEvent_004, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.errorCode_ = ERR_OK;
    message.checkfailed_ = false;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportDeleteFailedEvent(request, message));
}

/**
 * @tc.name: ReportSAPublishSuccessEvent_001
 * @tc.desc: Test ReportSAPublishSuccessEvent with nullptr request
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportSAPublishSuccessEvent_001, Function | SmallTest | Level1)
{
    int32_t callUid = 1000;
    sptr<NotificationRequest> request = nullptr;

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportSAPublishSuccessEvent(request, callUid));
}

/**
 * @tc.name: ReportPublishWithUserInput_001
 * @tc.desc: Test ReportPublishWithUserInput with nullptr request
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportPublishWithUserInput_001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = nullptr;

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportPublishWithUserInput(request));
}

/**
 * @tc.name: ReportPublishWithUserInput_002
 * @tc.desc: Test ReportPublishWithUserInput without user input button
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportPublishWithUserInput_002, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportPublishWithUserInput(request));
}

/**
 * @tc.name: ReportPublishSuccessEvent_001
 * @tc.desc: Test ReportPublishSuccessEvent with nullptr request
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportPublishSuccessEvent_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    sptr<NotificationRequest> request = nullptr;

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportPublishSuccessEvent(request, message));
}

/**
 * @tc.name: ReportLiveViewNumber_001
 * @tc.desc: Test ReportLiveViewNumber via ReportPublishFailedEvent when contentType is LIVE_VIEW but
 *           GetContent() returns nullptr (type field set, content pointer null - IPC inconsistent state).
 *           Verifies the failure-reporting path does not crash.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportLiveViewNumber_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.sceneId_ = 1;
    message.branchId_ = 1;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    ASSERT_EQ(request->GetNotificationType(), NotificationContent::Type::LIVE_VIEW);
    request->notificationContent_ = nullptr;
    ASSERT_EQ(request->GetNotificationType(), NotificationContent::Type::LIVE_VIEW);
    ASSERT_EQ(request->GetContent(), nullptr);

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportPublishFailedEvent(request, message));
}

/**
 * @tc.name: ReportLiveViewNumber_002
 * @tc.desc: Test ReportLiveViewNumber via ReportPublishSuccessEvent when GetContent() is non-null but
 *           GetNotificationContent() returns nullptr (inner content_ null while outer wrapper exists).
 *           Verifies the success-reporting path does not crash on inner null.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportLiveViewNumber_002, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    ASSERT_EQ(request->GetNotificationType(), NotificationContent::Type::LIVE_VIEW);
    request->GetContent()->content_ = nullptr;
    ASSERT_NE(request->GetContent(), nullptr);
    ASSERT_EQ(request->GetContent()->GetNotificationContent(), nullptr);

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportPublishSuccessEvent(request, message));
}

/**
 * @tc.name: ReportLiveViewNumber_003
 * @tc.desc: Test ReportLiveViewNumber via ReportPublishFailedEvent when GetContent() is non-null but
 *           GetNotificationContent() returns nullptr. Verifies failure path does not crash on inner null.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportLiveViewNumber_003, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.sceneId_ = 1;
    message.branchId_ = 1;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    ASSERT_EQ(request->GetNotificationType(), NotificationContent::Type::LIVE_VIEW);
    request->GetContent()->content_ = nullptr;
    ASSERT_EQ(request->GetContent()->GetNotificationContent(), nullptr);

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportPublishFailedEvent(request, message));
}

/**
 * @tc.name: ReportLiveViewNumber_004
 * @tc.desc: Test ReportLiveViewNumber via ReportPublishSuccessEvent with LIVE_VIEW type and null content,
 *           verifies the success-reporting path does not crash on inconsistent request state.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportLiveViewNumber_004, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->notificationContent_ = nullptr;

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportPublishSuccessEvent(request, message));
}

/**
 * @tc.name: ReportLiveViewNumber_EventNotPartOfKey_001
 * @tc.desc: Test the live view aggregation key only contains the bundle name. Different
 *           client-controlled extraInfo "event" values must NOT create separate map entries,
 *           otherwise an attacker could create unbounded entries (memory DoS) or squeeze out
 *           statistics of other bundles.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportLiveViewNumber_EventNotPartOfKey_001,
    Function | SmallTest | Level1)
{
    // drain entries possibly left by previous cases
    NotificationAnalyticsUtil::AggregateLiveView();
 
    const std::string bundleName = "attacker.bundle";
    const std::string fakeEvents[] = {"fake_event_a", "fake_event_b"};
    for (const auto &fakeEvent : fakeEvents) {
        sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
        ASSERT_NE(request, nullptr);
        request->SetCreatorBundleName(bundleName);
        auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
        liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
        auto extras = std::make_shared<AAFwk::WantParams>();
        extras->SetParam("event", AAFwk::String::Box(fakeEvent));
        liveViewContent->SetExtraInfo(extras);
        request->SetContent(std::make_shared<NotificationContent>(liveViewContent));
        // 0 is PUBLISH_ERROR_EVENT_CODE (file-local constant, not visible here)
        NotificationAnalyticsUtil::ReportLiveViewNumber(request, 0);
    }
    {
        // third report without extraInfo: must also be counted after the fix
        // (no longer requires extraInfo to be present)
        sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
        ASSERT_NE(request, nullptr);
        request->SetCreatorBundleName(bundleName);
        auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
        liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
        request->SetContent(std::make_shared<NotificationContent>(liveViewContent));
        NotificationAnalyticsUtil::ReportLiveViewNumber(request, 0);
    }
 
    ReportCache reportCache = NotificationAnalyticsUtil::AggregateLiveView();
    std::string ansData = reportCache.want.GetStringParam("ansData");
    // all three reports collapse into one entry with aggregated failed count 3
    EXPECT_NE(ansData.find(bundleName + ":0,3"), std::string::npos);
    size_t count = 0;
    size_t pos = ansData.find(bundleName);
    while (pos != std::string::npos) {
        count++;
        pos = ansData.find(bundleName, pos + bundleName.length());
    }
    EXPECT_EQ(count, 1);
}
 
/**
 * @tc.name: ReportLiveViewNumber_EmptyBundleNameSkip_001
 * @tc.desc: Test ReportLiveViewNumber skips reporting when the bundle name cannot be resolved
 *           (empty), so unresolved bundles never share or pollute one aggregation entry.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportLiveViewNumber_EmptyBundleNameSkip_001,
    Function | SmallTest | Level1)
{
    // drain entries possibly left by previous cases
    NotificationAnalyticsUtil::AggregateLiveView();
 
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    request->SetContent(std::make_shared<NotificationContent>(liveViewContent));
    // owner and creator bundle names are both empty by default
 
    NotificationAnalyticsUtil::ReportLiveViewNumber(request, 0);
 
    ReportCache reportCache = NotificationAnalyticsUtil::AggregateLiveView();
    std::string ansData = reportCache.want.GetStringParam("ansData");
    EXPECT_NE(ansData.find("\"data\":\"\""), std::string::npos);
}

/**
 * @tc.name: ReportBadgeChange_001
 * @tc.desc: Test ReportBadgeChange with nullptr badgeData
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportBadgeChange_001, Function | SmallTest | Level1)
{
    sptr<BadgeNumberCallbackData> badgeData = nullptr;

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportBadgeChange(badgeData));
}

/**
 * @tc.name: ReportPublishBadge_001
 * @tc.desc: Test ReportPublishBadge with nullptr request
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportPublishBadge_001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = nullptr;

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportPublishBadge(request));
}

/**
 * @tc.name: ReportPublishBadge_002
 * @tc.desc: Test ReportPublishBadge with badge number <= 0
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportPublishBadge_002, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetBadgeNumber(0);

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportPublishBadge(request));
}

/**
 * @tc.name: BuildAnsData_002
 * @tc.desc: Test BuildAnsData without unified group info
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, BuildAnsData_002, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto flags = std::make_shared<NotificationFlags>();
    request->SetFlags(flags);

    auto ret = NotificationAnalyticsUtil::BuildAnsData(request, message);

    ASSERT_TRUE(ret.find("uid") != std::string::npos);
}

/**
 * @tc.name: BuildAnsData_003
 * @tc.desc: Test BuildAnsData no longer reports the classification of the request.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationAnalyticsUtilTest, BuildAnsData_003, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    request->SetClassification("IM");
    auto flags = std::make_shared<NotificationFlags>();
    request->SetFlags(flags);

    auto ret = NotificationAnalyticsUtil::BuildAnsData(request, message);

    // Other fields are still reported, so the check below is not vacuous.
    ASSERT_TRUE(ret.find("\"uid\"") != std::string::npos);
    EXPECT_EQ(ret.find("\"class\""), std::string::npos);
}

/**
 * @tc.name: BuildExtraInfoWithReq_001
 * @tc.desc: Test BuildExtraInfoWithReq with live view content
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, BuildExtraInfoWithReq_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.sceneId_ = 1;
    message.branchId_ = 1;
    message.errorCode_ = ERR_OK;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);

    auto ret = NotificationAnalyticsUtil::BuildExtraInfoWithReq(message, request);

    ASSERT_TRUE(ret.find("scene") != std::string::npos);
}

/**
 * @tc.name: BuildExtraInfoWithReq_002
 * @tc.desc: Test BuildExtraInfoWithReq when contentType is LIVE_VIEW but GetContent() returns nullptr,
 *           verifies no null deref when type field and content pointer are inconsistent.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, BuildExtraInfoWithReq_002, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.sceneId_ = 1;
    message.branchId_ = 1;
    message.errorCode_ = ERR_OK;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    ASSERT_EQ(request->GetNotificationType(), NotificationContent::Type::LIVE_VIEW);
    request->notificationContent_ = nullptr;
    ASSERT_EQ(request->GetContent(), nullptr);

    std::string ret;
    EXPECT_NO_THROW(ret = NotificationAnalyticsUtil::BuildExtraInfoWithReq(message, request));
    ASSERT_TRUE(ret.find("scene") != std::string::npos);
}

/**
 * @tc.name: BuildExtraInfoWithReq_003
 * @tc.desc: Test BuildExtraInfoWithReq when GetContent() is non-null but GetNotificationContent() returns nullptr,
 *           verifies no null deref on inner content_ being null.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, BuildExtraInfoWithReq_003, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.sceneId_ = 1;
    message.branchId_ = 1;
    message.errorCode_ = ERR_OK;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    ASSERT_EQ(request->GetNotificationType(), NotificationContent::Type::LIVE_VIEW);
    request->GetContent()->content_ = nullptr;
    ASSERT_NE(request->GetContent(), nullptr);
    ASSERT_EQ(request->GetContent()->GetNotificationContent(), nullptr);

    std::string ret;
    EXPECT_NO_THROW(ret = NotificationAnalyticsUtil::BuildExtraInfoWithReq(message, request));
    ASSERT_TRUE(ret.find("scene") != std::string::npos);
}

/**
 * @tc.name: BuildExtraInfoWithReq_004
 * @tc.desc: Test BuildExtraInfoWithReq with live view extraInfo: the event is still reported while
 *           LayoutData.layoutType is no longer reported.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationAnalyticsUtilTest, BuildExtraInfoWithReq_004, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.sceneId_ = 1;
    message.branchId_ = 1;
    message.errorCode_ = ERR_OK;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    auto extraInfo = std::make_shared<AAFwk::WantParams>();
    extraInfo->SetParam("event", AAFwk::String::Box("update"));
    extraInfo->SetParam("LayoutData.layoutType", AAFwk::Integer::Box(5));
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetExtraInfo(extraInfo);
    auto content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);

    auto ret = NotificationAnalyticsUtil::BuildExtraInfoWithReq(message, request);

    // The extraInfo branch is executed, so the check below is not vacuous.
    ASSERT_TRUE(ret.find("et") != std::string::npos);
    EXPECT_EQ(ret.find("lt"), std::string::npos);
}

/**
 * @tc.name: BuildCloneReportData_001
 * @tc.desc: Test BuildCloneReportData drops the subscription infos (Bluetooth addresses) and the
 *           granted bundle list from the clone report, while the other clone fields are kept.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationAnalyticsUtilTest, BuildCloneReportData_001, Function | SmallTest | Level1)
{
    const std::string bluetoothAddress = "AA:BB:CC:DD:EE:FF";
    const std::string grantedBundle = "com.test.granted";
    NotificationCloneBundleInfo cloneBundleInfo;
    cloneBundleInfo.SetBundleName("com.test.clone");
    cloneBundleInfo.SetEnabledExtensionSubscription(NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON);
    sptr<NotificationExtensionSubscriptionInfo> subscriptionInfo =
        new (std::nothrow) NotificationExtensionSubscriptionInfo(bluetoothAddress,
            NotificationConstant::SubscribeType::BLUETOOTH);
    ASSERT_NE(subscriptionInfo, nullptr);
    cloneBundleInfo.SetExtensionSubscriptionInfos({ subscriptionInfo });
    sptr<NotificationBundleOption> grantedBundleOption =
        new (std::nothrow) NotificationBundleOption(grantedBundle, 100);
    ASSERT_NE(grantedBundleOption, nullptr);
    cloneBundleInfo.SetExtensionSubscriptionBundles({ grantedBundleOption });

    auto data = NotificationAnalyticsUtil::BuildCloneReportData(cloneBundleInfo);
    std::string report = data.dump();

    // the subscription payload is neither present as a key nor as content
    EXPECT_FALSE(data.contains("extensionSubscriptionInfo"));
    EXPECT_FALSE(data.contains("extensionSubscriptionBundles"));
    EXPECT_EQ(report.find(bluetoothAddress), std::string::npos);
    EXPECT_EQ(report.find(grantedBundle), std::string::npos);
    // the other clone fields are kept, including the extension subscription switch
    ASSERT_TRUE(data.contains("name"));
    EXPECT_EQ(data["name"].get<std::string>(), "com.test.clone");
    ASSERT_TRUE(data.contains("enableExtensionSubscription"));
    EXPECT_EQ(data["enableExtensionSubscription"].get<int32_t>(),
        static_cast<int32_t>(NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON));
}

/**
 * @tc.name: BuildCloneReportData_002
 * @tc.desc: Test BuildCloneReportData without subscription data: the two keys are absent and the
 *           basic clone fields are still reported.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationAnalyticsUtilTest, BuildCloneReportData_002, Function | SmallTest | Level1)
{
    NotificationCloneBundleInfo cloneBundleInfo;
    cloneBundleInfo.SetBundleName("com.test.clone");

    auto data = NotificationAnalyticsUtil::BuildCloneReportData(cloneBundleInfo);

    EXPECT_FALSE(data.contains("extensionSubscriptionInfo"));
    EXPECT_FALSE(data.contains("extensionSubscriptionBundles"));
    ASSERT_TRUE(data.contains("name"));
    EXPECT_EQ(data["name"].get<std::string>(), "com.test.clone");
}

/**
 * @tc.name: ReportTriggerLiveView_NotOverseaDevice_001
 * @tc.desc: Test ReportTriggerLiveView still reports on a non-oversea device.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportTriggerLiveView_NotOverseaDevice_001,
    Function | SmallTest | Level1)
{
    ResetPublishCommonEventCount();

    NotificationAnalyticsUtil::ReportTriggerLiveView({ "com.test.bundle" });

    EXPECT_EQ(GetPublishCommonEventCount(), 1);
}

/**
 * @tc.name: ReportVoiceBroadcastInfo_NotOverseaDevice_001
 * @tc.desc: Test ReportVoiceBroadcastInfo still reports on a non-oversea device.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportVoiceBroadcastInfo_NotOverseaDevice_001,
    Function | SmallTest | Level1)
{
    ResetPublishCommonEventCount();

    NotificationAnalyticsUtil::ReportVoiceBroadcastInfo(0, "hashCode", "externInfo");

    EXPECT_EQ(GetPublishCommonEventCount(), 1);
}

/**
 * @tc.name: ReportSkipFailedEvent_NotOverseaDevice_001
 * @tc.desc: Test ReportSkipFailedEvent still caches the event on a non-oversea device, so that it is
 *           published when the report cache is executed.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportSkipFailedEvent_NotOverseaDevice_001,
    Function | SmallTest | Level1)
{
    // Drain entries left by earlier cases: ExecuteCacheList publishes only the front entry per call.
    constexpr int32_t MAX_DRAIN_TIMES = 64;
    for (int32_t i = 0; i < MAX_DRAIN_TIMES; ++i) {
        NotificationAnalyticsUtil::ExecuteCacheList();
    }
    ResetPublishCommonEventCount();
    HaMetaMessage message;

    NotificationAnalyticsUtil::ReportSkipFailedEvent(message);
    NotificationAnalyticsUtil::ExecuteCacheList();

    EXPECT_EQ(GetPublishCommonEventCount(), 1);
}

/**
 * @tc.name: ReportSkipFailedEvent_Payload_001
 * @tc.desc: Test ReportSkipFailedEvent publishes a modify event carrying the scene, the branch, the
 *           detail and the slot type of the message.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportSkipFailedEvent_Payload_001, Function | SmallTest | Level1)
{
    DrainReportCache();
    ResetPublishCommonEventCount();
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_1, EventBranchId::BRANCH_5)
        .SlotType(static_cast<int32_t>(NotificationConstant::SlotType::LIVE_VIEW))
        .Message("type unmatch, id:100");

    NotificationAnalyticsUtil::ReportSkipFailedEvent(message);
    NotificationAnalyticsUtil::ExecuteCacheList();

    EXPECT_EQ(GetPublishCommonEventCount(), 1);
    EXPECT_EQ(GetLastPublishedCode(), 6);
    EventFwk::Want want = GetLastPublishedWant();
    EXPECT_EQ(want.GetIntParam("slotType", -1), static_cast<int>(NotificationConstant::SlotType::LIVE_VIEW));
    std::string extraInfo = want.GetStringParam("extraInfo");
    EXPECT_NE(extraInfo.find("\"scene\":1"), std::string::npos);
    EXPECT_NE(extraInfo.find("\"branch\":5"), std::string::npos);
    EXPECT_NE(extraInfo.find("type unmatch, id:100"), std::string::npos);
}

/**
 * @tc.name: ReportTriggerLiveView_Payload_001
 * @tc.desc: Test ReportTriggerLiveView publishes the bundle list with the live view trigger sub code.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportTriggerLiveView_Payload_001, Function | SmallTest | Level1)
{
    ResetPublishCommonEventCount();

    NotificationAnalyticsUtil::ReportTriggerLiveView({ "com.test.a", "com.test.b" });

    EXPECT_EQ(GetPublishCommonEventCount(), 1);
    nlohmann::json jsonData = nlohmann::json::parse(GetLastPublishedWant().GetStringParam("ansData"));
    EXPECT_EQ(jsonData["subCode"].get<std::string>(), "103");
    EXPECT_EQ(jsonData["data"], nlohmann::json::array({ "com.test.a", "com.test.b" }));
}

/**
 * @tc.name: ReportVoiceBroadcastInfo_Payload_001
 * @tc.desc: Test ReportVoiceBroadcastInfo publishes the voice broadcast fields with its sub code.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportVoiceBroadcastInfo_Payload_001, Function | SmallTest | Level1)
{
    ResetPublishCommonEventCount();

    NotificationAnalyticsUtil::ReportVoiceBroadcastInfo(3, "hash", "extern");

    EXPECT_EQ(GetPublishCommonEventCount(), 1);
    nlohmann::json jsonData = nlohmann::json::parse(GetLastPublishedWant().GetStringParam("ansData"));
    EXPECT_EQ(jsonData["subCode"].get<std::string>(), "105");
    EXPECT_EQ(jsonData["data"]["errorCode"].get<int32_t>(), 3);
    EXPECT_EQ(jsonData["data"]["hashCode"].get<std::string>(), "hash");
    EXPECT_EQ(jsonData["data"]["externInfo"].get<std::string>(), "extern");
}

/**
 * @tc.name: ReportCloneInfo_NotTrustBundle_001
 * @tc.desc: Test ReportCloneInfo publishes nothing for a bundle outside the report trust list.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportCloneInfo_NotTrustBundle_001, Function | SmallTest | Level1)
{
    NotificationCloneBundleInfo cloneBundleInfo;
    cloneBundleInfo.SetBundleName("com.test.clone");
    ResetReportTrustBundles();
    ResetPublishCommonEventCount();

    NotificationAnalyticsUtil::ReportCloneInfo(cloneBundleInfo);

    EXPECT_EQ(GetPublishCommonEventCount(), 0);
}

/**
 * @tc.name: ReportCloneInfo_TrustBundle_001
 * @tc.desc: Test ReportCloneInfo publishes subCode 104 for a trusted bundle, and the published ansData
 *           carries neither the subscription infos nor the granted bundle list.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportCloneInfo_TrustBundle_001, Function | SmallTest | Level1)
{
    const std::string bluetoothAddress = "AA:BB:CC:DD:EE:FF";
    const std::string grantedBundle = "com.test.granted";
    NotificationCloneBundleInfo cloneBundleInfo;
    cloneBundleInfo.SetBundleName("com.test.clone");
    cloneBundleInfo.SetEnabledExtensionSubscription(NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON);
    sptr<NotificationExtensionSubscriptionInfo> subscriptionInfo = new NotificationExtensionSubscriptionInfo(
        bluetoothAddress, NotificationConstant::SubscribeType::BLUETOOTH);
    ASSERT_NE(subscriptionInfo, nullptr);
    cloneBundleInfo.SetExtensionSubscriptionInfos({ subscriptionInfo });
    sptr<NotificationBundleOption> grantedBundleOption = new NotificationBundleOption(grantedBundle, 100);
    ASSERT_NE(grantedBundleOption, nullptr);
    cloneBundleInfo.SetExtensionSubscriptionBundles({ grantedBundleOption });
    MockReportTrustBundles({ "com.test.clone" });
    ResetPublishCommonEventCount();

    NotificationAnalyticsUtil::ReportCloneInfo(cloneBundleInfo);

    EXPECT_EQ(GetPublishCommonEventCount(), 1);
    EXPECT_EQ(GetLastPublishedCode(), 7);
    std::string ansData = GetLastPublishedWant().GetStringParam("ansData");
    nlohmann::json jsonData = nlohmann::json::parse(ansData);
    EXPECT_EQ(jsonData["subCode"].get<std::string>(), "104");
    EXPECT_FALSE(jsonData["data"].contains("extensionSubscriptionInfo"));
    EXPECT_FALSE(jsonData["data"].contains("extensionSubscriptionBundles"));
    EXPECT_EQ(jsonData["data"]["enableExtensionSubscription"].get<int32_t>(),
        static_cast<int32_t>(NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON));
    EXPECT_EQ(jsonData["data"]["name"].get<std::string>(), "com.test.clone");
    EXPECT_EQ(ansData.find(bluetoothAddress), std::string::npos);
    EXPECT_EQ(ansData.find(grantedBundle), std::string::npos);
    ResetReportTrustBundles();
}

/**
 * @tc.name: GetFlowOptionByType_001
 * @tc.desc: Test GetFlowOptionByType with MODIFY_ERROR_EVENT_CODE
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, GetFlowOptionByType_001, Function | SmallTest | Level1)
{
    auto option = NotificationAnalyticsUtil::GetFlowOptionByType(6);

    ASSERT_EQ(option.count, 6);
    ASSERT_EQ(option.time, 60);
}

/**
 * @tc.name: GetFlowOptionByType_002
 * @tc.desc: Test GetFlowOptionByType with default code
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, GetFlowOptionByType_002, Function | SmallTest | Level1)
{
    auto option = NotificationAnalyticsUtil::GetFlowOptionByType(999);

    ASSERT_EQ(option.count, 5);
    ASSERT_EQ(option.time, 60);
}

/**
 * @tc.name: ReportFlowControl_002
 * @tc.desc: Test ReportFlowControl with invalid type
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportFlowControl_002, Function | SmallTest | Level1)
{
    auto res = NotificationAnalyticsUtil::ReportFlowControl(999);
    EXPECT_FALSE(res);
}

/**
 * @tc.name: ReportModifyEvent_001
 * @tc.desc: Test ReportModifyEvent with unFlowControl true
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportModifyEvent_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.sceneId_ = 1;
    message.branchId_ = 1;
    message.errorCode_ = ERR_OK;

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportModifyEvent(message, true));
}

/**
 * @tc.name: ReportModifyEvent_002
 * @tc.desc: Test ReportModifyEvent with unFlowControl false
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportModifyEvent_002, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.sceneId_ = 1;
    message.branchId_ = 1;
    message.errorCode_ = ERR_OK;

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportModifyEvent(message, false));
}

/**
 * @tc.name: ReportDeleteFailedEvent_005
 * @tc.desc: Test ReportDeleteFailedEvent without request
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportDeleteFailedEvent_005, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.sceneId_ = 1;
    message.branchId_ = 1;
    message.errorCode_ = ERR_OK;
    message.checkfailed_ = false;

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportDeleteFailedEvent(message));
}

/**
 * @tc.name: ReportNotificationEvent_001
 * @tc.desc: Test ReportNotificationEvent with Want and eventCode
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ReportNotificationEvent_001, Function | SmallTest | Level1)
{
    EventFwk::Want want;
    want.SetBundle("test_bundle");
    int32_t eventCode = 0;
    std::string reason = "test_reason";

    EXPECT_NO_THROW(NotificationAnalyticsUtil::ReportNotificationEvent(want, eventCode, reason));
}

/**
 * @tc.name: CommonNotificationEvent_001
 * @tc.desc: Test CommonNotificationEvent with nullptr request
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, CommonNotificationEvent_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    sptr<NotificationRequest> request = nullptr;
    int32_t eventCode = 0;

    EXPECT_NO_THROW(NotificationAnalyticsUtil::CommonNotificationEvent(request, eventCode, message));
}

/**
 * @tc.name: DetermineWhetherToSend_001
 * @tc.desc: Test DetermineWhetherToSend with liveView and keyNode
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, DetermineWhetherToSend_001, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(true);
    operationMessage.liveViewData.keyNode = 1;

    auto ret = operationMessage.DetermineWhetherToSend();

    ASSERT_TRUE(ret);
}

/**
 * @tc.name: DetermineWhetherToSend_002
 * @tc.desc: Test DetermineWhetherToSend with liveView and high countTime
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, DetermineWhetherToSend_002, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(true);
    operationMessage.liveViewData.countTime = 10000;

    auto ret = operationMessage.DetermineWhetherToSend();

    ASSERT_TRUE(ret);
}

/**
 * @tc.name: DetermineWhetherToSend_003
 * @tc.desc: Test DetermineWhetherToSend with notification and high countTime
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, DetermineWhetherToSend_003, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(false);
    operationMessage.notificationData.countTime = 10000;

    auto ret = operationMessage.DetermineWhetherToSend();

    ASSERT_TRUE(ret);
}

/**
 * @tc.name: ResetData_001
 * @tc.desc: Test ResetData with isLiveView true
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ResetData_001, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(true);
    operationMessage.liveViewData.countTime = 100;
    operationMessage.liveViewData.keyNode = 5;

    operationMessage.ResetData();

    ASSERT_EQ(operationMessage.liveViewData.countTime, 0);
    ASSERT_EQ(operationMessage.liveViewData.keyNode, 0);
}

/**
 * @tc.name: ResetData_002
 * @tc.desc: Test ResetData with isLiveView false
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ResetData_002, Function | SmallTest | Level1)
{
    HaOperationMessage operationMessage = HaOperationMessage(false);
    operationMessage.notificationData.countTime = 100;
    operationMessage.notificationData.keyNode = 5;

    operationMessage.ResetData();

    ASSERT_EQ(operationMessage.notificationData.countTime, 0);
    ASSERT_EQ(operationMessage.notificationData.keyNode, 0);
}

/**
 * @tc.name: Append_001
 * @tc.desc: Test Append method
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, Append_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.message_ = "Hello";

    auto& ret = message.Append(" World");

    ASSERT_EQ(message.message_, "Hello World");
}

/**
 * @tc.name: BundleName_001
 * @tc.desc: Test BundleName method
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, BundleName_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    std::string bundleName = "test.bundle";

    auto& ret = message.BundleName(bundleName);

    ASSERT_EQ(message.bundleName_, bundleName);
}

/**
 * @tc.name: AgentBundleName_001
 * @tc.desc: Test AgentBundleName method
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, AgentBundleName_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    std::string agentBundleName = "test.agent.bundle";

    auto& ret = message.AgentBundleName(agentBundleName);

    ASSERT_EQ(message.agentBundleName_, agentBundleName);
}

/**
 * @tc.name: Path_001
 * @tc.desc: Test Path method
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, Path_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    std::string path = "/test/path";

    auto& ret = message.Path(path);

    ASSERT_EQ(message.path_, path);
}

/**
 * @tc.name: SceneId_001
 * @tc.desc: Test SceneId method
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, SceneId_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    uint32_t sceneId = 5;

    auto& ret = message.SceneId(sceneId);

    ASSERT_EQ(message.sceneId_, sceneId);
}

/**
 * @tc.name: BranchId_001
 * @tc.desc: Test BranchId method
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, BranchId_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    uint32_t branchId = 3;

    auto& ret = message.BranchId(branchId);

    ASSERT_EQ(message.branchId_, branchId);
}

/**
 * @tc.name: NotificationId_001
 * @tc.desc: Test NotificationId method
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, NotificationId_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    int32_t notificationId = 123;

    auto& ret = message.NotificationId(notificationId);

    ASSERT_EQ(message.notificationId_, notificationId);
}

/**
 * @tc.name: SlotType_001
 * @tc.desc: Test SlotType method
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, SlotType_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    int32_t slotType = 1;

    auto& ret = message.SlotType(slotType);

    ASSERT_EQ(message.slotType_, slotType);
}

/**
 * @tc.name: Build_001
 * @tc.desc: Test Build method
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, Build_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    message.sceneId_ = 1;
    message.branchId_ = 2;
    message.errorCode_ = ERR_OK;
    message.message_ = "test";

    auto ret = message.Build();

    ASSERT_TRUE(ret.find("1") != std::string::npos);
    ASSERT_TRUE(ret.find("2") != std::string::npos);
    ASSERT_TRUE(ret.find("test") != std::string::npos);
}

/**
 * @tc.name: AddLiveViewSuccessNum_001
 * @tc.desc: Test AddLiveViewSuccessNum with existing bundle
 * @tc.type:: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, AddLiveViewSuccessNum_001, Function | SmallTest | Level1)
{
    std::string bundle = "com.example.app#TAXI";
    int32_t status = 0;

    EXPECT_NO_THROW(NotificationAnalyticsUtil::AddLiveViewSuccessNum(bundle, status));
}

/**
 * @tc.name: AddLiveViewFailedNum_001
 * @tc.desc: Test AddLiveViewFailedNum with existing bundle
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, AddLiveViewFailedNum_001, Function | SmallTest | Level1)
{
    std::string bundle = "com.example.app#TAXI";
    int32_t status = 0;

    EXPECT_NO_THROW(NotificationAnalyticsUtil::AddLiveViewFailedNum(bundle, status));
}

/**
 * @tc.name: AddLocalLiveViewSuccessNum_001
 * @tc.desc: Test AddLocalLiveViewSuccessNum with existing bundle
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, AddLocalLiveViewSuccessNum_001, Function | SmallTest | Level1)
{
    std::string bundle = "com.example.app#-99";

    EXPECT_NO_THROW(NotificationAnalyticsUtil::AddLocalLiveViewSuccessNum(bundle));
}

/**
 * @tc.name: AddLocalLiveViewFailedNum_001
 * @tc.desc: Test AddLocalLiveViewFailedNum with existing bundle
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, AddLocalLiveViewFailedNum_001, Function | SmallTest | Level1)
{
    std::string bundle = "com.example.app#-99";

    EXPECT_NO_THROW(NotificationAnalyticsUtil::AddLocalLiveViewFailedNum(bundle));
}

/**
 * @tc.name: MakeRequestBundle_001
 * @tc.desc: Test MakeRequestBundle with empty bundle names
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, MakeRequestBundle_001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();

    NotificationAnalyticsUtil::MakeRequestBundle(request);

    ASSERT_EQ(request->GetCreatorBundleName(), "test.bundle");
}

/**
 * @tc.name: MakeRequestBundle_002
 * @tc.desc: Test MakeRequestBundle with existing bundle names
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, MakeRequestBundle_002, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetOwnerBundleName("owner.bundle");
    request->SetCreatorBundleName("creator.bundle");

    NotificationAnalyticsUtil::MakeRequestBundle(request);

    ASSERT_EQ(request->GetOwnerBundleName(), "owner.bundle");
    ASSERT_EQ(request->GetCreatorBundleName(), "creator.bundle");
}

/**
 * @tc.name: EventSceneId_SCENE_34_001
 * @tc.desc: Test EventSceneId::SCENE_34 exists and can be used
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationAnalyticsUtilTest, EventSceneId_SCENE_34_001, Function | SmallTest | Level1)
{
    HaMetaMessage message(EventSceneId::SCENE_34, EventBranchId::BRANCH_0);
    ASSERT_EQ(message.sceneId_, static_cast<uint32_t>(EventSceneId::SCENE_34));
    ASSERT_EQ(message.branchId_, static_cast<uint32_t>(EventBranchId::BRANCH_0));
}

/**
 * @tc.name: EventSceneId_SCENE_34_002
 * @tc.desc: Test HaMetaMessage with SCENE_34 for IsBannerEnabled scenario
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationAnalyticsUtilTest, EventSceneId_SCENE_34_002, Function | SmallTest | Level1)
{
    HaMetaMessage message(EventSceneId::SCENE_34, EventBranchId::BRANCH_0);
    std::string errMessage = "not in profile,  bundleName :testBundle";
    message.Message(errMessage);
    ASSERT_EQ(message.sceneId_, static_cast<uint32_t>(EventSceneId::SCENE_34));
    ASSERT_TRUE(message.message_.find("testBundle") != std::string::npos);
}

/**
 * @tc.name: ExecuteCacheList_StartTimerFailed_001
 * @tc.desc: Test ExecuteCacheList when StartTimer returns false. DestroyTimer should be called.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ExecuteCacheList_StartTimerFailed_001, Function | SmallTest | Level1)
{
    MockStartTimerFailed(true);
    EventFwk::Want want;
    want.SetAction("notification.event.PUSH_AGENT");
    NotificationAnalyticsUtil::AddListCache(want, 6);
    EXPECT_TRUE(IsDestroyTimerCalled());
}

/**
 * @tc.name: ExecuteCacheList_StartTimerSuccess_001
 * @tc.desc: Test ExecuteCacheList when StartTimer returns true. DestroyTimer should not be called.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ExecuteCacheList_StartTimerSuccess_001, Function | SmallTest | Level1)
{
    MockStartTimerFailed(false);
    EventFwk::Want want;
    want.SetAction("notification.event.PUSH_AGENT");
    NotificationAnalyticsUtil::AddListCache(want, 6);
    EXPECT_FALSE(IsDestroyTimerCalled());
}

/**
 * @tc.name: ExecuteCacheList_SelfHealing_001
 * @tc.desc: Test self-healing: StartTimer fails then succeeds on next AddListCache.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ExecuteCacheList_SelfHealing_001, Function | SmallTest | Level1)
{
    MockStartTimerFailed(false);
    NotificationAnalyticsUtil::ExecuteCacheList();

    MockStartTimerFailed(true);
    EventFwk::Want want;
    want.SetAction("notification.event.PUSH_AGENT");
    NotificationAnalyticsUtil::AddListCache(want, 6);
    EXPECT_TRUE(IsDestroyTimerCalled());

    int32_t countAfterFirst = GetCreateTimerCallCount();
    ResetTimeServiceMock();
    MockStartTimerFailed(false);
    NotificationAnalyticsUtil::AddListCache(want, 6);
    EXPECT_FALSE(IsDestroyTimerCalled());
    EXPECT_GT(GetCreateTimerCallCount(), countAfterFirst);
}

/**
 * @tc.name: StartSuccessReportTimer_StartTimerFailed_001
 * @tc.desc: Test StartSuccessReportTimer when StartTimer returns false.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, StartSuccessReportTimer_StartTimerFailed_001, Function | SmallTest | Level1)
{
    MockStartTimerFailed(false);
    EventFwk::Want want;
    want.SetAction("notification.event.PUSH_AGENT");
    NotificationAnalyticsUtil::AddSuccessListCache(want, 7);

    ResetTimeServiceMock();
    MockStartTimerFailed(true);
    NotificationAnalyticsUtil::StartSuccessReportTimer();
    EXPECT_TRUE(IsDestroyTimerCalled());
}

/**
 * @tc.name: StartSuccessReportTimer_StartTimerSuccess_001
 * @tc.desc: Test StartSuccessReportTimer when StartTimer returns true.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, StartSuccessReportTimer_StartTimerSuccess_001, Function | SmallTest | Level1)
{
    MockStartTimerFailed(false);
    NotificationAnalyticsUtil::StartSuccessReportTimer();
    EXPECT_FALSE(IsDestroyTimerCalled());
}

/**
 * @tc.name: CreateLiveViewTimerExecute_StartTimerFailed_001
 * @tc.desc: Test CreateLiveViewTimerExecute when StartTimer returns false. DestroyTimer should be called.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, CreateLiveViewTimerExecute_StartTimerFailed_001, Function | SmallTest | Level1)
{
    MockStartTimerFailed(true);
    NotificationAnalyticsUtil::CreateLiveViewTimerExecute();
    EXPECT_TRUE(IsDestroyTimerCalled());
}

/**
 * @tc.name: ExecuteLiveViewReport_StartTimerFailed_001
 * @tc.desc: Test ExecuteLiveViewReport when liveViewMessages is empty. StartTimer not called.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ExecuteLiveViewReport_StartTimerFailed_001, Function | SmallTest | Level1)
{
    MockStartTimerFailed(true);
    EXPECT_NO_THROW(NotificationAnalyticsUtil::ExecuteLiveViewReport());
    EXPECT_FALSE(IsDestroyTimerCalled());
}

/**
 * @tc.name: CreateSlotTimerExecute_StartTimerFailed_001
 * @tc.desc: Test CreateSlotTimerExecute when StartTimer returns false. Should return false.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, CreateSlotTimerExecute_StartTimerFailed_001, Function | SmallTest | Level1)
{
    MockStartTimerFailed(true);
    std::vector<int32_t> userIds = {0};
    auto ret = NotificationAnalyticsUtil::CreateSlotTimerExecute(userIds);
    EXPECT_FALSE(ret);
    EXPECT_TRUE(IsDestroyTimerCalled());
}

/**
 * @tc.name: ExecuteSlotReportList_StartTimerFailed_001
 * @tc.desc: Test ExecuteSlotReportList when slotEnabledList_ is empty. StartTimer not called.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, ExecuteSlotReportList_StartTimerFailed_001, Function | SmallTest | Level1)
{
    MockStartTimerFailed(true);
    EXPECT_NO_THROW(NotificationAnalyticsUtil::ExecuteSlotReportList());
    EXPECT_FALSE(IsDestroyTimerCalled());
}

/**
 * @tc.name: HaMetaMessage_DefaultValues_001
 * @tc.desc: Test default-constructed HaMetaMessage has sceneId_ == 0 and branchId_ == 0.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, HaMetaMessage_DefaultValues_001, Function | SmallTest | Level1)
{
    HaMetaMessage message;
    ASSERT_EQ(message.sceneId_, 0u);
    ASSERT_EQ(message.branchId_, 0u);
}

/**
 * @tc.name: CreateCleanExperDataTimerExecute_CreateTimerFailed_001
 * @tc.desc: Test CreateCleanExperDataTimerExecute when CreateTimer returns 0, should return early
 *           without starting or destroying timer.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, CreateCleanExperDataTimerExecute_CreateTimerFailed_001,
    Function | SmallTest | Level1)
{
    ResetTimeServiceMock();
    MockCreateTimerFailed(true);
    NotificationAnalyticsUtil::CreateCleanExperDataTimerExecute();
    EXPECT_EQ(GetCreateTimerCallCount(), 1);
    EXPECT_FALSE(IsDestroyTimerCalled());
    ResetTimeServiceMock();
}

/**
 * @tc.name: CreateCleanExperDataTimerExecute_StartTimerFailed_001
 * @tc.desc: Test CreateCleanExperDataTimerExecute when StartTimer returns false, DestroyTimer
 *           should be called and timer id should be reset.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, CreateCleanExperDataTimerExecute_StartTimerFailed_001,
    Function | SmallTest | Level1)
{
    ResetTimeServiceMock();
    MockStartTimerFailed(true);
    NotificationAnalyticsUtil::CreateCleanExperDataTimerExecute();
    EXPECT_TRUE(IsDestroyTimerCalled());
    ResetTimeServiceMock();
}

/**
 * @tc.name: CreateCleanExperDataTimerExecute_StartTimerSuccess_001
 * @tc.desc: Test CreateCleanExperDataTimerExecute when StartTimer returns true, DestroyTimer
 *           should not be called.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, CreateCleanExperDataTimerExecute_StartTimerSuccess_001,
    Function | SmallTest | Level1)
{
    ResetTimeServiceMock();
    MockStartTimerFailed(false);
    NotificationAnalyticsUtil::CreateCleanExperDataTimerExecute();
    EXPECT_FALSE(IsDestroyTimerCalled());
    ResetTimeServiceMock();
}

/**
 * @tc.name: CreateCleanExperDataTimerExecute_SelfHealing_001
 * @tc.desc: Test self-healing: after StartTimer fails, next CreateCleanExperDataTimerExecute
 *           creates timer again and succeeds.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationAnalyticsUtilTest, CreateCleanExperDataTimerExecute_SelfHealing_001,
    Function | SmallTest | Level1)
{
    ResetTimeServiceMock();
    MockStartTimerFailed(true);
    NotificationAnalyticsUtil::CreateCleanExperDataTimerExecute();
    EXPECT_TRUE(IsDestroyTimerCalled());

    // timer id was reset to 0, next call should create timer again and start successfully
    ResetTimeServiceMock();
    MockStartTimerFailed(false);
    NotificationAnalyticsUtil::CreateCleanExperDataTimerExecute();
    EXPECT_GT(GetCreateTimerCallCount(), 0);
    EXPECT_FALSE(IsDestroyTimerCalled());
    ResetTimeServiceMock();
}
}
}
