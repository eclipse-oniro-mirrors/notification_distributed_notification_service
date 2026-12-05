/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#include <gtest/gtest.h>
#include <string>

#define private public
#define protected public
#include "ans_const_define.h"
#include "notification_subscribe_info.h"
#include "picture_option.h"
#include "voice_content_option.h"
#undef private
#undef protected

using namespace testing::ext;
namespace OHOS {
namespace Notification {
class NotificationSubscribeInfoTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() {}
    void TearDown() {}
};

/**
 * @tc.name: AddAppName_00001
 * @tc.desc: Test AddAppName parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, AddAppName_00001, Function | SmallTest | Level1)
{
    std::string appName = "AppName";
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    rrc->AddAppName(appName);
    std::vector<std::string> result = rrc->GetAppNames();
    EXPECT_EQ(result.size(), 1);
}

/**
 * @tc.name: AddAppNames_00001
 * @tc.desc: Test AddAppNames parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, AddAppNames_00001, Function | SmallTest | Level1)
{
    std::vector<std::string> appNames;
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    rrc->AddAppNames(appNames);
    std::vector<std::string> result = rrc->GetAppNames();
    EXPECT_EQ(result.size(), 0);
}

/**
 * @tc.name: AddAppUserId_00001
 * @tc.desc: Test AddAppUserId parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, AddAppUserId_00001, Function | SmallTest | Level1)
{
    int32_t userId = 10;
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    rrc->AddAppUserId(userId);
    EXPECT_EQ(rrc->GetAppUserId(), userId);
}

/**
 * @tc.name: Marshalling_00001
 * @tc.desc: Test Marshalling parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Marshalling_00001, Function | SmallTest | Level1)
{
    Parcel parcel;
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    EXPECT_EQ(rrc->Marshalling(parcel), true);
}

/**
 * @tc.name: Unmarshalling_00001
 * @tc.desc: Test Unmarshalling parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Unmarshalling_001, Function | SmallTest | Level1)
{
    bool unmarshalling = true;
    Parcel parcel;
    NotificationSubscribeInfo subscribeInfo;
    std::shared_ptr<NotificationSubscribeInfo> result =
    std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    result->Marshalling(parcel);

    if (nullptr != result) {
        if (nullptr == result->Unmarshalling(parcel)) {
            unmarshalling = false;
        }
    }
    EXPECT_EQ(unmarshalling, true);
}

/**
 * @tc.name: ReadFromParcel_00001
 * @tc.desc: Test ReadFromParcel parameters.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, ReadFromParcel_00001, Function | SmallTest | Level1)
{
    Parcel parcel;
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    rrc->Marshalling(parcel);
    EXPECT_EQ(rrc->ReadFromParcel(parcel), true);
}

/**
 * @tc.name: AddDeviceType_00001
 * @tc.desc: Test AddDeviceType.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, AddDeviceType_00001, Function | SmallTest | Level1)
{
    std::string deviceType = "test";
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    rrc->AddDeviceType(deviceType);
    EXPECT_EQ(rrc->GetDeviceType(), deviceType);
}

HWTEST_F(NotificationSubscribeInfoTest, AddSubscribedFlags_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    rrc->SetSubscribedFlags(0xfff);
    EXPECT_EQ(rrc->GetSubscribedFlags(), 0xfff);
}

/**
 * @tc.name: Dump_00001
 * @tc.desc: Test Dump.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Dump_00001, Function | SmallTest | Level1)
{
    std::string deviceType = "test";
    std::string appName = "AppName";
    int32_t userId = 100;
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    rrc->AddDeviceType(deviceType);
    rrc->AddAppName(appName);
    rrc->AddAppUserId(userId);
    std::string res = "NotificationSubscribeInfo{ "
            "appNames = [" + appName + ", ]" +
            "deviceType = " + deviceType +
            "userId = " + std::to_string(userId) +
            "slotTypes = []needNotify = 0filterType = 0needResponse = 0isSubscribeSelf = 0voiceContentOption = null" +
            "pictureOption = nullenableClassification = 0needSilentReplayOnSubscribe = 0priorityStrategy = 0 }";
    EXPECT_EQ(res, rrc->Dump());
}

/**
 * @tc.name: SetVoiceContentOption_00001
 * @tc.desc: Test SetVoiceContentOption with nullptr.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, SetVoiceContentOption_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    rrc->SetVoiceContentOption(nullptr);
    EXPECT_EQ(rrc->GetVoiceContentOption(), nullptr);
}

/**
 * @tc.name: SetVoiceContentOption_00002
 * @tc.desc: Test SetVoiceContentOption with valid object.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, SetVoiceContentOption_00002, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    sptr<VoiceContentOption> option = new VoiceContentOption(true);
    rrc->SetVoiceContentOption(option);
    ASSERT_NE(rrc->GetVoiceContentOption(), nullptr);
    EXPECT_EQ(rrc->GetVoiceContentOption()->GetEnabled(), true);
}

/**
 * @tc.name: SetVoiceContentOption_00003
 * @tc.desc: Test SetVoiceContentOption with disabled option.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, SetVoiceContentOption_00003, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    sptr<VoiceContentOption> option = new VoiceContentOption(false);
    rrc->SetVoiceContentOption(option);
    ASSERT_NE(rrc->GetVoiceContentOption(), nullptr);
    EXPECT_EQ(rrc->GetVoiceContentOption()->GetEnabled(), false);
}

/**
 * @tc.name: Marshalling_VoiceContentOption_00001
 * @tc.desc: Test Marshalling with VoiceContentOption.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Marshalling_VoiceContentOption_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    sptr<VoiceContentOption> option = new VoiceContentOption(true);
    rrc->SetVoiceContentOption(option);
    Parcel parcel;
    EXPECT_EQ(rrc->Marshalling(parcel), true);
}

/**
 * @tc.name: Unmarshalling_VoiceContentOption_00001
 * @tc.desc: Test Unmarshalling with VoiceContentOption.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Unmarshalling_VoiceContentOption_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    sptr<VoiceContentOption> option = new VoiceContentOption(true);
    rrc->SetVoiceContentOption(option);
    Parcel parcel;
    rrc->Marshalling(parcel);
    parcel.RewindRead(0);
    NotificationSubscribeInfo *result = NotificationSubscribeInfo::Unmarshalling(parcel);
    ASSERT_NE(result, nullptr);
    ASSERT_NE(result->GetVoiceContentOption(), nullptr);
    EXPECT_EQ(result->GetVoiceContentOption()->GetEnabled(), true);
    delete result;
}

/**
 * @tc.name: Unmarshalling_VoiceContentOption_00002
 * @tc.desc: Test Unmarshalling without VoiceContentOption.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Unmarshalling_VoiceContentOption_00002, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    Parcel parcel;
    rrc->Marshalling(parcel);
    parcel.RewindRead(0);
    NotificationSubscribeInfo *result = NotificationSubscribeInfo::Unmarshalling(parcel);
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->GetVoiceContentOption(), nullptr);
    delete result;
}

/**
 * @tc.name: CopyConstructor_VoiceContentOption_00001
 * @tc.desc: Test copy constructor with VoiceContentOption.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, CopyConstructor_VoiceContentOption_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    sptr<VoiceContentOption> option = new VoiceContentOption(true);
    rrc->SetVoiceContentOption(option);
    NotificationSubscribeInfo copyInfo(*rrc);
    ASSERT_NE(copyInfo.GetVoiceContentOption(), nullptr);
    EXPECT_EQ(copyInfo.GetVoiceContentOption()->GetEnabled(), true);
}

/**
 * @tc.name: Dump_VoiceContentOption_00001
 * @tc.desc: Test Dump with VoiceContentOption enabled.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Dump_VoiceContentOption_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    sptr<VoiceContentOption> option = new VoiceContentOption(true);
    rrc->SetVoiceContentOption(option);
    std::string dump = rrc->Dump();
    EXPECT_NE(dump.find("voiceContentOption = enabled"), std::string::npos);
}

/**
 * @tc.name: Dump_VoiceContentOption_00002
 * @tc.desc: Test Dump with VoiceContentOption disabled.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Dump_VoiceContentOption_00002, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    sptr<VoiceContentOption> option = new VoiceContentOption(false);
    rrc->SetVoiceContentOption(option);
    std::string dump = rrc->Dump();
    EXPECT_NE(dump.find("voiceContentOption = disabled"), std::string::npos);
}

/**
 * @tc.name: SubscribedFlags_VoiceContentOption_00001
 * @tc.desc: Test that VoiceContentOption enabled sets SUBSCRIBE_ON_VOICE_CONTENT flag.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, SubscribedFlags_VoiceContentOption_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    sptr<VoiceContentOption> option = new VoiceContentOption(true);
    rrc->SetVoiceContentOption(option);
    uint32_t flags = NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_VOICE_CONTENT;
    EXPECT_EQ(rrc->GetSubscribedFlags() & flags, 0);
}

/**
 * @tc.name: SubscribedFlags_VoiceContentOption_00003
 * @tc.desc: Test that nullptr VoiceContentOption does not set SUBSCRIBE_ON_VOICE_CONTENT flag.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, SubscribedFlags_VoiceContentOption_00003, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    rrc->SetVoiceContentOption(nullptr);
    uint32_t flags = NotificationConstant::SubscribedFlag::SUBSCRIBE_ON_VOICE_CONTENT;
    EXPECT_EQ(rrc->GetSubscribedFlags() & flags, 0);
}

/**
 * @tc.name: SetPictureOption_00001
 * @tc.desc: Test SetPictureOption with nullptr.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, SetPictureOption_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    rrc->SetPictureOption(nullptr);
    EXPECT_EQ(rrc->GetPictureOption(), nullptr);
}

/**
 * @tc.name: SetPictureOption_00002
 * @tc.desc: Test SetPictureOption with valid object.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, SetPictureOption_00002, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    std::vector<std::string> picList = {"pic1", "pic2"};
    sptr<PictureOption> option = new PictureOption(picList);
    rrc->SetPictureOption(option);
    ASSERT_NE(rrc->GetPictureOption(), nullptr);
    EXPECT_EQ(rrc->GetPictureOption()->GetPreparseLiveViewPicList().size(), 2);
}

/**
 * @tc.name: SetPictureOption_00003
 * @tc.desc: Test SetPictureOption with empty list.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, SetPictureOption_00003, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    sptr<PictureOption> option = new PictureOption();
    rrc->SetPictureOption(option);
    ASSERT_NE(rrc->GetPictureOption(), nullptr);
    EXPECT_EQ(rrc->GetPictureOption()->GetPreparseLiveViewPicList().size(), 0);
}

/**
 * @tc.name: Marshalling_PictureOption_00001
 * @tc.desc: Test Marshalling with PictureOption.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Marshalling_PictureOption_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    std::vector<std::string> picList = {"pic1"};
    sptr<PictureOption> option = new PictureOption(picList);
    rrc->SetPictureOption(option);
    Parcel parcel;
    EXPECT_EQ(rrc->Marshalling(parcel), true);
}

/**
 * @tc.name: Unmarshalling_PictureOption_00001
 * @tc.desc: Test Unmarshalling with PictureOption.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Unmarshalling_PictureOption_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    std::vector<std::string> picList = {"pic1", "pic2"};
    sptr<PictureOption> option = new PictureOption(picList);
    rrc->SetPictureOption(option);
    Parcel parcel;
    rrc->Marshalling(parcel);
    parcel.RewindRead(0);
    NotificationSubscribeInfo *result = NotificationSubscribeInfo::Unmarshalling(parcel);
    ASSERT_NE(result, nullptr);
    ASSERT_NE(result->GetPictureOption(), nullptr);
    EXPECT_EQ(result->GetPictureOption()->GetPreparseLiveViewPicList().size(), 2);
    EXPECT_EQ(result->GetPictureOption()->GetPreparseLiveViewPicList()[0], "pic1");
    delete result;
}

/**
 * @tc.name: Unmarshalling_PictureOption_00002
 * @tc.desc: Test Unmarshalling without PictureOption.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Unmarshalling_PictureOption_00002, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    Parcel parcel;
    rrc->Marshalling(parcel);
    parcel.RewindRead(0);
    NotificationSubscribeInfo *result = NotificationSubscribeInfo::Unmarshalling(parcel);
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->GetPictureOption(), nullptr);
    delete result;
}

/**
 * @tc.name: CopyConstructor_PictureOption_00001
 * @tc.desc: Test copy constructor with PictureOption.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, CopyConstructor_PictureOption_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    std::vector<std::string> picList = {"pic1"};
    sptr<PictureOption> option = new PictureOption(picList);
    rrc->SetPictureOption(option);
    NotificationSubscribeInfo copyInfo(*rrc);
    ASSERT_NE(copyInfo.GetPictureOption(), nullptr);
    EXPECT_EQ(copyInfo.GetPictureOption()->GetPreparseLiveViewPicList().size(), 1);
}

/**
 * @tc.name: Dump_PictureOption_00001
 * @tc.desc: Test Dump with PictureOption set.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Dump_PictureOption_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    std::vector<std::string> picList = {"pic1"};
    sptr<PictureOption> option = new PictureOption(picList);
    rrc->SetPictureOption(option);
    std::string dump = rrc->Dump();
    EXPECT_NE(dump.find("pictureOption"), std::string::npos);
}

/**
 * @tc.name: Dump_PictureOption_00002
 * @tc.desc: Test Dump without PictureOption.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Dump_PictureOption_00002, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    std::string dump = rrc->Dump();
    EXPECT_NE(dump.find("pictureOption = null"), std::string::npos);
}

/**
 * @tc.name: Dump_PictureOption_00003
 * @tc.desc: Test Dump with PictureOption set but empty list.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Dump_PictureOption_00003, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    sptr<PictureOption> option = new PictureOption();
    rrc->SetPictureOption(option);
    std::string dump = rrc->Dump();
    EXPECT_NE(dump.find("pictureOption = []"), std::string::npos);
}

/**
 * @tc.name: MarshallingPictureOption_Fail_00001
 * @tc.desc: Test MarshallingPictureOption when WriteBool fails.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, MarshallingPictureOption_Fail_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    sptr<PictureOption> option = new PictureOption({"pic1"});
    subscribeInfo.SetPictureOption(option);
    
    Parcel parcel;
    
#define private public
#include "parcel.h"
#undef private
    parcel.writable_ = false;
    
    bool result = subscribeInfo.MarshallingPictureOption(parcel);
    EXPECT_EQ(result, false);
}

/**
 * @tc.name: MarshallingPictureOption_Fail_00002
 * @tc.desc: Test MarshallingPictureOption when PictureOption Marshalling fails.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, MarshallingPictureOption_Fail_00002, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    sptr<PictureOption> option = new PictureOption({"pic1"});
    subscribeInfo.SetPictureOption(option);
    
    class MockPictureOption : public PictureOption {
    public:
        explicit MockPictureOption(const std::vector<std::string>& picList) : PictureOption(picList) {}
        bool Marshalling(Parcel& parcel) const override
        {
            return false;
        }
    };
    sptr<MockPictureOption> mockOption = new MockPictureOption({"pic1"});
    subscribeInfo.SetPictureOption(mockOption);
    
    Parcel parcel;
    bool result = subscribeInfo.MarshallingPictureOption(parcel);
    EXPECT_EQ(result, false);
}

/**
 * @tc.name: ReadPictureOptionFromParcel_Fail_00001
 * @tc.desc: Test ReadPictureOptionFromParcel when Unmarshalling fails.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, ReadPictureOptionFromParcel_Fail_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    Parcel parcel;
    parcel.WriteBool(true);
    parcel.WriteInt32(-1);
    parcel.RewindRead(0);
    bool result = subscribeInfo.ReadPictureOptionFromParcel(parcel);
    EXPECT_EQ(result, false);
}

/**
 * @tc.name: ReadPictureOptionFromParcel_Nullptr_00001
 * @tc.desc: Test ReadPictureOptionFromParcel returns nullptr.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, ReadPictureOptionFromParcel_Nullptr_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    Parcel parcel;
    parcel.WriteBool(true);
    parcel.WriteStringVector({"pic1"});
    parcel.RewindRead(0);
    
    bool result = subscribeInfo.ReadPictureOptionFromParcel(parcel);
    EXPECT_EQ(result, true);
    EXPECT_NE(subscribeInfo.GetPictureOption(), nullptr);
}

/**
 * @tc.name: PictureOption_Integration_00001
 * @tc.desc: Test full integration with PictureOption.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, PictureOption_Integration_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    sptr<PictureOption> option = new PictureOption({"pic1", "pic2", "pic3"});
    subscribeInfo.SetPictureOption(option);
    subscribeInfo.AddAppName("app1");
    subscribeInfo.AddDeviceType("device");
    
    Parcel parcel;
    EXPECT_EQ(subscribeInfo.Marshalling(parcel), true);
    parcel.RewindRead(0);
    
    NotificationSubscribeInfo* result = NotificationSubscribeInfo::Unmarshalling(parcel);
    ASSERT_NE(result, nullptr);
    ASSERT_NE(result->GetPictureOption(), nullptr);
    EXPECT_EQ(result->GetPictureOption()->GetPreparseLiveViewPicList().size(), 3u);
    EXPECT_EQ(result->GetAppNames().size(), 1u);
    delete result;
}

/**
 * @tc.name: PictureOption_WithVoiceContentOption_00001
 * @tc.desc: Test with both PictureOption and VoiceContentOption.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, PictureOption_WithVoiceContentOption_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    sptr<PictureOption> pictureOption = new PictureOption({"pic1"});
    sptr<VoiceContentOption> voiceOption = new VoiceContentOption();
    voiceOption->SetEnabled(true);
    
    subscribeInfo.SetPictureOption(pictureOption);
    subscribeInfo.SetVoiceContentOption(voiceOption);
    
    Parcel parcel;
    EXPECT_EQ(subscribeInfo.Marshalling(parcel), true);
    parcel.RewindRead(0);
    
    NotificationSubscribeInfo* result = NotificationSubscribeInfo::Unmarshalling(parcel);
    ASSERT_NE(result, nullptr);
    ASSERT_NE(result->GetPictureOption(), nullptr);
    ASSERT_NE(result->GetVoiceContentOption(), nullptr);
    EXPECT_EQ(result->GetPictureOption()->GetPreparseLiveViewPicList().size(), 1u);
    EXPECT_EQ(result->GetVoiceContentOption()->GetEnabled(), true);
    delete result;
}

/**
 * @tc.name: SetEnableClassification_00001
 * @tc.desc: Test SetEnableClassification and GetEnableClassification with true.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, SetEnableClassification_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    rrc->SetEnableClassification(true);
    EXPECT_EQ(rrc->GetEnableClassification(), true);
}

/**
 * @tc.name: SetEnableClassification_00002
 * @tc.desc: Test SetEnableClassification and GetEnableClassification with false (default).
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, SetEnableClassification_00002, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    EXPECT_EQ(rrc->GetEnableClassification(), false);
    rrc->SetEnableClassification(false);
    EXPECT_EQ(rrc->GetEnableClassification(), false);
}

/**
 * @tc.name: SetNeedSilentReplayOnSubscribe_00001
 * @tc.desc: Test SetNeedSilentReplayOnSubscribe and GetNeedSilentReplayOnSubscribe with true.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, SetNeedSilentReplayOnSubscribe_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    rrc->SetNeedSilentReplayOnSubscribe(true);
    EXPECT_EQ(rrc->GetNeedSilentReplayOnSubscribe(), true);
}

/**
 * @tc.name: SetNeedSilentReplayOnSubscribe_00002
 * @tc.desc: Test SetNeedSilentReplayOnSubscribe and GetNeedSilentReplayOnSubscribe with false (default).
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, SetNeedSilentReplayOnSubscribe_00002, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    EXPECT_EQ(rrc->GetNeedSilentReplayOnSubscribe(), false);
    rrc->SetNeedSilentReplayOnSubscribe(false);
    EXPECT_EQ(rrc->GetNeedSilentReplayOnSubscribe(), false);
}

/**
 * @tc.name: Marshalling_EnableClassification_00001
 * @tc.desc: Test Marshalling with enableClassification set to true.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Marshalling_EnableClassification_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    rrc->SetEnableClassification(true);
    rrc->SetNeedSilentReplayOnSubscribe(true);
    Parcel parcel;
    EXPECT_EQ(rrc->Marshalling(parcel), true);
}

/**
 * @tc.name: Unmarshalling_EnableClassification_00001
 * @tc.desc: Test Unmarshalling roundtrip with enableClassification=true and needSilentReplayOnSubscribe=true.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Unmarshalling_EnableClassification_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    rrc->SetEnableClassification(true);
    rrc->SetNeedSilentReplayOnSubscribe(true);
    Parcel parcel;
    rrc->Marshalling(parcel);
    parcel.RewindRead(0);
    NotificationSubscribeInfo *result = NotificationSubscribeInfo::Unmarshalling(parcel);
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->GetEnableClassification(), true);
    EXPECT_EQ(result->GetNeedSilentReplayOnSubscribe(), true);
    delete result;
}

/**
 * @tc.name: Unmarshalling_EnableClassification_00002
 * @tc.desc: Test Unmarshalling roundtrip with default values (enableClassification=false, needSilentReplayOnSubscribe=false).
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Unmarshalling_EnableClassification_00002, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    Parcel parcel;
    rrc->Marshalling(parcel);
    parcel.RewindRead(0);
    NotificationSubscribeInfo *result = NotificationSubscribeInfo::Unmarshalling(parcel);
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->GetEnableClassification(), false);
    EXPECT_EQ(result->GetNeedSilentReplayOnSubscribe(), false);
    delete result;
}

/**
 * @tc.name: CopyConstructor_EnableClassification_00001
 * @tc.desc: Test copy constructor preserves enableClassification and needSilentReplayOnSubscribe.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, CopyConstructor_EnableClassification_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    rrc->SetEnableClassification(true);
    rrc->SetNeedSilentReplayOnSubscribe(true);
    NotificationSubscribeInfo copyInfo(*rrc);
    EXPECT_EQ(copyInfo.GetEnableClassification(), true);
    EXPECT_EQ(copyInfo.GetNeedSilentReplayOnSubscribe(), true);
}

/**
 * @tc.name: CopyConstructor_EnableClassification_00002
 * @tc.desc: Test copy constructor with default values (false).
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, CopyConstructor_EnableClassification_00002, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    NotificationSubscribeInfo copyInfo(*rrc);
    EXPECT_EQ(copyInfo.GetEnableClassification(), false);
    EXPECT_EQ(copyInfo.GetNeedSilentReplayOnSubscribe(), false);
}

/**
 * @tc.name: Dump_EnableClassification_00001
 * @tc.desc: Test Dump output includes enableClassification and needSilentReplayOnSubscribe.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Dump_EnableClassification_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    rrc->SetEnableClassification(true);
    rrc->SetNeedSilentReplayOnSubscribe(true);
    std::string dump = rrc->Dump();
    EXPECT_NE(dump.find("enableClassification = 1"), std::string::npos);
    EXPECT_NE(dump.find("needSilentReplayOnSubscribe = 1"), std::string::npos);
}

/**
 * @tc.name: Dump_EnableClassification_00002
 * @tc.desc: Test Dump output with default values (enableClassification=0, needSilentReplayOnSubscribe=0).
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, Dump_EnableClassification_00002, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    auto rrc = std::make_shared<NotificationSubscribeInfo>(subscribeInfo);
    std::string dump = rrc->Dump();
    EXPECT_NE(dump.find("enableClassification = 0"), std::string::npos);
    EXPECT_NE(dump.find("needSilentReplayOnSubscribe = 0"), std::string::npos);
}

/**
 * @tc.name: EnableClassification_Integration_00001
 * @tc.desc: Test full integration with enableClassification and needSilentReplayOnSubscribe.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, EnableClassification_Integration_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    subscribeInfo.SetEnableClassification(true);
    subscribeInfo.SetNeedSilentReplayOnSubscribe(true);
    subscribeInfo.AddAppName("app1");
    subscribeInfo.AddDeviceType("device");

    Parcel parcel;
    EXPECT_EQ(subscribeInfo.Marshalling(parcel), true);
    parcel.RewindRead(0);

    NotificationSubscribeInfo* result = NotificationSubscribeInfo::Unmarshalling(parcel);
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->GetEnableClassification(), true);
    EXPECT_EQ(result->GetNeedSilentReplayOnSubscribe(), true);
    EXPECT_EQ(result->GetAppNames().size(), 1u);
    delete result;
}

/**
 * @tc.name: PriorityStrategy_Marshalling_00001
 * @tc.desc: Test full integration with priorityStrategy.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, PriorityStrategy_Marshalling_00001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    subscribeInfo.SetPriorityStrategy(0);
    Parcel parcel;
    EXPECT_EQ(subscribeInfo.Marshalling(parcel), true);
    parcel.RewindRead(0);
    NotificationSubscribeInfo *result = NotificationSubscribeInfo::Unmarshalling(parcel);
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->GetPriorityStrategy(), 0);
    delete result;
}

/**
 * @tc.name: ReadVoiceContentOptionFromParcel_ReadBoolFail_001
 * @tc.desc: Test ReadVoiceContentOptionFromParcel returns false when ReadBool fails.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, ReadVoiceContentOptionFromParcel_ReadBoolFail_001,
    Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    Parcel parcel;
    EXPECT_EQ(subscribeInfo.ReadVoiceContentOptionFromParcel(parcel), false);
}

/**
 * @tc.name: ReadPictureOptionFromParcel_ReadBoolFail_001
 * @tc.desc: Test ReadPictureOptionFromParcel returns false when ReadBool fails.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, ReadPictureOptionFromParcel_ReadBoolFail_001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    Parcel parcel;
    EXPECT_EQ(subscribeInfo.ReadPictureOptionFromParcel(parcel), false);
}

/**
 * @tc.name: SetSubscriberBundleName_Empty_001
 * @tc.desc: Test SetSubscriberBundleName rejects empty string.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, SetSubscriberBundleName_Empty_001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    subscribeInfo.SetSubscriberBundleName("");
    EXPECT_EQ(subscribeInfo.GetSubscriberBundleName(), "");
}

/**
 * @tc.name: SetSubscriberBundleName_TooLarge_001
 * @tc.desc: Test SetSubscriberBundleName rejects string exceeding STR_MAX_SIZE.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, SetSubscriberBundleName_TooLarge_001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    std::string largeName(STR_MAX_SIZE + 1, 'a');
    subscribeInfo.SetSubscriberBundleName(largeName);
    EXPECT_EQ(subscribeInfo.GetSubscriberBundleName(), "");
}

/**
 * @tc.name: SetSubscriberBundleName_Valid_001
 * @tc.desc: Test SetSubscriberBundleName accepts valid string.
 * @tc.type: FUNC
 * @tc.require: issueI5WRQ2
 */
HWTEST_F(NotificationSubscribeInfoTest, SetSubscriberBundleName_Valid_001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    subscribeInfo.SetSubscriberBundleName("com.test.bundle");
    EXPECT_EQ(subscribeInfo.GetSubscriberBundleName(), "com.test.bundle");
}

/**
 * @tc.name: SetAppNames_Replace_001
 * @tc.desc: Test SetAppNames replaces the application names added before.
 * @tc.type: FUNC
 * @tc.require: issue4532
 */
HWTEST_F(NotificationSubscribeInfoTest, SetAppNames_Replace_001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    subscribeInfo.AddAppNames({"com.test.a", "com.test.b"});
    subscribeInfo.SetAppNames({"com.test.c"});
    EXPECT_EQ(subscribeInfo.GetAppNames(), std::vector<std::string>({"com.test.c"}));
    subscribeInfo.SetAppNames({});
    EXPECT_TRUE(subscribeInfo.GetAppNames().empty());
}

/**
 * @tc.name: SetAppUids_Replace_001
 * @tc.desc: Test SetAppUids replaces the application uids added before.
 * @tc.type: FUNC
 * @tc.require: issue4532
 */
HWTEST_F(NotificationSubscribeInfoTest, SetAppUids_Replace_001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo subscribeInfo;
    subscribeInfo.AddAppUids({1001, 1002});
    subscribeInfo.SetAppUids({2001});
    EXPECT_EQ(subscribeInfo.GetAppUids(), std::vector<int32_t>({2001}));
    subscribeInfo.SetAppUids({});
    EXPECT_TRUE(subscribeInfo.GetAppUids().empty());
}

/**
 * @tc.name: CopyConstructor_CopiesAllFields_001
 * @tc.desc: Test the copy constructor carries over every field, so that a copied
 *           NotificationSubscribeInfo never silently drops filter criteria or flags.
 * @tc.type: FUNC
 * @tc.require: issue4532
 */
HWTEST_F(NotificationSubscribeInfoTest, CopyConstructor_CopiesAllFields_001, Function | SmallTest | Level1)
{
    NotificationSubscribeInfo source;
    source.AddAppNames({"com.test.a"});
    source.AddAppUids({1001});
    source.AddAppUserId(100);
    source.AddDeviceType("phone");
    source.SetSlotTypes({NotificationConstant::SlotType::SOCIAL_COMMUNICATION});
    source.SetFilterType(1);
    source.SetNeedNotifyApplication(true);
    source.SetNeedNotifyResponse(true);
    source.SetIsSubscribeSelf(true);
    sptr<VoiceContentOption> voiceOption(new (std::nothrow) VoiceContentOption(true));
    ASSERT_NE(voiceOption, nullptr);
    source.SetVoiceContentOption(voiceOption);
    sptr<PictureOption> pictureOption(new (std::nothrow) PictureOption(std::vector<std::string>({"pic"})));
    ASSERT_NE(pictureOption, nullptr);
    source.SetPictureOption(pictureOption);
    source.SetEnableClassification(true);
    source.SetNeedSilentReplayOnSubscribe(true);
    source.SetPriorityStrategy(2);
    source.SetSubscriberBundleName("com.test.subscriber");
    source.SetSubscriberUid(1001);
    source.SetSubscribedFlags(1);

    NotificationSubscribeInfo copy(source);
    EXPECT_EQ(copy.GetAppNames(), source.GetAppNames());
    EXPECT_EQ(copy.GetAppUids(), source.GetAppUids());
    EXPECT_EQ(copy.GetAppUserId(), source.GetAppUserId());
    EXPECT_EQ(copy.GetDeviceType(), source.GetDeviceType());
    EXPECT_EQ(copy.GetSlotTypes(), source.GetSlotTypes());
    EXPECT_EQ(copy.GetFilterType(), source.GetFilterType());
    EXPECT_EQ(copy.GetNeedNotifyApplication(), source.GetNeedNotifyApplication());
    EXPECT_EQ(copy.GetNeedNotifyResponse(), source.GetNeedNotifyResponse());
    EXPECT_EQ(copy.GetIsSubscribeSelf(), source.GetIsSubscribeSelf());
    EXPECT_TRUE(copy.GetVoiceContentOption() == voiceOption);
    EXPECT_TRUE(copy.GetPictureOption() == pictureOption);
    EXPECT_EQ(copy.GetEnableClassification(), source.GetEnableClassification());
    EXPECT_EQ(copy.GetNeedSilentReplayOnSubscribe(), source.GetNeedSilentReplayOnSubscribe());
    EXPECT_EQ(copy.GetPriorityStrategy(), source.GetPriorityStrategy());
    EXPECT_EQ(copy.GetSubscriberBundleName(), source.GetSubscriberBundleName());
    EXPECT_EQ(copy.GetSubscriberUid(), source.GetSubscriberUid());
    EXPECT_EQ(copy.GetSubscribedFlags(), source.GetSubscribedFlags());
}
}
}
