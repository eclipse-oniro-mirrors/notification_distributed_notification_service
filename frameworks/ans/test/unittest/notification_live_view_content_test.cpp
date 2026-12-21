/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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
#include <memory>

#include "ans_const_define.h"

#define private public
#define protected public
#include "notification_live_view_content.h"
#undef private
#undef protected
#include "want_params_wrapper.h"
#include "want_agent_helper.h"

using namespace testing::ext;
namespace OHOS {
namespace Notification {
class NotificationLiveViewContentTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() {}
    void TearDown() {}
};

/**
 * @tc.name: SetLiveViewStatus_00001
 * @tc.desc: Test SetLiveViewStatus parameter.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, SetLiveViewStatus_00001, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    rrc->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    EXPECT_EQ(rrc->GetLiveViewStatus(), NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    rrc->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_BUTT);
    EXPECT_EQ(rrc->GetLiveViewStatus(), NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_BUTT);
}

/**
 * @tc.name: SetVersion_00001
 * @tc.desc: Test SetVersion parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, SetVersion_00001, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    rrc->SetVersion(NotificationLiveViewContent::MAX_VERSION);
    EXPECT_EQ(rrc->GetVersion(), NotificationLiveViewContent::MAX_VERSION);
}

/**
 * @tc.name: SetExtraInfo_00001
 * @tc.desc: Test SetExtraInfo parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, SetExtraInfo_00001, Function | SmallTest | Level1)
{
    auto extraInfo = std::make_shared<AAFwk::WantParams>();
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    rrc->SetExtraInfo(extraInfo);
    EXPECT_EQ(rrc->GetExtraInfo(), extraInfo);
}

/**
 * @tc.name: SetPicture_00001
 * @tc.desc: Test SetPicture parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, SetPicture_00001, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    PictureMap pictureMap{};
    rrc->SetPicture(pictureMap);
    EXPECT_EQ(rrc->GetPicture(), pictureMap);
}

/**
 * @tc.name: SetIsOnlyLocalUpdate_00001
 * @tc.desc: Test SetIsOnlyLocalUpdate parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, SetIsOnlyLocalUpdate_00001, Function | SmallTest | Level1)
{
    bool isOnlyLocalUpdate = true;
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    rrc->SetIsOnlyLocalUpdate(isOnlyLocalUpdate);
    EXPECT_EQ(rrc->GetIsOnlyLocalUpdate(), isOnlyLocalUpdate);
}

/**
 * @tc.name: Dump_00001
 * @tc.desc: Test Dump parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, Dump_00001, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    std::string ret = "NotificationLiveViewContent{ title = , text = , "
    "additionalText = , lockScreenPicture = null, structuredText = null, "
    "status = 0, version = -1, extraInfo = null, "
    "isOnlyLocalUpdate_ = false, pictureMap = {}, extensionWantAgent_ = null, "
    "removeOnProcessExitState_ = 0, createPid_ = -1}";

    EXPECT_EQ(rrc->Dump(), ret);
}

/**
 * @tc.name: Dump_00002
 * @tc.desc: Test Dump parameters when pictureMap isn't empty.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, Dump_00002, Function | SmallTest | Level1)
{
    PictureMap pictureMap;
    std::vector<std::shared_ptr<Media::PixelMap>> pixelVec;
    pixelVec.push_back(std::make_shared<Media::PixelMap>());
    auto picture = std::make_pair(std::string{"test"}, pixelVec);
    pictureMap.insert(picture);

    auto rrc = std::make_shared<NotificationLiveViewContent>();
    rrc->SetPicture(pictureMap);
    rrc->SetTitle("title");
    rrc->SetText("text");
    rrc->SetAdditionalText("addText");

    std::string ret = "NotificationLiveViewContent{ title = title, text = text, "
        "additionalText = addText, lockScreenPicture = null, structuredText = null, "
        "status = 0, version = -1, extraInfo = null, "
        "isOnlyLocalUpdate_ = false, pictureMap = { { key = test, value = not empty } }, "
        "extensionWantAgent_ = null, removeOnProcessExitState_ = 0, createPid_ = -1}";

    EXPECT_EQ(rrc->Dump(), ret);
}

/**
 * @tc.name: JsonConvert_00001
 * @tc.desc: Test JsonConvert parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, JsonConvert_00001, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();

    PictureMap pictureMap;
    std::vector<std::shared_ptr<Media::PixelMap>> pixelVec;
    pixelVec.push_back(std::make_shared<Media::PixelMap>());
    auto picture = std::make_pair(std::string{"test"}, pixelVec);
    pictureMap.insert(picture);
    rrc->SetPicture(pictureMap);

    auto extraInfo = std::make_shared<AAFwk::WantParams>();
    rrc->SetExtraInfo(extraInfo);

    rrc->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_INCREMENTAL_UPDATE);
    rrc->SetVersion(NotificationLiveViewContent::MAX_VERSION);
    rrc->SetTitle("title");
    rrc->SetText("text");
    rrc->SetAdditionalText("addText");

    nlohmann::json jsonObject;
    EXPECT_EQ(rrc->ToJson(jsonObject), true);
    const auto &jsonEnd = jsonObject.cend();
    EXPECT_NE(jsonObject.find("pictureMap"), jsonEnd);
    EXPECT_NE(jsonObject.find("extraInfo"), jsonEnd);

    auto ptr = NotificationLiveViewContent::FromJson(jsonObject);
    EXPECT_EQ(jsonObject.is_object(), true);
    EXPECT_NE(ptr, nullptr);
    EXPECT_EQ(ptr->GetTitle(), std::string("title"));
    EXPECT_EQ(ptr->GetText(), std::string("text"));
    EXPECT_EQ(ptr->GetAdditionalText(), std::string("addText"));
    EXPECT_EQ(ptr->GetLiveViewStatus(), NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_INCREMENTAL_UPDATE);
    EXPECT_EQ(ptr->GetVersion(), NotificationLiveViewContent::MAX_VERSION);
    EXPECT_NE(ptr->GetExtraInfo(), nullptr);
    EXPECT_EQ(ptr->GetPicture().size(), 1);
    delete ptr;
}

/**
 * @tc.name: FromJson_00001
 * @tc.desc: Test FromJson parameters when jsonObject is invalid.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, FromJson_00001, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    nlohmann::json jsonObject = nlohmann::json{"processName", "process6", "expandedTitle", "arrivedTime1"};
    auto ptr = rrc->FromJson(jsonObject);
    EXPECT_EQ(jsonObject.is_object(), false);
    EXPECT_EQ(ptr, nullptr);
}

/**
 * @tc.name: FromJson_00002
 * @tc.desc: Test FromJson parameters when jsonObject is invalid.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, FromJson_00002, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    nlohmann::json jsonObject;
    auto res = rrc->ToJson(jsonObject);
    rrc->SetIsOnlyLocalUpdate(true);
    ASSERT_TRUE(res);

    auto ptr = rrc->FromJson(jsonObject);
    ASSERT_NE(ptr, nullptr);
    ASSERT_TRUE(rrc->GetIsOnlyLocalUpdate());
}

/**
 * @tc.name: MarshallConvert_00001
 * @tc.desc: Test MarshallConvert parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, MarshallConvert_00001, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();

    auto extraInfo = std::make_shared<AAFwk::WantParams>();
    rrc->SetExtraInfo(extraInfo);

    rrc->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_END);
    uint32_t version = NotificationLiveViewContent::MAX_VERSION - 1;
    rrc->SetVersion(version);

    bool isOnlyLocalUpdate = true;
    rrc->SetIsOnlyLocalUpdate(isOnlyLocalUpdate);

    rrc->SetTitle("title");
    rrc->SetText("text");
    rrc->SetAdditionalText("addText");

    Parcel parcel;
    EXPECT_EQ(rrc->Marshalling(parcel), true);

    auto ptr = NotificationLiveViewContent::Unmarshalling(parcel);
    EXPECT_NE(ptr, nullptr);
    EXPECT_EQ(ptr->GetTitle(), std::string("title"));
    EXPECT_EQ(ptr->GetText(), std::string("text"));
    EXPECT_EQ(ptr->GetAdditionalText(), std::string("addText"));
    EXPECT_EQ(ptr->GetLiveViewStatus(), NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_END);
    EXPECT_EQ(ptr->GetVersion(), version);
    EXPECT_NE(ptr->GetExtraInfo(), nullptr);
    EXPECT_EQ(ptr->GetPicture().size(), 0);
    EXPECT_EQ(ptr->GetIsOnlyLocalUpdate(), true);
    delete ptr;
}

/**
 * @tc.name: Unmarshalling_00001
 * @tc.desc: Test Unmarshalling parameters.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, Unmarshalling_00001, Function | SmallTest | Level1)
{
    Parcel parcel;
    auto ptr = NotificationLiveViewContent::Unmarshalling(parcel);
    EXPECT_EQ(ptr, nullptr);
}

/**
 * @tc.name: MarshallingPictureMap_00001
 * @tc.desc: Test MarshallingPictureMap.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, MarshallingPictureMap_00001, Function | SmallTest | Level1)
{
    Parcel parcel;
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    bool isSuccess = liveViewContent->MarshallingPictureMap(parcel);
    EXPECT_EQ(isSuccess, true);
}

/**
 * @tc.name: MarshallingPictureMap_00002
 * @tc.desc: Test MarshallingPictureMap.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, MarshallingPictureMap_00002, Function | SmallTest | Level1)
{
    PictureMap pictureMap;

    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetPicture(pictureMap);

    Parcel parcel;
    bool isSuccess = liveViewContent->MarshallingPictureMap(parcel);
    EXPECT_EQ(isSuccess, true);
}

/**
 * @tc.name: MarshallingPictureMap_00003
 * @tc.desc: Test MarshallingPictureMap.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, MarshallingPictureMap_00003, Function | SmallTest | Level1)
{
    PictureMap pictureMap;

    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetPicture(pictureMap);

    Parcel parcel;
    bool isSuccess = liveViewContent->MarshallingPictureMap(parcel);
    EXPECT_EQ(isSuccess, true);
}

/**
 * @tc.name: GetUid_00001
 * @tc.desc: Test uid
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, GetUid_00001, Function | SmallTest | Level1)
{
    NotificationLiveViewContent liveViewContent;
    liveViewContent.SetUid(100);
    auto uid = liveViewContent.GetUid();
    ASSERT_EQ(uid, 100);
}

/**
 * @tc.name: GetExtensionWantAgent_00001
 * @tc.desc: Test extensionWantAgent_
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, GetExtensionWantAgent_00001, Function | SmallTest | Level1)
{
    AbilityRuntime::WantAgent::WantAgentInfo paramsInfo;
    std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> wantAgent =
        std::make_shared<AbilityRuntime::WantAgent::WantAgent>();
    ASSERT_NE(wantAgent, nullptr);
    NotificationLiveViewContent liveViewContent;
    liveViewContent.SetExtensionWantAgent(wantAgent);
    auto want = liveViewContent.GetExtensionWantAgent();
    ASSERT_NE(want, nullptr);
}

/**
 * @tc.name: ConvertPictureFromJson_00001
 * @tc.desc: Test ConvertPictureFromJson with pictureArray containing non-string elements (should skip them).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, ConvertPictureFromJson_00001, Function | SmallTest | Level1)
{
    NotificationLiveViewContent liveViewContent;
    nlohmann::json jsonObject = nlohmann::json{
        {"pictureMap", {{"key", {1, "valid", true, "end"}}}}};
    liveViewContent.ConvertPictureFromJson(jsonObject);
    EXPECT_EQ(liveViewContent.GetPicture().size(), 1);
}

/**
 * @tc.name: ConvertPictureFromJson_00002
 * @tc.desc: Test ConvertPictureFromJson with empty pictureMap.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, ConvertPictureFromJson_00002, Function | SmallTest | Level1)
{
    NotificationLiveViewContent liveViewContent;
    nlohmann::json jsonObject = nlohmann::json{};
    liveViewContent.ConvertPictureFromJson(jsonObject);
    EXPECT_EQ(liveViewContent.GetPicture().size(), 0);
}

/**
 * @tc.name: ConvertPictureFromJson_00003
 * @tc.desc: Test ConvertPictureFromJson with pictureMap value as non-array (should be skipped).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, ConvertPictureFromJson_00003, Function | SmallTest | Level1)
{
    NotificationLiveViewContent liveViewContent;
    nlohmann::json jsonObject = nlohmann::json{
        {"pictureMap", {{"key", "not_array"}}}};
    liveViewContent.ConvertPictureFromJson(jsonObject);
    EXPECT_EQ(liveViewContent.GetPicture().size(), 0);
}

/**
 * @tc.name: ReadFromParcel_InvalidStatus_00001
 * @tc.desc: Test ReadFromParcel returns false when liveViewStatus is out of range.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationLiveViewContentTest, ReadFromParcel_InvalidStatus_00001, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    Parcel parcel;
    parcel.WriteString("title");
    parcel.WriteString("text");
    parcel.WriteString("additionalText");
    parcel.WriteInt32(static_cast<int32_t>(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_BUTT));
    EXPECT_EQ(rrc->ReadFromParcel(parcel), false);
}

/**
 * @tc.name: ReadFromParcel_InvalidStatus_00002
 * @tc.desc: Test ReadFromParcel returns false when liveViewStatus is negative.
 * @tc.type: FUNC
 */
HWTEST_F(NotificationLiveViewContentTest, ReadFromParcel_InvalidStatus_00002, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    Parcel parcel;
    parcel.WriteString("title");
    parcel.WriteString("text");
    parcel.WriteString("additionalText");
    parcel.WriteInt32(-1);
    EXPECT_EQ(rrc->ReadFromParcel(parcel), false);
}

/**
 * @tc.name: ReadTrailingFieldsFromParcel_ReadUint32Fail_001
 * @tc.desc: Test ReadTrailingFieldsFromParcel returns false when ReadUint32(removeState) fails.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, ReadTrailingFieldsFromParcel_ReadUint32Fail_001,
    Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    Parcel parcel;
    EXPECT_EQ(rrc->ReadTrailingFieldsFromParcel(parcel), false);
}

/**
 * @tc.name: ReadTrailingFieldsFromParcel_InvalidRemoveState_001
 * @tc.desc: Test ReadTrailingFieldsFromParcel returns false when removeState exceeds LIVE_VIEW_NO_REMOVE.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, ReadTrailingFieldsFromParcel_InvalidRemoveState_001,
    Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    Parcel parcel;
    parcel.WriteUint32(static_cast<uint32_t>(NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_NO_REMOVE) +
        1);
    parcel.RewindRead(0);
    EXPECT_EQ(rrc->ReadTrailingFieldsFromParcel(parcel), false);
}

/**
 * @tc.name: ReadTrailingFieldsFromParcel_ReadInt32Fail_001
 * @tc.desc: Test ReadTrailingFieldsFromParcel returns false when ReadInt32(createPid_) fails.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, ReadTrailingFieldsFromParcel_ReadInt32Fail_001, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    Parcel parcel;
    parcel.WriteUint32(static_cast<uint32_t>(NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_NO_REMOVE));
    parcel.RewindRead(0);
    EXPECT_EQ(rrc->ReadTrailingFieldsFromParcel(parcel), false);
}

/**
 * @tc.name: ReadPictureMapFromParcel_EmptyParcel_001
 * @tc.desc: Test ReadPictureMapFromParcel returns true when parcel is empty (len reads 0).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, ReadPictureMapFromParcel_EmptyParcel_001,
    Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    Parcel parcel;
    EXPECT_EQ(rrc->ReadPictureMapFromParcel(parcel), true);
    EXPECT_TRUE(rrc->pictureMap_.empty());
}

/**
 * @tc.name: ReadPictureMapFromParcel_TooLarge_001
 * @tc.desc: Test ReadPictureMapFromParcel returns false when len exceeds MAX_PARCELABLE_VECTOR_NUM.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, ReadPictureMapFromParcel_TooLarge_001,
    Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    Parcel parcel;
    parcel.WriteUint64(static_cast<uint64_t>(MAX_PARCELABLE_VECTOR_NUM) + 1);
    parcel.RewindRead(0);
    EXPECT_EQ(rrc->ReadPictureMapFromParcel(parcel), false);
}

/**
 * @tc.name: ReadPictureMapFromParcel_VectorReadFail_001
 * @tc.desc: Test ReadPictureMapFromParcel returns false when pixel map vector read fails.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, ReadPictureMapFromParcel_VectorReadFail_001,
    Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    Parcel parcel;
    parcel.WriteUint64(1);
    parcel.WriteString("key");
    parcel.RewindRead(0);
    EXPECT_EQ(rrc->ReadPictureMapFromParcel(parcel), false);
}

/**
 * @tc.name: ReadFromParcel_NullExtensionWantAgent_001
 * @tc.desc: Test ReadFromParcel returns false when extensionWantAgent flag is true but parcelable is null.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, ReadFromParcel_NullExtensionWantAgent_001,
    Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    Parcel parcel;
    parcel.WriteString("text");
    parcel.WriteString("title");
    parcel.WriteString("additionalText");
    parcel.WriteBool(false);
    parcel.WriteInt32(0);
    parcel.WriteInt32(static_cast<int32_t>(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE));
    parcel.WriteUint32(1);
    parcel.WriteBool(false);
    parcel.WriteBool(false);
    parcel.WriteUint64(0);
    parcel.WriteBool(true);
    parcel.RewindRead(0);
    EXPECT_EQ(rrc->ReadFromParcel(parcel), false);
}

/**
 * @tc.name: FromJson_00003
 * @tc.desc: Test FromJson keeps removeState which exceeds LIVE_VIEW_NO_REMOVE and logs.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, FromJson_00003, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json{
        {"removeState", static_cast<int32_t>(NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_NO_REMOVE) +
            1}};
    auto *ptr = NotificationLiveViewContent::FromJson(jsonObject);
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(static_cast<uint32_t>(ptr->GetRemoveOnProcessExitState()),
        static_cast<uint32_t>(NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_NO_REMOVE) + 1);
    delete ptr;
}

/**
 * @tc.name: FromJson_00004
 * @tc.desc: Test FromJson keeps negative removeState (wraps to uint32 max) and logs.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, FromJson_00004, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json{{"removeState", -1}};
    auto *ptr = NotificationLiveViewContent::FromJson(jsonObject);
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(static_cast<uint32_t>(ptr->GetRemoveOnProcessExitState()), 0xFFFFFFFFu);
    delete ptr;
}

/**
 * @tc.name: FromJson_00005
 * @tc.desc: Test FromJson accepts valid removeState.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, FromJson_00005, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json{
        {"removeState", static_cast<int32_t>(NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE)}};
    auto *ptr = NotificationLiveViewContent::FromJson(jsonObject);
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(ptr->GetRemoveOnProcessExitState(),
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    delete ptr;
}

/**
 * @tc.name: FromJson_00006
 * @tc.desc: Test FromJson logs but keeps status which is out of the valid range.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, FromJson_00006, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json{
        {"status", static_cast<int32_t>(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_PENDING_END) + 1}};
    auto *ptr = NotificationLiveViewContent::FromJson(jsonObject);
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(static_cast<int32_t>(ptr->GetLiveViewStatus()),
        static_cast<int32_t>(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_PENDING_END) + 1);
    delete ptr;
}

/**
 * @tc.name: FromJson_00007
 * @tc.desc: Test FromJson logs but keeps negative status (stored via enum cast).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, FromJson_00007, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json{{"status", -1}};
    auto *ptr = NotificationLiveViewContent::FromJson(jsonObject);
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(static_cast<int32_t>(ptr->GetLiveViewStatus()), -1);
    delete ptr;
}

/**
 * @tc.name: FromJson_00008
 * @tc.desc: Test FromJson accepts status within the valid range.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, FromJson_00008, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json{
        {"status", static_cast<int32_t>(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_FULL_UPDATE)}};
    auto *ptr = NotificationLiveViewContent::FromJson(jsonObject);
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(ptr->GetLiveViewStatus(), NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_FULL_UPDATE);
    delete ptr;
}

/**
 * @tc.name: FromJson_00009
 * @tc.desc: Test FromJson logs but truncates version which exceeds uint32_t range.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, FromJson_00009, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json{{"version", 4294967296LL}};
    auto *ptr = NotificationLiveViewContent::FromJson(jsonObject);
    ASSERT_NE(ptr, nullptr);
    // Out-of-range version is logged, then narrowed when stored.
    EXPECT_EQ(ptr->GetVersion(), 0);
    delete ptr;
}

/**
 * @tc.name: FromJson_00010
 * @tc.desc: Test FromJson accepts version within uint32_t range.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, FromJson_00010, Function | SmallTest | Level1)
{
    nlohmann::json jsonObject = nlohmann::json{{"version", 1}};
    auto *ptr = NotificationLiveViewContent::FromJson(jsonObject);
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(ptr->GetVersion(), 1);
    delete ptr;
}

namespace {
std::shared_ptr<NotificationActionButton> MakeReplyButton(const std::string &title)
{
    AbilityRuntime::WantAgent::WantAgentInfo paramsInfo;
    auto wantAgent = AbilityRuntime::WantAgent::WantAgentHelper::GetWantAgent(paramsInfo);
    return NotificationActionButton::Create(nullptr, title, wantAgent);
}
}  // namespace

/**
 * @tc.name: ReplyButtons_00001
 * @tc.desc: Test AddReplyButton/SetReplyButtons/GetReplyButtons, null entries are dropped.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, ReplyButtons_00001, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    EXPECT_EQ(rrc->GetReplyButtonCount(), 0u);
    EXPECT_TRUE(rrc->GetReplyButtons().empty());
    EXPECT_FALSE(rrc->HasReplyButtons());

    auto button = MakeReplyButton("reply");
    ASSERT_NE(button, nullptr);

    EXPECT_FALSE(rrc->AddReplyButton(nullptr));
    EXPECT_TRUE(rrc->AddReplyButton(button));
    EXPECT_TRUE(rrc->HasReplyButtons());
    EXPECT_EQ(rrc->GetReplyButtonCount(), 1u);
    ASSERT_EQ(rrc->GetReplyButtons().size(), 1u);
    EXPECT_EQ(rrc->GetReplyButtons().front(), button);

    std::vector<std::shared_ptr<NotificationActionButton>> buttons {nullptr, button, button};
    rrc->SetReplyButtons(buttons);
    EXPECT_EQ(rrc->GetReplyButtonCount(), 2u);

    rrc->SetReplyButtons({});
    EXPECT_EQ(rrc->GetReplyButtonCount(), 0u);
    EXPECT_TRUE(rrc->HasReplyButtons());
}

/**
 * @tc.name: ReplyButtons_00002
 * @tc.desc: Test the reply button count is capped at MAX_REPLY_BUTTONS on the write side.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, ReplyButtons_00002, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    for (uint32_t i = 0; i < NotificationLiveViewContent::MAX_REPLY_BUTTONS; ++i) {
        EXPECT_TRUE(rrc->AddReplyButton(MakeReplyButton("reply" + std::to_string(i))));
    }
    EXPECT_EQ(rrc->GetReplyButtonCount(), NotificationLiveViewContent::MAX_REPLY_BUTTONS);

    EXPECT_FALSE(rrc->AddReplyButton(MakeReplyButton("overflow")));
    EXPECT_EQ(rrc->GetReplyButtonCount(), NotificationLiveViewContent::MAX_REPLY_BUTTONS);

    std::vector<std::shared_ptr<NotificationActionButton>> tooMany;
    for (uint32_t i = 0; i < NotificationLiveViewContent::MAX_REPLY_BUTTONS + 2; ++i) {
        tooMany.emplace_back(MakeReplyButton("reply" + std::to_string(i)));
    }
    rrc->SetReplyButtons(tooMany);
    EXPECT_EQ(rrc->GetReplyButtonCount(), NotificationLiveViewContent::MAX_REPLY_BUTTONS);
}

/**
 * @tc.name: Dump_ReplyButtons_00001
 * @tc.desc: Test Dump appends the reply button count only when buttons are present.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, Dump_ReplyButtons_00001, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    EXPECT_EQ(rrc->Dump().find("replyButtons"), std::string::npos);

    ASSERT_TRUE(rrc->AddReplyButton(MakeReplyButton("reply")));
    auto dump = rrc->Dump();
    EXPECT_NE(dump.find("createPid_ = -1, replyButtons = 1}"), std::string::npos);
}

/**
 * @tc.name: MarshallConvert_ReplyButtons_00001
 * @tc.desc: Test reply buttons survive a Marshalling/Unmarshalling round trip.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, MarshallConvert_ReplyButtons_00001, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    rrc->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_INCREMENTAL_UPDATE);
    ASSERT_TRUE(rrc->AddReplyButton(MakeReplyButton("agree")));
    ASSERT_TRUE(rrc->AddReplyButton(MakeReplyButton("decline")));

    Parcel parcel;
    ASSERT_TRUE(rrc->Marshalling(parcel));

    auto ptr = NotificationLiveViewContent::Unmarshalling(parcel);
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(ptr->GetReplyButtonCount(), 2u);
    EXPECT_TRUE(ptr->HasReplyButtons());
    auto buttons = ptr->GetReplyButtons();
    ASSERT_EQ(buttons.size(), 2u);
    EXPECT_EQ(buttons[0]->GetTitle(), "agree");
    EXPECT_EQ(buttons[1]->GetTitle(), "decline");
    delete ptr;
}

/**
 * @tc.name: MarshallConvert_ReplyButtons_00002
 * @tc.desc: Test a live view without reply buttons still marshals an empty button list.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, MarshallConvert_ReplyButtons_00002, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    Parcel parcel;
    ASSERT_TRUE(rrc->Marshalling(parcel));

    auto ptr = NotificationLiveViewContent::Unmarshalling(parcel);
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(ptr->GetReplyButtonCount(), 0u);
    EXPECT_FALSE(ptr->HasReplyButtons());
    delete ptr;
}

/**
 * @tc.name: MarshallConvert_ReplyButtons_00003
 * @tc.desc: Test an explicitly empty reply button array survives a Parcel round trip.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, MarshallConvert_ReplyButtons_00003, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    rrc->SetReplyButtons({});

    Parcel parcel;
    ASSERT_TRUE(rrc->Marshalling(parcel));

    auto ptr = NotificationLiveViewContent::Unmarshalling(parcel);
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(ptr->GetReplyButtonCount(), 0u);
    EXPECT_TRUE(ptr->HasReplyButtons());
    delete ptr;
}

/**
 * @tc.name: JsonConvert_ReplyButtons_00001
 * @tc.desc: Test reply buttons survive a ToJson/FromJson round trip.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, JsonConvert_ReplyButtons_00001, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    ASSERT_TRUE(rrc->AddReplyButton(MakeReplyButton("agree")));

    nlohmann::json jsonObject;
    ASSERT_TRUE(rrc->ToJson(jsonObject));
    const auto &jsonEnd = jsonObject.cend();
    ASSERT_NE(jsonObject.find("replyButtons"), jsonEnd);
    ASSERT_TRUE(jsonObject.at("replyButtons").is_array());
    EXPECT_EQ(jsonObject.at("replyButtons").size(), 1u);

    auto *ptr = NotificationLiveViewContent::FromJson(jsonObject);
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(ptr->GetReplyButtonCount(), 1u);
    EXPECT_TRUE(ptr->HasReplyButtons());
    auto buttons = ptr->GetReplyButtons();
    ASSERT_EQ(buttons.size(), 1u);
    EXPECT_EQ(buttons.front()->GetTitle(), "agree");
    delete ptr;
}

/**
 * @tc.name: JsonConvert_ReplyButtons_00002
 * @tc.desc: Test ToJson omits replyButtons for a live view without buttons.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, JsonConvert_ReplyButtons_00002, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    nlohmann::json jsonObject;
    ASSERT_TRUE(rrc->ToJson(jsonObject));
    EXPECT_EQ(jsonObject.find("replyButtons"), jsonObject.cend());

    auto *ptr = NotificationLiveViewContent::FromJson(jsonObject);
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(ptr->GetReplyButtonCount(), 0u);
    EXPECT_FALSE(ptr->HasReplyButtons());
    delete ptr;
}

/**
 * @tc.name: JsonConvert_ReplyButtons_00003
 * @tc.desc: Test an explicitly empty reply button array is written as [] and survives JSON.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, JsonConvert_ReplyButtons_00003, Function | SmallTest | Level1)
{
    auto rrc = std::make_shared<NotificationLiveViewContent>();
    rrc->SetReplyButtons({});
    nlohmann::json jsonObject;
    ASSERT_TRUE(rrc->ToJson(jsonObject));
    ASSERT_NE(jsonObject.find("replyButtons"), jsonObject.cend());
    ASSERT_TRUE(jsonObject.at("replyButtons").is_array());
    EXPECT_TRUE(jsonObject.at("replyButtons").empty());

    auto *ptr = NotificationLiveViewContent::FromJson(jsonObject);
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(ptr->GetReplyButtonCount(), 0u);
    EXPECT_TRUE(ptr->HasReplyButtons());
    delete ptr;
}

/**
 * @tc.name: ReadReplyButtonsFromJson_00001
 * @tc.desc: Test FromJson ignores a non-array replyButtons value and drops extra buttons.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationLiveViewContentTest, ReadReplyButtonsFromJson_00001, Function | SmallTest | Level1)
{
    nlohmann::json notArray = nlohmann::json{{"replyButtons", "invalid"}};
    auto *ptr = NotificationLiveViewContent::FromJson(notArray);
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(ptr->GetReplyButtonCount(), 0u);
    EXPECT_FALSE(ptr->HasReplyButtons());
    delete ptr;

    nlohmann::json tooMany = nlohmann::json::array();
    for (uint32_t i = 0; i < NotificationLiveViewContent::MAX_REPLY_BUTTONS + 2; ++i) {
        tooMany.emplace_back(nlohmann::json{{"title", "reply" + std::to_string(i)}});
    }
    nlohmann::json jsonObject = nlohmann::json{{"replyButtons", tooMany}};
    ptr = NotificationLiveViewContent::FromJson(jsonObject);
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(ptr->GetReplyButtonCount(), NotificationLiveViewContent::MAX_REPLY_BUTTONS);
    EXPECT_TRUE(ptr->HasReplyButtons());
    delete ptr;
}
}
}
