/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <string>
#include <unordered_map>
#include <vector>

#include <gtest/gtest.h>

#include "ans_inner_errors.h"
#include "errors.h"
#include "rdb_errno.h"

#define private public
#include "notification_mode_mgr.h"
#include "mock_ability_manager_client.h"
#include "mock_notification_rdb_data_mgr.h"
#undef private

using namespace testing::ext;

namespace OHOS {
namespace Notification {
class NotificationModeMgrTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
        MockInit(true);
        MockQueryData(0);
        MockInsertData(true);
    }

    static void TearDownTestCase() {}

    void SetUp()
    {
        MockSetDataValue("");
        auto modeMgr = NotificationModeMgr::GetInstance();
        modeMgr->SetKioskMode(false);
        modeMgr->SetExamMode(false);
        modeMgr->safeMode_ = false;
        modeMgr->SetKioskAppTrustListFromJson("[]");
        modeMgr->kioskTrustListNeedRefreshFromDb_ = false;
        modeMgr->SetRestrictedModeTrustListFromJson("[]");
        modeMgr->restrictedTrustListNeedRefreshFromDb_ = false;
    }

    void TearDown() {}
};

/**
 * @tc.name: SetKioskAppTrustListFromJson_001
 * @tc.desc: Test SetKioskAppTrustListFromJson with a valid list
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, SetKioskAppTrustListFromJson_001, Function | SmallTest | Level1)
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    EXPECT_TRUE(modeMgr->SetKioskAppTrustListFromJson("[\"com.test.example\"]"));
    EXPECT_EQ(modeMgr->kioskAppTrustList_.size(), 1);
    EXPECT_EQ(modeMgr->kioskAppTrustList_[0], "com.test.example");
    EXPECT_TRUE(modeMgr->kioskTrustListNeedRefreshFromDb_);
}

/**
 * @tc.name: SetKioskAppTrustListFromJson_002
 * @tc.desc: Test SetKioskAppTrustListFromJson rejects bad payloads
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, SetKioskAppTrustListFromJson_002, Function | SmallTest | Level1)
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    modeMgr->SetKioskAppTrustListFromJson("[\"kept\"]");
    EXPECT_FALSE(modeMgr->SetKioskAppTrustListFromJson("not-json"));
    EXPECT_FALSE(modeMgr->SetKioskAppTrustListFromJson(""));
    EXPECT_FALSE(modeMgr->SetKioskAppTrustListFromJson("{\"a\":1}"));
    EXPECT_FALSE(modeMgr->SetKioskAppTrustListFromJson("null"));
    EXPECT_EQ(modeMgr->kioskAppTrustList_.size(), 1);
    EXPECT_EQ(modeMgr->kioskAppTrustList_[0], "kept");
}

/**
 * @tc.name: SetKioskAppTrustListFromJson_003
 * @tc.desc: Test SetKioskAppTrustListFromJson accepts an empty array as a clear request
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, SetKioskAppTrustListFromJson_003, Function | SmallTest | Level1)
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    modeMgr->SetKioskAppTrustListFromJson("[\"kept\"]");
    EXPECT_TRUE(modeMgr->SetKioskAppTrustListFromJson("[]"));
    EXPECT_TRUE(modeMgr->kioskAppTrustList_.empty());
    EXPECT_TRUE(modeMgr->kioskTrustListNeedRefreshFromDb_);
}

/**
 * @tc.name: ParseRestrictedModeTrustList_001
 * @tc.desc: Test ParseRestrictedModeTrustList with a valid list
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, ParseRestrictedModeTrustList_001, Function | SmallTest | Level1)
{
    std::unordered_map<int32_t, std::vector<std::string>> restrictedModeTrustList;
    EXPECT_TRUE(NotificationModeMgr::ParseRestrictedModeTrustList(
        "[{\"userId\":100,\"trustList\":[\"com.test.example\"]}]", restrictedModeTrustList));
    EXPECT_EQ(restrictedModeTrustList.size(), 1);
    EXPECT_EQ(restrictedModeTrustList[100].size(), 1);
    EXPECT_EQ(restrictedModeTrustList[100][0], "com.test.example");
}

/**
 * @tc.name: ParseRestrictedModeTrustList_002
 * @tc.desc: Test ParseRestrictedModeTrustList rejects bad payloads
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, ParseRestrictedModeTrustList_002, Function | SmallTest | Level1)
{
    std::unordered_map<int32_t, std::vector<std::string>> restrictedModeTrustList;
    EXPECT_FALSE(NotificationModeMgr::ParseRestrictedModeTrustList("not-json", restrictedModeTrustList));
    EXPECT_FALSE(NotificationModeMgr::ParseRestrictedModeTrustList("", restrictedModeTrustList));
    EXPECT_FALSE(NotificationModeMgr::ParseRestrictedModeTrustList("{\"a\":1}", restrictedModeTrustList));
    EXPECT_FALSE(NotificationModeMgr::ParseRestrictedModeTrustList(
        "[{\"trustList\":[\"com.test.example\"]}]", restrictedModeTrustList));
    EXPECT_FALSE(NotificationModeMgr::ParseRestrictedModeTrustList(
        "[{\"userId\":100}]", restrictedModeTrustList));
    EXPECT_TRUE(restrictedModeTrustList.empty());
}

/**
 * @tc.name: ParseRestrictedModeTrustList_003
 * @tc.desc: Test ParseRestrictedModeTrustList accepts an empty array as an empty list
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, ParseRestrictedModeTrustList_003, Function | SmallTest | Level1)
{
    std::unordered_map<int32_t, std::vector<std::string>> restrictedModeTrustList;
    EXPECT_TRUE(NotificationModeMgr::ParseRestrictedModeTrustList("[]", restrictedModeTrustList));
    EXPECT_TRUE(restrictedModeTrustList.empty());
}

/**
 * @tc.name: SetRestrictedModeTrustListFromJson_001
 * @tc.desc: Test SetRestrictedModeTrustListFromJson with a valid list
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, SetRestrictedModeTrustListFromJson_001, Function | SmallTest | Level1)
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    EXPECT_TRUE(modeMgr->SetRestrictedModeTrustListFromJson(
        "[{\"userId\":100,\"trustList\":[\"com.test.example\"]}]"));
    EXPECT_EQ(modeMgr->restrictedModeTrustList_.size(), 1);
    EXPECT_TRUE(modeMgr->restrictedTrustListNeedRefreshFromDb_);
}

/**
 * @tc.name: KioskListReadThrough_001
 * @tc.desc: Test GetKioskAppTrustList refreshes the cache from DB and clears the dirty flag
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, KioskListReadThrough_001, Function | SmallTest | Level1)
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    MockSetDataValue("[\"com.test.example\"]");
    modeMgr->kioskTrustListNeedRefreshFromDb_ = true;
    std::vector<std::string> kioskAppTrustList;
    EXPECT_TRUE(modeMgr->GetKioskAppTrustList(kioskAppTrustList));
    EXPECT_EQ(kioskAppTrustList.size(), 1);
    EXPECT_EQ(modeMgr->kioskAppTrustList_.size(), 1);
    EXPECT_FALSE(modeMgr->kioskTrustListNeedRefreshFromDb_);
}

/**
 * @tc.name: KioskListReadThrough_002
 * @tc.desc: Test GetKioskAppTrustList keeps the dirty flag when the DB read fails
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, KioskListReadThrough_002, Function | SmallTest | Level1)
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    MockQueryData(NativeRdb::E_ERROR);
    modeMgr->kioskTrustListNeedRefreshFromDb_ = true;
    std::vector<std::string> kioskAppTrustList;
    EXPECT_FALSE(modeMgr->GetKioskAppTrustList(kioskAppTrustList));
    EXPECT_TRUE(modeMgr->kioskTrustListNeedRefreshFromDb_);

    MockQueryData(0);
    MockSetDataValue("[\"com.test.example\"]");
    EXPECT_TRUE(modeMgr->GetKioskAppTrustList(kioskAppTrustList));
    EXPECT_FALSE(modeMgr->kioskTrustListNeedRefreshFromDb_);
}

/**
 * @tc.name: KioskListReadThrough_003
 * @tc.desc: Test GetKioskAppTrustList accepts an empty array as a valid empty list
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, KioskListReadThrough_003, Function | SmallTest | Level1)
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    MockSetDataValue("[]");
    modeMgr->kioskTrustListNeedRefreshFromDb_ = true;
    std::vector<std::string> kioskAppTrustList;
    EXPECT_TRUE(modeMgr->GetKioskAppTrustList(kioskAppTrustList));
    EXPECT_TRUE(kioskAppTrustList.empty());
    EXPECT_TRUE(modeMgr->kioskAppTrustList_.empty());
    EXPECT_FALSE(modeMgr->kioskTrustListNeedRefreshFromDb_);
}

/**
 * @tc.name: RestrictedListReadThrough_001
 * @tc.desc: Test GetRestrictedModeTrustList refreshes the cache from DB and clears the dirty flag
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, RestrictedListReadThrough_001, Function | SmallTest | Level1)
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    MockSetDataValue("[{\"userId\":100,\"trustList\":[\"com.test.example\"]}]");
    modeMgr->restrictedTrustListNeedRefreshFromDb_ = true;
    std::unordered_map<int32_t, std::vector<std::string>> restrictedModeTrustList;
    EXPECT_TRUE(modeMgr->GetRestrictedModeTrustList(restrictedModeTrustList));
    EXPECT_EQ(restrictedModeTrustList.size(), 1);
    EXPECT_EQ(modeMgr->restrictedModeTrustList_.size(), 1);
    EXPECT_FALSE(modeMgr->restrictedTrustListNeedRefreshFromDb_);
}

/**
 * @tc.name: RestrictedListReadThrough_002
 * @tc.desc: Test GetRestrictedModeTrustList keeps the dirty flag on parse failure
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, RestrictedListReadThrough_002, Function | SmallTest | Level1)
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    MockSetDataValue("not-json");
    modeMgr->restrictedTrustListNeedRefreshFromDb_ = true;
    std::unordered_map<int32_t, std::vector<std::string>> restrictedModeTrustList;
    EXPECT_FALSE(modeMgr->GetRestrictedModeTrustList(restrictedModeTrustList));
    EXPECT_TRUE(modeMgr->restrictedTrustListNeedRefreshFromDb_);
}

/**
 * @tc.name: IsUserRestricted_001
 * @tc.desc: Test IsUserRestricted refreshes the cache through the read-through on a cold cache
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, IsUserRestricted_001, Function | SmallTest | Level1)
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    MockSetDataValue("[{\"userId\":100,\"trustList\":[\"com.test.example\"]}]");
    modeMgr->restrictedTrustListNeedRefreshFromDb_ = true;
    EXPECT_TRUE(modeMgr->IsUserRestricted(100));
    EXPECT_FALSE(modeMgr->restrictedTrustListNeedRefreshFromDb_);
    EXPECT_FALSE(modeMgr->IsUserRestricted(200));
}

/**
 * @tc.name: RestrictedListReadThrough_003
 * @tc.desc: Test a missing DB row converges to a cached empty list without retry
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, RestrictedListReadThrough_003, Function | SmallTest | Level1)
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    MockQueryData(NativeRdb::E_EMPTY_VALUES_BUCKET);
    modeMgr->restrictedTrustListNeedRefreshFromDb_ = true;
    EXPECT_FALSE(modeMgr->IsUserRestricted(100));
    EXPECT_FALSE(modeMgr->restrictedTrustListNeedRefreshFromDb_);
    EXPECT_TRUE(modeMgr->restrictedModeTrustList_.empty());
    MockQueryData(0);
}

/**
 * @tc.name: KioskListReadThrough_004
 * @tc.desc: Test a missing DB row converges to a cached empty list without retry
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, KioskListReadThrough_004, Function | SmallTest | Level1)
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    MockQueryData(NativeRdb::E_EMPTY_VALUES_BUCKET);
    modeMgr->kioskTrustListNeedRefreshFromDb_ = true;
    std::vector<std::string> kioskAppTrustList;
    EXPECT_TRUE(modeMgr->GetKioskAppTrustList(kioskAppTrustList));
    EXPECT_TRUE(kioskAppTrustList.empty());
    EXPECT_FALSE(modeMgr->kioskTrustListNeedRefreshFromDb_);
    MockQueryData(0);
}

/**
 * @tc.name: KioskListReadThrough_005
 * @tc.desc: Test a legacy empty-string row is treated as a valid empty list
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, KioskListReadThrough_005, Function | SmallTest | Level1)
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    MockSetDataValue("");
    modeMgr->kioskTrustListNeedRefreshFromDb_ = true;
    std::vector<std::string> kioskAppTrustList;
    EXPECT_TRUE(modeMgr->GetKioskAppTrustList(kioskAppTrustList));
    EXPECT_TRUE(kioskAppTrustList.empty());
    EXPECT_FALSE(modeMgr->kioskTrustListNeedRefreshFromDb_);
}

/**
 * @tc.name: QueryKioskModeFromAms_001
 * @tc.desc: Test IsModeActive(KIOSK) follows a successful AMS response
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, QueryKioskModeFromAms_001, Function | SmallTest | Level1)
{
    auto modeMgr = NotificationModeMgr::GetInstance();
    AAFwk::MockSetKioskStatus(ERR_OK, true);
    EXPECT_TRUE(modeMgr->IsModeActive(NotificationModeMgr::Mode::KIOSK));
    AAFwk::MockSetKioskStatus(ERR_OK, false);
    EXPECT_FALSE(modeMgr->IsModeActive(NotificationModeMgr::Mode::KIOSK));
    AAFwk::MockResetKioskStatus();
}

/**
 * @tc.name: ModeToString_001
 * @tc.desc: Test ModeToString covers every mode
 * @tc.type: FUNC
 */
HWTEST_F(NotificationModeMgrTest, ModeToString_001, Function | SmallTest | Level1)
{
    EXPECT_STREQ(NotificationModeMgr::ModeToString(NotificationModeMgr::Mode::SAFE), "SAFE");
    EXPECT_STREQ(NotificationModeMgr::ModeToString(NotificationModeMgr::Mode::KIOSK), "KIOSK");
    EXPECT_STREQ(NotificationModeMgr::ModeToString(NotificationModeMgr::Mode::EXAM), "EXAM");
    EXPECT_STREQ(NotificationModeMgr::ModeToString(NotificationModeMgr::Mode::RESTRICTED), "RESTRICTED");
    EXPECT_STREQ(NotificationModeMgr::ModeToString(NotificationModeMgr::Mode::BOPD), "BOPD");
    EXPECT_STREQ(NotificationModeMgr::ModeToString(NotificationModeMgr::Mode::RESCUE), "RESCUE");
    EXPECT_STREQ(NotificationModeMgr::ModeToString(NotificationModeMgr::Mode::CLEANUP), "CLEANUP");
}
}  // namespace Notification
}  // namespace OHOS
