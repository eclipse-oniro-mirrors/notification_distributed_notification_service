/*
 * Copyright (c) 2021-2025 Huawei Device Co., Ltd.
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

#include <ctime>

#include "reminder_data_manager.h"
#include "reminder_utils.h"

#include "mock_localtime.h"
#include "mock_reminder_datashare_helper.h"

using namespace testing::ext;
using namespace OHOS::EventFwk;
namespace OHOS::Notification {
class ReminderDataManagerTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
        ReminderDataManager::InitInstance();
        manager = ReminderDataManager::GetInstance();
    }
    static void TearDownTestCase()
    {
        manager = nullptr;
    }
    void SetUp() {};
    void TearDown() {};

public:
    static std::shared_ptr<ReminderDataManager> manager;
};

std::shared_ptr<ReminderDataManager> ReminderDataManagerTest::manager = nullptr;

namespace {
constexpr int64_t ONE_DAY_TIME_MS = 24 * 60 * 60 * 1000;
constexpr int64_t TWO_DAYS_TIME_MS = 2 * ONE_DAY_TIME_MS;
constexpr int32_t NIGHT_SKIP_START_HOUR = 0;
constexpr int32_t NIGHT_SKIP_END_HOUR = 6;
}

/**
 * @tc.name: IsInDoNotDisturbMode_001
 * @tc.desc: Test IsInDoNotDisturbMode
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, IsInDoNotDisturbMode_001, Level1)
{
#ifdef PLAYER_FRAMEWORK_ENABLE
    std::map<std::string, sptr<ReminderRequest>> reminders;
    MockReminderDatashareHelper::Reset();
    MockReminderDatashareHelper::MockQuery({false}, {""}, {reminders});
    bool ret = manager->IsInDoNotDisturbMode(100, 1001, "com.test.app");
    EXPECT_EQ(ret, true);
    MockReminderDatashareHelper::Reset();
    MockReminderDatashareHelper::MockQuery({true}, {"0"}, {reminders});
    ret = manager->IsInDoNotDisturbMode(100, 1001, "com.test.app");
    EXPECT_EQ(ret, false);
    MockReminderDatashareHelper::Reset();
    MockReminderDatashareHelper::MockQuery({true, true},
        {"1", R"([{"bundle":"com.test.app","uid":2002}])"},
        {reminders});
    ret = manager->IsInDoNotDisturbMode(100, 1001, "com.test.app");
    EXPECT_EQ(ret, true);
    MockReminderDatashareHelper::Reset();
    MockReminderDatashareHelper::MockQuery({true, true},
        {"1", R"([{"bundle":"com.test.app1","uid":1001}])"},
        {reminders});
    ret = manager->IsInDoNotDisturbMode(100, 1001, "com.test.app");
    EXPECT_EQ(ret, true);
    MockReminderDatashareHelper::Reset();
    MockReminderDatashareHelper::MockQuery({true, true},
        {"1", R"([{"bundle":"com.test.app","uid":1001}])"},
        {reminders});
    ret = manager->IsInDoNotDisturbMode(100, 1001, "com.test.app");
    EXPECT_EQ(ret, false);
#endif
}

/**
 * @tc.name: CheckSoundConfig_001
 * @tc.desc: Test CheckSoundConfig
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, CheckSoundConfig_001, Level1)
{
#ifdef PLAYER_FRAMEWORK_ENABLE
    int32_t flag = static_cast<int32_t>(NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON);
    bool ret = manager->CheckSoundConfig(true, flag, 0, false);
    EXPECT_EQ(ret, false);
    ret = manager->CheckSoundConfig(false, flag, 0, false);
    EXPECT_EQ(ret, false);
    flag = static_cast<int32_t>(NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON);
    ret = manager->CheckSoundConfig(false, flag, 0, false);
    EXPECT_EQ(ret, false);
    flag = static_cast<int32_t>(NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF);
    ret = manager->CheckSoundConfig(false, flag, 0, false);
    EXPECT_EQ(ret, false);
    ret = manager->CheckSoundConfig(false, flag, 1, false);
    EXPECT_EQ(ret, true);
    ret = manager->CheckSoundConfig(false, flag, 1, true);
    EXPECT_EQ(ret, false);
#endif
}

/**
 * @tc.name: GetSettingsData_001
 * @tc.desc: Test GetSettingsData
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, GetSettingsData_001, Level1)
{
#ifdef PLAYER_FRAMEWORK_ENABLE
    std::map<std::string, sptr<ReminderRequest>> reminders;
    MockReminderDatashareHelper::Reset();
    MockReminderDatashareHelper::MockQuery({false}, {""}, {reminders});
    bool ret = manager->GetSettingsData(100);
    EXPECT_EQ(ret, false);
    MockReminderDatashareHelper::Reset();
    MockReminderDatashareHelper::MockQuery({true}, {"0"}, {reminders});
    ret = manager->GetSettingsData(100);
    EXPECT_EQ(ret, false);
    MockReminderDatashareHelper::Reset();
    MockReminderDatashareHelper::MockQuery({true}, {"1"}, {reminders});
    ret = manager->GetSettingsData(100);
    EXPECT_EQ(ret, true);
#endif
}

/**
 * @tc.name: CheckVibrationConfig_001
 * @tc.desc: Test CheckVibrationConfig
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, CheckVibrationConfig_001, Level1)
{
#ifdef PLAYER_FRAMEWORK_ENABLE
    int32_t flag = static_cast<int32_t>(NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON);
    bool ret = manager->CheckVibrationConfig(100, true, flag, 0, false);
    EXPECT_EQ(ret, false);
    ret = manager->CheckVibrationConfig(100, false, flag, 0, false);
    EXPECT_EQ(ret, false);
    flag = static_cast<int32_t>(NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON);
    ret = manager->CheckVibrationConfig(100, false, flag, 0, false);
    EXPECT_EQ(ret, false);
    flag = static_cast<int32_t>(NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF);
    std::map<std::string, sptr<ReminderRequest>> reminders;
    MockReminderDatashareHelper::Reset();
    MockReminderDatashareHelper::MockQuery({true}, {"0"}, {reminders});
    ret = manager->CheckVibrationConfig(100, false, flag, 0, false);
    EXPECT_EQ(ret, false);
    MockReminderDatashareHelper::Reset();
    MockReminderDatashareHelper::MockQuery({true}, {"1"}, {reminders});
    auto client = std::move(manager->systemSoundClient_);
    ret = manager->CheckVibrationConfig(100, false, flag, 0, false);
    EXPECT_EQ(ret, false);
    manager->systemSoundClient_ = std::move(client);
    ret = manager->CheckVibrationConfig(100, false, flag, 0, true);
    EXPECT_EQ(ret, false);
#endif
}

/**
 * @tc.name: GenDstBundleName_001
 * @tc.desc: Test GenDstBundleName branch coverage
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, GenDstBundleName_001, Level1)
{
    std::string dstBundleName;
    // branch: while loop skips (right - left > 1), right != npos
    manager->GenDstBundleName(dstBundleName, "prefix/bundleName/suffix");
    EXPECT_EQ(dstBundleName, "/bundleName");

    // branch: while loop once (scheme://), right == npos
    dstBundleName.clear();
    manager->GenDstBundleName(dstBundleName, "datashareTest://com.acts.dataShareTest");
    EXPECT_EQ(dstBundleName, "com.acts.dataShareTest");

    // branch: while loop once, right != npos
    dstBundleName.clear();
    manager->GenDstBundleName(dstBundleName, "datashareTest://com.example.app/db/table");
    EXPECT_EQ(dstBundleName, "com.example.app");

    // branch: while loop multiple times (consecutive slashes)
    dstBundleName.clear();
    manager->GenDstBundleName(dstBundleName, "a///b");
    EXPECT_EQ(dstBundleName, "b");

    // branch: while loop once, trailing slash
    dstBundleName.clear();
    manager->GenDstBundleName(dstBundleName, "scheme://bundle/");
    EXPECT_EQ(dstBundleName, "bundle");
}

/**
 * @tc.name: ParseWhiteListAndMatch_001
 * @tc.desc: Test ParseWhiteListAndMatch when listInfo is not a valid JSON string
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, ParseWhiteListAndMatch_001, Level1)
{
    std::string invalidJson = "not a json string";
    bool result = manager->ParseWhiteListAndMatch(invalidJson, 1001, "com.test.app");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: ParseWhiteListAndMatch_002
 * @tc.desc: Test ParseWhiteListAndMatch when JSON parse fails (discarded)
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, ParseWhiteListAndMatch_002, Level1)
{
    std::string malformedJson = "{invalid: json}";
    bool result = manager->ParseWhiteListAndMatch(malformedJson, 1001, "com.test.app");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: ParseWhiteListAndMatch_003
 * @tc.desc: Test ParseWhiteListAndMatch when JSON root is not an array (object)
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, ParseWhiteListAndMatch_003, Level1)
{
    std::string jsonObject = R"({"bundle": "com.test.app", "uid": 1001})";
    bool result = manager->ParseWhiteListAndMatch(jsonObject, 1001, "com.test.app");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: ParseWhiteListAndMatch_004
 * @tc.desc: Test ParseWhiteListAndMatch when array element is not an object
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, ParseWhiteListAndMatch_004, Level1)
{
    std::string jsonArray = R"([123, "string", null])";
    bool result = manager->ParseWhiteListAndMatch(jsonArray, 1001, "com.test.app");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: ParseWhiteListAndMatch_005
 * @tc.desc: Test ParseWhiteListAndMatch when array element lacks bundle field
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, ParseWhiteListAndMatch_005, Level1)
{
    std::string jsonArray = R"([{"uid": 1001}])";
    bool result = manager->ParseWhiteListAndMatch(jsonArray, 1001, "com.test.app");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: ParseWhiteListAndMatch_006
 * @tc.desc: Test ParseWhiteListAndMatch when bundle field is not a string
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, ParseWhiteListAndMatch_006, Level1)
{
    std::string jsonArray = R"([{"bundle": 123, "uid": 1001}])";
    bool result = manager->ParseWhiteListAndMatch(jsonArray, 1001, "com.test.app");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: ParseWhiteListAndMatch_007
 * @tc.desc: Test ParseWhiteListAndMatch when array element lacks uid field
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, ParseWhiteListAndMatch_007, Level1)
{
    std::string jsonArray = R"([{"bundle": "com.test.app"}])";
    bool result = manager->ParseWhiteListAndMatch(jsonArray, 1001, "com.test.app");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: ParseWhiteListAndMatch_008
 * @tc.desc: Test ParseWhiteListAndMatch when uid field is not a number
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, ParseWhiteListAndMatch_008, Level1)
{
    std::string jsonArray = R"([{"bundle": "com.test.app", "uid": "not_a_number"}])";
    bool result = manager->ParseWhiteListAndMatch(jsonArray, 1001, "com.test.app");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: ParseWhiteListAndMatch_009
 * @tc.desc: Test ParseWhiteListAndMatch when bundle and uid both match
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, ParseWhiteListAndMatch_009, Level1)
{
    std::string jsonArray = R"([{"bundle": "com.test.app", "uid": 1001}])";
    bool result = manager->ParseWhiteListAndMatch(jsonArray, 1001, "com.test.app");
    EXPECT_TRUE(result);
}

/**
 * @tc.name: ParseWhiteListAndMatch_010
 * @tc.desc: Test ParseWhiteListAndMatch when bundle matches but uid does not
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, ParseWhiteListAndMatch_010, Level1)
{
    std::string jsonArray = R"([{"bundle": "com.test.app", "uid": 2002}])";
    bool result = manager->ParseWhiteListAndMatch(jsonArray, 1001, "com.test.app");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: ParseWhiteListAndMatch_011
 * @tc.desc: Test ParseWhiteListAndMatch when uid matches but bundle does not
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, ParseWhiteListAndMatch_011, Level1)
{
    std::string jsonArray = R"([{"bundle": "com.other.app", "uid": 1001}])";
    bool result = manager->ParseWhiteListAndMatch(jsonArray, 1001, "com.test.app");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: ParseWhiteListAndMatch_012
 * @tc.desc: Test ParseWhiteListAndMatch with empty array
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, ParseWhiteListAndMatch_012, Level1)
{
    std::string jsonArray = R"([])";
    bool result = manager->ParseWhiteListAndMatch(jsonArray, 1001, "com.test.app");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: ParseWhiteListAndMatch_013
 * @tc.desc: Test ParseWhiteListAndMatch with multiple elements, first invalid, second matches
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, ParseWhiteListAndMatch_013, Level1)
{
    std::string jsonArray = R"([
        {"uid": 1001},
        {"bundle": "com.test.app", "uid": 1001}
    ])";
    bool result = manager->ParseWhiteListAndMatch(jsonArray, 1001, "com.test.app");
    EXPECT_TRUE(result);
}

/**
 * @tc.name: ParseWhiteListAndMatch_014
 * @tc.desc: Test ParseWhiteListAndMatch with multiple elements, none match
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, ParseWhiteListAndMatch_014, Level1)
{
    std::string jsonArray = R"([
        {"bundle": "com.app1", "uid": 1001},
        {"bundle": "com.app2", "uid": 1002},
        {"bundle": "com.test.app", "uid": 2002}
    ])";
    bool result = manager->ParseWhiteListAndMatch(jsonArray, 1001, "com.test.app");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: ParseWhiteListAndMatch_015
 * @tc.desc: Test ParseWhiteListAndMatch with multiple valid elements, match in the middle
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, ParseWhiteListAndMatch_015, Level1)
{
    std::string jsonArray = R"([
        {"bundle": "com.app1", "uid": 1001},
        {"bundle": "com.test.app", "uid": 1001},
        {"bundle": "com.app2", "uid": 1002}
    ])";
    bool result = manager->ParseWhiteListAndMatch(jsonArray, 1001, "com.test.app");
    EXPECT_TRUE(result);
}

/**
 * @tc.name: IsInNightSkipPeriod_001
 * @tc.desc: Test IsInNightSkipPeriod is consistent with the current local hour
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, IsInNightSkipPeriod_001, Level1)
{
    time_t now = static_cast<time_t>(GetCurrentTime() / 1000);
    struct tm nowTime = {};
    (void)localtime_r(&now, &nowTime);
    EXPECT_EQ(manager->IsInNightSkipPeriod(),
        nowTime.tm_hour >= NIGHT_SKIP_START_HOUR && nowTime.tm_hour < NIGHT_SKIP_END_HOUR);
}

/**
 * @tc.name: OnLoadReminderInFfrt_001
 * @tc.desc: Test OnLoadReminderInFfrt in both night skip and normal path
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, OnLoadReminderInFfrt_001, Level1)
{
    // Preset datashare mock for the normal check path (LoadShareReminders).
    MockReminderDatashareHelper::Reset();
    std::map<std::string, sptr<ReminderRequest>> reminders;
    MockReminderDatashareHelper::MockQuery({true}, {""}, {reminders});
    if (manager->IsInNightSkipPeriod()) {
        // Night skip path: only the calendar data extension is skipped, so the
        // last extension start time is kept, while the implicit share query
        // (no calendar process pull-up) still runs.
        int64_t lastStartTimeBefore = manager->lastStartTime_.load();
        int32_t activeReminderIdBefore = manager->activeReminderId_.load();
        manager->OnLoadReminderInFfrt();
        EXPECT_EQ(manager->lastStartTime_.load(), lastStartTimeBefore);
        EXPECT_EQ(manager->activeReminderId_.load(), activeReminderIdBefore);
        EXPECT_EQ(MockReminderDatashareHelper::callQueryCount_, 1);
    } else {
        // Normal path: force the 24h guard to elapse, the check runs the calendar
        // share sync and refreshes the last extension start time.
        int64_t lastStartTimeBefore = GetCurrentTime() - TWO_DAYS_TIME_MS;
        manager->lastStartTime_ = lastStartTimeBefore;
        manager->OnLoadReminderInFfrt();
        EXPECT_GT(manager->lastStartTime_.load(), lastStartTimeBefore + ONE_DAY_TIME_MS);
        EXPECT_EQ(MockReminderDatashareHelper::callQueryCount_, 1);
    }
}

/**
 * @tc.name: IsInNightSkipPeriod_002
 * @tc.desc: Test IsInNightSkipPeriod returns false when localtime_r fails
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, IsInNightSkipPeriod_002, Level1)
{
    // Inject localtime_r failure to cover the defensive branch: the night skip
    // is disabled so the periodic check keeps working (fail-safe).
    MockLocaltime::SetFail(true);
    EXPECT_FALSE(manager->IsInNightSkipPeriod());
    MockLocaltime::SetFail(false);
}

/**
 * @tc.name: OnLoadReminderInFfrt_002
 * @tc.desc: Test OnLoadReminderInFfrt skips the calendar data extension at night
 * @tc.type: FUNC
 * @tc.require: issue#I9IIDE
 */
HWTEST_F(ReminderDataManagerTest, OnLoadReminderInFfrt_002, Level1)
{
    // Preset datashare mock in case the injection does not take effect and
    // the normal check path runs.
    MockReminderDatashareHelper::Reset();
    std::map<std::string, sptr<ReminderRequest>> reminders;
    MockReminderDatashareHelper::MockQuery({true}, {""}, {reminders});
    // Inject a night hour so the extension skip runs deterministically.
    MockLocaltime::SetHour(2);
    EXPECT_TRUE(manager->IsInNightSkipPeriod());
    // Make the 24h extension guard overdue to prove it is still gated at night.
    int64_t lastStartTimeBefore = GetCurrentTime() - TWO_DAYS_TIME_MS;
    manager->lastStartTime_ = lastStartTimeBefore;
    int32_t activeReminderIdBefore = manager->activeReminderId_.load();
    // Night skip path: the implicit share query still runs, but the calendar
    // data extension (which starts the calendar extension ability) is skipped.
    manager->OnLoadReminderInFfrt();
    MockLocaltime::SetHour(-1);
    EXPECT_EQ(MockReminderDatashareHelper::callQueryCount_, 1);
    EXPECT_EQ(manager->lastStartTime_.load(), lastStartTimeBefore);
    EXPECT_EQ(manager->activeReminderId_.load(), activeReminderIdBefore);
    EXPECT_EQ(manager->reminderVector_.size(), 0);
    // A daytime hour keeps the calendar data extension on.
    MockLocaltime::SetHour(6);
    EXPECT_FALSE(manager->IsInNightSkipPeriod());
    MockLocaltime::SetHour(-1);
}
}  // namespace OHOS::Notification
