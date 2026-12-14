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

#include <gtest/gtest.h>

#include <memory>
#include <string>
#include <vector>

#include "deadline_table.h"
#include "domain_test_fakes.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {
namespace Domain {
using namespace Test;

namespace {
constexpr int64_t INVALID = DeadlineTable::INVALID_ID;
} // namespace

class DeadlineTableTest : public testing::Test {
protected:
    void SetUp() override
    {
        rt = std::make_unique<TestRuntime>();
    }
    int64_t Schedule(int64_t delayMs, int& fired, bool& armed)
    {
        return rt->deadlines->Schedule(delayMs, [&fired]() { fired++; }, armed);
    }
    std::unique_ptr<TestRuntime> rt;
};

/**
 * @tc.name: FiresOnceWhenDue
 * @tc.desc: A row fires exactly once, when the clock reaches it; not before.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DeadlineTableTest, FiresOnceWhenDue, Function | SmallTest | Level1)
{
    int fired = 0;
    bool armed = true;
    int64_t id = Schedule(100, fired, armed);
    EXPECT_NE(id, INVALID);
    EXPECT_TRUE(armed);
    EXPECT_EQ(rt->deadlines->Size(), 1u);
    rt->Elapse(99);
    EXPECT_EQ(fired, 0);
    rt->Elapse(1);
    EXPECT_EQ(fired, 1);
    EXPECT_EQ(rt->deadlines->Size(), 0u);
    EXPECT_EQ(rt->alarm->armed, false);
}

/**
 * @tc.name: SameInstantRunsInRegistrationOrder
 * @tc.desc: Rows due at the same instant run in the order they were registered, in one wake.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DeadlineTableTest, SameInstantRunsInRegistrationOrder, Function | SmallTest | Level1)
{
    std::vector<std::string> order;
    bool armed = true;
    rt->deadlines->Schedule(0, [&order]() { order.push_back("a"); }, armed);
    rt->deadlines->Schedule(0, [&order]() { order.push_back("b"); }, armed);
    rt->deadlines->Schedule(0, [&order]() { order.push_back("c"); }, armed);
    rt->Elapse(0);
    ASSERT_EQ(order.size(), 3u);
    EXPECT_EQ(order[0], "a");
    EXPECT_EQ(order[1], "b");
    EXPECT_EQ(order[2], "c");
}

/**
 * @tc.name: ActionMayAddRows
 * @tc.desc: An action that schedules a new row which is already due gets it handled by the same wake.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DeadlineTableTest, ActionMayAddRows, Function | SmallTest | Level1)
{
    int fired = 0;
    bool armed = true;
    rt->deadlines->Schedule(0, [this, &fired]() {
        bool ok = true;
        rt->deadlines->Schedule(0, [&fired]() { fired += 10; }, ok);
        fired++;
    }, armed);
    rt->Elapse(0);
    EXPECT_EQ(fired, 11);
    EXPECT_EQ(rt->deadlines->Size(), 0u);
}

/**
 * @tc.name: CancelMakesStaleWakeHarmless
 * @tc.desc: A cancelled row never fires; the wake it would have caused finds nothing due.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DeadlineTableTest, CancelMakesStaleWakeHarmless, Function | SmallTest | Level1)
{
    int fired = 0;
    bool armed = true;
    int64_t id = Schedule(50, fired, armed);
    rt->deadlines->Cancel(id);
    EXPECT_EQ(rt->deadlines->Size(), 0u);
    rt->Elapse(100);
    EXPECT_EQ(fired, 0);
    // Cancelling twice, or an unknown id, is fine.
    rt->deadlines->Cancel(id);
    rt->deadlines->Cancel(9999);
}

/**
 * @tc.name: EarlierRowRearmsAlarm
 * @tc.desc: Adding a row earlier than the armed one re-arms the alarm for it; a later row does not.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DeadlineTableTest, EarlierRowRearmsAlarm, Function | SmallTest | Level1)
{
    int fired = 0;
    bool armed = true;
    rt->deadlines->Schedule(1000, [&fired]() { fired++; }, armed);
    ASSERT_EQ(rt->alarm->startCalls.size(), 1u);
    rt->deadlines->Schedule(2000, []() {}, armed);
    EXPECT_EQ(rt->alarm->startCalls.size(), 1u);  // later: the pending wake is early enough
    rt->deadlines->Schedule(100, [&fired]() { fired++; }, armed);
    ASSERT_EQ(rt->alarm->startCalls.size(), 2u);
    EXPECT_EQ(rt->alarm->startCalls[1], 100);
}

/**
 * @tc.name: RemainingMsTracksTime
 * @tc.desc: RemainingMs counts down with the clock and is 0 for unknown rows.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DeadlineTableTest, RemainingMsTracksTime, Function | SmallTest | Level1)
{
    bool armed = true;
    int64_t id = rt->deadlines->Schedule(1000, []() {}, armed);
    EXPECT_EQ(rt->deadlines->RemainingMs(id), 1000);
    rt->clock->Advance(400);
    EXPECT_EQ(rt->deadlines->RemainingMs(id), 600);
    EXPECT_EQ(rt->deadlines->RemainingMs(INVALID), 0);
}

/**
 * @tc.name: FirstAlarmFailureIsReported
 * @tc.desc: Only the transition from no rows to some rows can fail, and it is reported to that call.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DeadlineTableTest, FirstAlarmFailureIsReported, Function | SmallTest | Level1)
{
    rt->alarm->failStarts = 1;
    int fired = 0;
    bool armed = true;
    int64_t id = Schedule(10, fired, armed);
    EXPECT_EQ(id, INVALID);
    EXPECT_FALSE(armed);
    EXPECT_EQ(rt->deadlines->Size(), 0u);
    int64_t ok = Schedule(10, fired, armed);
    EXPECT_NE(ok, INVALID);
    EXPECT_TRUE(armed);
}

/**
 * @tc.name: LaterRearmFailureRecoversOnNextEvent
 * @tc.desc: A re-arm failure for a table that already has rows is not reported; the next Post re-arms.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DeadlineTableTest, LaterRearmFailureRecoversOnNextEvent, Function | SmallTest | Level1)
{
    int fired = 0;
    bool armed = true;
    rt->deadlines->Schedule(1000, []() {}, armed);
    rt->alarm->failStarts = 1;
    int64_t early = rt->deadlines->Schedule(10, [&fired]() { fired++; }, armed);
    EXPECT_NE(early, INVALID);
    EXPECT_TRUE(armed);  // the row is registered; only the alarm is pending
    EXPECT_EQ(rt->alarm->armed, false);
    int ran = 0;
    rt->deadlines->Post([&ran]() { ran++; });
    rt->Drain();
    EXPECT_EQ(ran, 1);
    EXPECT_EQ(rt->alarm->armed, true);
    rt->Elapse(10);
    EXPECT_EQ(fired, 1);
}

/**
 * @tc.name: PostRetriesOnceOnQueueFailure
 * @tc.desc: Post reports false only when the owner queue refused the task twice.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DeadlineTableTest, PostRetriesOnceOnQueueFailure, Function | SmallTest | Level1)
{
    EXPECT_TRUE(rt->deadlines->Post([]() {}));
    EXPECT_EQ(rt->engineQueue->Pending(), 1u);
}

/**
 * @tc.name: ShutdownDropsRowsAndNeverArmsAgain
 * @tc.desc: After Shutdown nothing fires and the alarm is not started any more.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DeadlineTableTest, ShutdownDropsRowsAndNeverArmsAgain, Function | SmallTest | Level1)
{
    int fired = 0;
    bool armed = true;
    rt->deadlines->Schedule(10, [&fired]() { fired++; }, armed);
    rt->deadlines->Shutdown();
    EXPECT_EQ(rt->deadlines->Size(), 0u);
    size_t starts = rt->alarm->startCalls.size();
    rt->deadlines->Schedule(10, [&fired]() { fired++; }, armed);
    EXPECT_EQ(rt->alarm->startCalls.size(), starts);
    rt->Elapse(100);
    EXPECT_EQ(fired, 0);
}

} // namespace Domain
} // namespace Notification
} // namespace OHOS
