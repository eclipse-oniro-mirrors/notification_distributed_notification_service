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
#include <vector>

#include "domain_test_fakes.h"
#include "retrier.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {
namespace Domain {
using namespace Test;

class RetrierTest : public testing::Test {
protected:
    void SetUp() override
    {
        rt = std::make_unique<TestRuntime>();
    }
    /** @brief Starts a retry whose measure answers from results in order (the last one repeats). */
    int64_t Start(const std::vector<int32_t>& results, std::vector<int64_t> intervals, bool retryable = true)
    {
        return rt->retrier->Start("test", [this, results]() -> int32_t {
            attempts++;
            return results.size() == 1 ? results[0] : results[attempts - 1];
        }, [this](int32_t r) { done.push_back(r); }, std::move(intervals), [retryable](int32_t) { return retryable; });
    }
    std::unique_ptr<TestRuntime> rt;
    int32_t attempts {0};
    std::vector<int32_t> done;
};

/**
 * @tc.name: SucceedsFirstTry
 * @tc.desc: A measure that succeeds at once is reported at once; no row in the table.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RetrierTest, SucceedsFirstTry, Function | SmallTest | Level1)
{
    Start({0}, {100, 100});
    rt->Drain();
    EXPECT_EQ(attempts, 1);
    ASSERT_EQ(done.size(), 1u);
    EXPECT_EQ(done[0], 0);
    EXPECT_EQ(rt->deadlines->Size(), 0u);
    EXPECT_EQ(rt->retrier->Size(), 0u);
}

/**
 * @tc.name: RetriesThenSucceeds
 * @tc.desc: Failures wait one interval each (no thread held), success ends the retry with its result.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RetrierTest, RetriesThenSucceeds, Function | SmallTest | Level1)
{
    Start({1, 1, 0}, {100, 100});
    rt->Drain();
    EXPECT_EQ(attempts, 1);
    EXPECT_TRUE(done.empty());
    EXPECT_EQ(rt->deadlines->Size(), 1u);
    rt->Elapse(100);
    EXPECT_EQ(attempts, 2);
    rt->Elapse(100);
    EXPECT_EQ(attempts, 3);
    ASSERT_EQ(done.size(), 1u);
    EXPECT_EQ(done[0], 0);
    EXPECT_EQ(rt->deadlines->Size(), 0u);
}

/**
 * @tc.name: ExhaustedReportsLastFailure
 * @tc.desc: One entry per allowed retry: after the last one the failure is reported.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RetrierTest, ExhaustedReportsLastFailure, Function | SmallTest | Level1)
{
    Start({7}, {100, 100});
    rt->Drain();
    rt->Elapse(100);
    EXPECT_TRUE(done.empty());
    rt->Elapse(100);
    EXPECT_EQ(attempts, 3);
    ASSERT_EQ(done.size(), 1u);
    EXPECT_EQ(done[0], 7);
}

/**
 * @tc.name: NotRetryableReportsImmediately
 * @tc.desc: A result the predicate rejects is final, whatever attempts remain.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RetrierTest, NotRetryableReportsImmediately, Function | SmallTest | Level1)
{
    Start({5}, {100, 100}, false);
    rt->Drain();
    EXPECT_EQ(attempts, 1);
    ASSERT_EQ(done.size(), 1u);
    EXPECT_EQ(done[0], 5);
}

/**
 * @tc.name: CancelSilences
 * @tc.desc: A cancelled retry neither attempts again nor reports.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RetrierTest, CancelSilences, Function | SmallTest | Level1)
{
    int64_t id = Start({1}, {100});
    rt->Drain();
    ASSERT_EQ(rt->deadlines->Size(), 1u);
    rt->retrier->Cancel(id);
    EXPECT_EQ(rt->deadlines->Size(), 0u);
    rt->Elapse(100);
    EXPECT_EQ(attempts, 1);
    EXPECT_TRUE(done.empty());
    rt->retrier->Cancel(id);  // twice is fine
}

/**
 * @tc.name: CancelDropsInFlightResult
 * @tc.desc: Cancelling while the measure runs on IO: the result that comes back is dropped.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RetrierTest, CancelDropsInFlightResult, Function | SmallTest | Level1)
{
    int64_t id = Start({0}, {100});
    rt->retrier->Cancel(id);
    rt->Drain();
    EXPECT_EQ(attempts, 1);
    EXPECT_TRUE(done.empty());
}

/**
 * @tc.name: CancelAllSilencesEverything
 * @tc.desc: CancelAll clears every retry and its wait.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RetrierTest, CancelAllSilencesEverything, Function | SmallTest | Level1)
{
    Start({1}, {100});
    Start({1}, {100});
    rt->Drain();
    EXPECT_EQ(rt->deadlines->Size(), 2u);
    rt->retrier->CancelAll();
    EXPECT_EQ(rt->deadlines->Size(), 0u);
    EXPECT_EQ(rt->retrier->Size(), 0u);
    rt->Elapse(1000);
    EXPECT_EQ(attempts, 2);
    EXPECT_TRUE(done.empty());
}

/**
 * @tc.name: UnschedulableWaitReportsFailure
 * @tc.desc: When the next attempt cannot be timed (alarm refuses), the failure is reported instead of
 *           leaving the caller waiting for a wake that would never come.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RetrierTest, UnschedulableWaitReportsFailure, Function | SmallTest | Level1)
{
    rt->alarm->failStarts = 1;  // the retry's wait is the first row of an empty table
    Start({3}, {100});
    rt->Drain();
    EXPECT_EQ(attempts, 1);
    ASSERT_EQ(done.size(), 1u);
    EXPECT_EQ(done[0], 3);
    EXPECT_EQ(rt->retrier->Size(), 0u);
}

} // namespace Domain
} // namespace Notification
} // namespace OHOS
