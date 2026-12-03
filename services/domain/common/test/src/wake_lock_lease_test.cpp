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
#include "wake_lock_lease.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {
namespace Domain {
using namespace Test;

class WakeLockLeaseTest : public testing::Test {
protected:
    void SetUp() override
    {
        rt = std::make_unique<TestRuntime>();
        lock = std::make_shared<FakeWakeLock>();
        lease = std::make_shared<WakeLockLease>(WakeLockLease::Deps {lock, rt->retrier, rt->deadlines, rt->ioQueue},
            WakeLockLease::Config {});
        lease->SetLockTimeoutMs(30000);
    }
    std::unique_ptr<TestRuntime> rt;
    std::shared_ptr<FakeWakeLock> lock;
    std::shared_ptr<WakeLockLease> lease;
};

/**
 * @tc.name: AcquireLocksWithConfiguredTimeout
 * @tc.desc: Acquire locks with the configured timeout and reports held once the lock is confirmed.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(WakeLockLeaseTest, AcquireLocksWithConfiguredTimeout, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    lease->Acquire([&outcomes](bool held) { outcomes.push_back(held); });
    rt->Drain();
    ASSERT_EQ(lock->lockCalls.size(), 1u);
    EXPECT_EQ(lock->lockCalls[0], 30000);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_TRUE(outcomes[0]);
    EXPECT_TRUE(lease->IsHeld());
}

/**
 * @tc.name: AcquireRetriesThenDegrades
 * @tc.desc: Locking is retried three times 100 ms apart; when it still fails the lease is degraded
 *           and nothing is ever unlocked for it.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(WakeLockLeaseTest, AcquireRetriesThenDegrades, Function | SmallTest | Level1)
{
    lock->lockResults = {false, false, false, false};
    lock->repeatLastLock = true;
    std::vector<bool> outcomes;
    lease->Acquire([&outcomes](bool held) { outcomes.push_back(held); });
    rt->Drain();
    EXPECT_EQ(lock->lockCalls.size(), 1u);
    EXPECT_TRUE(outcomes.empty());
    rt->Elapse(100);
    rt->Elapse(100);
    rt->Elapse(100);
    EXPECT_EQ(lock->lockCalls.size(), 4u);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_FALSE(outcomes[0]);
    EXPECT_FALSE(lease->IsHeld());
    lease->Release([&outcomes](bool released) { outcomes.push_back(released); });
    EXPECT_EQ(lock->unlockCalls, 0);
    lease->Unlock();
    EXPECT_EQ(lock->unlockCalls, 0);
}

/**
 * @tc.name: OnRefAddedReLocksAndReportsLoss
 * @tc.desc: Sharing a held lease re-locks (to re-arm the timeout) off the owner queue; when that
 *           re-lock reports the lock gone, the lease is told it was lost.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(WakeLockLeaseTest, OnRefAddedReLocksAndReportsLoss, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    lease->Acquire([&outcomes](bool held) { outcomes.push_back(held); });
    rt->Drain();
    ASSERT_TRUE(lease->IsHeld());
    lock->lockResults = {false};
    std::vector<bool> shared;
    lease->OnRefAdded([&shared](bool held) { shared.push_back(held); });
    EXPECT_TRUE(shared.empty());  // not before the IO round trip
    rt->Drain();
    ASSERT_EQ(shared.size(), 1u);
    EXPECT_FALSE(shared[0]);
    EXPECT_FALSE(lease->IsHeld());
    EXPECT_EQ(lock->lockCalls.size(), 2u);
}

/**
 * @tc.name: ReleaseUnlocks
 * @tc.desc: Release unlocks on the IO queue and reports released at once.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(WakeLockLeaseTest, ReleaseUnlocks, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    lease->Acquire([&outcomes](bool held) { outcomes.push_back(held); });
    rt->Drain();
    lease->Release([&outcomes](bool released) { outcomes.push_back(released); });
    EXPECT_FALSE(lease->IsHeld());
    ASSERT_EQ(outcomes.size(), 2u);
    EXPECT_TRUE(outcomes[1]);
    EXPECT_EQ(lock->unlockCalls, 0);  // still queued on IO
    rt->Drain();
    EXPECT_EQ(lock->unlockCalls, 1);
}

/**
 * @tc.name: UnlockForShutdown_OnlyWhenHeld
 * @tc.desc: Unlock (shutdown) ignores the reference count and only unlocks what is held.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(WakeLockLeaseTest, UnlockForShutdown_OnlyWhenHeld, Function | SmallTest | Level1)
{
    lease->Unlock();
    rt->Drain();
    EXPECT_EQ(lock->unlockCalls, 0);
    std::vector<bool> outcomes;
    lease->Acquire([&outcomes](bool held) { outcomes.push_back(held); });
    rt->Drain();
    lease->Unlock();
    rt->Drain();
    EXPECT_EQ(lock->unlockCalls, 1);
    EXPECT_FALSE(lease->IsHeld());
}

} // namespace Domain
} // namespace Notification
} // namespace OHOS
