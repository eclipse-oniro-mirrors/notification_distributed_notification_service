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

#include "domain_test_fakes.h"
#include "lease_manager.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {
namespace Domain {
using namespace Test;

namespace {
/** A resource the test resolves by hand, so acquiring and releasing can be held in flight. */
class FakeResource : public ILeaseResource {
public:
    void Acquire(std::function<void(bool held)> done) override
    {
        acquires++;
        pendingAcquire = done;
    }
    void Release(std::function<void(bool released)> done) override
    {
        releases++;
        pendingRelease = done;
    }
    void OnRefAdded(std::function<void(bool held)> done) override
    {
        refAdded++;
        done(refAddedHeld);
    }
    void LandAcquire(bool held)
    {
        auto done = pendingAcquire;
        pendingAcquire = nullptr;
        if (done) {
            done(held);
        }
    }
    void LandRelease(bool released)
    {
        auto done = pendingRelease;
        pendingRelease = nullptr;
        if (done) {
            done(released);
        }
    }
    int32_t acquires {0};
    int32_t releases {0};
    int32_t refAdded {0};
    bool refAddedHeld {true};
    std::function<void(bool held)> pendingAcquire;
    std::function<void(bool released)> pendingRelease;
};

struct LeaseFixture : TestRuntime {
    std::vector<std::shared_ptr<FakeResource>> made;
    std::shared_ptr<FakeResource> first;
    LeaseHandle Acquire(const std::string& key, int64_t idleTtlMs, std::vector<bool>& outcomes)
    {
        return leases->Acquire(key, [this]() {
            auto r = std::make_shared<FakeResource>();
            made.push_back(r);
            if (!first) {
                first = r;
            }
            return r;
        }, idleTtlMs, [&outcomes](const LeaseHandle&, bool held) { outcomes.push_back(held); });
    }
};
} // namespace

class LeaseManagerTest : public testing::Test {
protected:
    void SetUp() override
    {
        f = std::make_unique<LeaseFixture>();
    }
    std::unique_ptr<LeaseFixture> f;
};

/**
 * @tc.name: FirstAcquirerTriggersAcquire_WaiterLandsWithHandle
 * @tc.desc: The first asker creates the lease and the resource is acquired; the waiter receives its
 *           handle and held=true when the acquire lands.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerTest, FirstAcquirerTriggersAcquire_WaiterLandsWithHandle, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle h = f->Acquire("k", 1000, outcomes);
    ASSERT_NE(h, nullptr);
    ASSERT_NE(f->first, nullptr);
    EXPECT_EQ(f->first->acquires, 1);
    EXPECT_TRUE(outcomes.empty());
    EXPECT_FALSE(f->leases->IsHeld("k"));
    f->first->LandAcquire(true);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_TRUE(outcomes[0]);
    EXPECT_TRUE(f->leases->IsHeld("k"));
}

/**
 * @tc.name: LaterAskersShare_NoSecondAcquire
 * @tc.desc: While held, a new asker only adds a reference; the resource is told it was shared.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerTest, LaterAskersShare_NoSecondAcquire, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    f->Acquire("k", 1000, outcomes);
    f->first->LandAcquire(true);
    f->Acquire("k", 1000, outcomes);
    EXPECT_EQ(f->first->acquires, 1);
    EXPECT_EQ(f->first->refAdded, 1);
    ASSERT_EQ(outcomes.size(), 2u);
    EXPECT_TRUE(outcomes[1]);
}

/**
 * @tc.name: AskersDuringAcquireWait_AndLandTogether
 * @tc.desc: Asks that arrive while the acquire is in flight wait for it and land with it.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerTest, AskersDuringAcquireWait_AndLandTogether, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    f->Acquire("k", 1000, outcomes);
    f->Acquire("k", 1000, outcomes);
    EXPECT_EQ(f->first->acquires, 1);
    EXPECT_TRUE(outcomes.empty());
    f->first->LandAcquire(true);
    EXPECT_EQ(outcomes.size(), 2u);
}

/**
 * @tc.name: LastReleaseStartsIdle_ThenGivesBack
 * @tc.desc: The resource is kept for the idle time after the last reference; then it is released.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerTest, LastReleaseStartsIdle_ThenGivesBack, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle h = f->Acquire("k", 1000, outcomes);
    f->first->LandAcquire(true);
    f->leases->Release(h);
    EXPECT_EQ(f->first->releases, 0);
    EXPECT_EQ(f->leases->Size(), 1u);
    f->Elapse(999);
    EXPECT_EQ(f->first->releases, 0);
    f->Elapse(1);
    EXPECT_EQ(f->first->releases, 1);
    f->first->LandRelease(true);
    EXPECT_EQ(f->leases->Size(), 0u);
}

/**
 * @tc.name: ReferenceDuringIdleCancelsGiveBack
 * @tc.desc: A new reference during the idle time cancels the give-back; the idle time starts over.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerTest, ReferenceDuringIdleCancelsGiveBack, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle a = f->Acquire("k", 1000, outcomes);
    f->first->LandAcquire(true);
    f->leases->Release(a);
    f->Elapse(500);
    LeaseHandle b = f->Acquire("k", 1000, outcomes);
    f->Elapse(1000);
    EXPECT_EQ(f->first->releases, 0);
    f->leases->Release(b);
    f->Elapse(1000);
    EXPECT_EQ(f->first->releases, 1);
}

/**
 * @tc.name: AskDuringReleaseWaits_ThenAcquiresAfresh
 * @tc.desc: An ask that arrives while the give-back is in flight waits for it, then a new lease is
 *           created (a new resource) and acquired.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerTest, AskDuringReleaseWaits_ThenAcquiresAfresh, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle a = f->Acquire("k", 1000, outcomes);
    f->first->LandAcquire(true);
    f->leases->Release(a);
    f->Elapse(1000);
    ASSERT_EQ(f->first->releases, 1);
    f->Acquire("k", 1000, outcomes);
    EXPECT_EQ(f->made.size(), 1u);  // still the old lease while it is being released
    EXPECT_EQ(outcomes.size(), 1u);
    f->first->LandRelease(true);
    ASSERT_EQ(f->made.size(), 2u);
    EXPECT_EQ(f->made[1]->acquires, 1);
    EXPECT_TRUE(outcomes.size() == 1u);
    f->made[1]->LandAcquire(true);
    EXPECT_EQ(outcomes.size(), 2u);
    EXPECT_TRUE(outcomes[1]);
}

/**
 * @tc.name: ReleaseDuringAcquire_LandsIdleImmediately
 * @tc.desc: The only holder lets go while the acquire is in flight: nobody is told, and once the
 *           resource lands the idle countdown starts right away.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerTest, ReleaseDuringAcquire_LandsIdleImmediately, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle h = f->Acquire("k", 1000, outcomes);
    f->leases->Release(h);
    f->first->LandAcquire(true);
    EXPECT_TRUE(outcomes.empty());
    EXPECT_EQ(f->deadlines->Size(), 1u);
    f->Elapse(1000);
    EXPECT_EQ(f->first->releases, 1);
}

/**
 * @tc.name: DegradedAcquire_TellsWaiters_ErasesLease
 * @tc.desc: held=false: the waiters are told, nothing is ever released for it.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerTest, DegradedAcquire_TellsWaiters_ErasesLease, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle h = f->Acquire("k", 1000, outcomes);
    f->first->LandAcquire(false);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_FALSE(outcomes[0]);
    EXPECT_EQ(f->leases->Size(), 0u);
    EXPECT_FALSE(f->leases->IsHeld("k"));
    f->leases->Release(h);
    f->Elapse(5000);
    EXPECT_EQ(f->first->releases, 0);
}

/**
 * @tc.name: ReleaseNow_GivesBackImmediately
 * @tc.desc: ReleaseNow skips the idle countdown when the last reference leaves, while a remaining
 *           reference on the same lease keeps the resource held.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerTest, ReleaseNow_GivesBackImmediately, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle a = f->Acquire("k", 1000, outcomes);
    f->first->LandAcquire(true);
    LeaseHandle b = f->Acquire("k", 1000, outcomes);
    ASSERT_EQ(outcomes.size(), 2u);
    f->leases->ReleaseNow(a);
    EXPECT_EQ(f->first->releases, 0);
    EXPECT_FALSE(f->leases->IsHeldBy(a));
    EXPECT_TRUE(f->leases->IsHeldBy(b));
    f->leases->ReleaseNow(b);
    EXPECT_EQ(f->first->releases, 1);  // no Elapse(): immediate
    f->first->LandRelease(true);
    EXPECT_EQ(f->leases->Size(), 0u);
}

/**
 * @tc.name: ForceRelease_VoidsHandlesAndGivesBackNow
 * @tc.desc: ForceRelease gives the resource back at once; Release on the old handles does nothing,
 *           so a lease created later for the same key is never decremented by them.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerTest, ForceRelease_VoidsHandlesAndGivesBackNow, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle a = f->Acquire("k", 1000, outcomes);
    f->first->LandAcquire(true);
    f->leases->ForceRelease("k");
    EXPECT_EQ(f->first->releases, 1);
    f->first->LandRelease(true);
    EXPECT_EQ(f->leases->Size(), 0u);
    // A fresh lease for the key, then the stale handle is released: the fresh lease keeps its ref.
    std::vector<bool> later;
    f->Acquire("k", 1000, later);
    f->made[1]->LandAcquire(true);
    f->leases->Release(a);
    EXPECT_EQ(f->leases->Size(), 1u);
    f->Elapse(5000);
    EXPECT_EQ(f->made[1]->releases, 0);
}

/**
 * @tc.name: ForceReleaseDuringAcquire_GivesBackOnceItLands
 * @tc.desc: ForceRelease while acquiring: nobody is handed the lease; when the resource lands it is
 *           given back at once (ARCH-DEC-040: a process that died while being marked), and the asker
 *           still waiting is acquired afresh afterwards.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerTest, ForceReleaseDuringAcquire_GivesBackOnceItLands, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    f->Acquire("k", 1000, outcomes);
    f->leases->ForceRelease("k");
    EXPECT_EQ(f->first->releases, 0);
    f->first->LandAcquire(true);
    EXPECT_TRUE(outcomes.empty());
    EXPECT_EQ(f->first->releases, 1);
    f->first->LandRelease(true);
    ASSERT_EQ(f->made.size(), 2u);
    f->made[1]->LandAcquire(true);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_TRUE(outcomes[0]);
}

/**
 * @tc.name: ForceRelease_KeepsWaitingAskers
 * @tc.desc: An asker queued behind a give-back in flight survives a ForceRelease and gets a fresh
 *           lease once the give-back is done.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerTest, ForceRelease_KeepsWaitingAskers, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle a = f->Acquire("k", 1000, outcomes);
    f->first->LandAcquire(true);
    f->leases->Release(a);
    f->Elapse(1000);  // give-back in flight
    ASSERT_EQ(f->first->releases, 1);
    f->Acquire("k", 1000, outcomes);  // queued behind it
    f->leases->ForceRelease("k");
    f->first->LandRelease(true);
    ASSERT_EQ(f->made.size(), 2u);
    EXPECT_EQ(f->made[1]->acquires, 1);
    f->made[1]->LandAcquire(true);
    ASSERT_EQ(outcomes.size(), 2u);
    EXPECT_TRUE(outcomes[1]);
}

/**
 * @tc.name: LostOnRefAdded_ReleasesNothingLater
 * @tc.desc: The resource reports it was lost when shared: the lease is no longer held and the last
 *           release gives nothing back.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerTest, LostOnRefAdded_ReleasesNothingLater, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle a = f->Acquire("k", 1000, outcomes);
    f->first->LandAcquire(true);
    f->first->refAddedHeld = false;
    LeaseHandle b = f->Acquire("k", 1000, outcomes);
    EXPECT_TRUE(outcomes[1]);  // the new holder was told the lease is held (it was, a moment ago)
    EXPECT_FALSE(f->leases->IsHeld("k"));
    f->leases->Release(a);
    f->leases->Release(b);
    EXPECT_EQ(f->leases->Size(), 0u);
    f->Elapse(5000);
    EXPECT_EQ(f->first->releases, 0);
}

/**
 * @tc.name: UnschedulableIdle_GivesBackNow
 * @tc.desc: When the idle expiry cannot be timed, the resource is given back instead of never.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerTest, UnschedulableIdle_GivesBackNow, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle h = f->Acquire("k", 1000, outcomes);
    f->first->LandAcquire(true);
    f->alarm->failStarts = 1;  // the idle row would be the only row of the table
    f->leases->Release(h);
    EXPECT_EQ(f->first->releases, 1);
}

/**
 * @tc.name: SeparateKeys_SeparateLeases
 * @tc.desc: Keys are independent: one lease per key, each with its own resource.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerTest, SeparateKeys_SeparateLeases, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    f->Acquire("a", 1000, outcomes);
    f->Acquire("b", 1000, outcomes);
    EXPECT_EQ(f->made.size(), 2u);
    EXPECT_EQ(f->leases->Size(), 2u);
    EXPECT_FALSE(f->leases->IsHeld("a"));
    f->made[0]->LandAcquire(true);
    EXPECT_TRUE(f->leases->IsHeld("a"));
    EXPECT_FALSE(f->leases->IsHeld("b"));
}

} // namespace Domain
} // namespace Notification
} // namespace OHOS
