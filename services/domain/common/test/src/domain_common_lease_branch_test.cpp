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
#include "process_run_guard.h"
#include "run_assurance_lease.h"
#include "wake_lock_lease.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {
namespace Domain {
using namespace Test;

namespace {
constexpr int32_t UID = 20020123;
constexpr int32_t PID = 4321;

/** A resource the test resolves by hand, so acquiring and releasing can be held in flight. */
class HandLandedResource : public ILeaseResource {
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

    int32_t acquires {0};
    int32_t releases {0};
    int32_t refAdded {0};
    bool refAddedHeld {true};
    std::function<void(bool held)> pendingAcquire;
    std::function<void(bool released)> pendingRelease;
};
} // namespace

/**
 * The lease manager's edges: shutdown, unknown/null handles, waiter-less acquire, idle clamp.
 */
class LeaseManagerBranchTest : public testing::Test {
protected:
    void SetUp() override
    {
        rt = std::make_unique<TestRuntime>();
    }

    /** @brief Acquires a lease on key; the resource is the shared first one and is landed by hand. */
    LeaseHandle Acquire(const std::string& key, int64_t idleTtlMs, std::vector<bool>& outcomes)
    {
        return rt->leases->Acquire(key, [this]() {
            auto resource = std::make_shared<HandLandedResource>();
            made.push_back(resource);
            if (!first) {
                first = resource;
            }
            return resource;
        }, idleTtlMs, [&outcomes](const LeaseHandle&, bool held) { outcomes.push_back(held); });
    }

    std::unique_ptr<TestRuntime> rt;
    std::vector<std::shared_ptr<HandLandedResource>> made;
    std::shared_ptr<HandLandedResource> first;
};

/**
 * @tc.name: Shutdown_ForgetsLeases_AndNextAcquireStartsFresh_001
 * @tc.desc: Shutdown drops every lease from the manager; a later acquire builds a new lease on a
 *           new resource instead of reviving the forgotten one.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerBranchTest, Shutdown_ForgetsLeases_AndNextAcquireStartsFresh_001, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle handle = Acquire("k", 1000, outcomes);
    first->LandAcquire(true);
    ASSERT_EQ(rt->leases->Size(), 1u);
    rt->leases->Shutdown();
    EXPECT_EQ(rt->leases->Size(), 0u);
    rt->leases->Shutdown();
    EXPECT_EQ(rt->leases->Size(), 0u);

    Acquire("k", 1000, outcomes);
    EXPECT_EQ(made.size(), 2u);
    made[1]->LandAcquire(true);
    ASSERT_EQ(outcomes.size(), 2u);
    EXPECT_TRUE(outcomes[1]);
    EXPECT_EQ(rt->leases->Size(), 1u);
    rt->leases->Release(handle);
    EXPECT_EQ(first->releases, 0);
}

/**
 * @tc.name: NullHandle_AndUnknownKey_AreHarmless_001
 * @tc.desc: Releasing, force-releasing or asking about a null handle or an unknown key changes
 *           nothing and reports false.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerBranchTest, NullHandle_AndUnknownKey_AreHarmless_001, Function | SmallTest | Level1)
{
    rt->leases->Release(LeaseHandle {});
    rt->leases->ReleaseNow(LeaseHandle {});
    rt->leases->ForceRelease("unknown");
    EXPECT_FALSE(rt->leases->IsHeldBy(LeaseHandle {}));
    EXPECT_FALSE(rt->leases->IsHeld("unknown"));
    EXPECT_EQ(rt->leases->Size(), 0u);
}

/**
 * @tc.name: Acquire_WithoutWaiter_StillTracksTheLease_001
 * @tc.desc: An acquire without a waiter callback creates the lease all the same: the resource is
 *           acquired and the lease is held once the acquire lands.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerBranchTest, Acquire_WithoutWaiter_StillTracksTheLease_001, Function | SmallTest | Level1)
{
    auto resource = std::make_shared<HandLandedResource>();
    LeaseHandle handle = rt->leases->Acquire("k", [resource]() { return resource; }, 1000, nullptr);
    EXPECT_EQ(resource->acquires, 1);
    EXPECT_FALSE(rt->leases->IsHeld("k"));
    resource->LandAcquire(false);
    EXPECT_FALSE(rt->leases->IsHeld("k"));
    // A degraded lease has nothing to give back: it is not kept.
    EXPECT_EQ(rt->leases->Size(), 0u);

    LeaseHandle second = rt->leases->Acquire("k", [resource]() { return resource; }, 1000, nullptr);
    resource->LandAcquire(true);
    EXPECT_TRUE(rt->leases->IsHeld("k"));
    EXPECT_TRUE(rt->leases->IsHeldBy(second));
    EXPECT_EQ(resource->acquires, 2);
}

/**
 * @tc.name: Idle_NegativeTtl_IsClampedToNow_001
 * @tc.desc: A negative idle time is treated as "no idle time": the give-back is armed for the
 *           current instant and happens on the next wake.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerBranchTest, Idle_NegativeTtl_IsClampedToNow_001, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle handle = Acquire("k", -5, outcomes);
    first->LandAcquire(true);
    rt->leases->Release(handle);
    ASSERT_FALSE(rt->alarm->startCalls.empty());
    EXPECT_EQ(rt->alarm->startCalls.back(), 0);
    EXPECT_EQ(first->releases, 0);
    rt->Elapse(0);
    EXPECT_EQ(first->releases, 1);
}

/**
 * @tc.name: Idle_LatestAskersTtlWins_001
 * @tc.desc: The idle time of the lease is the one the most recent asker gave, so the last one to
 *           leave decides how long the resource is kept.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerBranchTest, Idle_LatestAskersTtlWins_001, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle a = Acquire("k", 5000, outcomes);
    first->LandAcquire(true);
    LeaseHandle b = Acquire("k", 100, outcomes);
    ASSERT_EQ(outcomes.size(), 2u);
    EXPECT_TRUE(outcomes[1]);
    rt->leases->Release(a);
    rt->leases->Release(b);
    ASSERT_FALSE(rt->alarm->startCalls.empty());
    EXPECT_EQ(rt->alarm->startCalls.back(), 100);
    rt->Elapse(99);
    EXPECT_EQ(first->releases, 0);
    rt->Elapse(1);
    EXPECT_EQ(first->releases, 1);
}

/**
 * @tc.name: LostWhileShared_NextAcquireReacquiresSameResource_001
 * @tc.desc: A lease that was lost while being shared is re-acquired on its own resource by the
 *           next asker; no second resource is created and the askers are told once it is held.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(LeaseManagerBranchTest, LostWhileShared_NextAcquireReacquiresSameResource_001, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    Acquire("k", 1000, outcomes);
    first->LandAcquire(true);
    first->refAddedHeld = false;  // sharing it loses the resource
    Acquire("k", 1000, outcomes);
    EXPECT_FALSE(rt->leases->IsHeld("k"));

    Acquire("k", 1000, outcomes);
    EXPECT_EQ(first->acquires, 2);
    EXPECT_EQ(made.size(), 1u);
    first->LandAcquire(true);
    EXPECT_TRUE(rt->leases->IsHeld("k"));
    ASSERT_EQ(outcomes.size(), 3u);
    EXPECT_TRUE(outcomes[2]);
}

/**
 * The process guard's edges: handle queries that fail, recover or exhaust, and the pid cache rules.
 */
class ProcessRunGuardBranchTest : public testing::Test {
protected:
    void SetUp() override
    {
        rt = std::make_unique<TestRuntime>();
        report = std::make_shared<FakeScheduleReport>();
        query = std::make_shared<FakeProcessQuery>();
        store = std::make_shared<MemoryLeaseStore>();
        query->processes_ = {TARGET};
        marks = std::make_shared<RunAssuranceLease>(
            RunAssuranceLease::Deps {report, query, store, rt->retrier, rt->deadlines, rt->ioQueue},
            RunAssuranceLease::Config {});
        CreateGuard(ProcessRunGuard::Config {});
    }

    void CreateGuard(const ProcessRunGuard::Config& config)
    {
        guard = std::make_shared<ProcessRunGuard>(
            ProcessRunGuard::Deps {query, marks, rt->leases, rt->retrier, rt->ioQueue}, config);
    }

    /** @brief Holds and returns the handle (nullptr when the pid could not be resolved). */
    LeaseHandle Hold(std::vector<bool>& outcomes)
    {
        LeaseHandle handle;
        guard->Hold(PROCESS, 1000, [&handle, &outcomes](LeaseHandle h, bool held) {
            handle = h;
            outcomes.push_back(held);
        });
        rt->Drain();
        return handle;
    }

    std::unique_ptr<TestRuntime> rt;
    std::shared_ptr<FakeScheduleReport> report;
    std::shared_ptr<FakeProcessQuery> query;
    std::shared_ptr<MemoryLeaseStore> store;
    std::shared_ptr<RunAssuranceLease> marks;
    std::shared_ptr<ProcessRunGuard> guard;
    const Infra::ProcessInfo TARGET {UID, PID, "com.example.app"};
    const ProcessRunGuard::Process PROCESS {UID, 100, "com.example.app", "entry", "EntryAbility"};
};

/**
 * @tc.name: IsHeld_ReflectsTheOperationOwnReference_001
 * @tc.desc: IsHeld is true for a handle this operation received from Hold, false for a null
 *           handle and false again once that reference was invalidated.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardBranchTest, IsHeld_ReflectsTheOperationOwnReference_001, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle handle = Hold(outcomes);
    ASSERT_NE(handle, nullptr);
    EXPECT_TRUE(guard->IsHeld(handle));
    EXPECT_FALSE(guard->IsHeld(nullptr));
    guard->Invalidate(PROCESS, handle);
    EXPECT_FALSE(guard->IsHeld(handle));
    EXPECT_FALSE(guard->HasLiveLease(PROCESS));
    rt->Drain();
    EXPECT_EQ(report->stops.size(), 1u);
}

/**
 * @tc.name: Reconcile_ForwardsToTheMarks_001
 * @tc.desc: Reconcile on the guard reconciles the stored set: a mark left for a process that is
 *           still the same is given back and its record dropped.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardBranchTest, Reconcile_ForwardsToTheMarks_001, Function | SmallTest | Level1)
{
    store->records_ = {LeaseRecord {UID, PID, "com.example.app", 100}};
    guard->Reconcile();
    rt->Drain();
    ASSERT_EQ(report->stops.size(), 1u);
    EXPECT_EQ(report->stops[0], std::make_pair(UID, PID));
    EXPECT_TRUE(store->records_.empty());
    EXPECT_EQ(report->starts.size(), 0u);
}

/**
 * @tc.name: Hold_QueryKeepsFailing_DegradesAfterRetries_001
 * @tc.desc: The pid query fails every time: after the bounded retries the asker continues without
 *           a lease (held=false, no handle) and nothing is marked.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardBranchTest, Hold_QueryKeepsFailing_DegradesAfterRetries_001, Function | SmallTest | Level1)
{
    query->queryResults.push_back({ERR_INVALID_OPERATION, {}});
    query->repeatLastQuery = true;
    std::vector<bool> outcomes;
    LeaseHandle handle = Hold(outcomes);
    EXPECT_EQ(query->queries.size(), 1u);
    EXPECT_TRUE(outcomes.empty());
    rt->Elapse(100);
    rt->Elapse(100);
    rt->Elapse(100);
    EXPECT_EQ(query->queries.size(), 4u);
    EXPECT_EQ(handle, nullptr);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_FALSE(outcomes[0]);
    EXPECT_EQ(report->starts.size(), 0u);
    EXPECT_EQ(store->saveCalls, 0);
}

/**
 * @tc.name: Hold_QueryFailsThenRecovers_MarksNormally_001
 * @tc.desc: A pid query that fails once and succeeds on the first retry still ends in a held
 *           lease with the mark reported for the right pid.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardBranchTest, Hold_QueryFailsThenRecovers_MarksNormally_001, Function | SmallTest | Level1)
{
    query->queryResults = {{ERR_INVALID_OPERATION, {}}, {ERR_OK, {TARGET}}};
    std::vector<bool> outcomes;
    guard->Hold(PROCESS, 1000, [&outcomes](LeaseHandle, bool held) { outcomes.push_back(held); });
    rt->Drain();
    EXPECT_TRUE(outcomes.empty());
    rt->Elapse(100);
    EXPECT_EQ(query->queries.size(), 2u);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_TRUE(outcomes[0]);
    ASSERT_EQ(report->starts.size(), 1u);
    EXPECT_EQ(report->starts[0], std::make_pair(UID, PID));
}

/**
 * @tc.name: Hold_NoRetryBudget_DegradesAtOnce_001
 * @tc.desc: With a negative retry budget the pid query is attempted exactly once and a failure
 *           degrades the asker immediately, without any wait.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardBranchTest, Hold_NoRetryBudget_DegradesAtOnce_001, Function | SmallTest | Level1)
{
    CreateGuard(ProcessRunGuard::Config {-1, 100});
    query->queryResults.push_back({ERR_INVALID_OPERATION, {}});
    query->repeatLastQuery = true;
    std::vector<bool> outcomes;
    LeaseHandle handle = Hold(outcomes);
    EXPECT_EQ(query->queries.size(), 1u);
    EXPECT_EQ(handle, nullptr);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_FALSE(outcomes[0]);
    EXPECT_EQ(rt->deadlines->Size(), 0u);
}

/**
 * @tc.name: Invalidate_WithoutHandle_KeepsCacheWhileLeased_001
 * @tc.desc: An operation without a lease reference gives nothing back on Invalidate; each hold resolves
 *           the pid afresh, the cache entry is kept while another operation still holds the lease and
 *           dropped once nobody does.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardBranchTest, Invalidate_WithoutHandle_KeepsCacheWhileLeased_001, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle a = Hold(outcomes);
    LeaseHandle b = Hold(outcomes);
    ASSERT_NE(a, nullptr);
    ASSERT_NE(b, nullptr);
    EXPECT_EQ(query->queries.size(), 2u);
    guard->Invalidate(PROCESS, nullptr);
    EXPECT_TRUE(guard->HasLiveLease(PROCESS));
    EXPECT_EQ(guard->KnownCount(), 1u);
    EXPECT_EQ(report->stops.size(), 0u);
    guard->Release(a);
    guard->Release(b);
    rt->Elapse(1000);
    EXPECT_EQ(report->stops.size(), 1u);
    EXPECT_FALSE(guard->HasLiveLease(PROCESS));
    guard->Invalidate(PROCESS, nullptr);
    EXPECT_EQ(guard->KnownCount(), 0u);
}

/**
 * The "start using" marks' edges: reconcile after shutdown, clean start, release before/after it.
 */
class RunAssuranceLeaseBranchTest : public testing::Test {
protected:
    void SetUp() override
    {
        rt = std::make_unique<TestRuntime>();
        report = std::make_shared<FakeScheduleReport>();
        query = std::make_shared<FakeProcessQuery>();
        store = std::make_shared<MemoryLeaseStore>();
        marks = std::make_shared<RunAssuranceLease>(
            RunAssuranceLease::Deps {report, query, store, rt->retrier, rt->deadlines, rt->ioQueue},
            RunAssuranceLease::Config {});
    }

    /** @brief Opens the standard process and acquires it; the acquire lands like production would. */
    std::shared_ptr<ILeaseResource> Acquire(std::vector<bool>& outcomes)
    {
        auto resource = marks->Open(RunAssuranceLease::Target {UID, PID, 100, "com.example.app", "com.example.app"});
        resource->Acquire([&outcomes](bool held) { outcomes.push_back(held); });
        rt->Drain();
        return resource;
    }

    std::unique_ptr<TestRuntime> rt;
    std::shared_ptr<FakeScheduleReport> report;
    std::shared_ptr<FakeProcessQuery> query;
    std::shared_ptr<MemoryLeaseStore> store;
    std::shared_ptr<RunAssuranceLease> marks;
};

/**
 * @tc.name: Reconcile_AfterShutdown_DoesNothing_001
 * @tc.desc: Reconciliation asked after shutdown neither reads nor saves the stored set again nor
 *           reports anything (shutdown itself saved the kept set once).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseBranchTest, Reconcile_AfterShutdown_DoesNothing_001, Function | SmallTest | Level1)
{
    marks->Shutdown();
    rt->Drain();
    ASSERT_EQ(store->saveCalls, 1);
    marks->Reconcile();
    rt->Drain();
    EXPECT_EQ(store->saveCalls, 1);
    EXPECT_EQ(report->stops.size(), 0u);
    EXPECT_EQ(query->queries.size(), 0u);
    EXPECT_EQ(marks->ReconcileRetryRounds(), 0);
}

/**
 * @tc.name: Reconcile_EmptyStore_CleanStart_001
 * @tc.desc: A startup with nothing stored reads the set, writes the (unchanged) empty set back
 *           once and asks nothing about any process.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseBranchTest, Reconcile_EmptyStore_CleanStart_001, Function | SmallTest | Level1)
{
    marks->Reconcile();
    rt->Drain();
    EXPECT_EQ(store->saveCalls, 1);
    EXPECT_TRUE(store->records_.empty());
    EXPECT_EQ(query->queries.size(), 0u);
    EXPECT_EQ(report->stops.size(), 0u);
    EXPECT_EQ(marks->ReconcileRetryRounds(), 0);
    EXPECT_EQ(marks->PersistedCount(), 0u);
}

/**
 * @tc.name: Release_BeforeAnyAcquire_ReportsStopAndConfirms_001
 * @tc.desc: Giving a never-acquired mark back still submits "stop using" (harmless for a process
 *           that was never marked), confirms the release and saves the unchanged empty set once.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseBranchTest, Release_BeforeAnyAcquire_ReportsStopAndConfirms_001,
    Function | SmallTest | Level1)
{
    auto resource = marks->Open(RunAssuranceLease::Target {UID, PID, 100, "com.example.app", "com.example.app"});
    std::vector<bool> released;
    resource->Release([&released](bool ok) { released.push_back(ok); });
    rt->Drain();
    ASSERT_EQ(report->stops.size(), 1u);
    EXPECT_EQ(report->stops[0], std::make_pair(UID, PID));
    EXPECT_EQ(released, std::vector<bool> {true});
    EXPECT_EQ(store->saveCalls, 1);
    EXPECT_TRUE(store->records_.empty());
}

/**
 * @tc.name: Release_AfterShutdown_KeepsRecordForNextStartup_001
 * @tc.desc: A release that lands after shutdown reports "stop using" again but must not save:
 *           the record stays stored for the next startup reconciliation.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseBranchTest, Release_AfterShutdown_KeepsRecordForNextStartup_001,
    Function | SmallTest | Level1)
{
    // The stored set must have been read once, otherwise shutdown leaves it untouched by design.
    marks->Reconcile();
    rt->Drain();
    std::vector<bool> outcomes;
    auto resource = Acquire(outcomes);
    ASSERT_EQ(store->records_.size(), 1u);
    int32_t savesAfterAcquire = store->saveCalls;
    marks->Shutdown();
    rt->Drain();
    ASSERT_EQ(report->stops.size(), 1u);
    ASSERT_EQ(store->records_.size(), 1u);
    EXPECT_EQ(store->saveCalls, savesAfterAcquire + 1);

    std::vector<bool> released;
    resource->Release([&released](bool ok) { released.push_back(ok); });
    rt->Drain();
    EXPECT_EQ(report->stops.size(), 2u);
    EXPECT_EQ(released, std::vector<bool> {true});
    EXPECT_EQ(store->saveCalls, savesAfterAcquire + 1);
    EXPECT_EQ(store->records_.size(), 1u);
}

/**
 * The running-lock lease's edges: the default and a custom timeout, a shared re-lock, no retries.
 */
class WakeLockLeaseBranchTest : public testing::Test {
protected:
    void SetUp() override
    {
        rt = std::make_unique<TestRuntime>();
        lock = std::make_shared<FakeWakeLock>();
        CreateLease(WakeLockLease::Config {});
    }

    void CreateLease(const WakeLockLease::Config& config)
    {
        lease = std::make_shared<WakeLockLease>(WakeLockLease::Deps {lock, rt->retrier, rt->deadlines, rt->ioQueue},
            config);
    }

    std::unique_ptr<TestRuntime> rt;
    std::shared_ptr<FakeWakeLock> lock;
    std::shared_ptr<WakeLockLease> lease;
};

/**
 * @tc.name: Acquire_DefaultTimeout_IsThirtySeconds_001
 * @tc.desc: Without a configured timeout the lock is taken for the provisional default of 30 s;
 *           a configured timeout is used as given.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(WakeLockLeaseBranchTest, Acquire_DefaultTimeout_IsThirtySeconds_001, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    lease->Acquire([&outcomes](bool held) { outcomes.push_back(held); });
    rt->Drain();
    ASSERT_EQ(lock->lockCalls.size(), 1u);
    EXPECT_EQ(lock->lockCalls[0], 30000);
    EXPECT_EQ(outcomes, std::vector<bool> {true});

    lease->SetLockTimeoutMs(5000);
    lease->OnRefAdded([&outcomes](bool held) { outcomes.push_back(held); });
    rt->Drain();
    ASSERT_EQ(lock->lockCalls.size(), 2u);
    EXPECT_EQ(lock->lockCalls[1], 5000);
    EXPECT_EQ(outcomes, std::vector<bool>({true, true}));
}

/**
 * @tc.name: OnRefAdded_RelockSucceeds_LeaseHeldAgain_001
 * @tc.desc: A degraded lease (every lock attempt failed) becomes held again when a later asker
 *           shares it and that re-lock succeeds.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(WakeLockLeaseBranchTest, OnRefAdded_RelockSucceeds_LeaseHeldAgain_001, Function | SmallTest | Level1)
{
    lock->lockResults = {false};
    lock->repeatLastLock = true;
    std::vector<bool> outcomes;
    lease->Acquire([&outcomes](bool held) { outcomes.push_back(held); });
    rt->Drain();
    rt->Elapse(100);
    rt->Elapse(100);
    rt->Elapse(100);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_FALSE(outcomes[0]);
    EXPECT_FALSE(lease->IsHeld());

    lock->lockResults = {true};
    lease->OnRefAdded([&outcomes](bool held) { outcomes.push_back(held); });
    rt->Drain();
    ASSERT_EQ(outcomes.size(), 2u);
    EXPECT_TRUE(outcomes[1]);
    EXPECT_TRUE(lease->IsHeld());
    EXPECT_EQ(lock->unlockCalls, 0);
}

/**
 * @tc.name: Acquire_NoRetryBudget_DegradesAtOnce_001
 * @tc.desc: With no retries configured a refused lock degrades the asker immediately, without
 *           scheduling any retry.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(WakeLockLeaseBranchTest, Acquire_NoRetryBudget_DegradesAtOnce_001, Function | SmallTest | Level1)
{
    CreateLease(WakeLockLease::Config {0, 100});
    lock->lockResults = {false};
    std::vector<bool> outcomes;
    lease->Acquire([&outcomes](bool held) { outcomes.push_back(held); });
    rt->Drain();
    EXPECT_EQ(lock->lockCalls.size(), 1u);
    EXPECT_EQ(outcomes, std::vector<bool> {false});
    EXPECT_FALSE(lease->IsHeld());
    EXPECT_EQ(rt->deadlines->Size(), 0u);
}

} // namespace Domain
} // namespace Notification
} // namespace OHOS
