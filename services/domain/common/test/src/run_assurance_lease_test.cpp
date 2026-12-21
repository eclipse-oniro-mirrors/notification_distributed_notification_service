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
#include "run_assurance_lease.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {
namespace Domain {
using namespace Test;

namespace {
constexpr int32_t UID = 20020123;
constexpr int32_t PID = 4321;
} // namespace

class RunAssuranceLeaseTest : public testing::Test {
protected:
    void SetUp() override
    {
        rt = std::make_unique<TestRuntime>();
        report = std::make_shared<FakeScheduleReport>();
        query = std::make_shared<FakeProcessQuery>();
        store = std::make_shared<MemoryLeaseStore>();
        marks = std::make_shared<RunAssuranceLease>(RunAssuranceLease::Deps {report, query, store, rt->retrier,
            rt->deadlines, rt->ioQueue}, RunAssuranceLease::Config {});
    }
    /** @brief Opens the standard process and acquires it; the acquire lands like production would. */
    std::shared_ptr<ILeaseResource> Acquire(std::vector<bool>& outcomes, int32_t pid = PID)
    {
        auto resource = marks->Open(RunAssuranceLease::Target {UID, pid, 100, "com.example.app", "com.example.app"});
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
 * @tc.name: Acquire_RecordsBeforeItReports
 * @tc.desc: Rule one: the record is persisted before "start using" is submitted; best effort means held.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseTest, Acquire_RecordsBeforeItReports, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    Acquire(outcomes);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_TRUE(outcomes[0]);
    EXPECT_EQ(store->saveCalls, 1);
    ASSERT_EQ(store->records_.size(), 1u);
    EXPECT_EQ(store->records_[0].pid, PID);
    EXPECT_EQ(store->records_[0].uid, UID);
    ASSERT_EQ(report->starts.size(), 1u);
    EXPECT_EQ(report->starts[0], std::make_pair(UID, PID));
    ASSERT_EQ(report->startInfos.size(), 1u);
    EXPECT_EQ(report->startInfos[0].processType, 0);
    EXPECT_EQ(marks->PersistedCount(), 1u);
}

/**
 * @tc.name: PersistFails_NothingIsBorrowed
 * @tc.desc: Rule one: a record that cannot be persisted is not borrowed: no report, degraded.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseTest, PersistFails_NothingIsBorrowed, Function | SmallTest | Level1)
{
    store->failSave = true;
    std::vector<bool> outcomes;
    Acquire(outcomes);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_FALSE(outcomes[0]);
    EXPECT_EQ(report->starts.size(), 0u);
    EXPECT_EQ(marks->PersistedCount(), 0u);
}

/**
 * @tc.name: Release_SubmitsStopThenRemovesRecord
 * @tc.desc: "Stop using" is submitted asynchronously; the record is given back right after it.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseTest, Release_SubmitsStopThenRemovesRecord, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    std::shared_ptr<ILeaseResource> resource = Acquire(outcomes);
    std::vector<bool> released;
    resource->Release([&released](bool r) { released.push_back(r); });
    EXPECT_TRUE(report->stops.empty());  // queued on the IO queue, not submitted yet
    EXPECT_EQ(marks->PersistedCount(), 1u);
    rt->Drain();
    ASSERT_EQ(report->stops.size(), 1u);
    EXPECT_EQ(report->stops[0], std::make_pair(UID, PID));
    ASSERT_EQ(released.size(), 1u);
    EXPECT_TRUE(released[0]);
    EXPECT_EQ(marks->PersistedCount(), 0u);
    EXPECT_TRUE(store->records_.empty());
}

/**
 * @tc.name: Shutdown_GivesBackEverything_KeepsRecords
 * @tc.desc: At shutdown every persisted mark is given back in one go; the records stay for the next
 *           startup reconciliation because the submission has no confirmation.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseTest, Shutdown_GivesBackEverything_KeepsRecords, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    Acquire(outcomes);
    ASSERT_EQ(marks->PersistedCount(), 1u);
    marks->Shutdown();
    rt->Drain();
    ASSERT_EQ(report->stops.size(), 1u);
    EXPECT_EQ(marks->PersistedCount(), 0u);  // in memory: gone
    ASSERT_EQ(store->records_.size(), 1u);   // on disk: kept for the next start
    EXPECT_EQ(store->records_[0].pid, PID);
}

/**
 * @tc.name: ReconcileLoadFails_KeepsStoredSetAndDegrades
 * @tc.desc: A failed load must neither overwrite the stored records nor report a new mark as held.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseTest, ReconcileLoadFails_KeepsStoredSetAndDegrades, Function | SmallTest | Level1)
{
    store->records_ = {LeaseRecord {UID, PID, "com.example.app", 100}};
    store->failLoad = true;
    marks->Reconcile();
    rt->Drain();
    EXPECT_EQ(store->saveCalls, 0);
    ASSERT_EQ(store->records_.size(), 1u);

    std::vector<bool> outcomes;
    Acquire(outcomes);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_FALSE(outcomes[0]);
    EXPECT_EQ(store->saveCalls, 0);
    ASSERT_EQ(store->records_.size(), 1u);

    marks->Shutdown();
    rt->Drain();
    EXPECT_EQ(store->saveCalls, 0);
    ASSERT_EQ(store->records_.size(), 1u);
}

/**
 * @tc.name: ReconcileLoadFailsOnce_RetriesNextRound
 * @tc.desc: A load failure at startup does not degrade the process for good: the next round re-reads
 *           the stored set and reconciles what is still there.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseTest, ReconcileLoadFailsOnce_RetriesNextRound, Function | SmallTest | Level1)
{
    store->records_ = {LeaseRecord {UID, PID, "com.example.app", 100}};
    store->failLoad = true;
    marks->Reconcile();
    rt->Drain();
    EXPECT_EQ(marks->ReconcileRetryRounds(), 1);
    EXPECT_EQ(marks->PersistedCount(), 0u);

    store->failLoad = false;
    query->processes_ = {};  // the process is gone: the leftover record is dropped without a report
    rt->Elapse(30000);
    EXPECT_EQ(marks->PersistedCount(), 0u);
    EXPECT_TRUE(store->records_.empty());
    EXPECT_EQ(report->stops.size(), 0u);
}

/**
 * @tc.name: ReconcileLoadKeepsFailing_RetryBudgetIsBounded
 * @tc.desc: When the stored set can never be read, the rounds stop after the configured budget and
 *           nothing is ever written to the store.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseTest, ReconcileLoadKeepsFailing_RetryBudgetIsBounded, Function | SmallTest | Level1)
{
    store->failLoad = true;
    marks->Reconcile();
    rt->Drain();
    for (int32_t i = 0; i < 6; ++i) {
        rt->Elapse(30000);
    }
    EXPECT_EQ(marks->ReconcileRetryRounds(), 3);
    EXPECT_EQ(store->saveCalls, 0);
}

/**
 * @tc.name: Reconcile_MatchIsStopped_MismatchAndGoneAreDropped
 * @tc.desc: Startup reconciliation: uid and pid both match -> submit stop using and drop; pid reused
 *           by another uid or not running -> drop without a report.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseTest, Reconcile_MatchIsStopped_MismatchAndGoneAreDropped, Function | SmallTest | Level1)
{
    store->records_ = {
        LeaseRecord {UID, PID, "com.example.app", 100},
        LeaseRecord {20020124, 9999, "com.other.app", 100},
        LeaseRecord {20020125, 7777, "com.gone.app", 100},
    };
    query->processes_ = {
        Infra::ProcessInfo {UID, PID, "com.example.app"},
        Infra::ProcessInfo {20020999, 9999, "com.other.app"},  // pid 9999 reused by another uid
    };
    marks->Reconcile();
    rt->Drain();
    ASSERT_EQ(report->stops.size(), 1u);
    EXPECT_EQ(report->stops[0], std::make_pair(UID, PID));
    EXPECT_EQ(marks->PersistedCount(), 0u);
    EXPECT_TRUE(store->records_.empty());
    // Reconcile runs once.
    marks->Reconcile();
    rt->Drain();
    EXPECT_EQ(report->stops.size(), 1u);
}

/**
 * @tc.name: Reconcile_SkipsLiveLease
 * @tc.desc: A record whose process has a mark being acquired right now is left to that lease.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseTest, Reconcile_SkipsLiveLease, Function | SmallTest | Level1)
{
    store->records_ = {LeaseRecord {UID, PID, "com.example.app", 100}};
    auto resource = marks->Open(RunAssuranceLease::Target {UID, PID, 100, "com.example.app", "com.example.app"});
    std::vector<bool> outcomes;
    resource->Acquire([&outcomes](bool held) { outcomes.push_back(held); });  // acquiring: live
    marks->Reconcile();
    rt->Drain();
    EXPECT_EQ(report->stops.size(), 0u);
    EXPECT_EQ(marks->PersistedCount(), 1u);
    EXPECT_EQ(report->starts.size(), 1u);
}

/**
 * @tc.name: Reconcile_QueryFails_KeepsRecords
 * @tc.desc: When appmgr cannot be queried (after retries) nothing is reported and records stay.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseTest, Reconcile_QueryFails_KeepsRecords, Function | SmallTest | Level1)
{
    store->records_ = {LeaseRecord {UID, PID, "com.example.app", 100}};
    query->queryResults = {std::make_pair(static_cast<ErrCode>(ERR_INVALID_OPERATION),
        std::vector<Infra::ProcessInfo>{})};
    query->repeatLastQuery = true;
    marks->Reconcile();
    rt->Drain();
    EXPECT_EQ(query->queries.size(), 1u);
    rt->Elapse(5000);
    rt->Elapse(5000);
    rt->Elapse(5000);
    EXPECT_EQ(query->queries.size(), 4u);
    EXPECT_EQ(report->stops.size(), 0u);
    EXPECT_EQ(marks->PersistedCount(), 1u);
}

/**
 * @tc.name: TwoProcesses_TwoRecords
 * @tc.desc: Marks are per (uid, pid): two processes give two records and two reports.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseTest, TwoProcesses_TwoRecords, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    Acquire(outcomes, 4321);
    Acquire(outcomes, 5432);
    ASSERT_EQ(report->starts.size(), 2u);
    EXPECT_EQ(marks->PersistedCount(), 2u);
    EXPECT_EQ(RunAssuranceLease::MakeKey(UID, "p"), RunAssuranceLease::MakeKey(UID, "p"));
    EXPECT_NE(RunAssuranceLease::MakeKey(UID, "p"), RunAssuranceLease::MakeKey(UID + 1, "p"));
}

/**
 * @tc.name: ShutdownWhileAcquirePersisting_NoStartAfterGiveBack
 * @tc.desc: An acquire whose record is still being persisted when the service stops is not borrowed:
 *           it never reports "start" after the give-back task and never overwrites the records that
 *           shutdown kept for the next startup.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseTest, ShutdownWhileAcquirePersisting_NoStartAfterGiveBack, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    auto resource = marks->Open(RunAssuranceLease::Target {UID, PID, 100, "com.example.app", "com.example.app"});
    resource->Acquire([&outcomes](bool held) { outcomes.push_back(held); });
    // Only the persistence task runs; its completion is still waiting on the owner queue.
    rt->ioQueue->RunAll();
    ASSERT_EQ(store->saveCalls, 1);

    marks->Shutdown();
    EXPECT_TRUE(marks->IsStopping());
    rt->Drain();

    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_FALSE(outcomes[0]);
    EXPECT_TRUE(report->starts.empty());
    // Shutdown gave the mark back and kept its record; nothing may replace the stored set after it.
    ASSERT_EQ(report->stops.size(), 1u);
    EXPECT_EQ(report->stops[0], std::make_pair(UID, PID));
    EXPECT_EQ(store->saveCalls, 2);
    ASSERT_EQ(store->records_.size(), 1u);
    EXPECT_EQ(store->records_[0].pid, PID);
}

/**
 * @tc.name: AcquireAfterShutdown_IsRefused
 * @tc.desc: A mark requested after Shutdown() is neither persisted nor reported.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RunAssuranceLeaseTest, AcquireAfterShutdown_IsRefused, Function | SmallTest | Level1)
{
    marks->Shutdown();
    std::vector<bool> outcomes;
    Acquire(outcomes);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_FALSE(outcomes[0]);
    EXPECT_EQ(store->saveCalls, 1);  // shutdown's save only
    EXPECT_TRUE(report->starts.empty());
    EXPECT_TRUE(store->records_.empty());
}

} // namespace Domain
} // namespace Notification
} // namespace OHOS
