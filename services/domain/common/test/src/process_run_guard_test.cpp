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
#include "process_run_guard.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {
namespace Domain {
using namespace Test;

namespace {
constexpr int32_t UID = 20020123;
constexpr int32_t PID = 4321;
constexpr int32_t MAIN_PID = 1111;
constexpr int32_t REMOTE_PID = 2222;
const Infra::ProcessInfo TARGET {UID, PID, "com.example.app:remote"};
/** @brief A multi-process application: appmgr lists two processes of one uid. */
const std::vector<Infra::ProcessInfo> SEVERAL_PROCESSES {Infra::ProcessInfo {UID, MAIN_PID, "com.example.app"},
    Infra::ProcessInfo {UID, REMOTE_PID, "com.example.app:remote"}};
using Record = FakeProcessQuery::ElementRecord;
} // namespace

class ProcessRunGuardTest : public testing::Test {
protected:
    void SetUp() override
    {
        rt = std::make_unique<TestRuntime>();
        report = std::make_shared<FakeScheduleReport>();
        query = std::make_shared<FakeProcessQuery>();
        store = std::make_shared<MemoryLeaseStore>();
        query->processes_ = {TARGET};
        marks = std::make_shared<RunAssuranceLease>(RunAssuranceLease::Deps {report, query, store, rt->retrier,
            rt->deadlines, rt->ioQueue}, RunAssuranceLease::Config {});
        guard = std::make_shared<ProcessRunGuard>(ProcessRunGuard::Deps {query, marks, rt->leases, rt->retrier,
            rt->ioQueue}, ProcessRunGuard::Config {});
    }
    /** @brief Holds and returns the handle (nullptr when the pid could not be resolved). */
    LeaseHandle HoldFor(const ProcessRunGuard::Process& process, std::vector<bool>& outcomes)
    {
        LeaseHandle handle;
        guard->Hold(process, 1000, [&handle, &outcomes](LeaseHandle h, bool held) {
            handle = h;
            outcomes.push_back(held);
        });
        rt->Drain();
        return handle;
    }
    LeaseHandle Hold(std::vector<bool>& outcomes)
    {
        return HoldFor(PROCESS, outcomes);
    }
    static ProcessRunGuard::Process Ability(const std::string& abilityName)
    {
        return ProcessRunGuard::Process {UID, 100, "com.example.app", "entry", abilityName};
    }
    std::unique_ptr<TestRuntime> rt;
    std::shared_ptr<FakeScheduleReport> report;
    std::shared_ptr<FakeProcessQuery> query;
    std::shared_ptr<MemoryLeaseStore> store;
    std::shared_ptr<RunAssuranceLease> marks;
    std::shared_ptr<ProcessRunGuard> guard;
    const ProcessRunGuard::Process PROCESS {Ability("EntryAbility")};
};

/**
 * @tc.name: Hold_UnknownPid_QueriesThenMarks
 * @tc.desc: Without a known pid (cold start that came up since) the pid is queried before marking.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_UnknownPid_QueriesThenMarks, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle h = Hold(outcomes);
    ASSERT_NE(h, nullptr);
    EXPECT_TRUE(outcomes[0]);
    EXPECT_EQ(guard->QueryCount(), 1u);
    ASSERT_EQ(report->starts.size(), 1u);
    EXPECT_EQ(report->starts[0], std::make_pair(UID, PID));
    ASSERT_EQ(report->startInfos.size(), 1u);
    EXPECT_EQ(report->startInfos[0].uid, UID);
    EXPECT_EQ(report->startInfos[0].pid, PID);
    EXPECT_EQ(report->startInfos[0].processType, 0);
}

/**
 * @tc.name: Hold_NoPid_Degrades
 * @tc.desc: When the process cannot be found the caller proceeds with held=false and no mark.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_NoPid_Degrades, Function | SmallTest | Level1)
{
    query->processes_ = {};
    std::vector<bool> outcomes;
    LeaseHandle h = Hold(outcomes);
    EXPECT_EQ(h, nullptr);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_FALSE(outcomes[0]);
    EXPECT_EQ(report->starts.size(), 0u);
    EXPECT_EQ(store->saveCalls, 0);
}

/**
 * @tc.name: Hold_SharesAHeldLease_NoSecondReport
 * @tc.desc: A second hold while the lease is held only adds a reference.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_SharesAHeldLease_NoSecondReport, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle a = Hold(outcomes);
    LeaseHandle b = Hold(outcomes);
    ASSERT_EQ(outcomes.size(), 2u);
    EXPECT_TRUE(outcomes[1]);
    EXPECT_EQ(report->starts.size(), 1u);
    guard->Release(a);
    guard->Release(b);
}

/**
 * @tc.name: Hold_AfterExpiry_MarksAgain
 * @tc.desc: The lease expired while the connection stayed: the next hold resolves the process again
 *           and re-marks it with the current pid.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_AfterExpiry_MarksAgain, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle a = Hold(outcomes);
    guard->Release(a);
    rt->Elapse(1000);  // lease idle expiry: stop using
    ASSERT_EQ(report->stops.size(), 1u);
    EXPECT_FALSE(guard->HasLiveLease(PROCESS));
    LeaseHandle b = Hold(outcomes);
    ASSERT_NE(b, nullptr);
    EXPECT_TRUE(outcomes[1]);
    EXPECT_EQ(guard->QueryCount(), 2u);
    EXPECT_EQ(report->starts.size(), 2u);
}

/**
 * @tc.name: Invalidate_KeepsOtherReference
 * @tc.desc: One connection dying only drops its own reference; another operation's reference on the
 *           same process keeps the mark and the pid cache.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Invalidate_KeepsOtherReference, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle a = Hold(outcomes);
    LeaseHandle b = Hold(outcomes);
    ASSERT_NE(a, nullptr);
    ASSERT_NE(b, nullptr);
    ASSERT_EQ(report->starts.size(), 1u);
    guard->Invalidate(PROCESS, a);
    rt->Drain();
    EXPECT_EQ(report->stops.size(), 0u);
    EXPECT_TRUE(guard->HasLiveLease(PROCESS));
    guard->Release(b);
    rt->Elapse(1000);
    EXPECT_EQ(report->stops.size(), 1u);
}

/**
 * @tc.name: Invalidate_GivesBackNow_AndForgetsThePid
 * @tc.desc: The connection died: the mark goes back at once, the pid learned through that connection
 *           is forgotten, and the next hold queries again.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Invalidate_GivesBackNow_AndForgetsThePid, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle a = Hold(outcomes);
    ASSERT_EQ(report->starts.size(), 1u);
    guard->Invalidate(PROCESS, a);
    rt->Drain();
    EXPECT_EQ(report->stops.size(), 1u);
    EXPECT_FALSE(guard->HasLiveLease(PROCESS));
    EXPECT_TRUE(store->records_.empty());
    guard->Release(a);  // voided by the invalidation: nothing happens
    rt->Elapse(5000);
    EXPECT_EQ(report->stops.size(), 1u);
    query->processes_ = {Infra::ProcessInfo {UID, 9999, "com.example.app:remote"}};  // restarted
    LeaseHandle b = Hold(outcomes);
    ASSERT_NE(b, nullptr);
    EXPECT_EQ(guard->QueryCount(), 2u);
    ASSERT_EQ(report->starts.size(), 2u);
    EXPECT_EQ(report->starts[1], std::make_pair(UID, 9999));
}

/**
 * @tc.name: Shutdown_ForwardsToTheMarks
 * @tc.desc: Shutdown gives the persisted mark back and keeps the record for the next startup.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Shutdown_ForwardsToTheMarks, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle a = Hold(outcomes);
    guard->Shutdown();
    rt->Drain();
    EXPECT_EQ(report->stops.size(), 1u);
    EXPECT_EQ(report->stops[0], std::make_pair(UID, PID));
    ASSERT_EQ(store->records_.size(), 1u);  // kept: the submission has no confirmation
    guard->Release(a);
}

/**
 * @tc.name: KnownCache_StaysBoundedAndKeepsLeasedProcesses
 * @tc.desc: Beyond the soft cap idle cache entries are evicted; the entry of a process with a live
 *           lease survives until the lease ends.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, KnownCache_StaysBoundedAndKeepsLeasedProcesses, Function | SmallTest | Level1)
{
    std::vector<bool> outcomes;
    LeaseHandle first = Hold(outcomes);
    ASSERT_NE(first, nullptr);
    const size_t cap = ProcessRunGuard::MAX_KNOWN_ENTRIES;
    for (size_t i = 0; i < cap + 10; ++i) {
        ProcessRunGuard::Process other {UID + 1 + static_cast<int32_t>(i), 100, "com.other.app", "entry",
            "OtherAbility"};
        query->processes_ = {Infra::ProcessInfo {other.uid, 9000 + static_cast<int32_t>(i), other.bundleName}};
        LeaseHandle handle = HoldFor(other, outcomes);
        ASSERT_NE(handle, nullptr);
        guard->Release(handle);
        rt->Elapse(1000);  // release the one-shot mark so its cache entry becomes evictable
    }
    EXPECT_LE(guard->KnownCount(), cap);
    EXPECT_TRUE(guard->HasLiveLease(PROCESS));
    guard->Release(first);
}

/**
 * @tc.name: Hold_SeveralProcessesOfOneUid_ResolvesByAbility
 * @tc.desc: A multi-process application: appmgr lists two processes of the uid and cannot tell which
 *           one runs the ability, so the ability manager's record decides the pid.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_SeveralProcessesOfOneUid_ResolvesByAbility, Function | SmallTest | Level1)
{
    query->processes_ = SEVERAL_PROCESSES;
    query->abilities_ = {Record {"EntryAbility", UID, REMOTE_PID, "com.example.app:remote"}};
    std::vector<bool> outcomes;
    LeaseHandle h = Hold(outcomes);
    ASSERT_NE(h, nullptr);
    EXPECT_TRUE(outcomes[0]);
    ASSERT_EQ(report->starts.size(), 1u);
    EXPECT_EQ(report->starts[0], std::make_pair(UID, REMOTE_PID));
    ASSERT_EQ(query->abilityQueries.size(), 1u);
    EXPECT_TRUE(query->extensionQueries.empty());
    guard->Release(h);
}

/**
 * @tc.name: Hold_AbilityPidWinsOverOnlyAppmgrProcess
 * @tc.desc: Even when appmgr lists exactly one process for the uid, the pid of the ability's own record
 *           is authoritative: never keep alive a different process of the same application.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_AbilityPidWinsOverOnlyAppmgrProcess, Function | SmallTest | Level1)
{
    constexpr int32_t ABILITY_PID = 7777;
    query->processes_ = {TARGET};
    query->abilities_ = {Record {"EntryAbility", UID, ABILITY_PID, "com.example.app:ability"}};
    std::vector<bool> outcomes;
    LeaseHandle h = Hold(outcomes);
    ASSERT_NE(h, nullptr);
    EXPECT_TRUE(outcomes[0]);
    ASSERT_EQ(report->starts.size(), 1u);
    EXPECT_EQ(report->starts[0], std::make_pair(UID, ABILITY_PID));
    ASSERT_EQ(report->startInfos.size(), 1u);
    EXPECT_EQ(report->startInfos[0].processType, 0);
    EXPECT_EQ(query->abilityQueries.size(), 1u);
    EXPECT_TRUE(query->queries.empty());
    guard->Release(h);
}

/**
 * @tc.name: Hold_UniqueProcessFallbackWhenAbilityManagerEmpty
 * @tc.desc: When the ability manager has no record, a single process of the uid is still used.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_UniqueProcessFallbackWhenAbilityManagerEmpty, Function | SmallTest | Level1)
{
    query->processes_ = {TARGET};
    query->abilities_ = {};
    std::vector<bool> outcomes;
    LeaseHandle h = Hold(outcomes);
    ASSERT_NE(h, nullptr);
    EXPECT_TRUE(outcomes[0]);
    ASSERT_EQ(report->starts.size(), 1u);
    EXPECT_EQ(report->starts[0], std::make_pair(UID, PID));
    EXPECT_EQ(query->abilityQueries.size(), 1u);
    EXPECT_EQ(query->queries.size(), 1u);
    guard->Release(h);
}

/**
 * @tc.name: Hold_AmbiguousProcessesWithoutAbility_DoesNotMark
 * @tc.desc: Multiple processes of one uid and no ability record must not guess a pid.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_AmbiguousProcessesWithoutAbility_DoesNotMark, Function | SmallTest | Level1)
{
    query->processes_ = SEVERAL_PROCESSES;
    query->abilities_ = {};
    query->extensions_ = {};
    std::vector<bool> outcomes;
    LeaseHandle h = Hold(outcomes);
    EXPECT_EQ(h, nullptr);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_FALSE(outcomes[0]);
    EXPECT_EQ(report->starts.size(), 0u);
    EXPECT_EQ(query->abilityQueries.size(), 1u);
    EXPECT_EQ(query->queries.size(), 1u);
    EXPECT_EQ(query->extensionQueries.size(), 1u);
}

/**
 * @tc.name: Hold_AppIndexSelectsMatchingAbility
 * @tc.desc: When the same ability name exists for several app indexes, the requested index decides.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_AppIndexSelectsMatchingAbility, Function | SmallTest | Level1)
{
    query->processes_ = SEVERAL_PROCESSES;
    query->abilities_ = {Record {"EntryAbility", UID, MAIN_PID, "com.example.app", 0},
        Record {"EntryAbility", UID, REMOTE_PID, "com.example.app:remote", 1}};
    ProcessRunGuard::Process indexed {UID, 100, "com.example.app", "entry", "EntryAbility", 1};
    std::vector<bool> outcomes;
    LeaseHandle h = HoldFor(indexed, outcomes);
    ASSERT_NE(h, nullptr);
    EXPECT_TRUE(outcomes[0]);
    ASSERT_EQ(report->starts.size(), 1u);
    EXPECT_EQ(report->starts[0], std::make_pair(UID, REMOTE_PID));
    guard->Release(h);
}

/**
 * @tc.name: Hold_StaleLeaseOnOldPid_ReleasesOldAndMarksNew
 * @tc.desc: The ability's process changed while its old lease was still held: the old mark is given
 *           back and the new pid is marked instead of continuing with the stale pid.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_StaleLeaseOnOldPid_ReleasesOldAndMarksNew, Function | SmallTest | Level1)
{
    constexpr int32_t NEW_PID = 5432;
    query->abilities_ = {Record {"EntryAbility", UID, PID, "com.example.app"}};
    std::vector<bool> outcomes;
    LeaseHandle a = Hold(outcomes);
    ASSERT_NE(a, nullptr);
    ASSERT_EQ(report->starts.size(), 1u);
    EXPECT_EQ(report->starts[0], std::make_pair(UID, PID));

    query->abilities_ = {Record {"EntryAbility", UID, NEW_PID, "com.example.app"}};
    LeaseHandle b = Hold(outcomes);
    rt->Drain();
    ASSERT_NE(b, nullptr);
    EXPECT_TRUE(outcomes[1]);
    ASSERT_EQ(report->stops.size(), 1u);
    EXPECT_EQ(report->stops[0], std::make_pair(UID, PID));
    ASSERT_EQ(report->starts.size(), 2u);
    EXPECT_EQ(report->starts[1], std::make_pair(UID, NEW_PID));
    ASSERT_EQ(store->records_.size(), 1u);
    EXPECT_EQ(store->records_[0].pid, NEW_PID);
    guard->Release(a);
    guard->Release(b);
}

/**
 * @tc.name: Hold_AbilityNotRunning_Degrades
 * @tc.desc: Neither the ability nor an extension of that name runs: the caller continues without
 *           keep-running and nothing is marked.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_AbilityNotRunning_Degrades, Function | SmallTest | Level1)
{
    query->processes_ = SEVERAL_PROCESSES;
    std::vector<bool> outcomes;
    LeaseHandle h = Hold(outcomes);
    EXPECT_EQ(h, nullptr);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_FALSE(outcomes[0]);
    EXPECT_EQ(report->starts.size(), 0u);
    EXPECT_EQ(query->abilityQueries.size(), 1u);
    EXPECT_EQ(query->extensionQueries.size(), 1u);
    EXPECT_EQ(store->saveCalls, 0);
}

/**
 * @tc.name: Hold_AbilityOfAnotherUid_IsNotTheTarget
 * @tc.desc: A clone owns another uid: the record of the same ability name belonging to the clone is
 *           not an answer for the main application, and the other way round.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_AbilityOfAnotherUid_IsNotTheTarget, Function | SmallTest | Level1)
{
    query->processes_ = {};
    query->abilities_ = {Record {"EntryAbility", UID + 1, REMOTE_PID, "com.example.app:remote"}};
    std::vector<bool> outcomes;
    LeaseHandle h = Hold(outcomes);
    EXPECT_EQ(h, nullptr);
    EXPECT_EQ(report->starts.size(), 0u);
}

/**
 * @tc.name: Hold_ExtensionTarget_ResolvesByExtension
 * @tc.desc: The element is an extension: the ability manager's extension records name its process.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_ExtensionTarget_ResolvesByExtension, Function | SmallTest | Level1)
{
    query->processes_ = {};
    query->extensions_ = {Record {"ReplyExtension", UID, REMOTE_PID, "com.example.app:form"}};
    std::vector<bool> outcomes;
    LeaseHandle h = HoldFor(Ability("ReplyExtension"), outcomes);
    ASSERT_NE(h, nullptr);
    EXPECT_TRUE(outcomes[0]);
    ASSERT_EQ(report->starts.size(), 1u);
    EXPECT_EQ(report->starts[0], std::make_pair(UID, REMOTE_PID));
    guard->Release(h);
}

/**
 * @tc.name: Hold_ExtensionProcessTypeReported
 * @tc.desc: An extension target reports processType EXTENSION (1) with the run-assurance event.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_ExtensionProcessTypeReported, Function | SmallTest | Level1)
{
    query->processes_ = {};
    query->extensions_ = {Record {"ReplyExtension", UID, REMOTE_PID, "com.example.app:form"}};
    std::vector<bool> outcomes;
    LeaseHandle h = HoldFor(Ability("ReplyExtension"), outcomes);
    ASSERT_NE(h, nullptr);
    ASSERT_EQ(report->startInfos.size(), 1u);
    EXPECT_EQ(report->startInfos[0].processType, 1);
    guard->Release(h);
}

/**
 * @tc.name: Hold_AbilityQueryKeepsFailing_DegradesAfterRetries
 * @tc.desc: The ability manager cannot be asked and the uid owns several processes: after the bounded
 *           retries the caller continues without keep-running.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_AbilityQueryKeepsFailing_DegradesAfterRetries, Function | SmallTest | Level1)
{
    query->processes_ = SEVERAL_PROCESSES;
    query->elementQueryError = ERR_INVALID_OPERATION;
    std::vector<bool> outcomes;
    LeaseHandle h = Hold(outcomes);
    EXPECT_TRUE(outcomes.empty());
    rt->Elapse(100);
    rt->Elapse(100);
    rt->Elapse(100);
    EXPECT_EQ(query->abilityQueries.size(), 4u);
    EXPECT_EQ(h, nullptr);
    ASSERT_EQ(outcomes.size(), 1u);
    EXPECT_FALSE(outcomes[0]);
    EXPECT_EQ(report->starts.size(), 0u);
}

/**
 * @tc.name: Hold_AbilitiesOfOneProcess_ShareOneMark
 * @tc.desc: Two abilities run in the same process: one "start using" for the process, however many
 *           abilities of it are being talked to.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_AbilitiesOfOneProcess_ShareOneMark, Function | SmallTest | Level1)
{
    query->processes_ = SEVERAL_PROCESSES;
    query->abilities_ = {Record {"EntryAbility", UID, REMOTE_PID, "com.example.app:remote"},
        Record {"ReplyAbility", UID, REMOTE_PID, "com.example.app:remote"}};
    std::vector<bool> outcomes;
    LeaseHandle a = Hold(outcomes);
    LeaseHandle b = HoldFor(Ability("ReplyAbility"), outcomes);
    ASSERT_NE(a, nullptr);
    ASSERT_NE(b, nullptr);
    EXPECT_EQ(report->starts.size(), 1u);
    EXPECT_EQ(query->abilityQueries.size(), 2u);
    guard->Release(a);
    guard->Release(b);
}

/**
 * @tc.name: Hold_AbilitiesOfDifferentProcesses_KeepTheirOwnPids
 * @tc.desc: Two abilities of one application run in different processes: each is kept running on its
 *           own pid, the pid learned for one is never reused for the other.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Hold_AbilitiesOfDifferentProcesses_KeepTheirOwnPids, Function | SmallTest | Level1)
{
    query->processes_ = SEVERAL_PROCESSES;
    query->abilities_ = {Record {"EntryAbility", UID, REMOTE_PID, "com.example.app:remote"},
        Record {"OtherAbility", UID, MAIN_PID, "com.example.app"}};
    std::vector<bool> outcomes;
    LeaseHandle remote = Hold(outcomes);
    LeaseHandle main = HoldFor(Ability("OtherAbility"), outcomes);
    ASSERT_NE(remote, nullptr);
    ASSERT_NE(main, nullptr);
    ASSERT_EQ(report->starts.size(), 2u);
    EXPECT_EQ(report->starts[0], std::make_pair(UID, REMOTE_PID));
    EXPECT_EQ(report->starts[1], std::make_pair(UID, MAIN_PID));
    guard->Release(remote);
    guard->Release(main);
}

/**
 * @tc.name: Invalidate_LastReference_ForgetsEveryAbilityOfTheProcess
 * @tc.desc: While another operation still holds the lease the pid stays known for every ability of
 *           the process; once nobody does, the whole process is forgotten, not just one ability.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(ProcessRunGuardTest, Invalidate_LastReference_ForgetsEveryAbilityOfTheProcess, Function | SmallTest | Level1)
{
    query->processes_ = SEVERAL_PROCESSES;
    query->abilities_ = {Record {"EntryAbility", UID, REMOTE_PID, "com.example.app:remote"},
        Record {"ReplyAbility", UID, REMOTE_PID, "com.example.app:remote"}};
    std::vector<bool> outcomes;
    LeaseHandle a = Hold(outcomes);
    LeaseHandle b = HoldFor(Ability("ReplyAbility"), outcomes);
    ASSERT_NE(a, nullptr);
    ASSERT_NE(b, nullptr);
    guard->Invalidate(PROCESS, a);
    rt->Drain();
    EXPECT_EQ(report->stops.size(), 0u);
    EXPECT_EQ(guard->KnownCount(), 2u);
    guard->Invalidate(Ability("ReplyAbility"), b);
    rt->Drain();
    EXPECT_EQ(report->stops.size(), 1u);
    EXPECT_EQ(guard->KnownCount(), 0u);
    guard->Release(a);  // voided by the invalidation: nothing happens
    guard->Release(b);
    rt->Elapse(5000);
    EXPECT_EQ(report->stops.size(), 1u);
    // The next hold knows no pid any more and asks again.
    LeaseHandle c = Hold(outcomes);
    ASSERT_NE(c, nullptr);
    EXPECT_EQ(query->abilityQueries.size(), 3u);
    EXPECT_EQ(report->starts.size(), 2u);
    guard->Release(c);
}

} // namespace Domain
} // namespace Notification
} // namespace OHOS
