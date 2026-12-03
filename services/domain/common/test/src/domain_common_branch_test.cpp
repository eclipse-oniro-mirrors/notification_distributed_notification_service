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

#include <map>
#include <memory>
#include <string>
#include <vector>

#include "message_parcel.h"

#include "call_connection_pool.h"
#include "deadline_table.h"
#include "domain_test_fakes.h"
#include "retrier.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {
namespace Domain {
using namespace Test;

namespace {
constexpr int64_t IDLE_MS = 30000;

Infra::CallStartResult Transient(int32_t raw)
{
    return {Infra::CallStartStatus::TRANSIENT_FAILURE, raw};
}

PoolRequest MakePoolRequest(int64_t holder, const std::string& key = "k")
{
    PoolRequest request;
    request.key = key;
    request.holderId = holder;
    request.target = Infra::CallTarget {"com.example.app", "entry", "EntryAbility", 0, 100};
    request.connectTimeoutMs = 12000;
    request.idleTtlMs = IDLE_MS;
    return request;
}
} // namespace

/**
 * The pool's refusals and degrade branches the main pool tests do not reach: see the tests below.
 */
class CallConnectionPoolBranchTest : public testing::Test {
protected:
    void SetUp() override
    {
        rt = std::make_unique<TestRuntime>();
        call = std::make_shared<FakeCallAdapter>();
        config = CallConnectionPool::Config {};
        CreatePool();
    }

    void TearDown() override
    {
        if (pool) {
            pool->Shutdown();
            rt->Drain();
        }
    }

    void CreatePool()
    {
        pool = std::make_shared<CallConnectionPool>(
            CallConnectionPool::Deps {call, rt->deadlines, rt->retrier, rt->ioQueue}, config);
    }

    /** @brief Acquires for a holder without draining; its events are recorded in order in events[holder]. */
    int64_t Acquire(int64_t holder, const std::string& key = "k")
    {
        PoolListener listener;
        listener.onReady = [this, holder](int64_t entry, const sptr<IRemoteObject>&) {
            events[holder].push_back("ready:" + std::to_string(entry));
        };
        listener.onFailed = [this, holder](int64_t entry, PoolFailure failure) {
            events[holder].push_back(std::string(failure == PoolFailure::TIMEOUT ? "timeout:" : "failed:") +
                std::to_string(entry));
        };
        listener.onDead = [this, holder](int64_t entry, PoolFailure failure) {
            events[holder].push_back(std::string(failure == PoolFailure::TIMEOUT ? "dead-timeout:" : "dead:") +
                std::to_string(entry));
        };
        return pool->Acquire(MakePoolRequest(holder, key), listener);
    }

    /** @brief Acquires, runs the start, connects and drains: the holder is ready. */
    int64_t AcquireReady(int64_t holder)
    {
        int64_t entry = Acquire(holder);
        rt->Drain();
        call->SimulateConnect(call->createdConnections.back(), MakeRemote());
        rt->Drain();
        return entry;
    }

    std::unique_ptr<TestRuntime> rt;
    std::shared_ptr<FakeCallAdapter> call;
    CallConnectionPool::Config config;
    std::shared_ptr<CallConnectionPool> pool;
    std::map<int64_t, std::vector<std::string>> events;
};

/**
 * @tc.name: StartTransient_NoRetryConfigured_FailsAtOnce_001
 * @tc.desc: With no start retry configured, the first transient refusal is final: the holder
 *           hears "failed" and the ability manager was asked once.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolBranchTest, StartTransient_NoRetryConfigured_FailsAtOnce_001, Function | SmallTest | Level1)
{
    config.startMaxRetries = 0;
    CreatePool();
    call->startResults.push_back(Transient(56));
    int64_t entry = Acquire(1);
    rt->Drain();
    EXPECT_EQ(call->StartCount(), 1u);
    EXPECT_EQ(events[1], std::vector<std::string> {"failed:" + std::to_string(entry)});
    EXPECT_EQ(pool->Size(), 0u);
    rt->Elapse(100);
    EXPECT_EQ(call->StartCount(), 1u);
}

/**
 * @tc.name: Capacity_Unlimited_NeverEvicts_001
 * @tc.desc: A capacity of 0 disables the soft cap: forty different keys all get their own entry
 *           and nothing idle is evicted.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolBranchTest, Capacity_Unlimited_NeverEvicts_001, Function | SmallTest | Level1)
{
    config.maxEntries = 0;
    CreatePool();
    for (int64_t holder = 1; holder <= 40; holder++) {
        Acquire(holder, "key" + std::to_string(holder));
    }
    rt->Drain();
    EXPECT_EQ(pool->Size(), 40u);
    EXPECT_EQ(call->releases.size(), 0u);
    for (int64_t holder = 1; holder <= 40; holder++) {
        EXPECT_TRUE(events[holder].empty()) << "holder " << holder;
    }
}

/**
 * @tc.name: ConnectTimeout_CannotBeArmed_EntryContinuesWithoutTimeout_001
 * @tc.desc: The alarm refuses the very first start, so the entry gets no connect timeout: the
 *           connection still completes later and nothing is reported at the original deadline.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolBranchTest, ConnectTimeout_CannotBeArmed_EntryContinuesWithoutTimeout_001,
    Function | SmallTest | Level1)
{
    rt->alarm->failStarts = 1;
    int64_t entry = Acquire(1);
    rt->Drain();
    EXPECT_EQ(call->StartCount(), 1u);
    EXPECT_EQ(pool->Size(), 1u);
    // The resend wake-up is the first row that could be armed; the connect deadline is gone.
    ASSERT_EQ(rt->alarm->startCalls.size(), 2u);
    EXPECT_EQ(rt->alarm->startCalls[1], 3000);
    rt->Elapse(12000);
    EXPECT_TRUE(events[1].empty());
    call->SimulateConnect(call->createdConnections[0], MakeRemote());
    rt->Drain();
    EXPECT_EQ(events[1], std::vector<std::string> {"ready:" + std::to_string(entry)});
    EXPECT_EQ(pool->Size(), 1u);
}

/**
 * @tc.name: Release_UnknownEntryOrHolder_ChangesNothing_001
 * @tc.desc: Releasing an entry the pool does not know, or a holder the entry does not know, is a
 *           no-op: the real holder keeps its reference and hears nothing.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolBranchTest, Release_UnknownEntryOrHolder_ChangesNothing_001, Function | SmallTest | Level1)
{
    int64_t entry = AcquireReady(1);
    pool->Release(999, 1);
    pool->Release(entry, 42);
    rt->Drain();
    EXPECT_EQ(pool->Size(), 1u);
    EXPECT_EQ(call->releases.size(), 0u);
    EXPECT_EQ(events[1].size(), 1u);
    pool->Release(entry, 1);
    rt->Elapse(IDLE_MS);
    EXPECT_EQ(pool->Size(), 0u);
    EXPECT_EQ(call->ReleaseCount(call->createdConnections[0]), 1u);
}

/**
 * @tc.name: Disconnect_UnknownConnection_Ignored_001
 * @tc.desc: A second disconnect for a connection the pool already forgot is ignored: the holder
 *           is told about the death exactly once.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolBranchTest, Disconnect_UnknownConnection_Ignored_001, Function | SmallTest | Level1)
{
    int64_t entry = Acquire(1);
    int64_t conn = 0;
    rt->ioQueue->RunAll();  // the start is issued, the connection object exists
    conn = call->createdConnections[0];
    call->SimulateDisconnect(conn, 0);
    call->SimulateDisconnect(conn, 0);
    rt->Drain();
    EXPECT_EQ(events[1], std::vector<std::string> {"failed:" + std::to_string(entry)});
    EXPECT_EQ(pool->Size(), 0u);
    EXPECT_EQ(call->ReleaseCount(conn), 1u);
}

/**
 * @tc.name: Disconnect_ReadyConnection_TimeoutReason_ReportsDeadTimeout_001
 * @tc.desc: A ready connection that dies with the timeout reason is reported to the holders as a
 *           dead connection with TIMEOUT, not with FAILED.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolBranchTest, Disconnect_ReadyConnection_TimeoutReason_ReportsDeadTimeout_001,
    Function | SmallTest | Level1)
{
    int64_t entry = AcquireReady(1);
    call->SimulateDisconnect(call->createdConnections[0], 2);
    rt->Drain();
    EXPECT_EQ(events[1], (std::vector<std::string> {"ready:" + std::to_string(entry),
        "dead-timeout:" + std::to_string(entry)}));
    EXPECT_EQ(pool->Size(), 0u);
}

/**
 * @tc.name: Send_EntryStillConnecting_AnswersFailedAtOnce_001
 * @tc.desc: A send to an entry that is not ready is refused synchronously: nothing reaches the
 *           IO queue and the callee stub is never used.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolBranchTest, Send_EntryStillConnecting_AnswersFailedAtOnce_001, Function | SmallTest | Level1)
{
    int64_t entry = Acquire(1);
    rt->Drain();
    std::vector<Infra::CallSendStatus> answers;
    pool->Send(entry, std::make_shared<MessageParcel>(), true,
        [&answers](int64_t, Infra::CallSendStatus status) { answers.push_back(status); });
    EXPECT_EQ(answers, std::vector<Infra::CallSendStatus> {Infra::CallSendStatus::FAILED});
    EXPECT_EQ(call->SendCount(), 0u);
    EXPECT_EQ(pool->Size(), 1u);
}

/**
 * @tc.name: Send_SynchronousOption_AndOtherFailure_KeepsEntry_001
 * @tc.desc: The async flag is passed through to the adapter, and a send failure that is not a
 *           dead remote is reported to the sender only: the entry stays ready for everyone.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolBranchTest, Send_SynchronousOption_AndOtherFailure_KeepsEntry_001,
    Function | SmallTest | Level1)
{
    int64_t entry = AcquireReady(1);
    call->sendResults.push_back(Infra::CallSendStatus::FAILED);
    std::vector<Infra::CallSendStatus> answers;
    pool->Send(entry, std::make_shared<MessageParcel>(), false,
        [&answers](int64_t, Infra::CallSendStatus status) { answers.push_back(status); });
    rt->Drain();
    ASSERT_EQ(answers.size(), 1u);
    EXPECT_EQ(answers[0], Infra::CallSendStatus::FAILED);
    ASSERT_EQ(call->asyncFlags.size(), 1u);
    EXPECT_FALSE(call->asyncFlags[0]);
    EXPECT_EQ(pool->Size(), 1u);
    EXPECT_EQ(events[1].size(), 1u);
}

/**
 * @tc.name: Idle_CannotBeArmed_ReleasesAtOnce_001
 * @tc.desc: When the idle deadline cannot be armed after the last holder left, the connection is
 *           given back at once instead of being kept forever without a wake-up.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolBranchTest, Idle_CannotBeArmed_ReleasesAtOnce_001, Function | SmallTest | Level1)
{
    int64_t entry = AcquireReady(1);
    // Let the stale connect-deadline wake fire on an empty table, so the alarm is really unarmed.
    rt->clock->Advance(IDLE_MS);
    rt->alarm->Fire();
    rt->Drain();
    ASSERT_FALSE(rt->alarm->armed);
    rt->alarm->failStarts = 1;
    pool->Release(entry, 1);
    rt->Drain();
    EXPECT_EQ(call->ReleaseCount(call->createdConnections[0]), 1u);
    EXPECT_EQ(pool->Size(), 0u);
}

/**
 * @tc.name: Release_RefusedOnce_ThenSucceeds_001
 * @tc.desc: A release the ability manager refuses is retried; the second attempt succeeds and
 *           the entry is removed after exactly two attempts.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolBranchTest, Release_RefusedOnce_ThenSucceeds_001, Function | SmallTest | Level1)
{
    int64_t entry = AcquireReady(1);
    call->releaseResults = {false, true};
    pool->Release(entry, 1);
    rt->Elapse(IDLE_MS);
    EXPECT_EQ(pool->Size(), 1u);
    EXPECT_EQ(call->ReleaseCount(call->createdConnections[0]), 1u);
    rt->Elapse(100);
    EXPECT_EQ(call->ReleaseCount(call->createdConnections[0]), 2u);
    EXPECT_EQ(pool->Size(), 0u);
}

/**
 * @tc.name: Shutdown_Twice_ReleasesOnce_001
 * @tc.desc: A second Shutdown releases nothing again.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolBranchTest, Shutdown_Twice_ReleasesOnce_001, Function | SmallTest | Level1)
{
    AcquireReady(1);
    pool->Shutdown();
    rt->Drain();
    ASSERT_EQ(call->releases.size(), 1u);
    pool->Shutdown();
    rt->Drain();
    EXPECT_EQ(call->releases.size(), 1u);
    EXPECT_EQ(pool->Size(), 0u);
}

/**
 * @tc.name: Ready_EntryGivenUpBeforeDelivery_DeliversNothing_001
 * @tc.desc: A second asker on a ready entry leaves again before its "ready" could be delivered:
 *           nothing is delivered to it and the entry keeps its one remaining holder.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolBranchTest, Ready_EntryGivenUpBeforeDelivery_DeliversNothing_001,
    Function | SmallTest | Level1)
{
    int64_t entry = AcquireReady(1);
    Acquire(2);
    pool->Release(entry, 2);
    rt->Drain();
    EXPECT_TRUE(events[2].empty());
    EXPECT_EQ(events[1].size(), 1u);
    EXPECT_EQ(pool->Size(), 1u);
    EXPECT_EQ(call->StartCount(), 1u);
}

/**
 * @tc.name: GiveBack_ReleasesResendConnectionObjects_001
 * @tc.desc: A resend while connecting created a second connection object; when the entry is
 *           given back, that never-connected object is released as well.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolBranchTest, GiveBack_ReleasesResendConnectionObjects_001, Function | SmallTest | Level1)
{
    int64_t entry = Acquire(1);
    rt->Drain();
    rt->Elapse(3000);  // the resend wake-up issues a second start with its own connection object
    ASSERT_EQ(call->createdConnections.size(), 2u);
    call->SimulateConnect(call->createdConnections[0], MakeRemote());
    rt->Drain();
    ASSERT_EQ(events[1].size(), 1u);
    pool->Release(entry, 1);
    rt->Elapse(IDLE_MS);
    EXPECT_EQ(call->ReleaseCount(call->createdConnections[0]), 1u);
    EXPECT_EQ(call->ReleaseCount(call->createdConnections[1]), 1u);
    EXPECT_EQ(pool->Size(), 0u);
}

/**
 * The deadline table's edges: missing deps, past-due rows, one row cancelling another, owner gone.
 */
class DeadlineTableBranchTest : public testing::Test {
protected:
    void SetUp() override
    {
        rt = std::make_unique<TestRuntime>();
    }
    std::unique_ptr<TestRuntime> rt;
};

/**
 * @tc.name: Create_MissingDependency_001
 * @tc.desc: Each dependency on its own being null makes Create answer nullptr.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DeadlineTableBranchTest, Create_MissingDependency_001, Function | SmallTest | Level1)
{
    EXPECT_EQ(DeadlineTable::Create({nullptr, rt->alarm, rt->engineQueue}), nullptr);
    EXPECT_EQ(DeadlineTable::Create({rt->clock, nullptr, rt->engineQueue}), nullptr);
    EXPECT_EQ(DeadlineTable::Create({rt->clock, rt->alarm, nullptr}), nullptr);
    EXPECT_EQ(rt->alarm->startCalls.size(), 0u);
}

/**
 * @tc.name: Schedule_NegativeDelay_IsDueAtOnce_001
 * @tc.desc: A delay in the past is clamped to "now": the action runs on the next wake without
 *           advancing the clock.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DeadlineTableBranchTest, Schedule_NegativeDelay_IsDueAtOnce_001, Function | SmallTest | Level1)
{
    int32_t fired = 0;
    bool armed = true;
    int64_t id = rt->deadlines->Schedule(-100, [&fired]() { fired++; }, armed);
    EXPECT_NE(id, DeadlineTable::INVALID_ID);
    EXPECT_TRUE(armed);
    EXPECT_EQ(rt->deadlines->Size(), 1u);
    rt->Elapse(0);
    EXPECT_EQ(fired, 1);
    EXPECT_EQ(rt->deadlines->Size(), 0u);
}

/**
 * @tc.name: RemainingMs_Overdue_ClampsToZero_001
 * @tc.desc: Once the clock passed a row's instant without the alarm firing, the remaining time is
 *           reported as 0 rather than a negative number.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DeadlineTableBranchTest, RemainingMs_Overdue_ClampsToZero_001, Function | SmallTest | Level1)
{
    bool armed = true;
    int64_t id = rt->deadlines->Schedule(100, []() {}, armed);
    EXPECT_EQ(rt->deadlines->RemainingMs(id), 100);
    rt->clock->Advance(500);
    EXPECT_EQ(rt->deadlines->RemainingMs(id), 0);
    EXPECT_EQ(rt->deadlines->Size(), 1u);
}

/**
 * @tc.name: OnAlarm_ActionCancelsAnotherDueRow_001
 * @tc.desc: An action may cancel a row that is due in the same wake: the cancelled action never
 *           runs and nothing is left in the table.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DeadlineTableBranchTest, OnAlarm_ActionCancelsAnotherDueRow_001, Function | SmallTest | Level1)
{
    int32_t firedB = 0;
    int64_t idB = 0;
    bool armed = true;
    rt->deadlines->Schedule(0, [this, &idB]() { rt->deadlines->Cancel(idB); }, armed);
    idB = rt->deadlines->Schedule(0, [&firedB]() { firedB++; }, armed);
    rt->Elapse(0);
    EXPECT_EQ(firedB, 0);
    EXPECT_EQ(rt->deadlines->Size(), 0u);
}

/**
 * @tc.name: Shutdown_Twice_CancelsAlarmOnce_001
 * @tc.desc: A second Shutdown neither touches the alarm nor changes the (empty) table.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DeadlineTableBranchTest, Shutdown_Twice_CancelsAlarmOnce_001, Function | SmallTest | Level1)
{
    rt->deadlines->Shutdown();
    ASSERT_EQ(rt->alarm->cancelCalls, 1);
    rt->deadlines->Shutdown();
    EXPECT_EQ(rt->alarm->cancelCalls, 1);
    EXPECT_EQ(rt->deadlines->Size(), 0u);
}

/**
 * @tc.name: Post_OwnerGoneBeforeTaskRuns_DropsTask_001
 * @tc.desc: A task posted through the table is dropped when the table is destroyed before the
 *           owner queue gets to it: the task never runs against a dead table.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(DeadlineTableBranchTest, Post_OwnerGoneBeforeTaskRuns_DropsTask_001, Function | SmallTest | Level1)
{
    int32_t ran = 0;
    EXPECT_TRUE(rt->deadlines->Post([&ran]() { ran++; }));
    EXPECT_EQ(rt->engineQueue->Pending(), 1u);
    rt->retrier.reset();
    rt->leases.reset();
    rt->deadlines.reset();
    rt->engineQueue->RunAll();
    EXPECT_EQ(ran, 0);
}

/**
 * The retrier's edges: no/negative intervals, nothing to cancel, the owner gone before IO returns.
 */
class RetrierBranchTest : public testing::Test {
protected:
    void SetUp() override
    {
        rt = std::make_unique<TestRuntime>();
    }
    std::unique_ptr<TestRuntime> rt;
    int32_t attempts {0};
    std::vector<int32_t> done;
};

/**
 * @tc.name: Start_NoIntervals_SingleAttempt_001
 * @tc.desc: Without retry intervals a failing measure is reported at once as exhausted.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RetrierBranchTest, Start_NoIntervals_SingleAttempt_001, Function | SmallTest | Level1)
{
    rt->retrier->Start("single", [this]() -> int32_t {
        attempts++;
        return 7;
    }, [this](int32_t r) { done.push_back(r); }, {}, [](int32_t) { return true; });
    rt->Drain();
    EXPECT_EQ(attempts, 1);
    EXPECT_EQ(done, std::vector<int32_t> {7});
    EXPECT_EQ(rt->retrier->Size(), 0u);
    EXPECT_EQ(rt->deadlines->Size(), 0u);
}

/**
 * @tc.name: Start_NegativeInterval_RetriesImmediately_001
 * @tc.desc: A negative retry interval is clamped to zero: the retry runs on the next wake without
 *           advancing the clock and may still succeed.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RetrierBranchTest, Start_NegativeInterval_RetriesImmediately_001, Function | SmallTest | Level1)
{
    rt->retrier->Start("negative", [this]() -> int32_t {
        attempts++;
        return attempts == 1 ? 1 : 0;
    }, [this](int32_t r) { done.push_back(r); }, {-100}, [](int32_t) { return true; });
    rt->Drain();
    EXPECT_EQ(attempts, 1);
    EXPECT_TRUE(done.empty());
    rt->Elapse(0);
    EXPECT_EQ(attempts, 2);
    EXPECT_EQ(done, std::vector<int32_t> {0});
}

/**
 * @tc.name: CancelAll_NothingPending_001
 * @tc.desc: Cancelling everything on an idle retrier is harmless.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RetrierBranchTest, CancelAll_NothingPending_001, Function | SmallTest | Level1)
{
    rt->retrier->CancelAll();
    EXPECT_EQ(rt->retrier->Size(), 0u);
    EXPECT_EQ(rt->deadlines->Size(), 0u);
}

/**
 * @tc.name: OnIoDone_OwnerGone_ResultDropped_001
 * @tc.desc: When the retrier is destroyed while its measure runs on the IO queue, the result is
 *           dropped instead of being delivered to a dead owner.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RetrierBranchTest, OnIoDone_OwnerGone_ResultDropped_001, Function | SmallTest | Level1)
{
    int32_t reported = 0;
    rt->retrier->Start("gone", []() -> int32_t { return 0; },
        [&reported](int32_t) { reported++; }, {100}, [](int32_t) { return true; });
    rt->ioQueue->RunAll();
    rt->retrier.reset();
    rt->engineQueue->RunAll();
    EXPECT_EQ(reported, 0);
}

} // namespace Domain
} // namespace Notification
} // namespace OHOS
