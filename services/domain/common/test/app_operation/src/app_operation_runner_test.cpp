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

#include "ans_service_errors.h"
#include "app_operation/app_operation_runner.h"

#include "app_operation_test_fakes.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {
namespace Domain {
using namespace Test;

namespace {
constexpr int32_t PID = 4321;
constexpr int32_t UID = 20020123;

Infra::CallStartResult Transient(int32_t rawCode)
{
    return {Infra::CallStartStatus::TRANSIENT_FAILURE, rawCode};
}
Infra::CallStartResult Rejected(int32_t rawCode)
{
    return {Infra::CallStartStatus::REJECTED, rawCode};
}
} // namespace

/**
 * The flow itself: how the building blocks are sequenced into one operation, and what the trigger
 * side ends up with; their own behaviour is covered by the domain_common tests.
 */
class AppOperationRunnerTest : public testing::Test {
protected:
    void SetUp() override
    {
        f = std::make_unique<Fixture>();
        // The fake appmgr answers with the standard target's process by default, so the run lease
        // can be taken; tests about a missing or failing query script their own answers.
        runner = AppOperationRunner::Create(f->Deps());
        ASSERT_NE(runner, nullptr);
        results = std::make_shared<Results>();
    }
    void TearDown() override
    {
        if (runner) {
            runner->Shutdown();
            f->Drain();
        }
    }
    /** @brief Submits, runs the preparation up to "start issued" and simulates a successful connect. */
    int64_t SubmitAndConnect(int64_t id = 1)
    {
        EXPECT_EQ(runner->Submit(MakeRequest(id), results->Callback()), AppOperationSubmitStatus::OK);
        f->Drain();
        int64_t conn = f->call->createdConnections.empty() ? 0 : f->call->createdConnections.back();
        f->call->SimulateConnect(conn, MakeRemote());
        f->Drain();
        return conn;
    }
    /** @brief Lets the application report through the result proxy of the last dispatch. */
    void AppReports(int32_t code)
    {
        ASSERT_FALSE(f->call->sends.empty());
        auto* proxy = static_cast<AppOperationResultStub*>(f->call->sends.back().proxy.GetRefPtr());
        ASSERT_NE(proxy, nullptr);
        proxy->OnOperationResult(code);  // listener path (binder validation is covered separately)
        f->Drain();
    }
    std::unique_ptr<Fixture> f;
    std::shared_ptr<AppOperationRunner> runner;
    std::shared_ptr<Results> results;
};

/**
 * @tc.name: FullFlow_AppAccepts_001
 * @tc.desc: Wake lock -> start -> connect -> persist+start-using -> dispatch -> app reports 0 -> OK;
 *           idle expiry releases everything in order.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, FullFlow_AppAccepts_001, Function | SmallTest | Level1)
{
    int64_t conn = SubmitAndConnect();
    EXPECT_EQ(f->wakeLock->lockCalls.size(), 1u);
    EXPECT_EQ(f->wakeLock->lockCalls[0], 30000);
    ASSERT_EQ(f->query->queries.size(), 1u);
    EXPECT_EQ(f->query->queries[0], std::make_pair(std::string("com.example.app"), 100));
    ASSERT_EQ(f->call->starts.size(), 1u);
    EXPECT_EQ(f->call->starts[0].options.silent, false);
    EXPECT_EQ(f->call->starts[0].options.promotePriority, false);
    EXPECT_EQ(f->call->starts[0].options.visible, false);
    EXPECT_EQ(f->call->StartCount(), 1u);
    ASSERT_EQ(f->report->starts.size(), 1u);
    EXPECT_EQ(f->report->starts[0].second, PID);
    ASSERT_EQ(f->report->startInfos.size(), 1u);
    EXPECT_EQ(f->report->startInfos[0].processType, 0);
    EXPECT_EQ(f->store->saveCalls, 1);
    ASSERT_EQ(f->store->records_.size(), 1u);
    EXPECT_EQ(f->call->SendCount(), 1u);
    // Wire layout (6.2): method name, then the body exactly as given, then the result channel,
    // sent without waiting for a reply; the body's id and tag prove it sits right after the name.
    ASSERT_EQ(f->call->sends.size(), 1u);
    EXPECT_EQ(f->call->sends[0].method, "com.example.noop");
    ASSERT_NE(f->call->sends[0].body, nullptr);
    std::shared_ptr<FakeBody> body = std::static_pointer_cast<FakeBody>(f->call->sends[0].body);
    EXPECT_EQ(body->id_, 1);
    EXPECT_EQ(body->tag_, "value");
    EXPECT_NE(f->call->sends[0].proxy, nullptr);
    ASSERT_EQ(f->call->asyncFlags.size(), 1u);
    EXPECT_TRUE(f->call->asyncFlags[0]);
    EXPECT_TRUE(results->items.empty());

    AppReports(0);
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::OK);
    EXPECT_EQ(runner->GetOperationCount(), 0u);
    // Idle: the wake lock is given back at once; the run lease and the connection expire together at
    // 30 s, so a connection that can be reused always comes with the mark.
    f->Elapse(0);
    EXPECT_EQ(f->wakeLock->unlockCalls, 1);
    ASSERT_EQ(f->report->stops.size(), 0u);
    f->Elapse(30000);
    ASSERT_EQ(f->report->stops.size(), 1u);
    EXPECT_EQ(f->report->stops[0].second, PID);
    ASSERT_EQ(f->report->stopInfos.size(), 1u);
    EXPECT_TRUE(f->store->records_.empty());
    ASSERT_EQ(f->call->releases.size(), 1u);
    EXPECT_EQ(f->call->releases[0], conn);
    EXPECT_EQ(runner->GetConnectionCount(), 0u);
    EXPECT_EQ(runner->GetLeaseCount(), 0u);
    EXPECT_EQ(runner->GetDeadlineCount(), 0u);
}

/**
 * @tc.name: FullFlow_AppRejects_001
 * @tc.desc: A non-zero application result completes the operation as FAILED and still releases leases.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, FullFlow_AppRejects_001, Function | SmallTest | Level1)
{
    SubmitAndConnect();
    AppReports(7);
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::FAILED);
    f->Elapse(30000);
    EXPECT_EQ(f->wakeLock->unlockCalls, 1);
    EXPECT_EQ(f->report->stops.size(), 1u);
    EXPECT_EQ(f->call->releases.size(), 1u);
    EXPECT_TRUE(f->store->records_.empty());
    EXPECT_EQ(runner->GetConnectionCount(), 0u);
    EXPECT_EQ(runner->GetLeaseCount(), 0u);
    EXPECT_EQ(runner->GetDeadlineCount(), 0u);
}

/**
 * @tc.name: ProcessTimeout_001
 * @tc.desc: No application report within the process stage -> TIMEOUT; a late report is dropped.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, ProcessTimeout_001, Function | SmallTest | Level1)
{
    SubmitAndConnect();
    f->Elapse(14999);
    EXPECT_TRUE(results->items.empty());
    f->Elapse(1);
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::TIMEOUT);
    auto* proxy = reinterpret_cast<AppOperationResultStub*>(f->call->sends[0].proxy.GetRefPtr());
    EXPECT_FALSE(proxy->IsAccepting());
    proxy->OnOperationResult(0);
    f->Drain();
    EXPECT_EQ(results->items.size(), 1u);
}

/**
 * @tc.name: TotalTimeout_WhileConnecting_001
 * @tc.desc: The connect timeout expires first -> TIMEOUT; a late connect is released.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, TotalTimeout_WhileConnecting_001, Function | SmallTest | Level1)
{
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    EXPECT_EQ(f->call->StartCount(), 1u);
    f->Elapse(12000);  // connect deadline first
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::TIMEOUT);
    EXPECT_EQ(f->call->sends.size(), 0u);
    // The operation ended at the connect deadline: with a zero wake-lock idle time the lock is given
    // back right away, in the same wake.
    EXPECT_EQ(f->wakeLock->unlockCalls, 1);
    // Late connect for the abandoned entry: must be released, not leaked (ARCH-DEC-033).
    int64_t conn = f->call->createdConnections[0];
    f->call->SimulateConnect(conn, MakeRemote());
    f->Drain();
    EXPECT_EQ(f->call->ReleaseCount(conn), 1u);
}

/**
 * @tc.name: TotalDeadline_BoundsProcess_001
 * @tc.desc: When the connect stage consumed most of the budget, the total deadline ends the wait for
 *           the application even though the process stage would allow more.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, TotalDeadline_BoundsProcess_001, Function | SmallTest | Level1)
{
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    f->clock->Advance(11000);  // the connect took 11 s
    f->call->SimulateConnect(f->call->createdConnections[0], MakeRemote());
    f->Drain();
    ASSERT_EQ(f->call->sends.size(), 1u);  // dispatched; the application has not reported yet
    f->clock->Advance(9000);
    f->alarm->Fire();
    f->Drain();
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::TIMEOUT);
}

/**
 * @tc.name: StartFails_NotRetryable_001
 * @tc.desc: A non-retryable refusal fails the operation without any retry or lease.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, StartFails_NotRetryable_001, Function | SmallTest | Level1)
{
    f->call->startResults.push_back(Rejected(ERR_ANS_INNER_PERMISSION_DENIED));
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::FAILED);
    EXPECT_EQ(f->call->StartCount(), 1u);
    EXPECT_EQ(f->report->starts.size(), 0u);
    EXPECT_EQ(runner->GetConnectionCount(), 0u);
}

/**
 * @tc.name: StartFails_RetryableThenSucceeds_001
 * @tc.desc: A transient refusal is retried once after 100 ms; the request is dispatched once.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, StartFails_RetryableThenSucceeds_001, Function | SmallTest | Level1)
{
    f->call->startResults.push_back(Transient(2097300));  // ERR_APP_MGR_SERVICE_NOT_READY
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    EXPECT_EQ(f->call->StartCount(), 1u);
    EXPECT_TRUE(results->items.empty());
    f->Elapse(100);
    EXPECT_EQ(f->call->StartCount(), 2u);
    f->call->SimulateConnect(f->call->createdConnections[1], MakeRemote());
    f->Drain();
    EXPECT_EQ(f->call->SendCount(), 1u);
    AppReports(0);
    EXPECT_TRUE(results->Has(1, AppOperationResult::OK));
}

/**
 * @tc.name: StartFails_RetryableExhausted_001
 * @tc.desc: Two transient refusals -> FAILED after the single allowed retry.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, StartFails_RetryableExhausted_001, Function | SmallTest | Level1)
{
    f->call->startResults.push_back(Transient(56));  // ABILITY_SERVICE_NOT_CONNECTED
    f->call->repeatLastStart = true;
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    EXPECT_TRUE(results->items.empty());
    f->Elapse(100);
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::FAILED);
    EXPECT_EQ(f->call->StartCount(), 2u);
}

/**
 * @tc.name: ReuseConnection_NoSecondStart_001
 * @tc.desc: A second operation on the same target reuses the connection and the run lease; only one start.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, ReuseConnection_NoSecondStart_001, Function | SmallTest | Level1)
{
    SubmitAndConnect(1);
    EXPECT_EQ(runner->Submit(MakeRequest(2), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    EXPECT_EQ(f->call->StartCount(), 1u);
    EXPECT_EQ(f->report->starts.size(), 1u);
    EXPECT_EQ(f->wakeLock->lockCalls.size(), 2u);  // re-lock re-arms the timeout
    ASSERT_EQ(f->call->sends.size(), 2u);
    reinterpret_cast<AppOperationResultStub*>(f->call->sends[0].proxy.GetRefPtr())->OnOperationResult(0);
    reinterpret_cast<AppOperationResultStub*>(f->call->sends[1].proxy.GetRefPtr())->OnOperationResult(0);
    f->Drain();
    EXPECT_TRUE(results->Has(1, AppOperationResult::OK));
    EXPECT_TRUE(results->Has(2, AppOperationResult::OK));
    f->Elapse(30000);
    EXPECT_EQ(f->report->stops.size(), 1u);
    EXPECT_EQ(f->call->releases.size(), 1u);
    EXPECT_EQ(f->wakeLock->unlockCalls, 1);
}

/**
 * @tc.name: IdleExpired_NextReplyMarksAndStartsAgain_001
 * @tc.desc: The run mark and the connection share the same 30 s retention and expire together; the next
 *           reply marks afresh and starts a new connection. The "connected but frozen" window is gone,
 *           so a reusable connection always implies the process is still unfrozen.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, IdleExpired_NextReplyMarksAndStartsAgain_001, Function | SmallTest | Level1)
{
    SubmitAndConnect(1);
    AppReports(0);
    f->Elapse(30000);  // run lease and connection idle expiry, at the same instant
    ASSERT_EQ(f->report->stops.size(), 1u);
    ASSERT_EQ(f->call->releases.size(), 1u);
    SubmitAndConnect(2);
    EXPECT_EQ(f->report->starts.size(), 2u);
    EXPECT_EQ(f->report->starts[1].second, PID);
    EXPECT_EQ(f->call->StartCount(), 2u);
    EXPECT_EQ(f->call->SendCount(), 2u);
}

/**
 * @tc.name: Disconnect_AfterDispatch_001
 * @tc.desc: Remote death after dispatch fails the operation immediately and reports stop-using.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, Disconnect_AfterDispatch_001, Function | SmallTest | Level1)
{
    int64_t conn = SubmitAndConnect(1);
    f->call->SimulateDisconnect(conn, 0);
    f->Drain();
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::FAILED);
    EXPECT_EQ(f->report->stops.size(), 1u);
    EXPECT_TRUE(f->store->records_.empty());
    EXPECT_EQ(runner->GetConnectionCount(), 0u);
}

/**
 * @tc.name: Disconnect_BeforeDispatch_ReconnectsOnce
 * @tc.desc: The connection dies before the request was dispatched (still waiting for the lease): the
 *           operation reconnects once instead of failing, since nothing entered the application.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, Disconnect_BeforeDispatch_ReconnectsOnce, Function | SmallTest | Level1)
{
    // The pid query keeps failing, so the run lease is still unresolved when the connection dies.
    f->query->queryResults.push_back({ERR_INVALID_OPERATION, {}});
    f->query->repeatLastQuery = true;
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    int64_t first = f->call->createdConnections[0];
    f->call->SimulateConnect(first, MakeRemote());
    f->Drain();
    EXPECT_EQ(f->call->SendCount(), 0u);  // waiting for the lease
    f->call->SimulateDisconnect(first, 0);
    f->Drain();
    EXPECT_TRUE(results->items.empty());
    EXPECT_EQ(f->call->StartCount(), 2u);  // reconnected once
    f->query->queryResults.clear();
    f->query->repeatLastQuery = false;
    f->Elapse(100);
    f->Elapse(100);
    f->Elapse(100);
    int64_t second = f->call->createdConnections[1];
    f->call->SimulateConnect(second, MakeRemote());
    f->Drain();
    EXPECT_EQ(f->call->SendCount(), 1u);
    AppReports(0);
    EXPECT_TRUE(results->Has(1, AppOperationResult::OK));
}

/**
 * @tc.name: Disconnect_BeforeSendResult_ReconnectsOnce
 * @tc.desc: The application dies after DispatchMessage built the result channel but before
 *           SendRequest reports SENT. The disconnect event reaches the runner first; the request
 *           was never dispatched, so it reconnects once instead of failing.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, Disconnect_BeforeSendResult_ReconnectsOnce, Function | SmallTest | Level1)
{
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    int64_t first = f->call->createdConnections[0];
    f->call->beforeSend = [call = f->call.get(), first]() {
        call->SimulateDisconnect(first, 0);
    };
    f->call->SimulateConnect(first, MakeRemote());
    f->Drain();
    EXPECT_TRUE(results->items.empty());
    EXPECT_EQ(f->call->StartCount(), 2u);  // reconnected once, not failed
    int64_t second = f->call->createdConnections[1];
    f->call->SimulateConnect(second, MakeRemote());
    f->Drain();
    ASSERT_EQ(f->call->sends.size(), 2u);
    AppReports(0);
    EXPECT_TRUE(results->Has(1, AppOperationResult::OK));
}

/**
 * @tc.name: SendFails_DeadConnection_ReconnectsOnce_001
 * @tc.desc: The send reports a dead object: the operation reconnects once through a fresh entry and
 *           the second dispatch completes.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, SendFails_DeadConnection_ReconnectsOnce_001, Function | SmallTest | Level1)
{
    f->call->sendResults.push_back(Infra::CallSendStatus::REMOTE_DEAD);
    SubmitAndConnect(1);
    EXPECT_EQ(f->call->StartCount(), 2u);
    int64_t second = f->call->createdConnections[1];
    f->call->SimulateConnect(second, MakeRemote());
    f->Drain();
    ASSERT_EQ(f->call->sends.size(), 2u);
    EXPECT_EQ(f->report->starts.size(), 2u);  // the dead connection's mark was given back; the retry marks afresh
    AppReports(0);
    EXPECT_TRUE(results->Has(1, AppOperationResult::OK));
    EXPECT_EQ(f->call->releases.size(), 1u);
    // The retry's run lease is released on idle expiry; the dead connection's mark was already given back.
    f->Elapse(30000);
    EXPECT_EQ(f->report->stops.size(), 2u);
    EXPECT_EQ(runner->GetLeaseCount(), 0u);
}

/**
 * @tc.name: SendFails_TwiceDead_Fails_001
 * @tc.desc: The resend fails again with a dead object: FAILED, no third attempt.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, SendFails_TwiceDead_Fails_001, Function | SmallTest | Level1)
{
    f->call->sendResults.push_back(Infra::CallSendStatus::REMOTE_DEAD);
    f->call->repeatLastSend = true;
    SubmitAndConnect(1);
    f->call->SimulateConnect(f->call->createdConnections[1], MakeRemote());
    f->Drain();
    EXPECT_EQ(f->call->StartCount(), 2u);
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::FAILED);
}

/**
 * @tc.name: WakeLockFails_Degrades_001
 * @tc.desc: Lock fails three times: the operation still completes, no unlock, no lease breakage.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, WakeLockFails_Degrades_001, Function | SmallTest | Level1)
{
    f->wakeLock->lockResults = {false, false, false, false};
    f->wakeLock->repeatLastLock = true;
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    EXPECT_EQ(f->wakeLock->lockCalls.size(), 1u);
    EXPECT_EQ(f->call->StartCount(), 0u);  // the operation waits for the lock attempt
    f->Elapse(100);
    f->Elapse(100);
    f->Elapse(100);
    EXPECT_EQ(f->wakeLock->lockCalls.size(), 4u);  // 1 + 3 retries
    EXPECT_EQ(f->call->StartCount(), 1u);  // degraded, preparation continues
    int64_t conn = f->call->createdConnections[0];
    f->call->SimulateConnect(conn, MakeRemote());
    f->Drain();
    AppReports(0);
    EXPECT_TRUE(results->Has(1, AppOperationResult::OK));
    f->Elapse(30000);
    EXPECT_EQ(f->wakeLock->unlockCalls, 0);  // never held, nothing to unlock
    ASSERT_EQ(f->call->releases.size(), 1u);
    EXPECT_EQ(conn, f->call->releases[0]);
}

/**
 * @tc.name: WakeLock_ReLockAfterServiceRestart
 * @tc.desc: Lock returns OK without holding it (power service restarted): the lease is dropped, and
 *           the next operation acquires the lock again through the full path.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, WakeLock_ReLockAfterServiceRestart, Function | SmallTest | Level1)
{
    f->wakeLock->lockResults = {true, false, true};
    SubmitAndConnect(1);
    AppReports(0);
    ASSERT_EQ(f->wakeLock->lockCalls.size(), 1u);

    SubmitAndConnect(2);
    AppReports(0);
    ASSERT_EQ(f->wakeLock->lockCalls.size(), 2u);  // re-lock only re-arms; the operation did not wait
    EXPECT_TRUE(results->Has(2, AppOperationResult::OK));

    SubmitAndConnect(3);
    AppReports(0);
    ASSERT_EQ(f->wakeLock->lockCalls.size(), 3u);
    EXPECT_TRUE(results->Has(3, AppOperationResult::OK));
    f->Elapse(2000);
    EXPECT_EQ(f->wakeLock->unlockCalls, 1);  // unlocked exactly once, by the lease that was really held
    f->Elapse(30000);
    EXPECT_EQ(runner->GetLeaseCount(), 0u);
    EXPECT_EQ(runner->GetConnectionCount(), 0u);
}

/**
 * @tc.name: PidQueryFails_NoRunLease_001
 * @tc.desc: appmgr query fails repeatedly: no start-using, operation proceeds and completes.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, PidQueryFails_NoRunLease_001, Function | SmallTest | Level1)
{
    f->query->queryResults.push_back({ERR_INVALID_OPERATION, {}});
    f->query->repeatLastQuery = true;
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    EXPECT_EQ(f->query->queries.size(), 0u);  // no query before the start
    EXPECT_EQ(f->call->StartCount(), 1u);
    int64_t conn = f->call->createdConnections[0];
    f->call->SimulateConnect(conn, MakeRemote());
    f->Drain();
    EXPECT_EQ(f->query->queries.size(), 1u);  // post-connect query started
    EXPECT_EQ(f->call->SendCount(), 0u);  // still resolving the lease
    f->Elapse(100);
    f->Elapse(100);
    f->Elapse(100);
    EXPECT_EQ(f->query->queries.size(), 4u);  // 1 + 3 retries
    EXPECT_EQ(f->report->starts.size(), 0u);
    EXPECT_EQ(f->store->saveCalls, 0);
    EXPECT_EQ(f->call->SendCount(), 1u);  // degraded, dispatched without keep-running
    AppReports(0);
    EXPECT_TRUE(results->Has(1, AppOperationResult::OK));
    f->Elapse(30000);
    EXPECT_EQ(f->report->stops.size(), 0u);
}

/**
 * @tc.name: PidSelection_ResolvesTheAbilityAmongSeveralProcesses
 * @tc.desc: OPEN-023: the application runs several processes and a clone runs one of the same name;
 *           only the process the ability manager reports for the target ability and uid is marked.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, PidSelection_ResolvesTheAbilityAmongSeveralProcesses, Function | SmallTest | Level1)
{
    AppOperationRequest request = MakeRequest(1);
    f->query->processes_ = {
        Infra::ProcessInfo {20020123, 1111, "com.example.app"},          // same uid, main process
        Infra::ProcessInfo {20020999, 2222, "com.example.app:remote"},   // another uid (a clone)
        Infra::ProcessInfo {20020123, PID, "com.example.app:remote"},    // the target
    };
    f->query->abilities_ = {
        {"EntryAbility", 20020999, 2222, "com.example.app:remote"},     // the clone's, not this target
        {"EntryAbility", UID, PID, "com.example.app:remote"},           // the target
    };
    EXPECT_EQ(runner->Submit(request, results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    EXPECT_EQ(f->query->queries.size(), 0u);
    f->call->SimulateConnect(f->call->createdConnections[0], MakeRemote());
    f->Drain();
    EXPECT_EQ(f->query->queries.size(), 0u);
    EXPECT_EQ(f->query->abilityQueries.size(), 1u);
    ASSERT_EQ(f->report->starts.size(), 1u);
    EXPECT_EQ(f->report->starts[0], std::make_pair(UID, PID));
    ASSERT_EQ(f->store->records_.size(), 1u);
    EXPECT_EQ(f->store->records_[0].pid, PID);
    EXPECT_EQ(f->call->SendCount(), 1u);
}

/**
 * @tc.name: ProcessNotRunning_ColdStart_001
 * @tc.desc: appmgr lists nothing for the target before it is up: the start goes out, and after the
 *           connect the process is found (it was just started) so the run lease is taken normally.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, ProcessNotRunning_ColdStart_001, Function | SmallTest | Level1)
{
    f->query->processes_ = {};
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    EXPECT_EQ(f->call->StartCount(), 1u);
    f->query->processes_ = {Infra::ProcessInfo {UID, PID, "com.example.app"}};
    f->call->SimulateConnect(f->call->createdConnections[0], MakeRemote());
    f->Drain();
    EXPECT_EQ(f->query->queries.size(), 1u);
    ASSERT_EQ(f->report->starts.size(), 1u);
    EXPECT_EQ(f->call->SendCount(), 1u);
    AppReports(0);
    EXPECT_TRUE(results->Has(1, AppOperationResult::OK));
}

/**
 * @tc.name: ProcessNotRunning_AfterConnect_NoLease_001
 * @tc.desc: The process is still absent after the connect (query says so): no run lease, the
 *           operation is dispatched degraded and completes.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, ProcessNotRunning_AfterConnect_NoLease_001, Function | SmallTest | Level1)
{
    f->query->processes_ = {};
    SubmitAndConnect(1);
    EXPECT_EQ(f->query->queries.size(), 1u);
    EXPECT_EQ(f->report->starts.size(), 0u);
    EXPECT_EQ(f->store->saveCalls, 0);
    EXPECT_EQ(f->call->SendCount(), 1u);
    AppReports(0);
    EXPECT_TRUE(results->Has(1, AppOperationResult::OK));
    f->Elapse(30000);
    EXPECT_EQ(f->report->stops.size(), 0u);
}

/**
 * @tc.name: CallOptions_FromRequest_EveryAttempt
 * @tc.desc: The call options are the scenario's: what the request carries is what every
 *           StartAbilityByCall attempt carries, retries and resends included.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, CallOptions_FromRequest_EveryAttempt, Function | SmallTest | Level1)
{
    AppOperationRequest request = MakeRequest(1);
    request.call.silent = true;
    request.call.promotePriority = true;
    f->call->startResults.push_back(Transient(56));
    EXPECT_EQ(runner->Submit(request, results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    ASSERT_EQ(f->call->starts.size(), 1u);
    EXPECT_TRUE(f->call->starts[0].options.silent);
    EXPECT_TRUE(f->call->starts[0].options.promotePriority);
    EXPECT_FALSE(f->call->starts[0].options.visible);
    f->Elapse(100);
    ASSERT_EQ(f->call->starts.size(), 2u);
    EXPECT_TRUE(f->call->starts[1].options.silent);
    EXPECT_TRUE(f->call->starts[1].options.promotePriority);
    f->Elapse(3000);
    ASSERT_EQ(f->call->starts.size(), 3u);
    EXPECT_TRUE(f->call->starts[2].options.silent);
    EXPECT_TRUE(f->call->starts[2].options.promotePriority);
}

/**
 * @tc.name: PersistFails_NoStartUsing_001
 * @tc.desc: Rule one: a record that cannot be persisted is not borrowed (no start-using report).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, PersistFails_NoStartUsing_001, Function | SmallTest | Level1)
{
    f->store->failSave = true;
    SubmitAndConnect(1);
    EXPECT_EQ(f->report->starts.size(), 0u);
    EXPECT_EQ(f->call->SendCount(), 1u);
    AppReports(0);
    EXPECT_TRUE(results->Has(1, AppOperationResult::OK));
    f->Elapse(30000);
    EXPECT_EQ(f->report->stops.size(), 0u);
}

/**
 * @tc.name: AlarmStartFails_RegisterRejected_001
 * @tc.desc: The very first alarm start fails: registration is rejected with the timer error and no
 *           operation is left behind.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, AlarmStartFails_RegisterRejected_001, Function | SmallTest | Level1)
{
    f->alarm->failStarts = 1;
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::DEADLINE_UNAVAILABLE);
    EXPECT_EQ(runner->GetOperationCount(), 0u);
    EXPECT_EQ(runner->GetDeadlineCount(), 0u);
    EXPECT_EQ(f->wakeLock->lockCalls.size(), 0u);
}

/**
 * @tc.name: AlarmRearmFailsLater_Recovered_001
 * @tc.desc: A later re-arm failure only logs; the next event re-arms and deadlines still fire.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, AlarmRearmFailsLater_Recovered_001, Function | SmallTest | Level1)
{
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    // Connect stage timeout path: alarm fires at 12 s.
    f->alarm->failStarts = 1;
    f->Elapse(12000);
    EXPECT_TRUE(results->Has(1, AppOperationResult::TIMEOUT));
    // The wake lock idle deadline could not be armed: the lock is given back at once instead.
    EXPECT_EQ(f->wakeLock->unlockCalls, 1);
    SUCCEED();
}

/**
 * @tc.name: DuplicateReport_OnlyFirst_001
 * @tc.desc: A second report from the application is ignored (ARCH-DEC-010).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, DuplicateReport_OnlyFirst_001, Function | SmallTest | Level1)
{
    SubmitAndConnect(1);
    AppReports(0);
    reinterpret_cast<AppOperationResultStub*>(f->call->sends[0].proxy.GetRefPtr())->OnOperationResult(5);
    f->Drain();
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::OK);
}

/**
 * @tc.name: ResultProxy_RejectsWrongCaller_001
 * @tc.desc: Off the binder thread the calling uid is not the target: the report is answered non-zero
 *           and nothing is forwarded.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, ResultProxy_RejectsWrongCaller_001, Function | SmallTest | Level1)
{
    int32_t got = -1;
    sptr<AppOperationResultStub> proxy = new AppOperationResultStub(20020123, [&got](int32_t c) { got = c; });
    MessageParcel data;
    data.WriteInt32(0);
    MessageParcel reply;
    MessageOption option;
    proxy->OnRemoteRequest(AppOperationResultStub::RESULT_MESSAGE_CODE, data, reply, option);
    EXPECT_EQ(reply.ReadInt32() != 0, true);
    EXPECT_EQ(got, -1);
    // Terminal state also answers non-zero.
    proxy->Invalidate();
    MessageParcel reply2;
    data.WriteInt32(0);
    proxy->OnRemoteRequest(AppOperationResultStub::RESULT_MESSAGE_CODE, data, reply2, option);
    EXPECT_EQ(reply2.ReadInt32() != 0, true);
}

/**
 * @tc.name: Shutdown_ReleasesEverything_001
 * @tc.desc: OnStop: in-flight operations fail, leases/connection are released, tables are empty.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, Shutdown_ReleasesEverything_001, Function | SmallTest | Level1)
{
    SubmitAndConnect(1);
    EXPECT_EQ(runner->Submit(MakeRequest(2), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    runner->Shutdown();
    f->Drain();
    EXPECT_EQ(results->items.size(), 2u);
    EXPECT_EQ(f->report->stops.size(), 1u);
    EXPECT_EQ(f->wakeLock->unlockCalls, 1);
    EXPECT_EQ(f->call->releases.size(), 1u);
    EXPECT_EQ(runner->GetDeadlineCount(), 0u);
    EXPECT_EQ(runner->GetOperationCount(), 0u);
    EXPECT_TRUE(runner->IsStopped());
    EXPECT_EQ(runner->Submit(MakeRequest(3), results->Callback()), AppOperationSubmitStatus::STOPPED);
}

/**
 * @tc.name: Shutdown_KeepsRecordsForReconciliation
 * @tc.desc: At shutdown "stop using" is submitted asynchronously; the persisted record is kept for
 *           the next startup reconciliation (the submission has no confirmation).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, Shutdown_KeepsRecordsForReconciliation, Function | SmallTest | Level1)
{
    SubmitAndConnect();
    ASSERT_EQ(f->store->records_.size(), 1u);
    runner->Shutdown();
    f->Drain();
    ASSERT_EQ(f->report->stops.size(), 1u);
    // The mark may still be on the resource scheduler: its record survives the shutdown.
    ASSERT_EQ(f->store->records_.size(), 1u);
    EXPECT_EQ(f->store->records_[0].pid, PID);
    EXPECT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::FAILED);
}

/**
 * @tc.name: Reconcile_SkipsLiveLease_001
 * @tc.desc: A record whose process already has a live lease is left alone (owned by the lease).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, Reconcile_SkipsLiveLease_001, Function | SmallTest | Level1)
{
    f->store->records_ = {LeaseRecord {20020123, 4321, "com.example.app", 100}};
    int64_t conn = SubmitAndConnect(1);  // acquires the live lease for uid/pid
    runner->PostReconcile();
    f->Drain();
    EXPECT_EQ(f->report->stops.size(), 0u);
    EXPECT_EQ(f->store->records_.size(), 1u);
    f->call->SimulateDisconnect(conn, 0);
    f->Drain();
    EXPECT_EQ(f->report->stops.size(), 1u);
    EXPECT_TRUE(f->store->records_.empty());
}

/**
 * @tc.name: TwoOperations_SameTimeExpiry_001
 * @tc.desc: Two operations expiring at the same instant are both processed by one wake, in order.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, TwoOperations_SameTimeExpiry_001, Function | SmallTest | Level1)
{
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    EXPECT_EQ(runner->Submit(MakeRequest(2), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    f->Elapse(12000);
    EXPECT_EQ(results->items.size(), 2u);
    EXPECT_TRUE(results->Has(1, AppOperationResult::TIMEOUT));
    EXPECT_TRUE(results->Has(2, AppOperationResult::TIMEOUT));
    EXPECT_EQ(runner->GetOperationCount(), 0u);
}

/**
 * @tc.name: SameMillisecondTriggers_AreIndependent_001
 * @tc.desc: Two triggers of the same notification are independent operations with distinct ids.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, SameMillisecondTriggers_AreIndependent_001, Function | SmallTest | Level1)
{
    SubmitAndConnect(1);
    EXPECT_EQ(runner->Submit(MakeRequest(2), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    EXPECT_EQ(f->call->StartCount(), 1u);
    EXPECT_EQ(f->call->SendCount(), 2u);
    reinterpret_cast<AppOperationResultStub*>(f->call->sends[0].proxy.GetRefPtr())->OnOperationResult(0);
    reinterpret_cast<AppOperationResultStub*>(f->call->sends[1].proxy.GetRefPtr())->OnOperationResult(3);
    f->Drain();
    EXPECT_TRUE(results->Has(1, AppOperationResult::OK));
    EXPECT_TRUE(results->Has(2, AppOperationResult::FAILED));
}

/**
 * @tc.name: NullBody_RejectedAtSubmission_001
 * @tc.desc: A request without a message body is rejected at submission: nothing is marshalled as a
 *           null Parcelable and no application is started.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, NullBody_RejectedAtSubmission_001, Function | SmallTest | Level1)
{
    AppOperationRequest request = MakeRequest(1);
    request.body = nullptr;
    EXPECT_EQ(runner->Submit(request, results->Callback()), AppOperationSubmitStatus::INVALID_REQUEST);
    f->Drain();
    EXPECT_EQ(runner->GetOperationCount(), 0u);
    EXPECT_EQ(f->call->StartCount(), 0u);
    EXPECT_TRUE(results->items.empty());
}

/**
 * @tc.name: EmptyMethod_RejectedAtSubmission_001
 * @tc.desc: A request without a method name is rejected at submission: the application's callee
 *           dispatches on the method name, so such a message could never reach a callback.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerTest, EmptyMethod_RejectedAtSubmission_001, Function | SmallTest | Level1)
{
    AppOperationRequest request = MakeRequest(1);
    request.method.clear();
    EXPECT_EQ(runner->Submit(request, results->Callback()), AppOperationSubmitStatus::INVALID_REQUEST);
    f->Drain();
    EXPECT_EQ(runner->GetOperationCount(), 0u);
    EXPECT_EQ(f->call->StartCount(), 0u);
    EXPECT_TRUE(results->items.empty());
}

} // namespace Domain
} // namespace Notification
} // namespace OHOS
