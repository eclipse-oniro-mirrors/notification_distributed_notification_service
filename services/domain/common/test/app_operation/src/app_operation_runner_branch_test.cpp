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

#include "errors.h"
#include "ipc_skeleton.h"
#include "ipc_types.h"
#include "json_dump.h"
#include "message_option.h"
#include "message_parcel.h"
#include "nlohmann/json.hpp"

#include "ans_service_errors.h"
#include "app_operation/app_operation_runner.h"

#include "app_operation_test_fakes.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {
namespace Domain {
using namespace Test;

namespace {
/**
 * @brief The owner queue refusing work the way a torn-down ffrt queue does, so the runner's
 *        "queue unavailable" paths can be driven from a test.
 */
class RefusingQueue : public ManualQueue {
public:
    int32_t Post(std::function<void()> task) override
    {
        if (refusePost) {
            return ERR_INVALID_OPERATION;
        }
        return ManualQueue::Post(std::move(task));
    }

    int32_t SyncSubmit(std::function<void()> task) override
    {
        if (refuseSync) {
            return ERR_INVALID_OPERATION;
        }
        return ManualQueue::SyncSubmit(std::move(task));
    }

    bool refusePost {false};
    bool refuseSync {false};
};
} // namespace

/**
 * The acceptance guards, the policy defaults, the degrade branches and the late-event guards that
 * the main flow tests do not reach, plus the result proxy's wire handling and the safe JSON dump.
 */
class AppOperationRunnerBranchTest : public testing::Test {
protected:
    void SetUp() override
    {
        f = std::make_unique<Fixture>();
        results = std::make_shared<Results>();
    }

    void TearDown() override
    {
        if (runner) {
            runner->Shutdown();
            f->Drain();
        }
    }

    /** @brief Creates the runner on the fixture's queues. */
    void CreateRunner()
    {
        runner = AppOperationRunner::Create(f->Deps());
        ASSERT_NE(runner, nullptr);
    }

    /** @brief Creates the runner with the given queue as its owner (runner) queue. */
    void CreateRunnerOn(const std::shared_ptr<ISerialQueue>& queue)
    {
        AppOperationRunner::Deps deps = f->Deps();
        deps.runnerQueue = queue;
        runner = AppOperationRunner::Create(std::move(deps));
        ASSERT_NE(runner, nullptr);
    }

    /** @brief Keeps the run lease unresolved (the pid query keeps failing) until the test says otherwise. */
    void StallRunLease()
    {
        f->query->queryResults.push_back({ERR_INVALID_OPERATION, {}});
        f->query->repeatLastQuery = true;
    }

    std::unique_ptr<Fixture> f;
    std::shared_ptr<AppOperationRunner> runner;
    std::shared_ptr<Results> results;
};

/**
 * @tc.name: Create_MissingDependency_001
 * @tc.desc: Each shared dependency on its own being null makes Create answer nullptr; nothing is
 *           started and no alarm is armed.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, Create_MissingDependency_001, Function | SmallTest | Level1)
{
    AppOperationRunner::Deps deps = f->Deps();
    deps.callAdapter = nullptr;
    EXPECT_EQ(AppOperationRunner::Create(std::move(deps)), nullptr);

    deps = f->Deps();
    deps.processQuery = nullptr;
    EXPECT_EQ(AppOperationRunner::Create(std::move(deps)), nullptr);

    deps = f->Deps();
    deps.scheduleReport = nullptr;
    EXPECT_EQ(AppOperationRunner::Create(std::move(deps)), nullptr);

    deps = f->Deps();
    deps.wakeLock = nullptr;
    EXPECT_EQ(AppOperationRunner::Create(std::move(deps)), nullptr);

    deps = f->Deps();
    deps.clock = nullptr;
    EXPECT_EQ(AppOperationRunner::Create(std::move(deps)), nullptr);

    deps = f->Deps();
    deps.alarm = nullptr;
    EXPECT_EQ(AppOperationRunner::Create(std::move(deps)), nullptr);

    EXPECT_EQ(f->alarm->startCalls.size(), 0u);
    EXPECT_EQ(f->call->StartCount(), 0u);
}

/**
 * @tc.name: Create_MissingQueueOrStore_001
 * @tc.desc: A missing runner/io/callback queue or lease store also makes Create answer nullptr.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, Create_MissingQueueOrStore_001, Function | SmallTest | Level1)
{
    AppOperationRunner::Deps deps = f->Deps();
    deps.runnerQueue = nullptr;
    EXPECT_EQ(AppOperationRunner::Create(std::move(deps)), nullptr);

    deps = f->Deps();
    deps.ioQueue = nullptr;
    EXPECT_EQ(AppOperationRunner::Create(std::move(deps)), nullptr);

    deps = f->Deps();
    deps.callbackQueue = nullptr;
    EXPECT_EQ(AppOperationRunner::Create(std::move(deps)), nullptr);

    deps = f->Deps();
    deps.leaseStore = nullptr;
    EXPECT_EQ(AppOperationRunner::Create(std::move(deps)), nullptr);

    EXPECT_EQ(f->alarm->startCalls.size(), 0u);
}

/**
 * @tc.name: AllocateRequestId_Increments_001
 * @tc.desc: Ids are handed out in increasing order starting at 1, so a body carrying the id can
 *           never collide with an earlier operation on the same runner.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, AllocateRequestId_Increments_001, Function | SmallTest | Level1)
{
    CreateRunner();
    EXPECT_EQ(runner->AllocateRequestId(), 1);
    EXPECT_EQ(runner->AllocateRequestId(), 2);
    EXPECT_EQ(runner->AllocateRequestId(), 3);
}

/**
 * @tc.name: Submit_ZeroRequestId_001
 * @tc.desc: A request id of 0 is rejected at submission: nothing is registered or started.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, Submit_ZeroRequestId_001, Function | SmallTest | Level1)
{
    CreateRunner();
    EXPECT_EQ(runner->Submit(MakeRequest(0), results->Callback()), AppOperationSubmitStatus::INVALID_REQUEST);
    f->Drain();
    EXPECT_EQ(runner->GetOperationCount(), 0u);
    EXPECT_EQ(runner->GetDeadlineCount(), 0u);
    EXPECT_EQ(f->call->StartCount(), 0u);
    EXPECT_TRUE(results->items.empty());
}

/**
 * @tc.name: Submit_NullCallback_001
 * @tc.desc: A request without a completion callback is rejected at submission.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, Submit_NullCallback_001, Function | SmallTest | Level1)
{
    CreateRunner();
    EXPECT_EQ(runner->Submit(MakeRequest(1), nullptr), AppOperationSubmitStatus::INVALID_REQUEST);
    f->Drain();
    EXPECT_EQ(runner->GetOperationCount(), 0u);
    EXPECT_EQ(f->call->StartCount(), 0u);
}

/**
 * @tc.name: Submit_DuplicateRequestId_001
 * @tc.desc: A request id that is already registered is answered with DUPLICATE_REQUEST and the
 *           first operation is left untouched.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, Submit_DuplicateRequestId_001, Function | SmallTest | Level1)
{
    CreateRunner();
    EXPECT_EQ(runner->Submit(MakeRequest(7), results->Callback()), AppOperationSubmitStatus::OK);
    EXPECT_EQ(runner->Submit(MakeRequest(7), results->Callback()), AppOperationSubmitStatus::DUPLICATE_REQUEST);
    f->Drain();
    EXPECT_EQ(runner->GetOperationCount(), 1u);
    EXPECT_EQ(f->call->StartCount(), 1u);
    EXPECT_EQ(f->wakeLock->lockCalls.size(), 1u);
}

/**
 * @tc.name: Submit_OwnerQueueSyncUnavailable_001
 * @tc.desc: When the owner queue cannot run the registration, the submission is answered STOPPED
 *           and no trace of the request is left behind.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, Submit_OwnerQueueSyncUnavailable_001, Function | SmallTest | Level1)
{
    auto queue = std::make_shared<RefusingQueue>();
    queue->refuseSync = true;
    CreateRunnerOn(queue);
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::STOPPED);
    f->Drain();
    EXPECT_EQ(runner->GetOperationCount(), 0u);
    EXPECT_EQ(runner->GetDeadlineCount(), 0u);
    EXPECT_EQ(f->call->StartCount(), 0u);
    EXPECT_TRUE(results->items.empty());
}

/**
 * @tc.name: Submit_OwnerQueuePostUnavailable_001
 * @tc.desc: The registration armed the total deadline, but the preparation could not be posted:
 *           the deadline is cleared again, the request is forgotten and STOPPED is answered.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, Submit_OwnerQueuePostUnavailable_001, Function | SmallTest | Level1)
{
    auto queue = std::make_shared<RefusingQueue>();
    queue->refusePost = true;
    CreateRunnerOn(queue);
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::STOPPED);
    EXPECT_EQ(runner->GetOperationCount(), 0u);
    EXPECT_EQ(runner->GetDeadlineCount(), 0u);
    // The stale wake of the cleared deadline is left armed on purpose (harmless): only the row is gone.
    EXPECT_EQ(f->call->StartCount(), 0u);
    EXPECT_TRUE(results->items.empty());
}

/**
 * @tc.name: Register_NonPositiveTotalTimeout_Defaults_001
 * @tc.desc: A total timeout of 0 or less falls back to the default (14 s) instead of expiring
 *           the operation at once.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, Register_NonPositiveTotalTimeout_Defaults_001, Function | SmallTest | Level1)
{
    CreateRunner();
    AppOperationRequest request = MakeRequest(1);
    request.timeout.totalMs = 0;
    request.timeout.connectNewMs = 60000;
    EXPECT_EQ(runner->Submit(request, results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    f->Elapse(13999);
    EXPECT_TRUE(results->items.empty());
    f->Elapse(1);
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::TIMEOUT);
}

/**
 * @tc.name: Register_NonPositiveConnectTimeout_Defaults_001
 * @tc.desc: A connect timeout of 0 or less falls back to the default (12 s).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, Register_NonPositiveConnectTimeout_Defaults_001, Function | SmallTest | Level1)
{
    CreateRunner();
    AppOperationRequest request = MakeRequest(1);
    request.timeout.connectNewMs = -5;
    request.timeout.totalMs = 60000;
    EXPECT_EQ(runner->Submit(request, results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    f->Elapse(11999);
    EXPECT_TRUE(results->items.empty());
    f->Elapse(1);
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::TIMEOUT);
}

/**
 * @tc.name: Register_NonPositiveProcessTimeout_Defaults_001
 * @tc.desc: A process timeout of 0 or less falls back to the default (10 s) measured from the
 *           dispatch, not from the submission.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, Register_NonPositiveProcessTimeout_Defaults_001, Function | SmallTest | Level1)
{
    CreateRunner();
    AppOperationRequest request = MakeRequest(1);
    request.timeout.processMs = 0;
    request.timeout.totalMs = 60000;
    EXPECT_EQ(runner->Submit(request, results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    f->clock->Advance(5000);
    f->call->SimulateConnect(f->call->createdConnections[0], MakeRemote());
    f->Drain();
    ASSERT_EQ(f->call->SendCount(), 1u);
    f->Elapse(9999);
    EXPECT_TRUE(results->items.empty());
    f->Elapse(1);
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::TIMEOUT);
}

/**
 * @tc.name: Prepare_SuspendPreventionOff_SkipsWakeLock_001
 * @tc.desc: A request that does not ask for suspend protection goes straight for the connection:
 *           the running lock is never taken, and never unlocked at the end either.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, Prepare_SuspendPreventionOff_SkipsWakeLock_001, Function | SmallTest | Level1)
{
    CreateRunner();
    AppOperationRequest request = MakeRequest(1);
    request.keepAlive.preventSuspend = false;
    EXPECT_EQ(runner->Submit(request, results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    EXPECT_EQ(f->wakeLock->lockCalls.size(), 0u);
    EXPECT_EQ(f->call->StartCount(), 1u);
    f->call->SimulateConnect(f->call->createdConnections[0], MakeRemote());
    f->Drain();
    ASSERT_EQ(f->call->SendCount(), 1u);
    reinterpret_cast<AppOperationResultStub*>(f->call->sends[0].proxy.GetRefPtr())->OnOperationResult(0);
    f->Drain();
    EXPECT_TRUE(results->Has(1, AppOperationResult::OK));
    f->Elapse(30000);
    EXPECT_EQ(f->wakeLock->unlockCalls, 0);
    EXPECT_EQ(runner->GetLeaseCount(), 0u);
}

/**
 * @tc.name: Prepare_OperationAlreadyFinished_Ignored_001
 * @tc.desc: Shutdown fails the in-flight operation before its preparation task got to run; the
 *           stale preparation then finds nothing and starts no application.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, Prepare_OperationAlreadyFinished_Ignored_001, Function | SmallTest | Level1)
{
    CreateRunner();
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    runner->Shutdown();
    f->Drain();
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::FAILED);
    EXPECT_EQ(f->call->StartCount(), 0u);
    EXPECT_EQ(f->wakeLock->lockCalls.size(), 0u);
    EXPECT_EQ(runner->GetOperationCount(), 0u);
}

/**
 * @tc.name: WakeLeaseReady_AfterTotalTimeout_Ignored_001
 * @tc.desc: The total deadline ends the operation while the running lock is still being retried;
 *           the late lease answer neither starts an application nor reports a second result.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, WakeLeaseReady_AfterTotalTimeout_Ignored_001, Function | SmallTest | Level1)
{
    CreateRunner();
    f->wakeLock->lockResults = {false, false, false, false};
    f->wakeLock->repeatLastLock = true;
    AppOperationRequest request = MakeRequest(1);
    request.timeout.totalMs = 50;
    EXPECT_EQ(runner->Submit(request, results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    ASSERT_EQ(f->wakeLock->lockCalls.size(), 1u);
    EXPECT_EQ(f->call->StartCount(), 0u);
    f->Elapse(50);
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::TIMEOUT);
    f->Elapse(100);
    f->Elapse(100);
    f->Elapse(100);
    EXPECT_EQ(f->wakeLock->lockCalls.size(), 4u);
    EXPECT_EQ(f->call->StartCount(), 0u);
    EXPECT_EQ(results->items.size(), 1u);
    EXPECT_EQ(runner->GetOperationCount(), 0u);
}

/**
 * @tc.name: ConnectionReady_KeepRunningOff_DispatchesDirectly_001
 * @tc.desc: A request without keep-running skips the pid query, the persistence and the
 *           start-using report, and is dispatched as soon as the connection is up.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, ConnectionReady_KeepRunningOff_DispatchesDirectly_001,
    Function | SmallTest | Level1)
{
    CreateRunner();
    AppOperationRequest request = MakeRequest(1);
    request.keepAlive.keepRunning = false;
    EXPECT_EQ(runner->Submit(request, results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    f->call->SimulateConnect(f->call->createdConnections[0], MakeRemote());
    f->Drain();
    EXPECT_EQ(f->query->queries.size(), 0u);
    EXPECT_EQ(f->report->starts.size(), 0u);
    EXPECT_EQ(f->store->saveCalls, 0);
    ASSERT_EQ(f->call->SendCount(), 1u);
    reinterpret_cast<AppOperationResultStub*>(f->call->sends[0].proxy.GetRefPtr())->OnOperationResult(0);
    f->Drain();
    EXPECT_TRUE(results->Has(1, AppOperationResult::OK));
    f->Elapse(30000);
    EXPECT_EQ(f->report->stops.size(), 0u);
    EXPECT_TRUE(f->store->records_.empty());
}

/**
 * @tc.name: ConnectionDead_NotDispatched_NoRetryLeft_Fails_001
 * @tc.desc: The connection dies before the request was dispatched and no reconnect is left:
 *           the operation fails at once instead of starting a second application.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, ConnectionDead_NotDispatched_NoRetryLeft_Fails_001,
    Function | SmallTest | Level1)
{
    CreateRunner();
    StallRunLease();
    AppOperationRequest request = MakeRequest(1);
    request.retryIfNotDispatched = 0;
    EXPECT_EQ(runner->Submit(request, results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    int64_t conn = f->call->createdConnections[0];
    f->call->SimulateConnect(conn, MakeRemote());
    f->Drain();
    EXPECT_EQ(f->call->SendCount(), 0u);
    f->call->SimulateDisconnect(conn, 0);
    f->Drain();
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::FAILED);
    EXPECT_EQ(f->call->StartCount(), 1u);
    EXPECT_EQ(runner->GetOperationCount(), 0u);
}

/**
 * @tc.name: MessageSent_RemoteDead_NoRetryLeft_Fails_001
 * @tc.desc: The send reports a dead remote and no reconnect is left: FAILED, the mark taken for
 *           the dead process is given back, and no second start is issued.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, MessageSent_RemoteDead_NoRetryLeft_Fails_001, Function | SmallTest | Level1)
{
    CreateRunner();
    f->call->sendResults.push_back(Infra::CallSendStatus::REMOTE_DEAD);
    AppOperationRequest request = MakeRequest(1);
    request.retryIfNotDispatched = 0;
    EXPECT_EQ(runner->Submit(request, results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    f->call->SimulateConnect(f->call->createdConnections[0], MakeRemote());
    f->Drain();
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::FAILED);
    EXPECT_EQ(f->call->StartCount(), 1u);
    ASSERT_EQ(f->call->sends.size(), 1u);
    // ARCH-DEC-040: the last reference to the dead process goes back immediately.
    EXPECT_EQ(f->report->stops.size(), 1u);
    EXPECT_TRUE(f->store->records_.empty());
}

/**
 * @tc.name: MessageSent_OtherFailure_FailsWithoutReconnect_001
 * @tc.desc: A send failure that is not a dead remote fails the operation without reconnecting and
 *           without giving the run lease back: the process may still be alive, so the lease simply
 *           expires on idle like after any other completion.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, MessageSent_OtherFailure_FailsWithoutReconnect_001,
    Function | SmallTest | Level1)
{
    CreateRunner();
    f->call->sendResults.push_back(Infra::CallSendStatus::FAILED);
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    f->call->SimulateConnect(f->call->createdConnections[0], MakeRemote());
    f->Drain();
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::FAILED);
    EXPECT_EQ(f->call->StartCount(), 1u);
    ASSERT_EQ(f->call->sends.size(), 1u);
    EXPECT_EQ(f->report->stops.size(), 0u);
    f->Elapse(30000);
    EXPECT_EQ(f->report->stops.size(), 1u);
    EXPECT_EQ(runner->GetLeaseCount(), 0u);
}

/**
 * @tc.name: RunLeaseHeld_ConnectionChangedMeanwhile_Released_001
 * @tc.desc: The pid query of a connection that already died answers with a real lease: the
 *           reference is given back at once, so the lease can still expire after the retry
 *           completes (no leaked reference keeps the process marked).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, RunLeaseHeld_ConnectionChangedMeanwhile_Released_001,
    Function | SmallTest | Level1)
{
    CreateRunner();
    f->query->queryResults = {
        {ERR_INVALID_OPERATION, {}},
        {ERR_INVALID_OPERATION, {}},
        {ERR_OK, {Infra::ProcessInfo {20020123, 4321, "com.example.app"}}},
    };
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    int64_t first = f->call->createdConnections[0];
    f->call->SimulateConnect(first, MakeRemote());
    f->Drain();
    EXPECT_EQ(f->call->SendCount(), 0u);
    f->call->SimulateDisconnect(first, 0);
    f->Drain();
    EXPECT_EQ(f->call->StartCount(), 2u);
    f->Elapse(100);
    f->Elapse(100);
    EXPECT_EQ(f->query->queries.size(), 3u);
    int64_t second = f->call->createdConnections[1];
    f->call->SimulateConnect(second, MakeRemote());
    f->Drain();
    ASSERT_EQ(f->call->SendCount(), 1u);
    reinterpret_cast<AppOperationResultStub*>(f->call->sends[0].proxy.GetRefPtr())->OnOperationResult(0);
    f->Drain();
    EXPECT_TRUE(results->Has(1, AppOperationResult::OK));
    // With the stale reference leaked the lease would never drop to zero here.
    f->Elapse(30000);
    EXPECT_EQ(f->report->stops.size(), 1u);
    EXPECT_EQ(runner->GetLeaseCount(), 0u);
    EXPECT_EQ(runner->GetConnectionCount(), 0u);
}

/**
 * @tc.name: PostAppResult_UnknownOperation_Ignored_001
 * @tc.desc: A result for an id the runner never registered is dropped on the owner queue.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, PostAppResult_UnknownOperation_Ignored_001, Function | SmallTest | Level1)
{
    CreateRunner();
    runner->PostAppResult(42, 0);
    f->Drain();
    EXPECT_TRUE(results->items.empty());
    EXPECT_EQ(runner->GetOperationCount(), 0u);
}

/**
 * @tc.name: PostAppResult_AfterTerminalState_Ignored_001
 * @tc.desc: A result that arrives after the operation completed does not produce a second
 *           completion.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, PostAppResult_AfterTerminalState_Ignored_001, Function | SmallTest | Level1)
{
    CreateRunner();
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    f->call->SimulateConnect(f->call->createdConnections[0], MakeRemote());
    f->Drain();
    reinterpret_cast<AppOperationResultStub*>(f->call->sends[0].proxy.GetRefPtr())->OnOperationResult(0);
    f->Drain();
    ASSERT_EQ(results->items.size(), 1u);
    runner->PostAppResult(1, 5);
    f->Drain();
    EXPECT_EQ(results->items.size(), 1u);
    EXPECT_TRUE(results->Has(1, AppOperationResult::OK));
}

/**
 * @tc.name: Shutdown_Twice_ReleasesOnce_001
 * @tc.desc: A second Shutdown is a no-op: nothing is released or reported a second time.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, Shutdown_Twice_ReleasesOnce_001, Function | SmallTest | Level1)
{
    CreateRunner();
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    f->Drain();
    f->call->SimulateConnect(f->call->createdConnections[0], MakeRemote());
    f->Drain();
    runner->Shutdown();
    f->Drain();
    ASSERT_EQ(f->call->releases.size(), 1u);
    ASSERT_EQ(results->items.size(), 1u);
    int32_t unlocks = f->wakeLock->unlockCalls;
    size_t stops = f->report->stops.size();
    runner->Shutdown();
    f->Drain();
    EXPECT_EQ(f->call->releases.size(), 1u);
    EXPECT_EQ(f->wakeLock->unlockCalls, unlocks);
    EXPECT_EQ(f->report->stops.size(), stops);
    EXPECT_EQ(results->items.size(), 1u);
    EXPECT_TRUE(runner->IsStopped());
}

/**
 * @tc.name: ResultProxy_UnexpectedMessageCode_001
 * @tc.desc: A message with any code other than the result code is refused with ERR_INVALID_VALUE
 *           before anything is read; the listener is not invoked and nothing is written back.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, ResultProxy_UnexpectedMessageCode_001, Function | SmallTest | Level1)
{
    int32_t got = -1;
    int32_t calls = 0;
    sptr<AppOperationResultStub> proxy = new AppOperationResultStub(20020123, [&got, &calls](int32_t c) {
        got = c;
        calls++;
    });
    MessageParcel data;
    data.WriteInt32(0);
    MessageParcel reply;
    MessageOption option;
    EXPECT_EQ(proxy->OnRemoteRequest(AppOperationResultStub::RESULT_MESSAGE_CODE + 1, data, reply, option),
        static_cast<int32_t>(ERR_INVALID_VALUE));
    EXPECT_EQ(calls, 0);
    EXPECT_EQ(reply.GetDataSize(), 0u);
    EXPECT_TRUE(proxy->IsAccepting());
}

/**
 * @tc.name: ResultProxy_UnreadableResultCode_001
 * @tc.desc: A result message without the int32 result code is answered ERR_INVALID_DATA; the
 *           proxy stays accepting for a well-formed report.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, ResultProxy_UnreadableResultCode_001, Function | SmallTest | Level1)
{
    int32_t calls = 0;
    sptr<AppOperationResultStub> proxy =
        new AppOperationResultStub(20020123, [&calls](int32_t) { calls++; });
    MessageParcel data;  // empty: no result code
    MessageParcel reply;
    MessageOption option;
    EXPECT_EQ(proxy->OnRemoteRequest(AppOperationResultStub::RESULT_MESSAGE_CODE, data, reply, option),
        static_cast<int32_t>(ERR_INVALID_DATA));
    EXPECT_EQ(calls, 0);
    EXPECT_TRUE(proxy->IsAccepting());
}

/**
 * @tc.name: ResultProxy_TargetCaller_Accepted_001
 * @tc.desc: A report whose calling uid equals the expected uid is answered "accepted" and the
 *           result code is handed to the listener unchanged.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, ResultProxy_TargetCaller_Accepted_001, Function | SmallTest | Level1)
{
    int32_t got = -1;
    int32_t calls = 0;
    // Off a binder thread the caller is whatever the IPC skeleton reports; that drives the branch.
    int32_t callingUid = IPCSkeleton::GetCallingAppUid();
    sptr<AppOperationResultStub> proxy = new AppOperationResultStub(callingUid, [&got, &calls](int32_t c) {
        got = c;
        calls++;
    });
    MessageParcel data;
    data.WriteInt32(7);
    MessageParcel reply;
    MessageOption option;
    EXPECT_EQ(proxy->OnRemoteRequest(AppOperationResultStub::RESULT_MESSAGE_CODE, data, reply, option),
        static_cast<int32_t>(ERR_NONE));
    EXPECT_EQ(reply.ReadInt32(), AppOperationResultStub::REPLY_ACCEPTED);
    EXPECT_EQ(got, 7);
    EXPECT_EQ(calls, 1);
    EXPECT_TRUE(proxy->IsAccepting());
}

/**
 * @tc.name: ResultProxy_NoListener_Accepted_001
 * @tc.desc: A proxy without a listener still answers "accepted" to the target caller and simply
 *           drops the code; the in-process report is a no-op as well.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, ResultProxy_NoListener_Accepted_001, Function | SmallTest | Level1)
{
    sptr<AppOperationResultStub> proxy = new AppOperationResultStub(IPCSkeleton::GetCallingAppUid(), nullptr);
    MessageParcel data;
    data.WriteInt32(3);
    MessageParcel reply;
    MessageOption option;
    EXPECT_EQ(proxy->OnRemoteRequest(AppOperationResultStub::RESULT_MESSAGE_CODE, data, reply, option),
        static_cast<int32_t>(ERR_NONE));
    EXPECT_EQ(reply.ReadInt32(), AppOperationResultStub::REPLY_ACCEPTED);
    EXPECT_EQ(proxy->OnOperationResult(3), static_cast<int32_t>(ERR_NONE));
    EXPECT_TRUE(proxy->IsAccepting());
}

/**
 * @tc.name: ResultProxy_Invalidate_Idempotent_001
 * @tc.desc: Invalidating twice keeps answering "stale"; a report in between is never forwarded.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, ResultProxy_Invalidate_Idempotent_001, Function | SmallTest | Level1)
{
    int32_t calls = 0;
    sptr<AppOperationResultStub> proxy =
        new AppOperationResultStub(IPCSkeleton::GetCallingAppUid(), [&calls](int32_t) { calls++; });
    proxy->Invalidate();
    proxy->Invalidate();
    MessageParcel data;
    data.WriteInt32(0);
    MessageParcel reply;
    MessageOption option;
    EXPECT_EQ(proxy->OnRemoteRequest(AppOperationResultStub::RESULT_MESSAGE_CODE, data, reply, option),
        static_cast<int32_t>(ERR_NONE));
    EXPECT_EQ(reply.ReadInt32(), AppOperationResultStub::REPLY_STALE);
    EXPECT_EQ(proxy->OnOperationResult(0), static_cast<int32_t>(ERR_NONE));
    EXPECT_EQ(calls, 0);
    EXPECT_FALSE(proxy->IsAccepting());
}

/**
 * @tc.name: DumpJsonSafely_MalformedUtf8_Replaced_001
 * @tc.desc: Application strings with invalid UTF-8 are dumped with the bad bytes replaced instead
 *           of aborting the service (SEC-J09); the valid parts and the other fields survive.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, DumpJsonSafely_MalformedUtf8_Replaced_001, Function | SmallTest | Level1)
{
    nlohmann::json value;
    value["name"] = std::string("bad\xff\xfeutf");
    value["count"] = 5;
    std::string text = DumpJsonSafely(value);
    EXPECT_NE(text.find("\"count\":5"), std::string::npos);
    EXPECT_NE(text.find("utf"), std::string::npos);
    EXPECT_NE(text.find("\xEF\xBF\xBD"), std::string::npos);
    EXPECT_EQ(text.find('\xFF'), std::string::npos);
}

/**
 * @tc.name: DumpJsonSafely_RoundTrip_001
 * @tc.desc: Well-formed values are dumped compact and parse back to an equal value; an empty
 *           array and an empty object dump to their literal forms.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerBranchTest, DumpJsonSafely_RoundTrip_001, Function | SmallTest | Level1)
{
    nlohmann::json value;
    value["list"] = {1, 2, 3};
    value["nested"]["ok"] = true;
    std::string text = DumpJsonSafely(value);
    EXPECT_EQ(text, R"({"list":[1,2,3],"nested":{"ok":true}})");
    EXPECT_EQ(nlohmann::json::parse(text, nullptr, false), value);
    EXPECT_EQ(DumpJsonSafely(nlohmann::json::array()), "[]");
    EXPECT_EQ(DumpJsonSafely(nlohmann::json::object()), "{}");
}

} // namespace Domain
} // namespace Notification
} // namespace OHOS
