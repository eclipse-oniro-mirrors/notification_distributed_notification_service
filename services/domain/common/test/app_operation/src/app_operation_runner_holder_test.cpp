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

#include "ans_service_errors.h"
#include "app_operation/app_operation_runner_holder.h"

#include "app_operation_test_fakes.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {
namespace Domain {
using namespace Test;

namespace {
/**
 * @brief A manual queue that behaves like the real serial queue when it is reset: what is still
 *        pending is run before the queue goes away (ISerialQueue::Reset drains), and the order in
 *        which the queues are torn down is noted.
 */
class HolderQueue : public ManualQueue {
public:
    HolderQueue(std::string name, std::shared_ptr<std::vector<std::string>> order)
        : name_(std::move(name)), order_(std::move(order))
    {
    }

    void Reset() override
    {
        RunAll();
        order_->push_back(name_);
        ManualQueue::Reset();
    }

private:
    std::string name_;
    std::shared_ptr<std::vector<std::string>> order_;
};

/** @brief The three queues the holder is started with, plus the cross-queue pump the flows need. */
struct HolderQueues {
    std::shared_ptr<std::vector<std::string>> order = std::make_shared<std::vector<std::string>>();
    std::shared_ptr<HolderQueue> runner = std::make_shared<HolderQueue>("runner", order);
    std::shared_ptr<HolderQueue> io = std::make_shared<HolderQueue>("io", order);
    std::shared_ptr<HolderQueue> callback = std::make_shared<HolderQueue>("callback", order);

    void Pump()
    {
        size_t guard = 0;
        while ((runner->Pending() || io->Pending() || callback->Pending()) && guard++ < 1000) {
            runner->RunAll();
            io->RunAll();
            callback->RunAll();
        }
    }
};
} // namespace

/**
 * The process-wide owner of the shared runner: what Start refuses, idempotent Start, and the order
 * Stop tears the runner and queues down in, failing and releasing any in-flight operation.
 */
class AppOperationRunnerHolderTest : public testing::Test {
protected:
    void SetUp() override
    {
        f = std::make_unique<Fixture>();
        results = std::make_shared<Results>();
        queues = std::make_unique<HolderQueues>();
        StopAppOperationRunner();
        queues->order->clear();
    }

    void TearDown() override
    {
        StopAppOperationRunner();
        queues->Pump();
        f->Drain();
    }

    /** @brief Complete ports on the fixture's fakes and the holder queues. */
    AppOperationRunnerPorts MakePorts() const
    {
        AppOperationRunnerPorts ports;
        ports.callAdapter = f->call;
        ports.processQuery = f->query;
        ports.scheduleReport = f->report;
        ports.wakeLock = f->wakeLock;
        ports.clock = f->clock;
        ports.alarm = f->alarm;
        ports.runnerQueue = queues->runner;
        ports.ioQueue = queues->io;
        ports.callbackQueue = queues->callback;
        return ports;
    }

    std::unique_ptr<Fixture> f;
    std::shared_ptr<Results> results;
    std::unique_ptr<HolderQueues> queues;
};

/**
 * @tc.name: GetAppOperationRunner_InitiallyNull_001
 * @tc.desc: Before the service started the runner there is nothing to hand out to a business module.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerHolderTest, GetAppOperationRunner_InitiallyNull_001, Function | SmallTest | Level1)
{
    EXPECT_EQ(GetAppOperationRunner(), nullptr);
    EXPECT_TRUE(queues->order->empty());
}

/**
 * @tc.name: StartAppOperationRunner_NullLeaseStore_Refused_001
 * @tc.desc: Without a lease store the runner cannot guarantee crash reconciliation, so Start
 *           refuses and leaves nothing behind.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerHolderTest, StartAppOperationRunner_NullLeaseStore_Refused_001,
    Function | SmallTest | Level1)
{
    StartAppOperationRunner(MakePorts(), nullptr);
    EXPECT_EQ(GetAppOperationRunner(), nullptr);
    EXPECT_EQ(queues->runner->Pending(), 0u);
    EXPECT_EQ(f->alarm->startCalls.size(), 0u);
    EXPECT_TRUE(f->call->createdConnections.empty());
}

/**
 * @tc.name: StartAppOperationRunner_MissingPort_Refused_001
 * @tc.desc: An incomplete set of ports cannot be assembled into a runner; Start refuses and the
 *           queues are not touched.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerHolderTest, StartAppOperationRunner_MissingPort_Refused_001, Function | SmallTest | Level1)
{
    AppOperationRunnerPorts ports = MakePorts();
    ports.wakeLock = nullptr;
    StartAppOperationRunner(std::move(ports), f->store);
    EXPECT_EQ(GetAppOperationRunner(), nullptr);
    EXPECT_EQ(queues->runner->Pending(), 0u);
    EXPECT_EQ(f->alarm->startCalls.size(), 0u);
    EXPECT_TRUE(queues->order->empty());
}

/**
 * @tc.name: StartAppOperationRunner_CreatesRunnerAndArmsReconcile_001
 * @tc.desc: Start hands out a runner built from the given ports and posts the one-shot startup
 *           reconciliation onto the runner queue; with an empty store nothing is reported.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerHolderTest, StartAppOperationRunner_CreatesRunnerAndArmsReconcile_001,
    Function | SmallTest | Level1)
{
    StartAppOperationRunner(MakePorts(), f->store);
    std::shared_ptr<AppOperationRunner> runner = GetAppOperationRunner();
    ASSERT_NE(runner, nullptr);
    EXPECT_FALSE(runner->IsStopped());
    EXPECT_EQ(queues->runner->Pending(), 1u);
    EXPECT_EQ(f->store->saveCalls, 0);
    queues->Pump();
    EXPECT_EQ(queues->runner->Pending(), 0u);
    EXPECT_EQ(f->report->stops.size(), 0u);
    EXPECT_EQ(runner->GetOperationCount(), 0u);
    EXPECT_TRUE(queues->order->empty());
}

/**
 * @tc.name: StartAppOperationRunner_ReconcilesPersistedRecord_001
 * @tc.desc: A "start using" mark left behind by a crash is given back at startup: the process is
 *           still the same, so "stop using" is reported for it and the record is dropped.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerHolderTest, StartAppOperationRunner_ReconcilesPersistedRecord_001,
    Function | SmallTest | Level1)
{
    f->store->records_ = {LeaseRecord {20020123, 4321, "com.example.app", 100}};
    StartAppOperationRunner(MakePorts(), f->store);
    ASSERT_NE(GetAppOperationRunner(), nullptr);
    queues->Pump();
    ASSERT_EQ(f->report->stops.size(), 1u);
    EXPECT_EQ(f->report->stops[0], std::make_pair(20020123, 4321));
    EXPECT_EQ(f->report->starts.size(), 0u);
    EXPECT_TRUE(f->store->records_.empty());
    EXPECT_EQ(f->call->StartCount(), 0u);
}

/**
 * @tc.name: StartAppOperationRunner_Twice_KeepsFirstRunner_001
 * @tc.desc: Start is idempotent: a second call neither replaces the runner nor posts a second
 *           reconciliation, and the second set of ports is not used.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerHolderTest, StartAppOperationRunner_Twice_KeepsFirstRunner_001,
    Function | SmallTest | Level1)
{
    AppOperationRunnerPorts ports = MakePorts();
    StartAppOperationRunner(ports, f->store);
    std::shared_ptr<AppOperationRunner> first = GetAppOperationRunner();
    ASSERT_NE(first, nullptr);
    size_t pending = queues->runner->Pending();
    ASSERT_EQ(pending, 1u);

    StartAppOperationRunner(std::move(ports), f->store);
    EXPECT_EQ(GetAppOperationRunner(), first);
    EXPECT_EQ(queues->runner->Pending(), pending);
    queues->Pump();
    EXPECT_EQ(f->store->saveCalls, 1);
    EXPECT_EQ(f->report->stops.size(), 0u);
}

/**
 * @tc.name: StopAppOperationRunner_WhenNotStarted_IsNoop_001
 * @tc.desc: Stopping before (or again after) a start does nothing: no queue is torn down.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerHolderTest, StopAppOperationRunner_WhenNotStarted_IsNoop_001, Function | SmallTest | Level1)
{
    StopAppOperationRunner();
    EXPECT_EQ(GetAppOperationRunner(), nullptr);
    EXPECT_TRUE(queues->order->empty());
    EXPECT_EQ(queues->runner->Pending(), 0u);
}

/**
 * @tc.name: StopAppOperationRunner_StopsRunnerAndResetsQueuesInOrder_001
 * @tc.desc: Stop stops the runner synchronously, forgets it, and tears the queues down runner
 *           first, then callback, then IO (the runner queue is the only source of new work).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerHolderTest, StopAppOperationRunner_StopsRunnerAndResetsQueuesInOrder_001,
    Function | SmallTest | Level1)
{
    StartAppOperationRunner(MakePorts(), f->store);
    std::shared_ptr<AppOperationRunner> runner = GetAppOperationRunner();
    ASSERT_NE(runner, nullptr);
    queues->Pump();
    StopAppOperationRunner();
    EXPECT_EQ(GetAppOperationRunner(), nullptr);
    EXPECT_TRUE(runner->IsStopped());
    EXPECT_EQ(runner->GetOperationCount(), 0u);
    ASSERT_EQ(queues->order->size(), 3u);
    EXPECT_EQ((*queues->order)[0], "runner");
    EXPECT_EQ((*queues->order)[1], "callback");
    EXPECT_EQ((*queues->order)[2], "io");
}

/**
 * @tc.name: StopAppOperationRunner_Twice_ResetsQueuesOnce_001
 * @tc.desc: A second Stop finds nothing to stop and tears no queue down again.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerHolderTest, StopAppOperationRunner_Twice_ResetsQueuesOnce_001, Function | SmallTest | Level1)
{
    StartAppOperationRunner(MakePorts(), f->store);
    StopAppOperationRunner();
    ASSERT_EQ(queues->order->size(), 3u);
    StopAppOperationRunner();
    EXPECT_EQ(GetAppOperationRunner(), nullptr);
    EXPECT_EQ(queues->order->size(), 3u);
}

/**
 * @tc.name: StopAppOperationRunner_FailsInFlightOperation_001
 * @tc.desc: An operation that waits for the application when the service stops is failed, its
 *           completion is delivered while the callback queue drains, and the connection and the
 *           running lock are given back while the IO queue drains.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerHolderTest, StopAppOperationRunner_FailsInFlightOperation_001, Function | SmallTest | Level1)
{
    StartAppOperationRunner(MakePorts(), f->store);
    std::shared_ptr<AppOperationRunner> runner = GetAppOperationRunner();
    ASSERT_NE(runner, nullptr);
    queues->Pump();
    EXPECT_EQ(runner->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    queues->Pump();
    ASSERT_EQ(f->call->StartCount(), 1u);
    f->call->SimulateConnect(f->call->createdConnections[0], MakeRemote());
    queues->Pump();
    ASSERT_EQ(f->call->SendCount(), 1u);
    EXPECT_TRUE(results->items.empty());

    StopAppOperationRunner();
    EXPECT_EQ(GetAppOperationRunner(), nullptr);
    EXPECT_TRUE(runner->IsStopped());
    EXPECT_EQ(runner->GetOperationCount(), 0u);
    ASSERT_EQ(results->items.size(), 1u);
    EXPECT_EQ(results->items[0].second, AppOperationResult::FAILED);
    EXPECT_EQ(f->call->releases.size(), 1u);
    EXPECT_EQ(f->wakeLock->unlockCalls, 1);
    EXPECT_EQ(runner->Submit(MakeRequest(2), results->Callback()), AppOperationSubmitStatus::STOPPED);
}

/**
 * @tc.name: StartAppOperationRunner_AfterStop_CreatesFreshRunner_001
 * @tc.desc: A start after a stop builds a new runner on the new ports; the stopped one stays
 *           stopped and still refuses submissions.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AppOperationRunnerHolderTest, StartAppOperationRunner_AfterStop_CreatesFreshRunner_001,
    Function | SmallTest | Level1)
{
    StartAppOperationRunner(MakePorts(), f->store);
    std::shared_ptr<AppOperationRunner> first = GetAppOperationRunner();
    ASSERT_NE(first, nullptr);
    StopAppOperationRunner();

    queues->order->clear();
    StartAppOperationRunner(MakePorts(), f->store);
    std::shared_ptr<AppOperationRunner> second = GetAppOperationRunner();
    ASSERT_NE(second, nullptr);
    EXPECT_NE(second, first);
    EXPECT_TRUE(first->IsStopped());
    EXPECT_FALSE(second->IsStopped());
    EXPECT_EQ(queues->runner->Pending(), 1u);
    queues->Pump();
    EXPECT_EQ(second->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::OK);
    EXPECT_EQ(first->Submit(MakeRequest(1), results->Callback()), AppOperationSubmitStatus::STOPPED);
}

} // namespace Domain
} // namespace Notification
} // namespace OHOS
