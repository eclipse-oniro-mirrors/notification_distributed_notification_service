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

#include "call_connection_pool.h"
#include "domain_test_fakes.h"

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
Infra::CallStartResult Rejected(int32_t raw)
{
    return {Infra::CallStartStatus::REJECTED, raw};
}
PoolRequest MakeRequest(int64_t holder, const std::string& key = "k")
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

class CallConnectionPoolTest : public testing::Test {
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
        pool->Shutdown();
        rt->Drain();
    }
    void CreatePool()
    {
        pool = std::make_shared<CallConnectionPool>(CallConnectionPool::Deps {call, rt->deadlines, rt->retrier,
            rt->ioQueue}, config);
    }
    /** @brief Acquires for a holder; its events are recorded in order in events[holder]. */
    int64_t Acquire(int64_t holder, const PoolRequest& request, int64_t& readyEntry)
    {
        PoolListener listener;
        listener.onReady = [this, holder, &readyEntry](int64_t entry, const sptr<IRemoteObject>& remote) {
            events[holder].push_back("ready:" + std::to_string(entry));
            readyEntry = entry;
            lastRemote = remote;
        };
        listener.onFailed = [this, holder](int64_t entry, PoolFailure failure) {
            events[holder].push_back(std::string(failure == PoolFailure::TIMEOUT ? "timeout:" : "failed:") +
                std::to_string(entry));
        };
        listener.onDead = [this, holder](int64_t entry, PoolFailure failure) {
            events[holder].push_back(std::string(failure == PoolFailure::TIMEOUT ? "dead-timeout:" : "dead:") +
                std::to_string(entry));
        };
        int64_t entry = pool->Acquire(request, listener);
        rt->Drain();
        return entry;
    }
    int64_t Acquire(int64_t holder, const std::string& key = "k")
    {
        int64_t ready = 0;
        return Acquire(holder, MakeRequest(holder, key), ready);
    }
    void Connect(int64_t conn)
    {
        call->SimulateConnect(conn, MakeRemote());
        rt->Drain();
    }
    std::unique_ptr<TestRuntime> rt;
    std::shared_ptr<FakeCallAdapter> call;
    CallConnectionPool::Config config;
    std::shared_ptr<CallConnectionPool> pool;
    std::map<int64_t, std::vector<std::string>> events;
    sptr<IRemoteObject> lastRemote;
};

/**
 * @tc.name: FirstAcquirerStarts_SecondPiggybacks_BothReady
 * @tc.desc: Same key, two askers while connecting: one start, one connect timeout, both told ready.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, FirstAcquirerStarts_SecondPiggybacks_BothReady, Function | SmallTest | Level1)
{
    int64_t ready = 0;
    PoolListener first;
    first.onReady = [this](int64_t entry, const sptr<IRemoteObject>&) {
        events[1].push_back("ready:" + std::to_string(entry));
    };
    first.onFailed = [this](int64_t entry, PoolFailure failure) {
        events[1].push_back(std::string(failure == PoolFailure::TIMEOUT ? "timeout:" : "failed:") +
            std::to_string(entry));
    };
    int64_t e1 = pool->Acquire(MakeRequest(1), first);
    EXPECT_EQ(call->StartCount(), 0u);
    rt->Drain();
    EXPECT_EQ(call->StartCount(), 1u);
    int64_t e2 = Acquire(2);
    EXPECT_EQ(e1, e2);
    EXPECT_EQ(call->StartCount(), 1u);
    Connect(call->createdConnections[0]);
    EXPECT_EQ(events[1], std::vector<std::string> {"ready:" + std::to_string(e1)});
    EXPECT_EQ(events[2], std::vector<std::string> {"ready:" + std::to_string(e1)});
    EXPECT_NE(lastRemote, nullptr);
    EXPECT_EQ(pool->Size(), 1u);
    (void)ready;
}

/**
 * @tc.name: ReadyEntryIsReused_NoSecondStart
 * @tc.desc: An asker on a ready entry is told ready without a start.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, ReadyEntryIsReused_NoSecondStart, Function | SmallTest | Level1)
{
    int64_t ready = 0;
    int64_t e1 = Acquire(1, MakeRequest(1), ready);
    rt->Drain();
    Connect(call->createdConnections[0]);
    int64_t e2 = Acquire(2);
    EXPECT_EQ(e1, e2);
    EXPECT_EQ(call->StartCount(), 1u);
    EXPECT_EQ(events[2].size(), 1u);
}

/**
 * @tc.name: ConnectTimeout_FailsEveryWaiter_ConnectionsReleased
 * @tc.desc: The entry's connect timeout fails all waiters with TIMEOUT and releases the connection
 *           object at once, so a start that never connects leaves nothing behind (ARCH-DEC-033).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, ConnectTimeout_FailsEveryWaiter_ConnectionsReleased, Function | SmallTest | Level1)
{
    int64_t ready = 0;
    int64_t entry = Acquire(1, MakeRequest(1), ready);
    Acquire(2, MakeRequest(2), ready);
    rt->Drain();
    rt->Elapse(12000);
    EXPECT_EQ(events[1], std::vector<std::string> {"timeout:" + std::to_string(entry)});
    EXPECT_EQ(events[2], std::vector<std::string> {"timeout:" + std::to_string(entry)});
    EXPECT_EQ(pool->Size(), 0u);
    int64_t conn = call->createdConnections[0];
    EXPECT_EQ(call->ReleaseCount(conn), 1u);
    // The adapter has forgotten the object, so a late connect never reaches the pool.
    Connect(conn);
    EXPECT_EQ(call->ReleaseCount(conn), 1u);
    EXPECT_TRUE(events[1].size() == 1u);
}

/**
 * @tc.name: ConnectTimeout_ReleasesEveryStartedConnection
 * @tc.desc: A timeout releases every connection object the entry created, including the resend
 *           attempts that never connected, so nothing lingers in the adapter.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, ConnectTimeout_ReleasesEveryStartedConnection, Function | SmallTest | Level1)
{
    int64_t entry = Acquire(1);
    rt->Elapse(3000);
    rt->Elapse(3000);
    ASSERT_GE(call->createdConnections.size(), 3u);
    rt->Elapse(6000);  // cross the 12 s connect deadline
    EXPECT_EQ(events[1], std::vector<std::string> {"timeout:" + std::to_string(entry)});
    EXPECT_EQ(pool->Size(), 0u);
    for (int64_t conn : call->createdConnections) {
        EXPECT_EQ(call->ReleaseCount(conn), 1u);
    }
}

/**
 * @tc.name: StartRefused_FailsWaiters_AndForgetsTheConnection
 * @tc.desc: A refused start fails the waiters and releases the connection object that will never
 *           connect, so nothing lingers in the adapter.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, StartRefused_FailsWaiters_AndForgetsTheConnection, Function | SmallTest | Level1)
{
    call->startResults.push_back(Rejected(201));
    int64_t entry = Acquire(1);
    ASSERT_EQ(events[1].size(), 1u);
    EXPECT_EQ(events[1][0], "failed:" + std::to_string(entry));
    EXPECT_EQ(pool->Size(), 0u);
    EXPECT_EQ(call->ReleaseCount(call->createdConnections[0]), 1u);
}

/**
 * @tc.name: StartTransient_IsRetriedOnce_WithAFreshConnection
 * @tc.desc: A transient refusal (service not ready) is retried after the interval with its own
 *           connection object; the refused one is released.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, StartTransient_IsRetriedOnce_WithAFreshConnection, Function | SmallTest | Level1)
{
    call->startResults.push_back(Transient(2097300));
    int64_t entry = Acquire(1);
    EXPECT_TRUE(events[1].empty());
    EXPECT_EQ(call->ReleaseCount(call->createdConnections[0]), 1u);
    rt->Elapse(100);
    EXPECT_EQ(call->StartCount(), 2u);
    EXPECT_NE(call->createdConnections[0], call->createdConnections[1]);
    Connect(call->createdConnections[1]);
    EXPECT_EQ(events[1], std::vector<std::string> {"ready:" + std::to_string(entry)});
}

/**
 * @tc.name: StartTransient_Exhausted_Fails
 * @tc.desc: Two transient refusals: the entry fails after the single allowed retry.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, StartTransient_Exhausted_Fails, Function | SmallTest | Level1)
{
    call->startResults.push_back(Transient(56));
    call->repeatLastStart = true;
    int64_t entry = Acquire(1);
    EXPECT_TRUE(events[1].empty());
    rt->Elapse(100);
    EXPECT_EQ(call->StartCount(), 2u);
    EXPECT_EQ(events[1], std::vector<std::string> {"failed:" + std::to_string(entry)});
}

/**
 * @tc.name: ResendWhileConnecting_ExtrasAreReleased
 * @tc.desc: While still connecting the start is re-issued every interval (OPEN-025); the first
 *           connect wins, later ones are released.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, ResendWhileConnecting_ExtrasAreReleased, Function | SmallTest | Level1)
{
    int64_t ready = 0;
    Acquire(1, MakeRequest(1), ready);
    rt->Drain();
    EXPECT_EQ(call->StartCount(), 1u);
    rt->Elapse(3000);
    EXPECT_EQ(call->StartCount(), 2u);
    rt->Elapse(3000);
    EXPECT_EQ(call->StartCount(), 3u);
    Connect(call->createdConnections[0]);
    EXPECT_EQ(events[1].size(), 1u);
    int64_t extra = call->createdConnections[2];
    Connect(extra);
    EXPECT_EQ(call->ReleaseCount(extra), 1u);
    EXPECT_EQ(pool->Size(), 1u);
    rt->Elapse(6000);
    EXPECT_EQ(call->StartCount(), 3u);
}

/**
 * @tc.name: NullRemoteOnReadyEntry_ExtraIsReleased_EntrySurvives
 * @tc.desc: A resend's connection that reports no stub after the entry is ready is released; the
 *           ready entry and its holders are untouched.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, NullRemoteOnReadyEntry_ExtraIsReleased_EntrySurvives, Function | SmallTest | Level1)
{
    int64_t entry = Acquire(1);
    rt->Elapse(3000);  // a resend creates a second connection object for the entry
    ASSERT_EQ(call->createdConnections.size(), 2u);
    Connect(call->createdConnections[0]);
    ASSERT_EQ(events[1].size(), 1u);
    int64_t extra = call->createdConnections[1];
    call->SimulateConnect(extra, nullptr);
    rt->Drain();
    EXPECT_EQ(call->ReleaseCount(extra), 1u);
    EXPECT_EQ(pool->Size(), 1u);
    EXPECT_EQ(events[1].size(), 1u);
    pool->Release(entry, 1);
}

/**
 * @tc.name: NullRemoteOnFirstConnect_ReleasesAndFails
 * @tc.desc: A connect without a stub releases the connection once and fails the entry.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, NullRemoteOnFirstConnect_ReleasesAndFails, Function | SmallTest | Level1)
{
    int64_t ready = 0;
    int64_t entry = Acquire(1, MakeRequest(1), ready);
    int64_t conn = call->createdConnections[0];
    call->SimulateConnect(conn, nullptr);
    rt->Drain();
    EXPECT_EQ(call->ReleaseCount(conn), 1u);
    EXPECT_EQ(events[1], std::vector<std::string> {"failed:" + std::to_string(entry)});
    EXPECT_EQ(pool->Size(), 0u);
}

/**
 * @tc.name: DisconnectWhileConnecting_FailsAtOnce
 * @tc.desc: A disconnect reported while still connecting fails the entry at once (ARCH-DEC-032):
 *           reason 0 is FAILED, reason 2 is TIMEOUT.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, DisconnectWhileConnecting_FailsAtOnce, Function | SmallTest | Level1)
{
    int64_t e1 = Acquire(1);
    call->SimulateDisconnect(call->createdConnections.back(), 0);
    rt->Drain();
    EXPECT_EQ(events[1], std::vector<std::string> {"failed:" + std::to_string(e1)});
    EXPECT_EQ(pool->Size(), 0u);
    int64_t e2 = Acquire(2);
    call->SimulateDisconnect(call->createdConnections.back(), 2);
    rt->Drain();
    EXPECT_EQ(events[2], std::vector<std::string> {"timeout:" + std::to_string(e2)});
}

/**
 * @tc.name: DisconnectOfReadyConnection_DeadsEveryHolder
 * @tc.desc: The live connection's disconnect kills the entry for all holders.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, DisconnectOfReadyConnection_DeadsEveryHolder, Function | SmallTest | Level1)
{
    int64_t entry = Acquire(1);
    Acquire(2);
    int64_t conn = call->createdConnections[0];
    Connect(conn);
    call->SimulateDisconnect(conn, 1);
    rt->Drain();
    EXPECT_EQ(events[1],
        (std::vector<std::string> {"ready:" + std::to_string(entry), "dead:" + std::to_string(entry)}));
    EXPECT_EQ(events[2].size(), 2u);
    EXPECT_EQ(pool->Size(), 0u);
    EXPECT_EQ(call->ReleaseCount(conn), 1u);
}

/**
 * @tc.name: DisconnectAfterOwnRelease_IsIgnored
 * @tc.desc: The disconnect that follows the pool's own ReleaseCall is ignored (ARCH-DEC-038).
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, DisconnectAfterOwnRelease_IsIgnored, Function | SmallTest | Level1)
{
    int64_t entry = Acquire(1);
    int64_t conn = call->createdConnections[0];
    Connect(conn);
    pool->Release(entry, 1);
    // Idle expiry with only the owner queue run: the entry is releasing (ReleaseCall still on IO).
    rt->clock->Advance(IDLE_MS);
    rt->alarm->Fire();
    rt->engineQueue->RunAll();
    call->SimulateDisconnect(conn, 0);
    rt->Drain();
    EXPECT_EQ(events[1].size(), 1u);
    EXPECT_EQ(call->ReleaseCount(conn), 1u);
    EXPECT_EQ(pool->Size(), 0u);
}

/**
 * @tc.name: LastRelease_KeepsThenReleases
 * @tc.desc: The last holder leaving starts the idle countdown; on expiry ReleaseCall is issued.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, LastRelease_KeepsThenReleases, Function | SmallTest | Level1)
{
    int64_t entry = Acquire(1);
    int64_t conn = call->createdConnections[0];
    Connect(conn);
    pool->Release(entry, 1);
    rt->Elapse(IDLE_MS - 1);
    EXPECT_EQ(call->ReleaseCount(conn), 0u);
    rt->Elapse(1);
    EXPECT_EQ(call->ReleaseCount(conn), 1u);
    EXPECT_EQ(pool->Size(), 0u);
}

/**
 * @tc.name: HolderDuringIdle_CancelsRelease
 * @tc.desc: A new holder during the idle time keeps the connection.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, HolderDuringIdle_CancelsRelease, Function | SmallTest | Level1)
{
    int64_t entry = Acquire(1);
    int64_t conn = call->createdConnections[0];
    Connect(conn);
    pool->Release(entry, 1);
    rt->Elapse(1000);
    Acquire(2);
    rt->Elapse(IDLE_MS);
    EXPECT_EQ(call->ReleaseCount(conn), 0u);
    EXPECT_EQ(pool->Size(), 1u);
    pool->Release(entry, 2);
}

/**
 * @tc.name: HoldWhenIdleFalse_ReleasesAtOnce
 * @tc.desc: With holdWhenIdle=false the connection is released as soon as the last holder leaves.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, HoldWhenIdleFalse_ReleasesAtOnce, Function | SmallTest | Level1)
{
    PoolRequest request = MakeRequest(1);
    request.holdWhenIdle = false;
    int64_t ready = 0;
    int64_t entry = Acquire(1, request, ready);
    int64_t conn = call->createdConnections[0];
    Connect(conn);
    pool->Release(entry, 1);
    rt->Drain();
    EXPECT_EQ(call->ReleaseCount(conn), 1u);
}

/**
 * @tc.name: AllWaitersLeaveWhileConnecting_AbandonsSilently
 * @tc.desc: When nobody waits for a connecting entry any more it is abandoned without events; its
 *           late connect is released.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, AllWaitersLeaveWhileConnecting_AbandonsSilently, Function | SmallTest | Level1)
{
    int64_t entry = Acquire(1);
    Acquire(2);
    pool->Release(entry, 1);
    pool->Release(entry, 2);
    EXPECT_EQ(pool->Size(), 0u);
    EXPECT_TRUE(events[1].empty());
    EXPECT_TRUE(events[2].empty());
    Connect(call->createdConnections[0]);
    // The pool releases the pending connection when it abandons the entry and, defensively, the
    // connection the late connect reports (the adapter treats the second release as a no-op), so
    // the contract here is "released, not dropped", not an exact call count.
    EXPECT_GE(call->ReleaseCount(call->createdConnections[0]), 1u);
}

/**
 * @tc.name: ReleaseRetriedThenGivesUp_EntryRemovedAnyway
 * @tc.desc: A refused ReleaseCall is retried three times; the entry is removed regardless.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, ReleaseRetriedThenGivesUp_EntryRemovedAnyway, Function | SmallTest | Level1)
{
    call->releaseResults = {false, false, false, false};
    call->repeatLastRelease = true;
    int64_t entry = Acquire(1);
    int64_t conn = call->createdConnections[0];
    Connect(conn);
    pool->Release(entry, 1);
    rt->Elapse(IDLE_MS);
    EXPECT_EQ(call->ReleaseCount(conn), 1u);
    rt->Elapse(100);
    rt->Elapse(100);
    rt->Elapse(100);
    EXPECT_EQ(call->ReleaseCount(conn), 4u);
    EXPECT_EQ(pool->Size(), 0u);
}

/**
 * @tc.name: SendRemoteDead_SenderFirst_ThenOthersDead
 * @tc.desc: A send that reports the remote dead: the sender hears REMOTE_DEAD first and may acquire a
 *           fresh connection at once; the other holders then hear onDead.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, SendRemoteDead_SenderFirst_ThenOthersDead, Function | SmallTest | Level1)
{
    int64_t entry = Acquire(1);
    Acquire(2);
    Connect(call->createdConnections[0]);
    call->sendResults.push_back(Infra::CallSendStatus::REMOTE_DEAD);
    std::vector<Infra::CallSendStatus> results;
    int64_t fresh = CallConnectionPool::INVALID_ENTRY;
    pool->Send(entry, std::make_shared<MessageParcel>(), true,
        [this, &results, &fresh](int64_t sent, Infra::CallSendStatus status) {
            results.push_back(status);
            if (status == Infra::CallSendStatus::REMOTE_DEAD) {
                pool->Release(sent, 1);
                fresh = pool->Acquire(MakeRequest(1), PoolListener {});
            }
        });
    rt->Drain();
    ASSERT_EQ(results.size(), 1u);
    EXPECT_EQ(results[0], Infra::CallSendStatus::REMOTE_DEAD);
    EXPECT_NE(fresh, entry);  // a fresh entry, not the dead one
    EXPECT_EQ(events[1], std::vector<std::string> {"ready:" + std::to_string(entry)});
    EXPECT_EQ(events[2],
        (std::vector<std::string> {"ready:" + std::to_string(entry), "dead:" + std::to_string(entry)}));
    EXPECT_EQ(call->ReleaseCount(call->createdConnections[0]), 1u);
}

/**
 * @tc.name: SendSent_AndSendOnMissingEntry
 * @tc.desc: A send on a ready entry reports SENT; a send on an unknown entry reports FAILED at once.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, SendSent_AndSendOnMissingEntry, Function | SmallTest | Level1)
{
    int64_t entry = Acquire(1);
    Connect(call->createdConnections[0]);
    std::vector<Infra::CallSendStatus> results;
    pool->Send(entry, std::make_shared<MessageParcel>(), true, [&results](int64_t, Infra::CallSendStatus s) {
        results.push_back(s);
    });
    rt->Drain();
    ASSERT_EQ(results.size(), 1u);
    EXPECT_EQ(results[0], Infra::CallSendStatus::SENT);
    EXPECT_EQ(call->SendCount(), 1u);
    EXPECT_TRUE(call->asyncFlags[0]);
    pool->Send(999, std::make_shared<MessageParcel>(), true, [&results](int64_t, Infra::CallSendStatus s) {
        results.push_back(s);
    });
    ASSERT_EQ(results.size(), 2u);
    EXPECT_EQ(results[1], Infra::CallSendStatus::FAILED);
}

/**
 * @tc.name: SendDead_ReconnectKeepsKeyMapping
 * @tc.desc: A REMOTE_DEAD send lets the sender release the dead entry and acquire a fresh one from
 *           inside the result callback; destroying the old entry must not remove the new key mapping.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, SendDead_ReconnectKeepsKeyMapping, Function | SmallTest | Level1)
{
    int64_t entry = Acquire(1);
    Connect(call->createdConnections.back());
    call->sendResults.push_back(Infra::CallSendStatus::REMOTE_DEAD);
    int64_t reconnected = 0;
    pool->Send(entry, std::make_shared<MessageParcel>(), true,
        [this, &reconnected](int64_t sentEntry, Infra::CallSendStatus status) {
            EXPECT_EQ(status, Infra::CallSendStatus::REMOTE_DEAD);
            pool->Release(sentEntry, 1);
            reconnected = pool->Acquire(MakeRequest(1), PoolListener {});
        });
    rt->Drain();
    ASSERT_NE(reconnected, 0);
    // The key still maps to the entry created from the callback: no third connection is started.
    EXPECT_EQ(pool->Acquire(MakeRequest(2), PoolListener {}), reconnected);
    EXPECT_EQ(call->StartCount(), 2u);
}

/**
 * @tc.name: Capacity_EvictsLeastRecentlyUsedIdle
 * @tc.desc: A full pool releases the idle entry used least recently before creating a new one.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, Capacity_EvictsLeastRecentlyUsedIdle, Function | SmallTest | Level1)
{
    config.maxEntries = 2;
    CreatePool();
    int64_t a = Acquire(1, "a");
    Connect(call->createdConnections.back());
    int64_t connA = call->createdConnections.back();
    pool->Release(a, 1);
    rt->clock->Advance(1000);
    int64_t b = Acquire(2, "b");
    Connect(call->createdConnections.back());
    pool->Release(b, 2);
    EXPECT_EQ(pool->Size(), 2u);
    EXPECT_TRUE(call->releases.empty());
    rt->clock->Advance(1000);
    int64_t c = Acquire(3, "c");
    EXPECT_EQ(call->ReleaseCount(connA), 1u);  // "a" was used least recently
    EXPECT_EQ(pool->Size(), 2u);                // "a" releasing counts as absent
    (void)c;
}

/**
 * @tc.name: Capacity_AllHeld_SoftExceeds
 * @tc.desc: With every entry held the pool grows beyond the cap rather than failing a request.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, Capacity_AllHeld_SoftExceeds, Function | SmallTest | Level1)
{
    config.maxEntries = 1;
    CreatePool();
    Acquire(1, "a");
    Acquire(2, "b");
    rt->Drain();
    EXPECT_EQ(call->StartCount(), 2u);
    EXPECT_TRUE(call->releases.empty());
    EXPECT_EQ(pool->Size(), 2u);
}

/**
 * @tc.name: OptionsAndTarget_ArePassedThrough
 * @tc.desc: The start carries the request's target and call options unchanged.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, OptionsAndTarget_ArePassedThrough, Function | SmallTest | Level1)
{
    PoolRequest request = MakeRequest(1);
    request.options.silent = true;
    request.options.promotePriority = true;
    int64_t ready = 0;
    Acquire(1, request, ready);
    rt->Drain();
    ASSERT_EQ(call->starts.size(), 1u);
    EXPECT_EQ(call->starts[0].target.bundleName, "com.example.app");
    EXPECT_EQ(call->starts[0].target.userId, 100);
    EXPECT_TRUE(call->starts[0].options.silent);
    EXPECT_TRUE(call->starts[0].options.promotePriority);
    EXPECT_FALSE(call->starts[0].options.visible);
}

/**
 * @tc.name: Shutdown_ReleasesEverything_AndRefusesWork
 * @tc.desc: Shutdown releases every connection, including one still connecting, and accepts no more.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(CallConnectionPoolTest, Shutdown_ReleasesEverything_AndRefusesWork, Function | SmallTest | Level1)
{
    int64_t live = Acquire(1, "a");
    Connect(call->createdConnections[0]);
    int64_t pending = Acquire(2, "b");
    (void)live;
    (void)pending;
    pool->Shutdown();
    rt->Drain();
    EXPECT_EQ(call->releases.size(), 2u);
    EXPECT_EQ(pool->Size(), 0u);
    EXPECT_EQ(events[1], std::vector<std::string> {"ready:" + std::to_string(live)});
    EXPECT_TRUE(events[2].empty());
    EXPECT_EQ(pool->Acquire(MakeRequest(3), PoolListener {}), CallConnectionPool::INVALID_ENTRY);
}

} // namespace Domain
} // namespace Notification
} // namespace OHOS
