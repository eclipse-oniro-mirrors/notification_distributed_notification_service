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

#include "call_connection_pool.h"

#include <algorithm>
#include <cinttypes>
#include <utility>

#include "ans_log_wrapper.h"
#include "message_parcel.h"

namespace OHOS::Notification::Domain {
namespace {
/** Ability manager disconnect reason meaning "connect timeout"; only prelaunch produces it. */
constexpr int32_t DISCONNECT_REASON_TIMEOUT = 2;
} // namespace

CallConnectionPool::CallConnectionPool(Deps deps, Config config) : deps_(std::move(deps)), config_(config)
{
}

int64_t CallConnectionPool::Acquire(const PoolRequest& request, PoolListener listener)
{
    if (stopped_) {
        return INVALID_ENTRY;
    }
    std::shared_ptr<Entry> entry;
    auto kit = keyToEntry_.find(request.key);
    if (kit != keyToEntry_.end()) {
        entry = GetEntry(kit->second);
    }
    if (entry && entry->state == EntryState::READY) {
        // Reuse: the holder is told asynchronously, after it already has the entry id.
        int64_t entryId = entry->id;
        sptr<IRemoteObject> remote = entry->remote;
        AddHolder(entry, request, std::move(listener));
        std::weak_ptr<CallConnectionPool> weak = shared_from_this();
        deps_.deadlines->Post([weak, entryId, remote, holderId = request.holderId]() {
            if (auto self = weak.lock()) {
                self->DeliverReady(entryId, holderId, remote);
            }
        });
        return entryId;
    }
    if (entry && entry->state == EntryState::CONNECTING) {
        // Piggy-back on the in-flight start; the entry's connect timeout covers all waiters.
        AddHolder(entry, request, std::move(listener));
        return entry->id;
    }
    // Capacity: a full pool evicts the idle entry used least recently. A pool whose entries are all
    // still held is allowed to exceed the cap: failing a request would be worse than one entry more.
    if (config_.maxEntries > 0 && LiveEntryCount() >= config_.maxEntries && !EvictLruIdleEntry()) {
        ANS_LOGW("connection pool at cap %{public}zu with no idle entry, exceeding soft limit",
            config_.maxEntries);
    }
    // No entry, or one being released (which counts as absent): start a fresh connection.
    entry = std::make_shared<Entry>();
    entry->id = nextId_++;
    entry->key = request.key;
    entry->target = request.target;
    entry->options = request.options;
    entry->idleTtlMs = request.idleTtlMs;
    entry->holdWhenIdle = request.holdWhenIdle;
    entries_[entry->id] = entry;
    keyToEntry_[request.key] = entry->id;
    AddHolder(entry, request, std::move(listener));
    bool alarmArmed = true;
    std::weak_ptr<CallConnectionPool> weak = shared_from_this();
    int64_t entryId = entry->id;
    entry->connectDeadlineId = deps_.deadlines->Schedule(request.connectTimeoutMs, [weak, entryId]() {
        if (auto self = weak.lock()) {
            self->OnConnectTimeout(entryId);
        }
    }, alarmArmed);
    if (entry->connectDeadlineId == DeadlineTable::INVALID_ID) {
        // Later deadlines never fail to arm per design; if it still happens the callers' own limits stand.
        ANS_LOGE("connect deadline could not be armed for entry %{public}" PRId64, entryId);
    }
    StartApp(entry, 0);
    return entryId;
}

void CallConnectionPool::AddHolder(const std::shared_ptr<Entry>& entry, const PoolRequest& request,
    PoolListener listener)
{
    entry->refCount++;
    entry->holders.push_back(Holder {request.holderId, std::move(listener), false});
    entry->lastUsedMs = deps_.deadlines->NowMs();
    deps_.deadlines->Clear(entry->idleDeadlineId);
}

void CallConnectionPool::DeliverReady(int64_t entryId, int64_t holderId, const sptr<IRemoteObject>& remote)
{
    std::shared_ptr<Entry> entry = GetEntry(entryId);
    if (!entry) {
        return;
    }
    for (Holder& holder : entry->holders) {
        if (holder.id == holderId && !holder.ready) {
            holder.ready = true;
            holder.listener.onReady(entryId, remote);
            return;
        }
    }
}

void CallConnectionPool::Release(int64_t entryId, int64_t holderId)
{
    std::shared_ptr<Entry> entry = GetEntry(entryId);
    if (!entry) {
        return;
    }
    auto it = std::find_if(entry->holders.begin(), entry->holders.end(),
        [holderId](const Holder& h) { return h.id == holderId; });
    if (it == entry->holders.end()) {
        return;
    }
    entry->holders.erase(it);
    entry->refCount = std::max(0, entry->refCount - 1);
    if (entry->refCount > 0) {
        return;
    }
    if (entry->state == EntryState::READY) {
        if (entry->holdWhenIdle) {
            ScheduleIdle(entry);
        } else {
            BeginRelease(entry);
        }
    } else if (entry->state == EntryState::CONNECTING) {
        // Nobody waits for this connection any more: abandon it (a late connect is released).
        DestroyEntry(entry, false, PoolFailure::FAILED);
    }
}

void CallConnectionPool::StartApp(const std::shared_ptr<Entry>& entry, int32_t attempt)
{
    std::shared_ptr<Infra::ICallAdapter> adapter = deps_.call;
    std::shared_ptr<DeadlineTable> deadlines = deps_.deadlines;
    std::weak_ptr<CallConnectionPool> weak = shared_from_this();
    int64_t connectionId = adapter->CreateConnection(
        [weak](int64_t connId, sptr<IRemoteObject> remote) {
            if (auto self = weak.lock()) {
                self->PostConnectDone(connId, remote);
            }
        },
        [weak](int64_t connId, int32_t reason) {
            if (auto self = weak.lock()) {
                self->PostDisconnectDone(connId, reason);
            }
        });
    if (connectionId <= 0) {
        ANS_LOGE("failed to create connection object for entry %{public}" PRId64, entry->id);
        DestroyEntry(entry, false, PoolFailure::FAILED);
        return;
    }
    entry->connIds.push_back(connectionId);
    entry->startAttempts = attempt + 1;
    connToEntry_[connectionId] = entry->id;
    Infra::CallTarget callTarget = entry->target;
    Infra::CallOptions options = entry->options;
    int64_t entryId = entry->id;
    deps_.ioQueue->Post([adapter, deadlines, callTarget, connectionId, entryId, options, weak]() {
        Infra::CallStartResult result = adapter->StartAbilityByCall(callTarget, connectionId, options);
        deadlines->Post([weak, entryId, connectionId, result]() {
            if (auto self = weak.lock()) {
                self->OnStartResult(entryId, connectionId, result);
            }
        });
    });
}

void CallConnectionPool::OnStartResult(int64_t entryId, int64_t connectionId, Infra::CallStartResult result)
{
    std::shared_ptr<Entry> entry = GetEntry(entryId);
    if (!entry) {
        // Entry gone: an accepted start may still connect; released as an orphan (ARCH-DEC-033).
        if (result.status != Infra::CallStartStatus::ACCEPTED) {
            ReleaseOrphan(connectionId);
        }
        return;
    }
    if (result.status != Infra::CallStartStatus::ACCEPTED && entry->remote != nullptr) {
        // The callee stub already arrived for this entry; trust it over the contradictory code.
        ANS_LOGW("start returned %{public}d but entry %{public}" PRId64 " is already connected", result.rawCode,
            entryId);
        return;
    }
    if (result.status == Infra::CallStartStatus::ACCEPTED) {
        entry->startIssued = true;
        ScheduleResend(entry);
        return;
    }
    ForgetConnection(entry, connectionId);
    if (result.status == Infra::CallStartStatus::TRANSIENT_FAILURE &&
        entry->startAttempts <= config_.startMaxRetries) {
        ANS_LOGW("start by call returned transient %{public}d, attempt %{public}d", result.rawCode,
            entry->startAttempts);
        bool alarmArmed = true;
        std::weak_ptr<CallConnectionPool> weak = shared_from_this();
        entry->startRetryId = deps_.deadlines->Schedule(config_.startRetryIntervalMs, [weak, entryId]() {
            if (auto self = weak.lock()) {
                self->OnStartRetryTimer(entryId);
            }
        }, alarmArmed);
        if (entry->startRetryId == DeadlineTable::INVALID_ID) {
            DestroyEntry(entry, false, PoolFailure::FAILED);
        }
        return;
    }
    ANS_LOGE("start by call failed %{public}d, failing entry %{public}" PRId64, result.rawCode, entryId);
    DestroyEntry(entry, false, PoolFailure::FAILED);
}

void CallConnectionPool::OnStartRetryTimer(int64_t entryId)
{
    std::shared_ptr<Entry> entry = GetEntry(entryId);
    if (!entry) {
        return;
    }
    entry->startRetryId = DeadlineTable::INVALID_ID;
    if (entry->state != EntryState::CONNECTING) {
        return;
    }
    StartApp(entry, entry->startAttempts);
}

void CallConnectionPool::ScheduleResend(const std::shared_ptr<Entry>& entry)
{
    if (entry->resendDeadlineId != DeadlineTable::INVALID_ID || entry->state == EntryState::READY) {
        return;
    }
    // OPEN-025: while connecting, re-issue the start every few seconds with a fresh connection.
    bool alarmArmed = true;
    std::weak_ptr<CallConnectionPool> weak = shared_from_this();
    int64_t entryId = entry->id;
    entry->resendDeadlineId = deps_.deadlines->Schedule(config_.resendIntervalMs, [weak, entryId]() {
        if (auto self = weak.lock()) {
            self->OnResendTimer(entryId);
        }
    }, alarmArmed);
}

void CallConnectionPool::OnResendTimer(int64_t entryId)
{
    std::shared_ptr<Entry> entry = GetEntry(entryId);
    if (!entry) {
        return;
    }
    entry->resendDeadlineId = DeadlineTable::INVALID_ID;
    if (entry->state != EntryState::CONNECTING || !entry->startIssued) {
        return;
    }
    ANS_LOGI("entry %{public}" PRId64 " still connecting, re-issuing start (OPEN-025)", entryId);
    StartApp(entry, entry->startAttempts);
}

void CallConnectionPool::ForgetConnection(const std::shared_ptr<Entry>& entry, int64_t connectionId)
{
    connToEntry_.erase(connectionId);
    entry->connIds.erase(std::remove(entry->connIds.begin(), entry->connIds.end(), connectionId),
        entry->connIds.end());
    ReleaseOrphan(connectionId);
}

void CallConnectionPool::PostConnectDone(int64_t connectionId, sptr<IRemoteObject> remote)
{
    std::weak_ptr<CallConnectionPool> weak = shared_from_this();
    deps_.deadlines->Post([weak, connectionId, remote]() {
        if (auto self = weak.lock()) {
            self->OnConnectDone(connectionId, remote);
        }
    });
}

void CallConnectionPool::PostDisconnectDone(int64_t connectionId, int32_t reasonCode)
{
    std::weak_ptr<CallConnectionPool> weak = shared_from_this();
    deps_.deadlines->Post([weak, connectionId, reasonCode]() {
        if (auto self = weak.lock()) {
            self->OnDisconnectDone(connectionId, reasonCode);
        }
    });
}

void CallConnectionPool::OnConnectDone(int64_t connectionId, const sptr<IRemoteObject>& remote)
{
    std::shared_ptr<Entry> entry = EntryForConnection(connectionId);
    if (!entry) {
        // Late or unknown: a connection that was established must be released, not dropped.
        ANS_LOGI("connect done for unknown connection %{public}" PRId64 ", releasing", connectionId);
        ReleaseOrphan(connectionId);
        return;
    }
    if (entry->state == EntryState::RELEASING || entry->remote != nullptr) {
        // Extra (resend or late attempt) or already given up: keep the first, release this one.
        ANS_LOGI("extra connection %{public}" PRId64 " for entry %{public}" PRId64 ", releasing", connectionId,
            entry->id);
        ForgetConnection(entry, connectionId);
        return;
    }
    if (remote == nullptr) {
        // Defensive: the ability manager does not actually report a null stub, but release anyway.
        ANS_LOGE("connect done with null remote for entry %{public}" PRId64, entry->id);
        ForgetConnection(entry, connectionId);
        DestroyEntry(entry, false, PoolFailure::FAILED);
        return;
    }
    deps_.deadlines->Clear(entry->connectDeadlineId);
    deps_.deadlines->Clear(entry->resendDeadlineId);
    deps_.deadlines->Clear(entry->startRetryId);
    entry->state = EntryState::READY;
    entry->remote = remote;
    entry->remoteConnId = connectionId;
    entry->lastUsedMs = deps_.deadlines->NowMs();
    ANS_LOGI("entry %{public}" PRId64 " connected via %{public}" PRId64, entry->id, connectionId);
    std::vector<Holder> holders = entry->holders;
    for (const Holder& holder : holders) {
        DeliverReady(entry->id, holder.id, remote);
    }
}

void CallConnectionPool::OnConnectTimeout(int64_t entryId)
{
    std::shared_ptr<Entry> entry = GetEntry(entryId);
    if (!entry) {
        return;
    }
    entry->connectDeadlineId = DeadlineTable::INVALID_ID;
    if (entry->state != EntryState::CONNECTING) {
        return;
    }
    // The start is in flight and cannot be revoked; a late connect is released as an orphan.
    ANS_LOGW("connection timeout for entry %{public}" PRId64, entryId);
    DestroyEntry(entry, false, PoolFailure::TIMEOUT);
}

void CallConnectionPool::OnDisconnectDone(int64_t connectionId, int32_t reasonCode)
{
    std::shared_ptr<Entry> entry = EntryForConnection(connectionId);
    if (!entry) {
        // Engine-initiated release or already forgotten: expected (ARCH-DEC-038).
        return;
    }
    connToEntry_.erase(connectionId);
    if (entry->state == EntryState::RELEASING) {
        // Expected follow-up of our own ReleaseCall: not a process death (ARCH-DEC-038).
        return;
    }
    if (entry->state == EntryState::CONNECTING) {
        // While connecting, all connection objects are pending, so a disconnect means the target
        // died mid-start: fail at once. Reason 2 is the connect timeout (ARCH-DEC-032).
        ANS_LOGW("connection %{public}" PRId64 " of connecting entry %{public}" PRId64 " disconnected, reason "
            "%{public}d", connectionId, entry->id, reasonCode);
        DestroyEntry(entry, false, reasonCode == DISCONNECT_REASON_TIMEOUT ? PoolFailure::TIMEOUT
                                                                            : PoolFailure::FAILED);
        return;
    }
    if (connectionId != entry->remoteConnId) {
        // An extra or already-released connection: expected, nothing to do.
        return;
    }
    ANS_LOGW("live connection %{public}" PRId64 " of entry %{public}" PRId64 " disconnected, reason %{public}d",
        connectionId, entry->id, reasonCode);
    DestroyEntry(entry, true,
        reasonCode == DISCONNECT_REASON_TIMEOUT ? PoolFailure::TIMEOUT : PoolFailure::FAILED);
}

void CallConnectionPool::Send(int64_t entryId, std::shared_ptr<MessageParcel> data, bool async, SendCallback onResult)
{
    std::shared_ptr<Entry> entry = GetEntry(entryId);
    if (!entry || entry->state != EntryState::READY || entry->remote == nullptr) {
        onResult(entryId, Infra::CallSendStatus::FAILED);
        return;
    }
    std::shared_ptr<Infra::ICallAdapter> adapter = deps_.call;
    std::shared_ptr<DeadlineTable> deadlines = deps_.deadlines;
    sptr<IRemoteObject> remote = entry->remote;
    std::weak_ptr<CallConnectionPool> weak = shared_from_this();
    deps_.ioQueue->Post([adapter, deadlines, remote, data, async, entryId, onResult, weak]() {
        Infra::CallSendStatus status = adapter->SendToCallee(remote, *data, async);
        deadlines->Post([weak, entryId, status, onResult]() {
            if (auto self = weak.lock()) {
                self->OnSendResult(entryId, status, onResult);
            }
        });
    });
}

void CallConnectionPool::OnSendResult(int64_t entryId, Infra::CallSendStatus status, const SendCallback& onResult)
{
    if (status != Infra::CallSendStatus::REMOTE_DEAD) {
        onResult(entryId, status);
        return;
    }
    std::shared_ptr<Entry> entry = GetEntry(entryId);
    if (!entry || entry->state != EntryState::READY) {
        onResult(entryId, status);
        return;
    }
    // Detach first so the sender may get a fresh connection at once; the message never arrived.
    entry->state = EntryState::RELEASING;
    EraseKeyMapping(entry);
    CancelEntryDeadlines(entry);
    onResult(entryId, status);
    // Everybody else then learns that the connection is gone.
    DestroyEntry(entry, true, PoolFailure::FAILED);
}

void CallConnectionPool::DestroyEntry(const std::shared_ptr<Entry>& entry, bool dead, PoolFailure failure)
{
    // Detach first, so a listener that asks for the same key at once gets a fresh entry.
    entry->state = EntryState::RELEASING;
    EraseKeyMapping(entry);
    CancelEntryDeadlines(entry);
    std::vector<Holder> holders = entry->holders;
    entry->refCount = 0;
    entry->holders.clear();
    // Release every connection object, not just the established one: starts must not linger.
    for (int64_t connId : entry->connIds) {
        ReleaseOrphan(connId);
    }
    int64_t entryId = entry->id;
    EraseEntry(entry);
    ANS_LOGI("entry %{public}" PRId64 " removed (%{public}s, %{public}d)", entryId, dead ? "dead" : "failed",
        static_cast<int32_t>(failure));
    for (const Holder& holder : holders) {
        if (dead) {
            holder.listener.onDead(entryId, failure);
        } else {
            holder.listener.onFailed(entryId, failure);
        }
    }
}

void CallConnectionPool::ScheduleIdle(const std::shared_ptr<Entry>& entry)
{
    if (entry->idleDeadlineId != DeadlineTable::INVALID_ID) {
        return;
    }
    bool alarmArmed = true;
    std::weak_ptr<CallConnectionPool> weak = shared_from_this();
    int64_t entryId = entry->id;
    entry->idleDeadlineId = deps_.deadlines->Schedule(std::max<int64_t>(0, entry->idleTtlMs), [weak, entryId]() {
        if (auto self = weak.lock()) {
            self->OnConnectionIdle(entryId);
        }
    }, alarmArmed);
    if (entry->idleDeadlineId == DeadlineTable::INVALID_ID) {
        BeginRelease(entry);
    }
}

void CallConnectionPool::OnConnectionIdle(int64_t entryId)
{
    std::shared_ptr<Entry> entry = GetEntry(entryId);
    if (!entry) {
        return;
    }
    entry->idleDeadlineId = DeadlineTable::INVALID_ID;
    if (entry->refCount != 0 || entry->state != EntryState::READY) {
        return;
    }
    BeginRelease(entry);
}

void CallConnectionPool::BeginRelease(const std::shared_ptr<Entry>& entry)
{
    if (entry->state == EntryState::RELEASING) {
        return;
    }
    entry->state = EntryState::RELEASING;
    // A releasing entry counts as absent for new requests: they create a fresh one under the same key.
    EraseKeyMapping(entry);
    CancelEntryDeadlines(entry);
    for (int64_t connId : entry->connIds) {
        if (connId != entry->remoteConnId) {
            ReleaseOrphan(connId);
        }
    }
    if (entry->remoteConnId == 0) {
        EraseEntry(entry);
        return;
    }
    std::shared_ptr<Infra::ICallAdapter> adapter = deps_.call;
    int64_t connId = entry->remoteConnId;
    auto action = [adapter, connId]() -> int32_t { return adapter->ReleaseCall(connId) ? Retrier::OK : 1; };
    std::vector<int64_t> intervals(static_cast<size_t>(std::max(0, config_.releaseMaxRetries)),
        config_.releaseRetryIntervalMs);
    std::weak_ptr<CallConnectionPool> weak = shared_from_this();
    int64_t entryId = entry->id;
    entry->releaseRetryId = deps_.retrier->Start("releaseCall", action, [weak, entryId](int32_t err) {
        if (auto self = weak.lock()) {
            self->OnReleaseDone(entryId, err);
        }
    }, std::move(intervals), [](int32_t r) { return r != Retrier::OK; });
}

void CallConnectionPool::OnReleaseDone(int64_t entryId, int32_t err)
{
    std::shared_ptr<Entry> entry = GetEntry(entryId);
    if (entry) {
        entry->releaseRetryId = Retrier::INVALID_ID;
        EraseEntry(entry);
    }
    if (err != Retrier::OK) {
        // Give up; the entry is removed regardless. The ability manager cleans up on process death.
        ANS_LOGW("release call failed %{public}d after retries, entry removed anyway", err);
    }
}

void CallConnectionPool::ReleaseOrphan(int64_t connectionId)
{
    if (connectionId <= 0) {
        return;
    }
    connToEntry_.erase(connectionId);
    std::shared_ptr<Infra::ICallAdapter> adapter = deps_.call;
    deps_.ioQueue->Post([adapter, connectionId]() {
        adapter->ReleaseCall(connectionId);
    });
}

void CallConnectionPool::CancelEntryDeadlines(const std::shared_ptr<Entry>& entry)
{
    deps_.deadlines->Clear(entry->connectDeadlineId);
    deps_.deadlines->Clear(entry->resendDeadlineId);
    deps_.deadlines->Clear(entry->idleDeadlineId);
    deps_.deadlines->Clear(entry->startRetryId);
    deps_.retrier->Cancel(entry->releaseRetryId);
}

void CallConnectionPool::EraseKeyMapping(const std::shared_ptr<Entry>& entry)
{
    auto it = keyToEntry_.find(entry->key);
    if (it != keyToEntry_.end() && it->second == entry->id) {
        keyToEntry_.erase(it);
    }
}

void CallConnectionPool::EraseEntry(const std::shared_ptr<Entry>& entry)
{
    for (int64_t connId : entry->connIds) {
        connToEntry_.erase(connId);
    }
    entries_.erase(entry->id);
}

size_t CallConnectionPool::LiveEntryCount() const
{
    size_t count = 0;
    for (const auto& kv : entries_) {
        if (kv.second->state != EntryState::RELEASING) {
            count++;
        }
    }
    return count;
}

bool CallConnectionPool::EvictLruIdleEntry()
{
    std::shared_ptr<Entry> lru;
    for (const auto& kv : entries_) {
        const std::shared_ptr<Entry>& candidate = kv.second;
        if (candidate->state == EntryState::READY && candidate->refCount == 0 &&
            (!lru || candidate->lastUsedMs < lru->lastUsedMs)) {
            lru = candidate;
        }
    }
    if (!lru) {
        return false;
    }
    ANS_LOGI("connection pool full, evicting idle entry %{public}" PRId64, lru->id);
    BeginRelease(lru);
    return true;
}

void CallConnectionPool::Shutdown()
{
    if (stopped_) {
        return;
    }
    stopped_ = true;
    for (auto& kv : entries_) {
        CancelEntryDeadlines(kv.second);
        // connIds contains the live connection as well; each one is released exactly once.
        for (int64_t connId : kv.second->connIds) {
            ReleaseOrphan(connId);
        }
    }
    entries_.clear();
    keyToEntry_.clear();
    connToEntry_.clear();
}

std::shared_ptr<CallConnectionPool::Entry> CallConnectionPool::GetEntry(int64_t entryId) const
{
    auto it = entries_.find(entryId);
    return it == entries_.end() ? nullptr : it->second;
}

std::shared_ptr<CallConnectionPool::Entry> CallConnectionPool::EntryForConnection(int64_t connectionId) const
{
    auto it = connToEntry_.find(connectionId);
    if (it == connToEntry_.end()) {
        return nullptr;
    }
    return GetEntry(it->second);
}
} // namespace OHOS::Notification::Domain
