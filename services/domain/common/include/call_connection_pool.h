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

#ifndef ANS_DOMAIN_COMMON_CALL_CONNECTION_POOL_H
#define ANS_DOMAIN_COMMON_CALL_CONNECTION_POOL_H

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "call_adapter.h"
#include "deadline_table.h"
#include "domain_ports.h"
#include "retrier.h"

namespace OHOS {
class MessageParcel;
} // namespace OHOS

namespace OHOS::Notification::Domain {
/** How a connection ended for the people holding it. */
enum class PoolFailure : int32_t {
    FAILED = 0,
    TIMEOUT = 1,
};

/** What a caller wants from the pool. */
struct PoolRequest {
    /** Opaque identity of the pooled connection: same key, same connection. */
    std::string key;
    /** Opaque identity of the caller, unique among the holders of one entry. */
    int64_t holderId {0};
    Infra::CallTarget target;
    Infra::CallOptions options;
    int64_t connectTimeoutMs {12000};
    int64_t idleTtlMs {30000};
    /** false: release the connection as soon as the last holder leaves instead of keeping it. */
    bool holdWhenIdle {true};
};

/** Events of the entries a caller holds or waits for. Invoked on the owner queue. */
struct PoolListener {
    /** The connection is established; the callee stub is remote. Once per holder. */
    std::function<void(int64_t entry, const sptr<IRemoteObject>& remote)> onReady;
    /** The connection never became ready, or died while still connecting. */
    std::function<void(int64_t entry, PoolFailure)> onFailed;
    /** A ready connection died: the remote process is gone or terminated. */
    std::function<void(int64_t entry, PoolFailure)> onDead;
};

/**
 * @brief Pooled ability-manager "call" connections (ARCH-DEC-021/032/033/038, OPEN-021/025).
 *
 * One entry per key: the first connects, later ones wait (one start, one timeout, one failure for
 * all); holders reference-count it and the last to leave starts the idle time.
 *
 * Lifecycle guarantees:
 * - Nothing leaks: an orphaned connect and a refused start are released at once (ARCH-DEC-033).
 * - Each start uses its own connection object: a resend while connecting (OPEN-025) never wins.
 * - A disconnect while connecting fails the entry at once (ARCH-DEC-032); ours is ignored.
 * - Capacity is a soft cap: evict the least recently used idle entry, never fail a request.
 *
 * Threading: all methods on the owner queue; the ability manager's callbacks are posted onto it.
 */
class CallConnectionPool : public std::enable_shared_from_this<CallConnectionPool> {
public:
    struct Config {
        int32_t startMaxRetries {1};
        int64_t startRetryIntervalMs {100};
        int64_t resendIntervalMs {3000};
        int32_t releaseMaxRetries {3};
        int64_t releaseRetryIntervalMs {100};
        size_t maxEntries {32};
    };

    struct Deps {
        std::shared_ptr<Infra::ICallAdapter> call;
        std::shared_ptr<DeadlineTable> deadlines;
        std::shared_ptr<Retrier> retrier;
        std::shared_ptr<ISerialQueue> ioQueue;
    };

    static constexpr int64_t INVALID_ENTRY = 0;
    using SendCallback = std::function<void(int64_t entry, Infra::CallSendStatus status)>;

    CallConnectionPool(Deps deps, Config config);

    /**
     * @brief Joins the connection for request.key, starting one when none is usable.
     * @return The entry id, or INVALID_ENTRY when the pool is shut down.
     */
    int64_t Acquire(const PoolRequest& request, PoolListener listener);

    /** @brief The holder leaves the entry; the last one starts the idle countdown. Unknown ids are fine. */
    void Release(int64_t entry, int64_t holderId);

    /**
     * @brief Sends a message to the entry's callee stub. A REMOTE_DEAD answer is reported to onResult
     * first, so the sender may resend at once; every other holder then hears onDead.
     */
    void Send(int64_t entry, std::shared_ptr<MessageParcel> data, bool async, SendCallback onResult);

    /** @brief Releases every connection and accepts no more work; listeners hear nothing. */
    void Shutdown();

    size_t Size() const
    {
        return entries_.size();
    }

private:
    enum class EntryState { CONNECTING, READY, RELEASING };

    struct Holder {
        int64_t id {0};
        PoolListener listener;
        bool ready {false};
    };

    struct Entry {
        int64_t id {0};
        std::string key;
        Infra::CallTarget target;
        Infra::CallOptions options;
        EntryState state {EntryState::CONNECTING};
        sptr<IRemoteObject> remote;
        int64_t remoteConnId {0};
        std::vector<int64_t> connIds;
        int32_t refCount {0};
        std::vector<Holder> holders;
        int64_t lastUsedMs {0};
        int64_t idleTtlMs {30000};
        bool holdWhenIdle {true};
        bool startIssued {false};
        int32_t startAttempts {0};
        int64_t connectDeadlineId {DeadlineTable::INVALID_ID};
        int64_t resendDeadlineId {DeadlineTable::INVALID_ID};
        int64_t startRetryId {DeadlineTable::INVALID_ID};
        int64_t idleDeadlineId {DeadlineTable::INVALID_ID};
        int64_t releaseRetryId {Retrier::INVALID_ID};
    };

    // start flow
    void StartApp(const std::shared_ptr<Entry>& entry, int32_t attempt);
    void OnStartResult(int64_t entryId, int64_t connectionId, Infra::CallStartResult result);
    void OnStartRetryTimer(int64_t entryId);
    void ScheduleResend(const std::shared_ptr<Entry>& entry);
    void OnResendTimer(int64_t entryId);
    void ForgetConnection(const std::shared_ptr<Entry>& entry, int64_t connectionId);

    // ability manager callbacks (posted from its binder threads)
    void PostConnectDone(int64_t connectionId, sptr<IRemoteObject> remote);
    void PostDisconnectDone(int64_t connectionId, int32_t reasonCode);
    void OnConnectDone(int64_t connectionId, const sptr<IRemoteObject>& remote);
    void OnConnectTimeout(int64_t entryId);
    void OnDisconnectDone(int64_t connectionId, int32_t reasonCode);

    // sending
    void OnSendResult(int64_t entryId, Infra::CallSendStatus status, const SendCallback& onResult);

    // holders and lifecycle
    void AddHolder(const std::shared_ptr<Entry>& entry, const PoolRequest& request, PoolListener listener);
    void DeliverReady(int64_t entryId, int64_t holderId, const sptr<IRemoteObject>& remote);
    void DestroyEntry(const std::shared_ptr<Entry>& entry, bool dead, PoolFailure failure);
    void EraseKeyMapping(const std::shared_ptr<Entry>& entry);
    void ScheduleIdle(const std::shared_ptr<Entry>& entry);
    void OnConnectionIdle(int64_t entryId);
    void BeginRelease(const std::shared_ptr<Entry>& entry);
    void OnReleaseDone(int64_t entryId, int32_t err);
    void ReleaseOrphan(int64_t connectionId);
    void CancelEntryDeadlines(const std::shared_ptr<Entry>& entry);
    void EraseEntry(const std::shared_ptr<Entry>& entry);
    size_t LiveEntryCount() const;
    bool EvictLruIdleEntry();

    std::shared_ptr<Entry> GetEntry(int64_t entryId) const;
    std::shared_ptr<Entry> EntryForConnection(int64_t connectionId) const;

    Deps deps_;
    Config config_;
    bool stopped_ {false};
    int64_t nextId_ {1};
    std::map<int64_t, std::shared_ptr<Entry>> entries_;
    std::map<std::string, int64_t> keyToEntry_;
    std::map<int64_t, int64_t> connToEntry_;
};
} // namespace OHOS::Notification::Domain
#endif  // ANS_DOMAIN_COMMON_CALL_CONNECTION_POOL_H
