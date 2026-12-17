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

#ifndef BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_DOMAIN_COMMON_TEST_DOMAIN_TEST_FAKES_H
#define BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_DOMAIN_COMMON_TEST_DOMAIN_TEST_FAKES_H

#include <algorithm>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "iremote_broker.h"
#include "iremote_object.h"
#include "iremote_stub.h"
#include "message_option.h"
#include "message_parcel.h"
#include "parcel.h"
#include "string_ex.h"

#include "call_adapter.h"
#include "deadline_table.h"
#include "lease_manager.h"
#include "process_query_adapter.h"
#include "retrier.h"
#include "schedule_report_adapter.h"
#include "domain_ports.h"
#include "wake_lock_adapter.h"

namespace OHOS::Notification::Domain::Test {
/** @brief Clock the test dials. */
class FakeClock : public IClock {
public:
    int64_t NowMs() const override
    {
        return now_;
    }
    void Advance(int64_t ms)
    {
        now_ += ms;
    }

private:
    int64_t now_ {1000};
};

/**
 * @brief Alarm the test fires: Start records the delay, Fire runs the handler as a real wake-up.
 */
class FakeAlarm : public IAlarm {
public:
    void SetHandler(Handler handler) override
    {
        handler_ = std::move(handler);
    }
    bool Start(int64_t delayMs) override
    {
        startCalls.push_back(delayMs);
        if (failStarts > 0) {
            failStarts--;
            // A failed start leaves no pending wake: do not keep a stale armed state.
            armed = false;
            return false;
        }
        armed = true;
        return true;
    }
    void Cancel() override
    {
        armed = false;
        cancelCalls++;
    }
    void Fire()
    {
        armed = false;
        if (handler_) {
            handler_();
        }
    }
    Handler handler_;
    std::vector<int64_t> startCalls;
    int32_t cancelCalls {0};
    int32_t failStarts {0};
    bool armed {false};
};

/**
 * @brief Serial queue the test drains: RunAll runs until nothing is left; SyncSubmit runs inline.
 */
class ManualQueue : public ISerialQueue {
public:
    int32_t Post(std::function<void()> task) override
    {
        tasks_.emplace_back(std::move(task));
        return 0;
    }
    int32_t PostDelayed(std::function<void()> task, int64_t delayMs, const std::string& name) override
    {
        // Delayed tasks are run by the alarm in tests; keep them for inspection.
        delayed_.emplace_back(std::make_pair(delayMs, std::move(task)));
        return 0;
    }
    int32_t SyncSubmit(std::function<void()> task) override
    {
        task();
        return 0;
    }
    void Reset() override
    {
        tasks_.clear();
    }
    void RunAll()
    {
        size_t guard = 0;
        while (!tasks_.empty() && guard++ < 100000) {
            std::function<void()> task = std::move(tasks_.front());
            tasks_.pop_front();
            task();
        }
    }
    size_t Pending()
    {
        return tasks_.size();
    }

private:
    std::deque<std::function<void()>> tasks_;
    std::vector<std::pair<int64_t, std::function<void()>>> delayed_;
};

/**
 * @brief A Parcelable body the fakes read back by default; a test installs its own reader.
 */
class FakeBody : public Parcelable {
public:
    FakeBody() = default;
    FakeBody(int64_t id, std::string tag) : id_(id), tag_(std::move(tag)) {}

    bool Marshalling(Parcel& parcel) const override
    {
        return parcel.WriteInt64(id_) && parcel.WriteString(tag_);
    }

    static FakeBody* Unmarshalling(Parcel& parcel)
    {
        std::unique_ptr<FakeBody> body = std::make_unique<FakeBody>();
        if (!parcel.ReadInt64(body->id_) || !parcel.ReadString(body->tag_)) {
            return nullptr;
        }
        return body.release();
    }

    int64_t id_ {0};
    std::string tag_;
};

/** @brief Records the Call channel and lets the test simulate ability manager callbacks. */
class FakeCallAdapter : public Infra::ICallAdapter {
public:
    struct SendRecord {
        std::string method;
        /** The Parcelable body that followed the method name; null when there was none or it misparsed. */
        std::shared_ptr<Parcelable> body;
        /** The result channel that followed the body; null when the message carried none. */
        sptr<IRemoteObject> proxy;
    };
    struct StartRecord {
        Infra::CallTarget target;
        int64_t connectionId;
        Infra::CallOptions options;
    };

    int64_t CreateConnection(ConnectCallback onConnect, DisconnectCallback onDisconnect) override
    {
        int64_t id = ++nextId_;
        connects_[id] = std::move(onConnect);
        disconnects_[id] = std::move(onDisconnect);
        createdConnections.push_back(id);
        return id;
    }
    Infra::CallStartResult StartAbilityByCall(const Infra::CallTarget& target, int64_t connectionId,
        const Infra::CallOptions& options) override
    {
        starts.push_back(StartRecord {target, connectionId, options});
        Infra::CallStartResult result;
        if (startResults.empty()) {
            result.status = Infra::CallStartStatus::ACCEPTED;
            return result;
        }
        result = startResults.front();
        if (startResults.size() > 1 || !repeatLastStart) {
            startResults.erase(startResults.begin());
        }
        return result;
    }
    bool ReleaseCall(int64_t connectionId) override
    {
        releases.push_back(connectionId);
        // A released connection is forgotten: later connects/disconnects never reach the pool.
        connects_.erase(connectionId);
        disconnects_.erase(connectionId);
        if (releaseResults.empty()) {
            return true;
        }
        bool r = releaseResults.front();
        if (releaseResults.size() > 1 || !repeatLastRelease) {
            releaseResults.erase(releaseResults.begin());
        }
        return r;
    }
    Infra::CallSendStatus SendToCallee(const sptr<IRemoteObject>& remote, MessageParcel& data, bool async) override
    {
        if (beforeSend) {
            auto hook = std::move(beforeSend);
            beforeSend = nullptr;
            hook();
        }
        // Read back the wire layout the caller wrote: the method name, then the body (the int32
        // "present" flag is consumed by ReadParcelable), then the result channel.
        SendRecord record;
        record.method = Str16ToStr8(data.ReadString16());
        record.body = readBody(data);
        record.proxy = data.ReadRemoteObject();
        sends.push_back(record);
        asyncFlags.push_back(async);
        if (sendResults.empty()) {
            return Infra::CallSendStatus::SENT;
        }
        Infra::CallSendStatus result = sendResults.front();
        if (sendResults.size() > 1 || !repeatLastSend) {
            sendResults.erase(sendResults.begin());
        }
        return result;
    }
    /** @brief Simulates the ability manager's OnAbilityConnectDone for a connection. */
    void SimulateConnect(int64_t connectionId, const sptr<IRemoteObject>& remote)
    {
        auto it = connects_.find(connectionId);
        if (it != connects_.end()) {
            it->second(connectionId, remote);
        }
    }
    /** @brief Simulates the ability manager's OnAbilityDisconnectDone for a connection. */
    void SimulateDisconnect(int64_t connectionId, int32_t reason)
    {
        auto it = disconnects_.find(connectionId);
        if (it != disconnects_.end()) {
            it->second(connectionId, reason);
        }
    }
    size_t StartCount()
    {
        return starts.size();
    }
    size_t SendCount()
    {
        return sends.size();
    }
    size_t ReleaseCount(int64_t connectionId)
    {
        return static_cast<size_t>(std::count(releases.begin(), releases.end(), connectionId));
    }

    /** @brief How SendToCallee turns the first field of a message back into a body. */
    using BodyReader = std::function<std::shared_ptr<Parcelable>(MessageParcel&)>;
    BodyReader readBody {[](MessageParcel& parcel) {
        return std::shared_ptr<Parcelable>(parcel.ReadParcelable<FakeBody>());
    }};

    std::vector<Infra::CallStartResult> startResults;
    std::vector<Infra::CallSendStatus> sendResults;
    std::vector<bool> releaseResults;
    /** @brief One-shot hook run at the start of the next SendToCallee, before the result is returned. */
    std::function<void()> beforeSend;
    bool repeatLastStart {false};
    bool repeatLastSend {false};
    bool repeatLastRelease {false};
    std::vector<int64_t> createdConnections;
    std::vector<StartRecord> starts;
    std::vector<int64_t> releases;
    std::vector<SendRecord> sends;
    std::vector<bool> asyncFlags;

private:
    int64_t nextId_ {0};
    std::map<int64_t, ConnectCallback> connects_;
    std::map<int64_t, DisconnectCallback> disconnects_;
};

/** @brief Configurable process lookup: scripts (error code, processes) answers for appmgr and keeps the
 *  ability manager's running records by element name. */
class FakeProcessQuery : public Infra::IProcessQueryAdapter {
public:
    /** @brief One running ability or extension as the ability manager would report it. */
    struct ElementRecord {
        std::string abilityName;
        int32_t uid;
        int32_t pid;
        std::string processName;
        int32_t appIndex {-1};
    };

    ErrCode QueryRunningProcesses(const std::string& bundleName, int32_t userId,
        std::vector<Infra::ProcessInfo>& processes) override
    {
        queries.push_back(std::make_pair(bundleName, userId));
        if (queryResults.empty()) {
            processes = processes_;
            return ERR_OK;
        }
        auto result = queryResults.front();
        if (queryResults.size() > 1 || !repeatLastQuery) {
            queryResults.erase(queryResults.begin());
        }
        processes = result.second;
        return result.first;
    }

    ErrCode QueryAbilityProcess(const Infra::ElementTarget& target, Infra::ProcessInfo& process) override
    {
        abilityQueries.push_back(target.abilityName);
        ErrCode err = FindElement(abilities_, target, process);
        if (err == ERR_OK && process.pid > 0) {
            process.processType = 0;  // AppExecFwk::ProcessType::NORMAL
        }
        return err;
    }

    ErrCode QueryExtensionProcess(const Infra::ElementTarget& target, Infra::ProcessInfo& process) override
    {
        extensionQueries.push_back(target.abilityName);
        ErrCode err = FindElement(extensions_, target, process);
        if (err == ERR_OK && process.pid > 0) {
            process.processType = 1;  // AppExecFwk::ProcessType::EXTENSION
        }
        return err;
    }

    /** The answer once the scripted results are exhausted (or immediately when none is scripted). */
    std::vector<Infra::ProcessInfo> processes_ {Infra::ProcessInfo {20020123, 4321, "com.example.app"}};
    std::vector<std::pair<ErrCode, std::vector<Infra::ProcessInfo>>> queryResults;
    bool repeatLastQuery {false};
    std::vector<std::pair<std::string, int32_t>> queries;
    /** @brief Running UIAbility / ExtensionAbility records; a record answers only its own uid. */
    std::vector<ElementRecord> abilities_;
    std::vector<ElementRecord> extensions_;
    /** @brief What both element queries answer; ERR_OK lets the records decide. */
    ErrCode elementQueryError {ERR_OK};
    std::vector<std::string> abilityQueries;
    std::vector<std::string> extensionQueries;

private:
    ErrCode FindElement(const std::vector<ElementRecord>& records, const Infra::ElementTarget& target,
        Infra::ProcessInfo& process)
    {
        process = Infra::ProcessInfo {};
        if (elementQueryError != ERR_OK) {
            return elementQueryError;
        }
        for (const ElementRecord& record : records) {
            if (record.abilityName != target.abilityName || record.uid != target.uid) {
                continue;
            }
            if (target.appIndex >= 0 && record.appIndex >= 0 && record.appIndex != target.appIndex) {
                continue;
            }
            process = Infra::ProcessInfo {record.uid, record.pid, record.processName, record.appIndex};
            break;
        }
        return ERR_OK;
    }
};

/** @brief Records the resource schedule events the domain submits. */
class FakeScheduleReport : public Infra::IScheduleReportAdapter {
public:
    void ReportSaControlApp(Infra::SaControlAppStatus status, const Infra::SaControlAppInfo& info) override
    {
        if (status == Infra::SaControlAppStatus::START) {
            starts.push_back(std::make_pair(info.uid, info.pid));
            startInfos.push_back(info);
            return;
        }
        stops.push_back(std::make_pair(info.uid, info.pid));
        stopInfos.push_back(info);
    }
    std::vector<std::pair<int32_t, int32_t>> starts;
    std::vector<std::pair<int32_t, int32_t>> stops;
    std::vector<Infra::SaControlAppInfo> startInfos;
    std::vector<Infra::SaControlAppInfo> stopInfos;
};

/** @brief Configurable running lock. */
class FakeWakeLock : public Infra::IWakeLockAdapter {
public:
    bool Lock(int32_t timeoutMs) override
    {
        lockCalls.push_back(timeoutMs);
        if (lockResults.empty()) {
            return true;
        }
        bool r = lockResults.front();
        if (lockResults.size() > 1 || !repeatLastLock) {
            lockResults.erase(lockResults.begin());
        }
        return r;
    }
    void Unlock() override
    {
        unlockCalls++;
    }
    std::vector<bool> lockResults;
    bool repeatLastLock {false};
    std::vector<int32_t> lockCalls;
    int32_t unlockCalls {0};
};

/** @brief In-memory lease store with an injectable failure. */
class MemoryLeaseStore : public ILeaseStore {
public:
    bool Save(const std::vector<LeaseRecord>& records) override
    {
        saveCalls++;
        if (failSave) {
            return false;
        }
        records_ = records;
        return true;
    }
    bool Load(std::vector<LeaseRecord>& records) override
    {
        if (failLoad) {
            records.clear();
            return false;
        }
        records = records_;
        return true;
    }
    bool failSave {false};
    bool failLoad {false};
    int32_t saveCalls {0};
    std::vector<LeaseRecord> records_;
};

/** @brief The least binder object a test can hand around in place of a callee stub. */
class IDummyRemote : public IRemoteBroker {
public:
    DECLARE_INTERFACE_DESCRIPTOR(u"OHOS.Notification.Domain.Test.DummyRemote");
};

class DummyRemote : public IRemoteStub<IDummyRemote> {
public:
    int OnRemoteRequest(uint32_t, MessageParcel&, MessageParcel&, MessageOption&) override
    {
        return ERR_NONE;
    }
};

inline sptr<IRemoteObject> MakeRemote()
{
    return sptr<IRemoteObject>(new DummyRemote());
}

/**
 * @brief Owner runtime: clock, alarm, 3 queues, table, retrier; test thread is the owner thread.
 */
struct TestRuntime {
    std::shared_ptr<FakeClock> clock = std::make_shared<FakeClock>();
    std::shared_ptr<FakeAlarm> alarm = std::make_shared<FakeAlarm>();
    std::shared_ptr<ManualQueue> engineQueue = std::make_shared<ManualQueue>();
    std::shared_ptr<ManualQueue> ioQueue = std::make_shared<ManualQueue>();
    std::shared_ptr<ManualQueue> callbackQueue = std::make_shared<ManualQueue>();
    std::shared_ptr<DeadlineTable> deadlines;
    std::shared_ptr<Retrier> retrier;
    std::shared_ptr<LeaseManager> leases;

    TestRuntime()
    {
        deadlines = DeadlineTable::Create({clock, alarm, engineQueue});
        retrier = std::make_shared<Retrier>(Retrier::Deps {deadlines, ioQueue});
        leases = std::make_shared<LeaseManager>(deadlines);
    }
    /** @brief Runs everything queued on all three queues until all are empty. */
    void Drain()
    {
        size_t guard = 0;
        while ((engineQueue->Pending() || ioQueue->Pending() || callbackQueue->Pending()) && guard++ < 1000) {
            engineQueue->RunAll();
            ioQueue->RunAll();
            callbackQueue->RunAll();
        }
    }
    /** @brief Advances time, fires the alarm and drains. */
    void Elapse(int64_t ms)
    {
        clock->Advance(ms);
        alarm->Fire();
        Drain();
    }
};
} // namespace OHOS::Notification::Domain::Test
#endif  // BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_DOMAIN_COMMON_TEST_DOMAIN_TEST_FAKES_H
