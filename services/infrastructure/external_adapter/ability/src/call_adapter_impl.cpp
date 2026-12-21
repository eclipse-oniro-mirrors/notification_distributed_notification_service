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

#include "call_adapter.h"

#include <cinttypes>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <utility>

#include "ability_connect_callback_stub.h"
#include "ability_manager_client.h"
#include "ability_manager_errors.h"
#include "ans_log_wrapper.h"
#include "element_name.h"
#include "ipc_types.h"
#include "message_option.h"
#include "message_parcel.h"
#include "want.h"

namespace OHOS::Notification::Infra {
namespace {
constexpr int64_t INVALID_CONNECTION_ID = -1;
/** The only message code the Callee stub accepts. */
constexpr uint32_t CALLEE_MESSAGE_CODE = 1;
/**
 * Binder BR_DEAD_REPLY, reported by the binder invoker when the peer process is gone. It is not an
 * IpcStatusCode value, so the generic IPC error enumeration does not name it.
 */
constexpr int32_t IPC_ERR_SERVICE_DIED = 29189;

struct CallConnectionRecord {
    sptr<AAFwk::IAbilityConnection> object;
    AppExecFwk::ElementName element;
    bool connected {false};
    ICallAdapter::ConnectCallback onConnect;
    ICallAdapter::DisconnectCallback onDisconnect;
};

/**
 * @brief The adapter's connection records, handed to every connection object it creates.
 *
 * The ability manager may outlive the adapter, so objects refer to the table weakly and a late
 * callback releases the connection itself instead of touching a dead adapter.
 */
struct RecordTable {
    std::mutex mutex;
    std::map<int64_t, CallConnectionRecord> records;
    int64_t nextId {1};
};

/** @brief Calls the ability manager to release a connection. Blocking; never with the table lock held. */
bool ReleaseConnection(const sptr<AAFwk::IAbilityConnection>& object, const AppExecFwk::ElementName& element)
{
    if (object == nullptr) {
        return true;
    }
    ErrCode result = AAFwk::AbilityManagerClient::GetInstance()->ReleaseCall(object, element);
    ANS_LOGI("release call result %{public}d", result);
    return result == ERR_OK;
}

void HandleConnectDone(RecordTable& table, int64_t id, const sptr<AAFwk::IAbilityConnection>& object,
    const AppExecFwk::ElementName& element, const sptr<IRemoteObject>& remote)
{
    ICallAdapter::ConnectCallback callback;
    bool releasedBefore = false;
    {
        std::lock_guard<std::mutex> lock(table.mutex);
        auto it = table.records.find(id);
        if (it == table.records.end()) {
            releasedBefore = true;
        } else if (!it->second.connected) {
            it->second.connected = true;
            callback = it->second.onConnect;
        } else {
            // Reported twice for one connection object: the first report stands.
            ANS_LOGW("duplicate connect for connection %{public}" PRId64 " ignored", id);
            return;
        }
    }
    if (releasedBefore) {
        // Released before connecting: it is still released once established, never dropped.
        ANS_LOGI("connect done for released connection %{public}" PRId64 ", releasing", id);
        ReleaseConnection(object, element);
        return;
    }
    if (callback) {
        callback(id, remote);
    }
}

void HandleDisconnectDone(RecordTable& table, int64_t id, int32_t reasonCode)
{
    ICallAdapter::DisconnectCallback callback;
    {
        std::lock_guard<std::mutex> lock(table.mutex);
        auto it = table.records.find(id);
        if (it == table.records.end()) {
            return;
        }
        callback = it->second.onDisconnect;
        table.records.erase(it);
    }
    if (callback) {
        callback(id, reasonCode);
    }
}

/** One StartAbilityByCall attempt's connection callback object. */
class CallConnectionObject : public AAFwk::AbilityConnectionStub {
public:
    CallConnectionObject(int64_t id, std::weak_ptr<RecordTable> table) : id_(id), table_(std::move(table)) {}

    void OnAbilityConnectDone(const AppExecFwk::ElementName &element, const sptr<IRemoteObject> &remoteObject,
        int resultCode) override
    {
        // resultCode is the launch mode of the target ability, not an error code.
        ANS_LOGI("call connect done id %{public}" PRId64 " ability %{public}s remote %{public}s", id_,
            element.GetAbilityName().c_str(), remoteObject != nullptr ? "ok" : "null");
        sptr<AAFwk::IAbilityConnection> self(this);
        std::shared_ptr<RecordTable> table = table_.lock();
        if (!table) {
            ANS_LOGW("connect done for connection %{public}" PRId64 " after the adapter is gone, releasing", id_);
            ReleaseConnection(self, element);
            return;
        }
        HandleConnectDone(*table, id_, self, element, remoteObject);
    }

    void OnAbilityDisconnectDone(const AppExecFwk::ElementName &element, int resultCode) override
    {
        ANS_LOGI("call disconnect done id %{public}" PRId64 " ability %{public}s reason %{public}d", id_,
            element.GetAbilityName().c_str(), resultCode);
        std::shared_ptr<RecordTable> table = table_.lock();
        if (table) {
            HandleDisconnectDone(*table, id_, resultCode);
        }
    }

private:
    int64_t id_;
    std::weak_ptr<RecordTable> table_;
};

class CallAdapterImpl : public ICallAdapter {
public:
    CallAdapterImpl() : table_(std::make_shared<RecordTable>()) {}
    ~CallAdapterImpl() override = default;

    int64_t CreateConnection(ConnectCallback onConnect, DisconnectCallback onDisconnect) override
    {
        std::lock_guard<std::mutex> lock(table_->mutex);
        int64_t id = table_->nextId;
        sptr<CallConnectionObject> object = new (std::nothrow) CallConnectionObject(id, table_);
        if (object == nullptr) {
            ANS_LOGE("failed to create call connection object");
            return INVALID_CONNECTION_ID;
        }
        CallConnectionRecord record;
        record.object = object;
        record.onConnect = std::move(onConnect);
        record.onDisconnect = std::move(onDisconnect);
        table_->nextId++;
        table_->records.emplace(id, std::move(record));
        return id;
    }

    CallStartResult StartAbilityByCall(const CallTarget& target, int64_t connectionId,
        const CallOptions& options) override
    {
        AppExecFwk::ElementName element("", target.bundleName, target.abilityName, target.moduleName);
        sptr<AAFwk::IAbilityConnection> connect;
        {
            std::lock_guard<std::mutex> lock(table_->mutex);
            auto it = table_->records.find(connectionId);
            if (it == table_->records.end()) {
                ANS_LOGE("start by call: unknown or released connection %{public}" PRId64, connectionId);
                return {CallStartStatus::REJECTED, ERR_INVALID_VALUE};
            }
            it->second.element = element;
            connect = it->second.object;
        }
        AAFwk::Want want;
        want.SetElementName("", target.bundleName, target.abilityName, target.moduleName);
        if (target.appIndex != 0) {
            want.SetParam(AAFwk::Want::PARAM_APP_CLONE_INDEX_KEY, target.appIndex);
        }
        // Called outside the lock: a slow ability manager must not stall its own callbacks on it.
        // callToken is empty (the caller is this service); accountId selects the target user.
        ErrCode result = AAFwk::AbilityManagerClient::GetInstance()->StartAbilityByCall(want, connect, nullptr,
            target.userId, options.silent, options.promotePriority, options.visible);
        ANS_LOGI("start ability by call bundle %{public}s ability %{public}s connection %{public}" PRId64
            " silent %{public}d promote %{public}d result %{public}d",
            target.bundleName.c_str(), target.abilityName.c_str(), connectionId, options.silent,
            options.promotePriority, result);
        CallStartStatus status = ClassifyStartError(result);
        return {status, result};
    }

    bool ReleaseCall(int64_t connectionId) override
    {
        sptr<AAFwk::IAbilityConnection> object;
        AppExecFwk::ElementName element;
        {
            std::lock_guard<std::mutex> lock(table_->mutex);
            auto it = table_->records.find(connectionId);
            if (it == table_->records.end()) {
                return true;
            }
            if (!it->second.connected) {
                // Not established yet: drop the record; a late connect then finds none and is
                // released there.
                table_->records.erase(it);
                ANS_LOGI("release call before connect %{public}" PRId64 ", a late connect is released there",
                    connectionId);
                return true;
            }
            object = it->second.object;
            element = it->second.element;
        }
        if (!ReleaseConnection(object, element)) {
            return false;
        }
        // Released: the record must not depend on the disconnect callback that follows.
        std::lock_guard<std::mutex> lock(table_->mutex);
        table_->records.erase(connectionId);
        return true;
    }

    CallSendStatus SendToCallee(const sptr<IRemoteObject>& remote, MessageParcel& data, bool async) override
    {
        if (remote == nullptr) {
            ANS_LOGE("send to callee: null remote");
            return CallSendStatus::FAILED;
        }
        MessageParcel reply;
        MessageOption option(async ? MessageOption::TF_ASYNC : MessageOption::TF_SYNC);
        int32_t result = remote->SendRequest(CALLEE_MESSAGE_CODE, data, reply, option);
        if (result != ERR_NONE) {
            ANS_LOGE("send to callee failed result %{public}d", result);
        }
        CallSendStatus status = ClassifySendError(result);
        return status;
    }

private:
    static CallStartStatus ClassifyStartError(ErrCode err)
    {
        if (err == ERR_OK) {
            return CallStartStatus::ACCEPTED;
        }
        // These two codes mean "not up yet"; every other refusal does not change on a retry.
        if (err == AAFwk::ABILITY_SERVICE_NOT_CONNECTED || err == AAFwk::ERR_APP_MGR_SERVICE_NOT_READY) {
            return CallStartStatus::TRANSIENT_FAILURE;
        }
        return CallStartStatus::REJECTED;
    }

    static CallSendStatus ClassifySendError(int32_t result)
    {
        if (result == ERR_NONE) {
            return CallSendStatus::SENT;
        }
        // The message never reached the callee (dead handle or undeliverable transaction), which is
        // what makes "reconnect once and resend" safe.
        if (result == ERR_DEAD_OBJECT || result == IPC_PROXY_DEAD_OBJECT_ERR || result == IPC_INVOKER_CONNECT_ERR ||
            result == IPC_INVOKER_TRANSLATE_ERR || result == IPC_INVOKER_WRITE_TRANS_ERR ||
            result == IPC_ERR_SERVICE_DIED) {
            return CallSendStatus::REMOTE_DEAD;
        }
        return CallSendStatus::FAILED;
    }

    std::shared_ptr<RecordTable> table_;
};
} // namespace

extern "C" ICallAdapter* CreateAnsCallAdapter()
{
    return new (std::nothrow) CallAdapterImpl();
}
} // namespace OHOS::Notification::Infra
