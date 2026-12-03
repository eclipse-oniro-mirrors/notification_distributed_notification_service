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

#ifndef ANS_INFRA_CALL_ADAPTER_H
#define ANS_INFRA_CALL_ADAPTER_H

#include <cstdint>
#include <functional>
#include <string>

#include "errors.h"
#include "iremote_object.h"

namespace OHOS {
class MessageParcel;
} // namespace OHOS

namespace OHOS::Notification::Infra {
/**
 * @brief Identity of the callee ability.
 *
 * bundleName/appIndex/userId select the application and
 * moduleName/abilityName the ability inside it; the caller decides where the identity comes from.
 */
struct CallTarget {
    std::string bundleName;
    std::string moduleName;
    std::string abilityName;
    int32_t appIndex = 0;
    int32_t userId = -1;
};

/**
 * @brief How the ability manager is asked to start the target.
 *
 * The defaults are the ability manager's own plain background call; the adapter adds no policy.
 */
struct CallOptions {
    /** Fail quietly with an error code instead of an interceptor dialog. */
    bool silent {false};
    /** Ask the ability manager to report "a system service pulled this app" to resource schedule. */
    bool promotePriority {false};
    /** Bring the target's window to the foreground. */
    bool visible {false};
};

/** What the answer to StartAbilityByCall means to the caller. */
enum class CallStartStatus : int32_t {
    /** Accepted; the callee stub arrives through the connect callback. */
    ACCEPTED = 0,
    /** The ability manager or appmgr is not ready; a bounded retry may succeed. */
    TRANSIENT_FAILURE = 1,
    /** Every other refusal (parameter, permission, target type, interceptor): do not retry. */
    REJECTED = 2,
};

struct CallStartResult {
    CallStartStatus status {CallStartStatus::REJECTED};
    /** The ability manager's own code (ERR_INVALID_PARAM for an unknown connection), for logs only. */
    int32_t rawCode {0};
};

/** What sending a message to the callee stub means to the caller. */
enum class CallSendStatus : int32_t {
    /** The transaction reached the callee process. */
    SENT = 0,
    /** The binder handle is dead: the message never entered the callee process. */
    REMOTE_DEAD = 1,
    /** Any other IPC failure. */
    FAILED = 2,
};

/**
 * @brief Wraps the ability manager "call" channel: start by call, release call, send to callee.
 *
 * Connections use an opaque int64 id, one object per attempt; callbacks run on binder threads, so
 * callers must not block inside them.
 */
class ICallAdapter {
public:
    using ConnectCallback = std::function<void(int64_t connectionId, sptr<IRemoteObject> remote)>;
    using DisconnectCallback = std::function<void(int64_t connectionId, int32_t reasonCode)>;

    virtual ~ICallAdapter() = default;

    /**
     * @brief Registers a new connection object and returns its id. Thread-safe.
     *
     * @param onConnect Invoked with the callee stub when the ability manager reports a connect.
     * @param onDisconnect Invoked with the reason code when it reports a disconnect.
     * @return The connection id, or a value <= 0 when the object could not be created.
     */
    virtual int64_t CreateConnection(ConnectCallback onConnect, DisconnectCallback onDisconnect) = 0;

    /**
     * @brief Starts the target ability by call in the background. Blocking IPC, call on IO thread.
     *
     * @return ACCEPTED only means the request was taken; the stub arrives through onConnect.
     */
    virtual CallStartResult StartAbilityByCall(const CallTarget& target, int64_t connectionId,
        const CallOptions& options) = 0;

    /**
     * @brief Releases a call connection. Blocking IPC, call on IO thread.
     *
     * A connection not established yet is forgotten here and released by the adapter if it connects
     * later, so a late connect is never leaked; unknown ids are fine.
     *
     * @return true when released (or nothing left to release); false when a retry may succeed.
     */
    virtual bool ReleaseCall(int64_t connectionId) = 0;

    /**
     * @brief Sends one message to the callee stub on the only code Callee accepts.
     *
     * The parcel layout is the caller's business; the adapter adds the message code, the option and
     * the result translation. Blocking IPC, call on IO thread.
     *
     * @param async Send without waiting for the reply parcel.
     */
    virtual CallSendStatus SendToCallee(const sptr<IRemoteObject>& remote, MessageParcel& data, bool async) = 0;
};

extern "C" ICallAdapter* CreateAnsCallAdapter();
} // namespace OHOS::Notification::Infra
#endif  // ANS_INFRA_CALL_ADAPTER_H
