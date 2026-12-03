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

#ifndef ANS_DOMAIN_APP_OPERATION_RESULT_PROXY_H
#define ANS_DOMAIN_APP_OPERATION_RESULT_PROXY_H

#include <atomic>
#include <cstdint>
#include <functional>

#include "errors.h"
#include "iremote_broker.h"
#include "iremote_stub.h"
#include "message_option.h"
#include "message_parcel.h"

namespace OHOS::Notification::Domain {
/**
 * @brief Broker interface of the per-operation result proxy handed to the application (ARCH-DEC-022).
 *
 * Wire layout (7.1): message code 1, no token, int32 resultCode, 0 = success; reply 0 = accepted,
 * non-zero = the operation is terminal or unknown (do not retry).
 */
class IAppOperationResultReceiver : public IRemoteBroker {
public:
    DECLARE_INTERFACE_DESCRIPTOR(u"OHOS.Notification.Domain.AppOperationResult");

    virtual int32_t OnOperationResult(int32_t resultCode) = 0;
};

/**
 * @brief Native stub the application calls back through; invalidated at terminal state, so a late or
 * forged report is acked with a non-zero code and dropped. OnRemoteRequest runs on a binder thread: it
 * only validates, replies and forwards to the listener, which must not block.
 */
class AppOperationResultStub : public IRemoteStub<IAppOperationResultReceiver> {
public:
    static constexpr uint32_t RESULT_MESSAGE_CODE = 1;
    /** Reply values: 0 means accepted; any non-zero tells the application not to retry. */
    static constexpr int32_t REPLY_ACCEPTED = 0;
    static constexpr int32_t REPLY_STALE = 1;
    static constexpr int32_t REPLY_FORBIDDEN = 2;

    using Listener = std::function<void(int32_t resultCode)>;

    /**
     * @param expectedUid Only this uid may report. Must equal the target application's uid.
     * @param listener Invoked on a binder thread when an accepted report arrives.
     */
    AppOperationResultStub(int32_t expectedUid, Listener listener);
    ~AppOperationResultStub() override = default;

    int OnRemoteRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) override;

    /**
     * @brief In-process entry equivalent to a report from the target; remote callers are uid-checked.
     */
    int32_t OnOperationResult(int32_t resultCode) override
    {
        if (accepting_.load() && listener_) {
            listener_(resultCode);
        }
        return ERR_NONE;
    }

    /** @brief Stops accepting reports (runner queue). Idempotent. */
    void Invalidate();

    bool IsAccepting() const
    {
        return accepting_.load();
    }

private:
    std::atomic<bool> accepting_ {true};
    int32_t expectedUid_;
    Listener listener_;
};
} // namespace OHOS::Notification::Domain
#endif  // ANS_DOMAIN_APP_OPERATION_RESULT_PROXY_H
