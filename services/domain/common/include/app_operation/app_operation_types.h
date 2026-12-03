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

#ifndef ANS_DOMAIN_APP_OPERATION_TYPES_H
#define ANS_DOMAIN_APP_OPERATION_TYPES_H

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>

#include "call_adapter.h"
#include "parcel.h"

namespace OHOS::Notification::Domain {
/** @brief Stage timeouts of one application operation. Values are provisional. */
struct AppOperationTimeoutPolicy {
    int64_t connectNewMs {12000};
    int64_t processMs {15000};
    int64_t totalMs {20000};
};

/** @brief Keep-alive and reuse policy of one application operation. */
struct AppOperationKeepAlivePolicy {
    bool holdConnection {true};
    /** Kept equal to leaseIdleTtlMs: a reusable connection always carries the run-assurance mark. */
    int64_t connectionIdleTtlMs {30000};
    /** User decision window after the last operation; the system may still suspend. */
    int64_t leaseIdleTtlMs {30000};
    bool keepRunning {true};
    bool preventSuspend {true};
    /** Zero: released as soon as the operation ends; a reuse within the window re-locks anyway. */
    int64_t wakeLockIdleTtlMs {0};
    int64_t wakeLockTimeoutMs {30000};
};

/**
 * @brief Immutable snapshot of the callee, taken at submission time.
 *
 * It names the ability, not the process running it: that process is looked up when its pid is needed,
 * from what the system reports as running (see ProcessRunGuard).
 */
struct AppOperationTarget {
    std::string bundleName;
    std::string moduleName;
    std::string abilityName;
    int32_t appIndex {0};
    int32_t userId {-1};
    int32_t uid {-1};
};

/** @brief Everything the runner needs to execute one application operation. */
struct AppOperationRequest {
    int64_t requestId {0};
    AppOperationTarget target;
    /**
     * Method name written as the first field of the message; the callee dispatches on an exact match
     * and drops the message when none matches. Must not be empty: rejected at submission.
     */
    std::string method;
    /**
     * The message body, written as given after the method name (WriteParcelable: an int32 "present"
     * flag + the object's Marshalling), then the result channel. Must not be null: rejected.
     */
    std::shared_ptr<Parcelable> body;
    AppOperationTimeoutPolicy timeout;
    AppOperationKeepAlivePolicy keepAlive;
    Infra::CallOptions call;
    /** Reconnects allowed when the request provably never entered the application. */
    int32_t retryIfNotDispatched {1};
};

/** @brief Terminal result of one application operation. The business maps it to its own code. */
enum class AppOperationResult {
    OK = 0,
    FAILED = 1,
    TIMEOUT = 2,
};

/** @brief Synchronous result of submitting an operation. */
enum class AppOperationSubmitStatus {
    OK = 0,
    /** The runner is stopped or shutting down. */
    STOPPED = 1,
    /** The total deadline could not be armed. */
    DEADLINE_UNAVAILABLE = 2,
    /** The request id, the method name, the message body or the completion callback is invalid. */
    INVALID_REQUEST = 3,
    /** The request id is already registered. */
    DUPLICATE_REQUEST = 4,
};

using AppOperationCallback = std::function<void(int64_t requestId, AppOperationResult result)>;

/** @brief Runner behaviour knobs. All time values are provisional. */
struct AppOperationTuning {
    int32_t measureMaxRetries {3};
    int64_t measureRetryIntervalMs {100};
    int32_t startMaxRetries {1};
    int64_t startRetryIntervalMs {100};
    int32_t releaseMaxRetries {3};
    int64_t releaseRetryIntervalMs {100};
    int64_t resendIntervalMs {3000};
    int32_t reconcileMaxRetries {3};
    int64_t reconcileRetryIntervalMs {5000};
    size_t maxPoolEntries {32};
};
} // namespace OHOS::Notification::Domain
#endif  // ANS_DOMAIN_APP_OPERATION_TYPES_H
