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

#ifndef ANS_DOMAIN_USER_REPLY_CONSTANTS_H
#define ANS_DOMAIN_USER_REPLY_CONSTANTS_H

#include <cstdint>

#include "app_operation/app_operation_types.h"

namespace OHOS::Notification::Domain::UserReply {
/**
 * Method name sent to the application (agreed with the application side), the `callee.on` key.
 */
constexpr const char* METHOD = "com.ohos.liveview.receiveUserReply";
/**
 * The T1~T7 values are the AppOperationRunner policy defaults, defined once to avoid divergence.
 */
/** T4: connect stage for a new connection, owned by the pool entry (OPEN-021). */
constexpr int64_t CONNECT_TIMEOUT_MS = AppOperationTimeoutPolicy {}.connectNewMs;
/** T5: process stage, from dispatch to the application's report. */
constexpr int64_t PROCESS_TIMEOUT_MS = AppOperationTimeoutPolicy {}.processMs;
/** T6: total ceiling from trigger to final result. */
constexpr int64_t TOTAL_TIMEOUT_MS = AppOperationTimeoutPolicy {}.totalMs;
/**
 * T1: a Call connection stays idle this long before ReleaseCall. Equal to T2 so that a connection
 * that can be reused always carries the run-assurance mark (no "connected but frozen" window).
 */
constexpr int64_t CONNECTION_IDLE_TTL_MS = AppOperationKeepAlivePolicy {}.connectionIdleTtlMs;
/**
 * T2: the "start using" mark stays this long after the last operation before "stop using". This is
 * the user's decision window; it does not keep the system awake, only the application unfrozen.
 */
constexpr int64_t LEASE_IDLE_TTL_MS = AppOperationKeepAlivePolicy {}.leaseIdleTtlMs;
/** T3: the wake lock is given back as soon as the last operation ends (reuse re-locks anyway). */
constexpr int64_t WAKE_LOCK_IDLE_TTL_MS = AppOperationKeepAlivePolicy {}.wakeLockIdleTtlMs;
/** T7: timeout handed to the running lock as a safety net (total + 10 s, OPEN-019). */
constexpr int64_t WAKE_LOCK_TIMEOUT_MS = AppOperationKeepAlivePolicy {}.wakeLockTimeoutMs;
} // namespace OHOS::Notification::Domain::UserReply
#endif  // ANS_DOMAIN_USER_REPLY_CONSTANTS_H
