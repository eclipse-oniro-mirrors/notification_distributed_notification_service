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

#include "app_operation/app_operation_result_proxy.h"

#include "ans_log_wrapper.h"
#include "ipc_skeleton.h"

namespace OHOS::Notification::Domain {
AppOperationResultStub::AppOperationResultStub(int32_t expectedUid, Listener listener)
    : expectedUid_(expectedUid), listener_(std::move(listener))
{
}

void AppOperationResultStub::Invalidate()
{
    accepting_.store(false);
}

int AppOperationResultStub::OnRemoteRequest(uint32_t code, MessageParcel& data, MessageParcel& reply,
    MessageOption& option)
{
    // Deliberately no interface-token check: the ArkTS side sends a bare MessageSequence.
    if (code != RESULT_MESSAGE_CODE) {
        ANS_LOGW("result proxy: unexpected message code %{public}u", code);
        return ERR_INVALID_VALUE;
    }
    int32_t resultCode = 0;
    if (!data.ReadInt32(resultCode)) {
        ANS_LOGE("result proxy: failed to read result code");
        return ERR_INVALID_DATA;
    }
    if (!accepting_.load()) {
        // Terminal or unknown: answer non-zero so the application stops retrying (ARCH-DEC-035).
        ANS_LOGI("result proxy: report after terminal state dropped, code %{public}d", resultCode);
        reply.WriteInt32(REPLY_STALE);
        return ERR_NONE;
    }
    int32_t callingUid = IPCSkeleton::GetCallingAppUid();
    if (callingUid != expectedUid_) {
        ANS_LOGE("result proxy: caller uid %{public}d is not the target application", callingUid);
        reply.WriteInt32(REPLY_FORBIDDEN);
        return ERR_NONE;
    }
    // Answer "accepted" now; binder must not wait, adoption follows arrival order (ARCH-DEC-035).
    reply.WriteInt32(REPLY_ACCEPTED);
    if (listener_) {
        listener_(resultCode);
    }
    return ERR_NONE;
}
} // namespace OHOS::Notification::Domain
