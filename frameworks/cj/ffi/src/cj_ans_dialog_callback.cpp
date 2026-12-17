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

#include "cj_ans_dialog_callback.h"

#include "ans_dialog_host_client.h"
#include "ans_service_errors.h"
#include "notification_manager_log.h"

namespace OHOS {
namespace CJSystemapi {
namespace Notification {
using namespace OHOS::Notification;

CjAnsDialogCallback::CjAnsDialogCallback(std::function<void(int32_t)> complete)
    : complete_(std::move(complete))
{}

void CjAnsDialogCallback::ProcessDialogStatusChanged(const DialogStatusData& data)
{
    int32_t code = InnerErrorToExternal(ERR_ANS_INNER_TASK_ERR);
    switch (static_cast<EnabledDialogStatus>(data.GetStatus())) {
        case EnabledDialogStatus::ALLOW_CLICKED:
            code = InnerErrorToExternal(ERR_ANS_INNER_OK);
            break;
        case EnabledDialogStatus::DENY_CLICKED:
            code = InnerErrorToExternal(ERR_ANS_INNER_NOT_ALLOWED);
            break;
        case EnabledDialogStatus::CRASHED:
        default:
            break;
    }
    LOGI("ProcessDialogStatusChanged status=%{public}d code=%{public}d.", data.GetStatus(), code);
    if (complete_) {
        complete_(code);
    }
    AnsDialogHostClient::Destroy();
}
} // namespace Notification
} // namespace CJSystemapi
} // namespace OHOS
