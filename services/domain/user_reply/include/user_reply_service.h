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

#ifndef ANS_DOMAIN_USER_REPLY_SERVICE_H
#define ANS_DOMAIN_USER_REPLY_SERVICE_H

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "ans_service_errors.h"

#include "notification_action_button.h"
#include "notification_operation_info.h"
#include "notification_request.h"

#include "app_operation/app_operation_types.h"

namespace OHOS::AAFwk {
class Want;
}

namespace OHOS::Notification::Domain {
class AppOperationRunner;

/** @brief The notification record the entry found by hashcode. Only valid during SelectButton. */
struct UserReplyRecord {
    sptr<NotificationRequest> request;
    /** @brief Owner bundle of the stored record, taken from NotificationRecord::bundleOption. */
    std::string ownerBundleName;
    /**
     * @brief Owner uid of the stored record (bundleOption), -1 if unknown; a proxy publisher can
     *        set the request's ownerUid, so it is not used; the result channel checks the uid.
     */
    int32_t ownerUid {-1};
};

/**
 * @brief The live view user reply business.
 *
 * It resolves the record and the target, hands the reply button's Want to the runner as the message
 * body, supplies this feature's policies and maps the terminal result.
 *
 * The application receives UserReply::METHOD, then the button's Want and the result channel; the
 * operation name and the user's input are not forwarded.
 */
class UserReplyService {
public:
    /** @brief Looks up the notification record on the record owner's thread. */
    using RecordSource = std::function<bool(const std::string& hashcode, UserReplyRecord& record)>;
    /**
     * @brief Resolves the reply want on the IPC thread: a synchronous ability manager call.
     */
    using WantResolver = std::function<ErrCode(const std::shared_ptr<NotificationActionButton>& button,
        std::shared_ptr<AAFwk::Want>& want)>;
    /** @brief Runs SelectButton on the record owner's serial queue and waits for it. */
    using RecordQueueRunner = std::function<int32_t(std::function<void()>)>;
    /** @brief Supplies the shared runner, injectable so rules are testable without the holder. */
    using RunnerSource = std::function<std::shared_ptr<AppOperationRunner>()>;
    /** @brief Final result handed to the facade. */
    using ResultCallback = std::function<void(ErrCode result)>;

    /**
     * @brief Accepts one user reply on the IPC thread; ERR_OK only means "accepted", the result
     * arrives through callback. Only SelectButton runs on the record queue, the rest on the caller.
     */
    static ErrCode Trigger(const sptr<NotificationOperationInfo>& operationInfo, RecordSource recordSource,
        WantResolver wantResolver, RecordQueueRunner runOnRecordQueue, RunnerSource runnerSource,
        ResultCallback callback);

private:
    /** @brief On the record queue, without IPC: validates the record and selects the button. */
    static ErrCode SelectButton(const sptr<NotificationOperationInfo>& operationInfo,
        const UserReplyRecord& record, AppOperationRequest& request,
        std::shared_ptr<NotificationActionButton>& button);
    /** @brief On the IPC thread: validates the resolved want and names the target ability. */
    static ErrCode ResolveTarget(const std::shared_ptr<AAFwk::Want>& want, AppOperationRequest& request);
    static ErrCode ToErrorCode(AppOperationResult result);
    static ErrCode ToSubmitErrorCode(AppOperationSubmitStatus status);
};
} // namespace OHOS::Notification::Domain
#endif  // ANS_DOMAIN_USER_REPLY_SERVICE_H
