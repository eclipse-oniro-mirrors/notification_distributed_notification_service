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

#include "notification_operation_info.h"
#include "notification_request.h"
#include "want_agent.h"

#include "app_operation/app_operation_types.h"

namespace OHOS::AAFwk {
class Want;
}

namespace OHOS::Notification::Domain {
class AppOperationRunner;

/**
 * @brief The value snapshot of the notification record found by hashcode.
 *
 * It carries only copied identity values and the reference-counted WantAgent handle selected on the
 * record queue. No pointer to the stored notification request, content or button may leave the
 * record queue through this struct.
 */
struct UserReplyRecord {
    /** @brief Owner bundle of the stored record, taken from NotificationRecord::bundleOption. */
    std::string ownerBundleName;
    /**
     * @brief Owner uid of the stored record (bundleOption), -1 if unknown; a proxy publisher can
     *        set the request's ownerUid, so it is not used; the result channel checks the uid.
     */
    int32_t ownerUid {-1};
    /** @brief App index copied from the stored request on the record queue. */
    int32_t appIndex {-1};
    /** @brief Receiver user id copied from the stored request on the record queue. */
    int32_t receiverUserId {-1};
    /** @brief The selected button's WantAgent handle; reference-counted and safe to resolve off queue. */
    std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> wantAgent;
};

/** @brief The target ability resolved from an implicit want (action/uri/entities/type). */
struct ResolvedTarget {
    std::string bundleName;
    std::string moduleName;
    std::string abilityName;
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
    /**
     * @brief Looks up the notification record on the record owner's thread and fills the value
     *        snapshot. The stored request stays inside this queue-local callback; it is never
     *        handed back to the caller.
     */
    using RecordSource = std::function<ErrCode(const std::string& hashcode, UserReplyRecord& record)>;
    /**
     * @brief Resolves the reply want on the IPC thread from the WantAgent handle selected on the
     *        record queue. The handle is reference-counted; the button itself stays on the queue.
     */
    using WantResolver = std::function<ErrCode(const std::shared_ptr<AbilityRuntime::WantAgent::WantAgent>& wantAgent,
        std::shared_ptr<AAFwk::Want>& want)>;
    /** @brief Runs the record preparation on the record owner's serial queue and waits for it. */
    using RecordQueueRunner = std::function<int32_t(std::function<void()>)>;
    /**
     * @brief Resolves the app index by the record owner uid. Called only when the stored request's
     *        appIndex is invalid, for example after a live view recovered from an old database row.
     */
    using AppIndexResolver = std::function<int32_t(int32_t uid)>;
    /**
     * @brief Resolves an implicit want (action/uri/entities/type, no abilityName) to a target ability.
     *        The query must be constrained to the notification owner bundle; the result is checked
     *        again by the service before it is used.
     */
    using TargetResolver = std::function<ErrCode(const std::shared_ptr<AAFwk::Want>& want,
        const UserReplyRecord& record, ResolvedTarget& target)>;
    /** @brief Supplies the shared runner, injectable so rules are testable without the holder. */
    using RunnerSource = std::function<std::shared_ptr<AppOperationRunner>()>;
    /** @brief Final result handed to the facade. */
    using ResultCallback = std::function<void(ErrCode result)>;

    /**
     * @brief Accepts one user reply on the IPC thread; ERR_OK only means "accepted", the result
     * arrives through callback. Only record preparation runs on the record queue, the rest on the caller.
     */
    static ErrCode Trigger(const sptr<NotificationOperationInfo>& operationInfo, RecordSource recordSource,
        WantResolver wantResolver, RecordQueueRunner runOnRecordQueue, AppIndexResolver appIndexResolver,
        TargetResolver targetResolver, RunnerSource runnerSource, ResultCallback callback);

    /**
     * @brief Validates the stored request on the record queue and fills the value snapshot. The
     *        request reference is valid only for this call; the caller must not retain it.
     */
    static ErrCode PrepareRecord(const sptr<NotificationOperationInfo>& operationInfo,
        const NotificationRequest& request, UserReplyRecord& record);

private:
    /** @brief On the IPC thread: validates the want, resolves an implicit target when needed and
     *         names the target ability. */
    static ErrCode ResolveTarget(const std::shared_ptr<AAFwk::Want>& want, const UserReplyRecord& record,
        AppOperationRequest& request, const TargetResolver& targetResolver);
    static ErrCode ToErrorCode(AppOperationResult result);
    static ErrCode ToSubmitErrorCode(AppOperationSubmitStatus status);
};
} // namespace OHOS::Notification::Domain
#endif  // ANS_DOMAIN_USER_REPLY_SERVICE_H
