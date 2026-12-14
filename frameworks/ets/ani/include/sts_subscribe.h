/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#ifndef BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_FRAMEWORKS_ETS_ANI_INCLUDE_STS_SUBSCRIBE_H
#define BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_FRAMEWORKS_ETS_ANI_INCLUDE_STS_SUBSCRIBE_H
#include "ani.h"
#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include "notification_request.h"
#include "notification_operation_info.h"
#include "ans_operation_callback_stub.h"
#include "enabled_priority_notification_by_bundle_callback_data.h"
#include "notification_subscriber.h"
#include "notification_switch_changed_callback_data.h"
#include "notification_do_not_disturb_date.h"

#include "sts_notification_manager.h"
#include "sts_subscriber.h"
#include "sts_timeout_scheduler.h"

namespace OHOS {
namespace NotificationSts {
using NotificationKey = OHOS::Notification::NotificationKey;
using StsNotificationOperationInfo = OHOS::Notification::NotificationOperationInfo;

class StsDistributedOperationCallback : public OHOS::Notification::AnsOperationCallbackStub {
public:
    explicit StsDistributedOperationCallback(ani_object promise, ani_resolver resolver);
    ~StsDistributedOperationCallback() override {};
    ErrCode OnOperationCallback(const int32_t operationResult) override;
    void OnStsOperationCallback(ani_env *env, const int32_t operationResult);
    void SetVm(ani_vm *vm);
private:
    ani_vm *etsVm_;
    ani_resolver resolver_;
    bool isCall_ = false;
    std::mutex lock_;
};

/**
 * @brief Settlement state of one triggerUserReply call, shared by the callback and the timeout.
 *        The timeout must outlive the callback object, which lives only as long as the binder
 *        reference in the service process, exactly when the timeout must still fire (OPEN-022).
 */
struct StsUserReplyContext {
    ani_vm *vm {nullptr};
    ani_resolver resolver {nullptr};
    std::atomic<bool> settled {false};
    std::mutex lock;
    StsTimeoutScheduler::Handle timeoutTask;  // guarded by lock
};

/**
 * @brief Result callback of triggerUserReply with the local timeout; the inner code goes to
 *        CreateError unchanged (ARCH-DEC-009); settles once: server result, timeout or return.
 */
class StsUserReplyCallback : public OHOS::Notification::AnsOperationCallbackStub {
public:
    StsUserReplyCallback(ani_object promise, ani_resolver resolver);
    /** @brief Nothing to undo: an unsettled promise is still settled by the shared timeout. */
    ~StsUserReplyCallback() override = default;
    ErrCode OnOperationCallback(const int32_t operationResult) override;
    /** @brief Settles on the given env (caller is attached). Returns true if it settled. */
    bool OnStsOperationCallback(ani_env *env, const int32_t operationResult);
    void SetVm(ani_vm *vm);
    /**
     * @brief Schedules the local timeout rejecting with ERR_ANS_INNER_OPERATION_TIMEOUT (OPEN-022).
     */
    void StartLocalTimeout(int64_t timeoutMs);

private:
    std::shared_ptr<StsUserReplyContext> context_;
};

class StsSubscriberInstance : public OHOS::Notification::NotificationSubscriber {
public:
    StsSubscriberInstance(){};
    virtual ~StsSubscriberInstance(){};

    virtual void OnCanceled(const std::shared_ptr<OHOS::Notification::Notification> &request,
        const std::shared_ptr<NotificationSortingMap> &sortingMap, int32_t deleteReason) override;

    virtual void OnConsumed(const std::shared_ptr<OHOS::Notification::Notification> &request,
        const std::shared_ptr<NotificationSortingMap> &sortingMap) override;

    virtual void OnUpdate(const std::shared_ptr<NotificationSortingMap> &sortingMap) override;

    virtual void OnConnected() override;

    virtual void OnDisconnected() override;

    virtual void OnDied() override;

    virtual void OnDoNotDisturbDateChange(const std::shared_ptr<NotificationDoNotDisturbDate> &date) override;

    void onDoNotDisturbChanged(const std::shared_ptr<NotificationDoNotDisturbDate> &date);

    virtual void OnEnabledNotificationChanged(
        const std::shared_ptr<EnabledNotificationCallbackData> &callbackData) override;

    virtual void OnEnabledSilentReminderChanged(
        const std::shared_ptr<EnabledSilentReminderCallbackData> &callbackData) override;

    void OnEnabledPriorityChanged(const std::shared_ptr<EnabledNotificationCallbackData> &callbackData) override;

    void OnEnabledPriorityByBundleChanged(
        const std::shared_ptr<EnabledPriorityNotificationByBundleCallbackData> &callbackData) override;

    void OnNotificationSwitchChanged(
        const std::shared_ptr<NotificationSwitchChangedCallbackData> &callbackData) override;

    void OnBadgeChanged(const std::shared_ptr<BadgeNumberCallbackData> &badgeData) override;

    void OnBadgeEnabledChanged(const sptr<EnabledNotificationCallbackData> &callbackData) override;

    virtual void OnBatchCanceled(const std::vector<std::shared_ptr<OHOS::Notification::Notification>> &requestList,
        const std::shared_ptr<NotificationSortingMap> &sortingMap, int32_t deleteReason) override;

    virtual bool HasOnBatchCancelCallback() override;

    virtual void OnSystemUpdate(const std::shared_ptr<OHOS::Notification::Notification> &request) override;

    bool SetObject(ani_env *env, ani_object obj);
    bool IsInit();
    bool Compare(ani_env *env, ani_object obj);
    bool Compare(ani_env *env, ani_ref ref);
    bool HasFunctionImplemented(ani_env *env, const char *func);

private:
    bool CallFunction(ani_env *env, const char* func, std::vector<ani_ref> &parm);

private:
    ani_ref ref_ = nullptr;
    ani_object obj_ = nullptr;
    ani_vm *vm_ = nullptr;
};

class SubscriberInstanceManager {
public:
    static SubscriberInstanceManager* GetInstance()
    {
        static SubscriberInstanceManager instance;
        return &instance;
    }
    ~SubscriberInstanceManager() = default;

    bool HasNotificationSubscriber(
        ani_env *env, ani_object value, std::shared_ptr<StsSubscriberInstance> &subscriberInfo);
    bool AddSubscriberInstancesInfo(ani_env *env, std::shared_ptr<StsSubscriberInstance> &subscriberInfo);
    bool DelSubscriberInstancesInfo(ani_env *env, ani_ref ref);

    bool AddDeletingSubscriber(std::shared_ptr<StsSubscriberInstance> subscriber);
    void DelDeletingSubscriber(std::shared_ptr<StsSubscriberInstance> subscriber);

    bool Subscribe(ani_env *env, ani_object subscriber, ani_object info);
    bool SubscribeSelf(ani_env *env, ani_object subscriber);
    bool UnSubscribe(ani_env *env, ani_object subscriber);

    bool SubscribeNotificationWithInfo(ani_env *env, ani_object subscriber, ani_object info);
    bool SubscribeNotification(ani_env *env, ani_object subscriber);
private:
    SubscriberInstanceManager() {}

    bool ParseSubscriberInfo(ani_env *env, ani_object subscriber,
    ani_object info, sptr<OHOS::Notification::NotificationSubscribeInfo> SubscribeInfo);

    bool GetNotificationSubscriber(
        ani_env *env, ani_object value, std::shared_ptr<StsSubscriberInstance> &subscriberInfo);

    void FillSubscribedFlags(
        ani_env *env, std::shared_ptr<StsSubscriberInstance> &subscriberInfo, uint32_t &subscribedFlags);

private:
    std::mutex mutex_;
    std::vector<std::shared_ptr<StsSubscriberInstance>> subscriberInstances_;
    std::mutex delMutex_;
    std::vector<std::shared_ptr<StsSubscriberInstance>> DeletingSubscriber;
};

bool IsValidRemoveReason(int32_t reasonType);
bool UnWarpReasonEnum(ani_env *env, const ani_object enumItem, int32_t &outEnum);
bool UnWarpNotificationKey(ani_env *env, const ani_object obj, NotificationKey &OutObj);
bool UnwarpOperationInfo(ani_env *env, const ani_object obj, StsNotificationOperationInfo &outObj);
sptr<StsNotificationOperationInfo> GetOperationInfoForDistributeOperation(
    ani_env *env, ani_string hashcode, ani_object operationInfo, bool &noWithOperationInfo);

/**
 * @brief Builds the operation info of triggerUserReply (2.2): only actionName/userInput/buttonIndex are
 *        read; operationType is deliberately ignored (遗留 1). Returns nullptr on a parameter error.
 * @param operationNameOut Receives the operation name; empty or too long is rejected here, and the
 *        supported scenarios are checked by the service.
 */
sptr<StsNotificationOperationInfo> GetOperationInfoForTriggerUserReply(ani_env *env, ani_string operationName,
    ani_string hashcode, ani_object operationInfo, std::string &operationNameOut);
} // namespace NotificationSts
} // OHOS
#endif