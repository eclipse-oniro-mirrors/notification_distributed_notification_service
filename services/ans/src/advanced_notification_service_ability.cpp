/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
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

#include "advanced_notification_service_ability.h"

#include <memory>

#include "singleton.h"
#include "notification_extension_wrapper.h"
#include "system_event_observer.h"
#include "common_event_manager.h"
#ifdef ALL_SCENARIO_COLLABORATION
#include "distributed_device_manager.h"
#include "distributed_extension_service.h"
#endif
#include "advanced_notification_service.h"
#include "notification_clean_mgr.h"
#include "notification_mode_mgr.h"
#include "notification_preferences.h"
#ifdef ENABLE_ANS_TELEPHONY_CUST_WRAPPER
#include "telephony_extension_wrapper.h"
#endif
#include "advanced_datashare_helper.h"
#include "notification_ai_extension_wrapper.h"
#include "app_operation/app_operation_ffrt_ports.h"
#include "app_operation/app_operation_runner_holder.h"
#include "lease_store/preferences_lease_store.h"
#include "call_adapter.h"
#include "process_query_adapter.h"
#include "schedule_report_adapter.h"
#include "wake_lock_adapter.h"
#include "advanced_notification_inline.h"
#include "ans_service_errors.h"
#include "parameters.h"

namespace OHOS {
namespace Notification {
namespace {
REGISTER_SYSTEM_ABILITY_BY_ID(AdvancedNotificationServiceAbility, ADVANCED_NOTIFICATION_SERVICE_ABILITY_ID, true);
constexpr const char* USER_REPLY_LEASE_STORE_KEY = "liveview_reply_lease";

/**
 * @brief Composition root of the app-operation runner: the entry creates the adapters and ports.
 */
void StartSharedAppOperationRunner()
{
    Domain::AppOperationRunnerPorts ports;
    ports.runnerQueue = std::make_shared<Domain::FfrtSerialQueue>("ans_app_operation_runner");
    ports.ioQueue = std::make_shared<Domain::FfrtSerialQueue>("ans_app_operation_io");
    ports.callbackQueue = std::make_shared<Domain::FfrtSerialQueue>("ans_app_operation_callback");
    ports.callAdapter = std::shared_ptr<Infra::ICallAdapter>(Infra::CreateAnsCallAdapter());
    ports.processQuery = std::shared_ptr<Infra::IProcessQueryAdapter>(Infra::CreateAnsProcessQueryAdapter());
    ports.scheduleReport = std::shared_ptr<Infra::IScheduleReportAdapter>(Infra::CreateAnsScheduleReportAdapter());
    ports.wakeLock = std::shared_ptr<Infra::IWakeLockAdapter>(Infra::CreateAnsWakeLockAdapter());
    ports.clock = std::make_shared<Domain::SteadyClock>();
    ports.alarm = std::make_shared<Domain::DelayedTaskAlarm>(ports.runnerQueue);
    Domain::StartAppOperationRunner(std::move(ports),
        std::make_shared<PreferencesLeaseStore>(USER_REPLY_LEASE_STORE_KEY));
}
}

const std::string EXTENSION_BACKUP = "backup";
const std::string EXTENSION_RESTORE = "restore";
const std::string EXTENSION_CLEAN = "sa_cleanup";
const std::string BOOTEVENT_ANS_REGISTER_READY = "bootevent.ans.register.ready";
const std::string PARAM_TRUE = "true";
const int32_t ALL_CONNECT_SA_ID = 70633;

AdvancedNotificationServiceAbility::AdvancedNotificationServiceAbility(const int32_t systemAbilityId, bool runOnCreate)
    : SystemAbility(systemAbilityId, runOnCreate), service_(nullptr)
{}

AdvancedNotificationServiceAbility::~AdvancedNotificationServiceAbility()
{
    UnsubscribeCommonEvent();
}

void AdvancedNotificationServiceAbility::OnStart()
{
    if (NotificationModeMgr::GetInstance()->IsModeActive(NotificationModeMgr::Mode::BOPD) ||
        NotificationModeMgr::GetInstance()->IsModeActive(NotificationModeMgr::Mode::RESCUE)) {
        ANS_LOGW("Skip init agentmgr in bopd or rescue mode");
        return;
    }
    if (service_ != nullptr) {
        return;
    }
    SystemEventObserver::InitSaStartTime();
    service_ = AdvancedNotificationService::GetInstance();
    if (service_ == nullptr) {
        ANS_LOGE("Failed to create AdvancedNotificationService instance.");
        return;
    }
    service_->CreateDialogManager();

    bool isCleanupMode = NotificationModeMgr::GetInstance()->IsModeActive(NotificationModeMgr::Mode::CLEANUP);
    if (!isCleanupMode) {
        // Queue live view recovery before publishing the SA so early owner updates wait
        // behind the recovery task on notificationSvrQueue_ and cannot miss recovered records.
        RecoverLiveViewOnStart();
    }

    if (!Publish(service_)) {
        return;
    }

    if (isCleanupMode) {
        ANS_LOGW("Cleanup mode, skip remaining init and send register ready");
        ProcessRegisterReady();
        return;
    }

    StartSharedAppOperationRunner();
    AddSystemAbilityListener(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID);
    AddSystemAbilityListener(COMMON_EVENT_SERVICE_ID);
    AddSystemAbilityListener(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
#ifdef ENABLE_ANS_TELEPHONY_CUST_WRAPPER
    TEL_EXTENTION_WRAPPER->InitTelExtentionWrapper();
#endif
#if defined(ANS_FEATURE_PRIORITY_NOTIFICATION) || defined(ANS_FEATURE_AGGREGATION_NOTIFICATION)
    NOTIFICATION_AI_EXTENSION_WRAPPER->Init();
#endif
    AddSystemAbilityListener(DISTRIBUTED_HARDWARE_DEVICEMANAGER_SA_ID);
    AddSystemAbilityListener(ALL_CONNECT_SA_ID);
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED
    service_->TryStartExtensionSubscribeService();
#endif
}

void AdvancedNotificationServiceAbility::RecoverLiveViewOnStart()
{
    if (service_ != nullptr) {
        service_->RecoverLiveViewFromDb();
    }
}

void AdvancedNotificationServiceAbility::OnStop()
{
    Domain::StopAppOperationRunner();
    service_ = nullptr;
}

bool AdvancedNotificationServiceAbility::SubscribeCommonEvent()
{
    ANS_LOGW("COMMON_EVENT_SERVICE_ID");
    if (isDatashaReready_) {
        return false;
    }
    if (subscriber_ != nullptr) {
        // Already subscribed (e.g. CES re-online while datashare not ready):
        // the existing subscription is kept alive by the CES client SDK
        // self-healing, do not subscribe again to avoid duplicate delivery.
        return true;
    }
    EventFwk::MatchingSkills matchingSkills;
    matchingSkills.AddEvent("usual.event.DATA_SHARE_READY");
    EventFwk::CommonEventSubscribeInfo subscribeInfo(matchingSkills);
    subscriber_ = std::make_shared<SystemEventSubscriber>(
        subscribeInfo, std::bind(&AdvancedNotificationServiceAbility::OnReceiveEvent, this, std::placeholders::_1));
    if (subscriber_ == nullptr) {
        ANS_LOGD("subscriber_ is nullptr");
        return false;
    }
    if (!EventFwk::CommonEventManager::SubscribeCommonEvent(subscriber_)) {
        // Reset so that the next OnAddSystemAbility(CES) can retry.
        subscriber_ = nullptr;
        return false;
    }

    return true;
}

void AdvancedNotificationServiceAbility::UnsubscribeCommonEvent()
{
    if (subscriber_ != nullptr) {
        EventFwk::CommonEventManager::NewUnSubscribeCommonEvent(subscriber_);
        subscriber_ = nullptr;
    }
}

void AdvancedNotificationServiceAbility::OnAddSystemAbility(int32_t systemAbilityId, const std::string &deviceId)
{
    ANS_LOGI("SA %{public}d start", systemAbilityId);
    if (systemAbilityId == DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID) {
        ANS_LOGW("DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID");
        if (AdvancedDatashareObserver::GetInstance().CheckIfSettingsDataReady()) {
            bool expected = false;
            if (!isDatashaReready_.compare_exchange_strong(expected, true)) {
                return;
            }
#ifdef ENABLE_ANS_AGGREATION
            EXTENTION_WRAPPER->CheckIfSetlocalSwitch();
#endif
            AdvancedDatashareHelper::SetIsDataShareReady(true);
            DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->Init();
        }
    } else if (systemAbilityId == COMMON_EVENT_SERVICE_ID) {
        if (!SubscribeCommonEvent()) {
            return;
        }
    } else if (systemAbilityId == BUNDLE_MGR_SERVICE_SYS_ABILITY_ID) {
        ANS_LOGW("BUNDLE_MGR_SERVICE_SYS_ABILITY_ID");
        if (isDatashaReready_) {
            return;
        }
        auto notificationService = AdvancedNotificationService::GetInstance();
        if (notificationService == nullptr) {
            ANS_LOGW("notification service is not initial.");
            return;
        }
        notificationService->ResetDistributedEnabled();
    } else if (systemAbilityId == DISTRIBUTED_HARDWARE_DEVICEMANAGER_SA_ID) {
#ifdef ALL_SCENARIO_COLLABORATION
        DistributedDeviceManager::GetInstance().RegisterDms(true);
        DistributedDeviceManager::GetInstance().InitTrustList(true);
#endif
    } else if (systemAbilityId == ALL_CONNECT_SA_ID) {
#ifdef ALL_SCENARIO_COLLABORATION
        DistributedExtensionService::GetInstance().OnAllConnectOnline();
#endif
    }
}

void AdvancedNotificationServiceAbility::OnReceiveEvent(const EventFwk::CommonEventData &data)
{
    std::string action = data.GetWant().GetAction();
    ANS_LOGI("receive %{public}s", action.c_str());
    if (action == "usual.event.DATA_SHARE_READY") {
        bool expected = false;
        if (!isDatashaReready_.compare_exchange_strong(expected, true)) {
            return;
        }
        AdvancedDatashareHelper::SetIsDataShareReady(true);
        DelayedSingleton<AdvancedDatashareHelper>::GetInstance()->Init();
#ifdef ENABLE_ANS_AGGREATION
        EXTENTION_WRAPPER->CheckIfSetlocalSwitch();
#endif
    }
}

void AdvancedNotificationServiceAbility::OnRemoveSystemAbility(int32_t systemAbilityId, const std::string &deviceId)
{
    if (systemAbilityId != COMMON_EVENT_SERVICE_ID) {
        return;
    }
}

int32_t AdvancedNotificationServiceAbility::OnExtension(const std::string& extension,
    MessageParcel& data, MessageParcel& reply)
{
    ANS_LOGI("extension is %{public}s.", extension.c_str());
    if (extension == EXTENSION_CLEAN) {
        if (!NotificationModeMgr::GetInstance()->IsModeActive(NotificationModeMgr::Mode::CLEANUP)) {
            ANS_LOGE("OnClean dispatched but not in Cleanup mode, refuse to clean");
            return ERR_ANS_INNER_NOT_ALLOWED;
        }
        auto cleanMgr = DelayedSingleton<NotificationCleanMgr>::GetInstance();
        if (cleanMgr == nullptr) {
            ANS_LOGE("Get NotificationCleanMgr failed");
            return ERR_ANS_INNER_SERVICE_NOT_READY;
        }
        int32_t ret = cleanMgr->OnClean();
        if (ret != ERR_ANS_INNER_OK) {
            ANS_LOGE("OnClean failed, err is %{public}d.", ret);
        }
        return ret;
    }
    auto notificationService = AdvancedNotificationService::GetInstance();
    if (notificationService == nullptr) {
        ANS_LOGW("notification service is not initial.");
        return ERR_OK;
    }
    if (extension == EXTENSION_BACKUP) {
        return notificationService->OnBackup(data, reply);
    } else if (extension == EXTENSION_RESTORE) {
        return notificationService->OnRestore(data, reply);
    }
    return ERR_OK;
}

void AdvancedNotificationServiceAbility::ProcessRegisterReady()
{
    ANS_LOGI("ProcessRegisterReady start");
    if (!OHOS::system::SetParameter(BOOTEVENT_ANS_REGISTER_READY, PARAM_TRUE)) {
        ANS_LOGE("set ans register ready failed");
    }
    ANS_LOGI("ProcessRegisterReady end");
}
}  // namespace Notification
}  // namespace OHOS
