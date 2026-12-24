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

#include "advanced_notification_service.h"
#include "singleton.h"
#include "access_token_helper.h"
#include "aes_gcm_helper.h"
#include "advanced_datashare_helper.h"
#include "ans_service_errors.h"
#include "ans_log_wrapper.h"
#include "ans_permission_def.h"
#include "bluetooth_remote_device.h"
#include "bundle_manager_helper.h"
#include "errors.h"
#include "notification_bluetooth_helper.h"
#include "notification_bundle_icon_info.h"
#include "notification_config_parse.h"
#include "notification_preferences.h"
#include "notification_timer_info.h"
#include "os_account_manager.h"
#include "os_account_manager_helper.h"
#include "parameters.h"
#include "time_service_client.h"

namespace OHOS {
namespace Notification {
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED

using STARTUP = int32_t (*)(std::function<void()>, std::function<void(uint32_t, uint32_t, int32_t, std::string)>,
    std::function<bool()>);
using SHUTDOWN = void (*)();
using SET_LIFECYCLE_DESTROY_TIME = void (*)(uint32_t);
using SUBSCRIBE = void (*)(const sptr<NotificationBundleOption>,
    const std::vector<sptr<NotificationBundleOption>> &);
using SUBSCRIBE_NOTIFICATION = void (*)(const sptr<NotificationBundleOption>, int32_t);
using UNSUBSCRIBE = void (*)(const sptr<NotificationBundleOption>);
using GETSUBSCRIBECOUNT = size_t (*)();
namespace {
constexpr const char* ANS_EXTENSION_SERVICE_MODULE_NAME = "libans_extension_service.z.so";
constexpr const int64_t SHUTDOWN_DELAY_TIME = 1;    // 1s
}

bool AdvancedNotificationService::isExtensionServiceExist()
{
    return notificationExtensionLoaded_.load() && notificationExtensionHandler_ != nullptr
        && notificationExtensionHandler_->IsValid();
}

int32_t AdvancedNotificationService::LoadExtensionService()
{
    if (isExtensionServiceExist()) {
        return 0;
    }
    notificationExtensionHandler_ = std::make_shared<NotificationLoadUtils>(ANS_EXTENSION_SERVICE_MODULE_NAME);
    if (notificationExtensionHandler_ == nullptr) {
        ANS_LOGW("notificationExtensionHandle init failed.");
        return -1;
    }

    STARTUP startup = (STARTUP)notificationExtensionHandler_->GetProxyFunc("Startup");
    if (startup == nullptr) {
        ANS_LOGW("GetProxyFunc Startup init failed.");
        return -1;
    }

    // The CCM config is parsed by this process only; push the destroy time to the extension
    // service so that the extension DSO does not need its own config parser.
    SET_LIFECYCLE_DESTROY_TIME setDestroyTime =
        (SET_LIFECYCLE_DESTROY_TIME)notificationExtensionHandler_->GetProxyFunc("SetLifecycleDestroyTime");
    uint32_t destroyTime = 0;
    if (setDestroyTime != nullptr &&
        DelayedSingleton<NotificationConfigParse>::GetInstance()->
            IsNotificationExtensionLifecycleDestroyTimeConfigured(destroyTime)) {
        setDestroyTime(destroyTime);
    }

    startup(nullptr, [](uint32_t sceneId, uint32_t branchId, int32_t errorCode, std::string message) {
        HaMetaMessage msg = HaMetaMessage(sceneId, branchId);
        NotificationAnalyticsUtil::ReportModifyEvent(msg.Message(message));
    }, []() -> bool {
        auto datashareHelper = DelayedSingleton<AdvancedDatashareHelper>::GetInstance();
        if (datashareHelper == nullptr) {
            ANS_LOGE("The data share helper is nullptr.");
            return false;
        }
        return datashareHelper->IsPCModeEnabled();
    });
    notificationExtensionLoaded_.store(true);
    return 0;
}

int32_t AdvancedNotificationService::SubscribeExtensionService(
    const sptr<NotificationBundleOption> &bundleOption,
    const std::vector<sptr<NotificationBundleOption>> &bundles)
{
    if (!isExtensionServiceExist()) {
        return -1;
    }

    SUBSCRIBE subscribe = (SUBSCRIBE)notificationExtensionHandler_->GetProxyFunc("Subscribe");
    if (subscribe == nullptr) {
        ANS_LOGW("GetProxyFunc Subscribe init failed.");
        return -1;
    }
    subscribe(bundleOption, bundles);
    return 0;
}

int32_t AdvancedNotificationService::UnSubscribeExtensionService(const sptr<NotificationBundleOption> &bundleOption)
{
    if (!isExtensionServiceExist()) {
        return -1;
    }

    UNSUBSCRIBE unsubscribe = (UNSUBSCRIBE)notificationExtensionHandler_->GetProxyFunc("Unsubscribe");
    if (unsubscribe == nullptr) {
        ANS_LOGW("GetProxyFunc Unsubscribe init failed.");
        return -1;
    }
    unsubscribe(bundleOption);
    return 0;
}

int32_t AdvancedNotificationService::ShutdownExtensionService()
{
    if (!isExtensionServiceExist()) {
        return -1;
    }

    SHUTDOWN shutdown = (SHUTDOWN)notificationExtensionHandler_->GetProxyFunc("Shutdown");
    if (shutdown == nullptr) {
        ANS_LOGW("GetProxyFunc Shutdown init failed.");
        return -1;
    }
    shutdown();
    return 0;
}

int32_t AdvancedNotificationService::SubscribeExtensionServiceNotification(
    const sptr<NotificationBundleOption> &bundleOption, int32_t priorityStrategy)
{
    if (!isExtensionServiceExist()) {
        return -1;
    }

    SUBSCRIBE_NOTIFICATION subscribeNotification =
        (SUBSCRIBE_NOTIFICATION)notificationExtensionHandler_->GetProxyFunc("SubscribeWithStrategy");
    if (subscribeNotification == nullptr) {
        ANS_LOGW("GetProxyFunc SubscribeNotification init failed.");
        return -1;
    }
    subscribeNotification(bundleOption, priorityStrategy);
    return 0;
}

void AdvancedNotificationService::CheckExtensionServiceCondition(
    std::vector<sptr<NotificationBundleOption>> &bundles,
    std::vector<std::pair<sptr<NotificationBundleOption>,
    std::vector<sptr<NotificationBundleOption>>>> &subscribedBundleInfos,
    std::vector<sptr<NotificationBundleOption>> &unsubscribedBundles)
{
    subscribedBundleInfos.clear();
    SeparatePrioritySubscribers(bundles);

    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_7);
    auto datashareHelper = DelayedSingleton<AdvancedDatashareHelper>::GetInstance();
    if (datashareHelper != nullptr && datashareHelper->IsPCModeEnabled()) {
        ANS_LOGW("PC Mode, skip loading ExtensionService");
        NotificationAnalyticsUtil::ReportModifyEvent(message.Message("cannot subscribe, due to PC Mode"));
        unsubscribedBundles = bundles;
        return;
    }

    FilterPermissionBundles(bundles, unsubscribedBundles);
    if (bundles.empty()) {
        ANS_LOGW("User has no permission, skip loading ExtensionService");
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.Message("cannot subscribe, due to User has no permission"));
        return;
    }

    FilterGrantedBundles(bundles, unsubscribedBundles);
    if (bundles.empty()) {
        ANS_LOGW("No bundle is granted, skip loading ExtensionService");
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.Message("cannot subscribe, due to No bundle is granted"));
        return;
    }
    FilterBundlesByBluetoothConnection(bundles, unsubscribedBundles);
    if (bundles.empty()) {
        ANS_LOGW("No valid bluetooth connections found, skip loading ExtensionService");
        NotificationAnalyticsUtil::ReportModifyEvent(message.Message(
            "cannot subscribe, due to No valid bluetooth connections found"));
        return;
    }

    ClassifyNormalSubscribers(bundles, subscribedBundleInfos, unsubscribedBundles);
}

void AdvancedNotificationService::SeparatePrioritySubscribers(
    std::vector<sptr<NotificationBundleOption>> &bundles)
{
    for (auto it = bundles.begin(); it != bundles.end();) {
        if (*it == nullptr) {
            ANS_LOGW("nullptr bundle in SeparatePrioritySubscribers, removing");
            it = bundles.erase(it);
            continue;
        }
        if (IsSystemTypeSubscriber(*it)) {
            ANS_LOGI("bundle %{public}s is priority subscriber, skip filter",
                (*it)->GetBundleName().c_str());
            it = bundles.erase(it);
        } else {
            ++it;
        }
    }
}

void AdvancedNotificationService::ClassifyNormalSubscribers(
    const std::vector<sptr<NotificationBundleOption>> &bundles,
    std::vector<std::pair<sptr<NotificationBundleOption>,
    std::vector<sptr<NotificationBundleOption>>>> &subscribedBundleInfos,
    std::vector<sptr<NotificationBundleOption>> &unsubscribedBundles)
{
    std::vector<sptr<NotificationBundleOption>> enableBundles;
    for (const auto &bundle : bundles) {
        if (bundle == nullptr) {
            continue;
        }
        enableBundles.clear();
        ErrCode result = NotificationPreferences::GetInstance()->GetExtensionSubscriptionBundles(bundle, enableBundles);
        if (result == ERR_OK && !enableBundles.empty()) {
            subscribedBundleInfos.emplace_back(bundle, enableBundles);
        } else {
            ANS_LOGW("No enabled bundle found for %{public}s, unsubscribe it.", bundle->GetBundleName().c_str());
            unsubscribedBundles.emplace_back(bundle);
        }
    }
}

bool AdvancedNotificationService::IsSystemTypeSubscriber(const sptr<NotificationBundleOption> &bundle)
{
    std::vector<sptr<NotificationExtensionSubscriptionInfo>> infos;
    auto infoResult = NotificationPreferences::GetInstance()->GetExtensionSubscriptionInfos(bundle, infos);
    if (infoResult != ERR_OK || infos.empty()) {
        return false;
    }
    for (const auto &info : infos) {
        if (info != nullptr && info->GetType() == NotificationConstant::SubscribeType::SYSTEM) {
            return true;
        }
    }
    return false;
}

ErrCode AdvancedNotificationService::GetSystemSubscriptionStrategy(
    const sptr<NotificationBundleOption> &bundle, int32_t &priorityStrategy)
{
    priorityStrategy = 0;
    std::vector<sptr<NotificationExtensionSubscriptionInfo>> infos;
    ErrCode result = NotificationPreferences::GetInstance()->GetExtensionSubscriptionInfos(bundle, infos);
    if (result != ERR_OK) {
        return result;
    }
    for (const auto &info : infos) {
        if (info != nullptr && info->GetType() == NotificationConstant::SubscribeType::SYSTEM) {
            priorityStrategy = info->GetPriorityStrategy();
            break;
        }
    }
    return ERR_OK;
}

void AdvancedNotificationService::FilterPermissionBundles(std::vector<sptr<NotificationBundleOption>> &bundles,
    std::vector<sptr<NotificationBundleOption>> &mismatchedBundles)
{
    std::string noPermissionBundles = "";
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_7);
    for (auto it = bundles.begin(); it != bundles.end();) {
        AppExecFwk::BundleInfo bundleInfo;
        int32_t userId = -1;
        if (OsAccountManagerHelper::GetInstance().GetOsAccountLocalIdFromUid((*it)->GetUid(), userId) != ERR_OK ||
            userId < 0) {
            ANS_LOGE("Failed to get valid userId from uid, function: %{public}s, uid: %{public}d",
                __FUNCTION__, (*it)->GetUid());
            return;
        }
        int32_t flags = static_cast<int32_t>(AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION);
        auto result = BundleManagerHelper::GetInstance()->GetBundleInfoV9(
            (*it)->GetBundleName(), flags, bundleInfo, userId);
        if (result && AccessTokenHelper::VerifyCallerPermission(
            bundleInfo.applicationInfo.accessTokenId, OHOS_PERMISSION_SUBSCRIBE_NOTIFICATION)
            && AccessTokenHelper::VerifyCallerPermission(
                bundleInfo.applicationInfo.accessTokenId, OHOS_PERMISSION_ACCESS_BLUETOOTH)) {
            ++it;
        } else {
            noPermissionBundles.append((*it)->GetBundleName())
                .append(":")
                .append(std::to_string((*it)->GetUid()))
                .append(",");
            mismatchedBundles.emplace_back(*it);
            it = bundles.erase(it);
        }
    }
    if (!noPermissionBundles.empty()) {
        std::string errMessage = noPermissionBundles;
        errMessage.append(" cannot subscribe, due to User has no permission");
        NotificationAnalyticsUtil::ReportModifyEvent(message.Message(errMessage));
    }
}

void AdvancedNotificationService::FilterGrantedBundles(std::vector<sptr<NotificationBundleOption>> &bundles,
    std::vector<sptr<NotificationBundleOption>> &mismatchedBundles)
{
    std::string noGrantedBundles = "";
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_7);
    for (auto it = bundles.begin(); it != bundles.end();) {
        NotificationConstant::SWITCH_STATE state;
        if (NotificationPreferences::GetInstance()->GetExtensionSubscriptionEnabled(*it, state) == ERR_OK &&
            state == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON) {
            ++it;
        } else {
            noGrantedBundles.append((*it)->GetBundleName())
                .append(":")
                .append(std::to_string((*it)->GetUid()))
                .append(",");
            mismatchedBundles.emplace_back(*it);
            it = bundles.erase(it);
        }
    }
    if (!noGrantedBundles.empty()) {
        std::string errMessage = noGrantedBundles;
        errMessage.append(" cannot subscribe, due to No bundle is granted");
        NotificationAnalyticsUtil::ReportModifyEvent(message.Message(errMessage));
    }
}

void AdvancedNotificationService::FilterBundlesByBluetoothConnection(
    std::vector<sptr<NotificationBundleOption>> &bundles,
    std::vector<sptr<NotificationBundleOption>> &mismatchedBundles)
{
    std::string noBluetoothBundles = "";
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_7);
    for (auto it = bundles.begin(); it != bundles.end();) {
        std::vector<sptr<NotificationExtensionSubscriptionInfo>> infos;
        ErrCode result = NotificationPreferences::GetInstance()->GetExtensionSubscriptionInfos(*it, infos);
        if (result != ERR_OK || infos.empty()) {
            mismatchedBundles.emplace_back(*it);
            it = bundles.erase(it);
            continue;
        }
        bool hasValidConnection = CheckBluetoothConnectionInInfos(*it, infos);
        if (hasValidConnection) {
            ++it;
        } else {
            noBluetoothBundles.append((*it)->GetBundleName())
                .append(":")
                .append(std::to_string((*it)->GetUid()))
                .append(",");
            mismatchedBundles.emplace_back(*it);
            it = bundles.erase(it);
        }
    }
    if (!noBluetoothBundles.empty()) {
        std::string errMessage = noBluetoothBundles;
        errMessage.append(" cannot subscribe, due to No valid bluetooth connections found");
        NotificationAnalyticsUtil::ReportModifyEvent(message.Message(errMessage));
    }
}

bool AdvancedNotificationService::CheckBluetoothConnectionInInfos(
    const sptr<NotificationBundleOption> &bundleOption,
    const std::vector<sptr<NotificationExtensionSubscriptionInfo>>& infos)
{
    for (auto& info : infos) {
        if (info == nullptr) {
            continue;
        }
        std::string bluetoothAddress = info->GetAddr();
        if (bluetoothAddress.empty()) {
            continue;
        }
        if (!NotificationBluetoothHelper::GetInstance().CheckBluetoothConditions(bluetoothAddress)) {
            continue;
        }
        return true;
    }
    return false;
}
#endif

bool AdvancedNotificationService::HasExtensionSubscriptionStateChanged(
    const sptr<NotificationBundleOption> &bundle, bool enabled)
{
    if (bundle == nullptr) {
        return true;
    }

    NotificationConstant::SWITCH_STATE state;
    ErrCode result = NotificationPreferences::GetInstance()->GetExtensionSubscriptionEnabled(bundle, state);
    if (result != ERR_OK) {
        return true;
    }

    bool oldEnabled = (state == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON);

    if (state == NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF) {
        return true;
    }

    return (oldEnabled != enabled);
}
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED
bool AdvancedNotificationService::EnsureBundlesCanSubscribeOrUnsubscribe(
    const sptr<NotificationBundleOption> &bundle)
{
    std::vector<sptr<NotificationBundleOption>> bundles{bundle};
    return EnsureBundlesCanSubscribeOrUnsubscribe(bundles);
}

bool AdvancedNotificationService::EnsureBundlesCanSubscribeOrUnsubscribe(
    const std::vector<sptr<NotificationBundleOption>> &bundles)
{
    std::vector<std::pair<sptr<NotificationBundleOption>,
        std::vector<sptr<NotificationBundleOption>>>> subscribedBundleInfos;
    std::vector<sptr<NotificationBundleOption>> unsubscribedBundles;
    std::vector<sptr<NotificationBundleOption>> checkedBundles{bundles};
    CheckExtensionServiceCondition(checkedBundles, subscribedBundleInfos, unsubscribedBundles);
    if (subscribedBundleInfos.size() > 0 && !isExtensionServiceExist() && LoadExtensionService() != 0) {
        ANS_LOGW("No extension bundle info found, skip subscribe.");
        return false;
    }
    for (const auto& extensionBundleInfo : subscribedBundleInfos) {
        SubscribeExtensionService(extensionBundleInfo.first, extensionBundleInfo.second);
    }
    for (const auto& bundle : unsubscribedBundles) {
        UnSubscribeExtensionService(bundle);
    }
    return true;
}
bool AdvancedNotificationService::ShutdownExtensionServiceAndUnSubscribed(const sptr<NotificationBundleOption> &bundle)
{
    if (UnSubscribeExtensionService(bundle) != 0) {
        return false;
    }

    return true;
}

void AdvancedNotificationService::HandleBundleInstall(const sptr<NotificationBundleOption> &bundleOption)
{
    if (bundleOption == nullptr) {
        ANS_LOGE("HandleBundleInstall bundleOption is nullptr");
        return;
    }

    notificationSvrQueue_.Submit(std::bind([=]() {
        HandleNewWhitelistBundle(bundleOption);
        if (!BundleManagerHelper::GetInstance()->CheckBundleImplExtensionAbility(bundleOption)) {
            return;
        }

        std::vector<sptr<NotificationBundleOption>> insertBundles;
        ErrCode result = ERR_OK;
        std::vector<std::string> bundleNames;
        NotificationConfigParse::GetInstance()->GetNotificationExtensionEnabledBundlesWriteList(bundleNames);
        for (const auto& bundleName : bundleNames) {
            sptr<NotificationBundleOption> opt = new (std::nothrow) NotificationBundleOption(bundleName, 0);
            if (opt == nullptr) {
                ANS_LOGE("Failed to create NotificationBundleOption");
                continue;
            }
            sptr<NotificationBundleOption> bundle = GenerateValidBundleOptionV2(opt);
            if (bundle == nullptr) {
                ANS_LOGE("Failed to create GenerateValidBundleOptionV2 for %{public}s", bundleName.c_str());
                continue;
            }
            insertBundles.emplace_back(bundle);
            if (!GetCloneBundleList(bundle, insertBundles)) {
                ANS_LOGE("Failed to GetCloneBundleList for %{public}s", bundleName.c_str());
                continue;
            }
        }

        ProcessSetUserGrantedBundleState(bundleOption, insertBundles, true, result);
        if (result != ERR_OK) {
            ANS_LOGE("Failed to set enabled bundles into database, ret: %{public}d", result);
            return;
        }
        PublishExtensionServiceStateChange(NotificationConstant::EXTENSION_ABILITY_ADDED, bundleOption, false, {});
        cacheNotificationExtensionBundles_.emplace_back(bundleOption);
    }));
}

void AdvancedNotificationService::HandleBundleUpdate(const sptr<NotificationBundleOption> &bundleOption)
{
    if (bundleOption == nullptr) {
        ANS_LOGE("HandleBundleUpdate bundleOption is nullptr");
        return;
    }
    notificationSvrQueue_.Submit(std::bind([=]() {
        if (!BundleManagerHelper::GetInstance()->CheckBundleImplExtensionAbility(bundleOption)) {
            auto it = FindBundleInCache(bundleOption);
            if (it != cacheNotificationExtensionBundles_.end()) {
                cacheNotificationExtensionBundles_.erase(it);
                ShutdownExtensionServiceAndUnSubscribed(bundleOption);
                PublishExtensionServiceStateChange(
                    NotificationConstant::EXTENSION_ABILITY_REMOVED, bundleOption, false, {});
            }
            return;
        }
        int32_t installedUserId = -1;
        int32_t currentUserId = -1;
        if (OsAccountManagerHelper::GetInstance().GetOsAccountLocalIdFromUid(
            bundleOption->GetUid(), installedUserId) != ERR_OK || installedUserId < 0) {
            ANS_LOGE("Failed to get valid userId from uid, function: %{public}s, uid: %{public}d",
                __FUNCTION__, bundleOption->GetUid());
            return;
        }
        OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(currentUserId);
        if (installedUserId != currentUserId) {
            ANS_LOGE("update another user package, skip check extensionService");
            return;
        }

        std::vector<sptr<NotificationBundleOption>> enabledBundles;
        ErrCode result = ERR_OK;
        bool enabled = false;
        EnsureBundlesCanSubscribeOrUnsubscribe(bundleOption);
        NotificationConstant::SWITCH_STATE state;
        result = NotificationPreferences::GetInstance()->GetExtensionSubscriptionEnabled(bundleOption, state);
        if (result != ERR_OK) {
            ANS_LOGE("Failed to get user granted state for bundle: %{public}s, ret: %{public}d",
                bundleOption->GetBundleName().c_str(), result);
            return;
        }
        enabled = ((state == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON) ? true : false);
        auto it = FindBundleInCache(bundleOption);
        if (it != cacheNotificationExtensionBundles_.end()) {
            ANS_LOGW("HandleBundleUpdate bundle already exists, skip publish event");
            return;
        }
        cacheNotificationExtensionBundles_.emplace_back(bundleOption);
        PublishExtensionServiceStateChange(NotificationConstant::EXTENSION_ABILITY_ADDED, bundleOption, enabled, {});
    }));
}

void AdvancedNotificationService::HandleBundleUninstall(const sptr<NotificationBundleOption> &bundleOption)
{
    ANS_LOGE("HandleBundleUninstall");
    if (bundleOption == nullptr) {
        ANS_LOGE("HandleBundleUninstall bundleOption is nullptr");
        return;
    }
    notificationSvrQueue_.Submit(std::bind([=]() {
        auto it = FindBundleInCache(bundleOption);
        if (it != cacheNotificationExtensionBundles_.end()) {
            cacheNotificationExtensionBundles_.erase(it);
            ShutdownExtensionServiceAndUnSubscribed(bundleOption);
            PublishExtensionServiceStateChange(
                NotificationConstant::EXTENSION_ABILITY_REMOVED, bundleOption, false, {});
        }

        std::vector<sptr<NotificationBundleOption>> insertBundles { bundleOption };
        std::vector<sptr<NotificationBundleOption>> extensionBundles;
        GetCachedNotificationExtensionBundles(extensionBundles);
        for (auto bundle : extensionBundles) {
            ErrCode result = ERR_OK;
            ProcessSetUserGrantedBundleState(bundle, insertBundles, false, result);
            if (result != ERR_OK) {
                ANS_LOGE("Failed to ProcessSetUserGrantedBundleState: %{public}d", result);
                continue;
            }
        }
    }));
}

void AdvancedNotificationService::HandleNewWhitelistBundle(const sptr<NotificationBundleOption> &bundleOption)
{
    ANS_LOGD("HandleNewWhitelistBundle entry");
    ErrCode result = ERR_OK;
    std::vector<std::string> bundleNames;
    NotificationConfigParse::GetInstance()->GetNotificationExtensionEnabledBundlesWriteList(bundleNames);
    if (std::find(bundleNames.begin(), bundleNames.end(), bundleOption->GetBundleName()) == bundleNames.end()) {
        ANS_LOGD("Not whitelist bundle");
        return;
    }

    std::vector<sptr<NotificationBundleOption>> insertBundles { bundleOption };
    std::vector<sptr<NotificationBundleOption>> extensionBundles;
    GetCachedNotificationExtensionBundles(extensionBundles);
    for (auto bundle : extensionBundles) {
        ProcessSetUserGrantedBundleState(bundle, insertBundles, true, result);
        if (result != ERR_OK) {
            ANS_LOGE("Failed to ProcessSetUserGrantedBundleState true: %{public}d", result);
            continue;
        }
    }
    ANS_LOGD("HandleNewWhitelistBundle exit");
}

bool AdvancedNotificationService::EnsureBundlesCanSubscribePriority(
    const sptr<NotificationBundleOption> &bundle)
{
    if (bundle == nullptr) {
        ANS_LOGE("null bundle");
        return false;
    }
    if (!isExtensionServiceExist() && LoadExtensionService() != 0) {
        ANS_LOGW("Failed to load extension service.");
        return false;
    }
    int32_t priorityStrategy = 0;
    ErrCode strategyResult = GetSystemSubscriptionStrategy(bundle, priorityStrategy);
    if (strategyResult != ERR_OK) {
        ANS_LOGE("Failed to get system subscription strategy, ret: %{public}d", strategyResult);
        return false;
    }
    SubscribeExtensionServiceNotification(bundle, priorityStrategy);
    return true;
}

#endif

void AdvancedNotificationService::GetCachedNotificationExtensionBundles(
    std::vector<sptr<NotificationBundleOption>>& extensionBundles)
{
    if (cacheNotificationExtensionBundles_.size() != 0) {
        extensionBundles = cacheNotificationExtensionBundles_;
    } else {
        GetNotificationExtensionEnabledBundles(extensionBundles);
    }
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED
    // Priority subscribers should not be affected by ordinary bundle lifecycle events
    // (e.g. uninstall/grant change), otherwise a normal bundle uninstall could trigger
    // CheckExtensionServiceCondition on the priority subscriber and cause unexpected
    // unsubscribe. Filter them out from the result so they bypass the filter chain.
    SeparatePrioritySubscribers(extensionBundles);
#endif
}
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED
void AdvancedNotificationService::OnBluetoothStateChanged(int status)
{
    notificationSvrQueue_.Submit(std::bind([=]() {
        ANS_LOGD("ffrt enter!");
        ProcessBluetoothStateChanged(status);
    }));
}

void AdvancedNotificationService::OnBluetoothPairedStatusChanged(
    const OHOS::Bluetooth::BluetoothRemoteDevice &device, int state)
{
    notificationSvrQueue_.Submit(std::bind([=]() {
        ANS_LOGD("ffrt enter!");
        ProcessBluetoothPairedStatusChange(state);
    }));
}

void AdvancedNotificationService::CheckBluetoothStateChange()
{
    std::vector<sptr<NotificationBundleOption>> bundles;
    GetCachedNotificationExtensionBundles(bundles);
    EnsureBundlesCanSubscribeOrUnsubscribe(bundles);
}

void AdvancedNotificationService::ProcessBluetoothStateChanged(const int status)
{
    ANS_LOGD("ProcessBluetoothStateChanged");
    if (status == OHOS::Bluetooth::BTStateID::STATE_TURN_ON) {
        std::vector<sptr<NotificationBundleOption>> bundles;
        GetCachedNotificationExtensionBundles(bundles);
        if (bundles.empty()) {
            ANS_LOGD("No bundle match conditon");
            return;
        }
        EnsureBundlesCanSubscribeOrUnsubscribe(bundles);
    }
    if (status == OHOS::Bluetooth::BTStateID::STATE_TURN_OFF) {
        ShutdownExtensionService();
    }
}

void AdvancedNotificationService::ProcessBluetoothPairedStatusChange(int state)
{
    ANS_LOGD("ProcessBluetoothPairedStatusChange: state: %{public}d", state);
    if (state == OHOS::Bluetooth::PAIR_PAIRED || state == OHOS::Bluetooth::PAIR_NONE) {
        CheckBluetoothStateChange();
    }
}

bool AdvancedNotificationService::TryStartExtensionSubscribeService()
{
    notificationSvrQueue_.Submit(std::bind([=]() {
        ANS_LOGD("ffrt enter!");
        NotificationBluetoothHelper::GetInstance().RegisterBluetoothPairedDeviceObserver();
        std::vector<sptr<NotificationBundleOption>> bundles;
        bool hasBundles = GetNotificationExtensionEnabledBundles(bundles) == ERR_OK && !bundles.empty();
        std::vector<sptr<NotificationBundleOption>> priorityBundles;
        std::vector<sptr<NotificationBundleOption>> normalBundles;
        ClassifyExtensionBundles(bundles, priorityBundles, normalBundles);
        bool btEnabled = NotificationBluetoothHelper::GetInstance().CheckBluetoothSwitchState();
        if (!btEnabled) {
            ANS_LOGW("Bluetooth is not enabled, skip checking extension service condition");
            NotificationBluetoothHelper::GetInstance().RegisterBluetoothAccessObserver();
        }
        if (!normalBundles.empty() && btEnabled) {
            EnsureBundlesCanSubscribeOrUnsubscribe(normalBundles);
        }
        if (!priorityBundles.empty()) {
            RecoverPrioritySubscriptions(priorityBundles);
        }
    }));
    return true;
}

bool AdvancedNotificationService::IsPriorityBundle(const sptr<NotificationBundleOption> &bundle)
{
    std::vector<sptr<NotificationExtensionSubscriptionInfo>> infos;
    auto infoResult = NotificationPreferences::GetInstance()->GetExtensionSubscriptionInfos(bundle, infos);
    if (infoResult == ERR_OK) {
        for (const auto &info : infos) {
            if (info != nullptr &&
                info->GetType() == NotificationConstant::SubscribeType::SYSTEM) {
                return true;
            }
        }
    }
    return false;
}

void AdvancedNotificationService::ClassifyExtensionBundles(
    const std::vector<sptr<NotificationBundleOption>> &bundles,
    std::vector<sptr<NotificationBundleOption>> &priorityBundles,
    std::vector<sptr<NotificationBundleOption>> &normalBundles)
{
    for (const auto &bundle : bundles) {
        if (bundle == nullptr) {
            continue;
        }
        if (IsPriorityBundle(bundle)) {
            priorityBundles.push_back(bundle);
        } else {
            normalBundles.push_back(bundle);
        }
    }
}

void AdvancedNotificationService::RecoverPrioritySubscriptions(
    const std::vector<sptr<NotificationBundleOption>> &bundles)
{
    for (const auto &bundle : bundles) {
        if (bundle == nullptr) {
            continue;
        }
        int32_t priorityStrategy = 0;
        auto result = GetSystemSubscriptionStrategy(bundle, priorityStrategy);
        if (result != ERR_OK || priorityStrategy == 0) {
            continue;
        }
        if (!isExtensionServiceExist() && LoadExtensionService() != 0) {
            ANS_LOGW("Failed to load extension service for priority recovery.");
            return;
        }
        SubscribeExtensionServiceNotification(bundle, priorityStrategy);
    }
}
#endif

ErrCode AdvancedNotificationService::GetNotificationExtensionEnabledBundles(
    std::vector<sptr<NotificationBundleOption>>& bundles)
{
    ANS_LOGD("AdvancedNotificationService::GetNotificationExtensionEnabledBundles");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
    int32_t userId = -1;
    std::vector<AppExecFwk::ExtensionAbilityInfo> extensionInfos;
    ErrCode result = ERR_OK;
    OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(userId);
    if (!BundleManagerHelper::GetInstance()->QueryExtensionInfos(extensionInfos, userId)) {
        ANS_LOGE("Failed to QueryExtensionInfos, ret: %{public}d", result);
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).BranchId(BRANCH_4));
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    for (const auto& extensionInfo : extensionInfos) {
        AppExecFwk::BundleInfo bundleInfo;
        int32_t flags = static_cast<int32_t>(AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION);
        if (!BundleManagerHelper::GetInstance()->GetBundleInfoV9(extensionInfo.bundleName, flags, bundleInfo, userId)) {
            ANS_LOGW("GetNotificationExtensionEnabledBundles GetBundleInfoV9 faild");
            continue;
        }

        if (!AccessTokenHelper::VerifyCallerPermission(
            bundleInfo.applicationInfo.accessTokenId, OHOS_PERMISSION_SUBSCRIBE_NOTIFICATION)) {
            ANS_LOGW("GetNotificationExtensionEnabledBundles No Permission");
            NotificationAnalyticsUtil::ReportModifyEvent(
                message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message("Permission denied").BranchId(BRANCH_1));
            continue;
        }

        sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption(
            bundleInfo.name, bundleInfo.uid);
        if (bundleOption == nullptr) {
            ANS_LOGE("Failed to create NotificationBundleOption for %{public}s", extensionInfo.bundleName.c_str());
            continue;
        }
        bundles.emplace_back(bundleOption);
    }
    cacheNotificationExtensionBundles_ = bundles;
    return ERR_OK;
}

ErrCode AdvancedNotificationService::NotificationExtensionSubscribe(
    const std::vector<sptr<NotificationExtensionSubscriptionInfo>>& infos)
{
    ANS_LOGD("AdvancedNotificationService::NotificationExtensionSubscribe");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_SUBSCRIBE_NOTIFICATION)) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message("Permission denied").BranchId(BRANCH_1));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    if (infos.empty()) {
        ANS_LOGE("subscribe list is empty.");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        ANS_LOGE("Failed to create NotificationBundleOption");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_INVALID_PARAM).BranchId(BRANCH_5));
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    if (!BundleManagerHelper::GetInstance()->CheckBundleImplExtensionAbility(bundleOption)) {
        ANS_LOGE("App Not Implement NotificationSubscriberExtensionAbility.");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_NOT_IMPL_EXTENSIONABILITY).Message(
            "Not implement NotificationSubscriberExtensionAbility").BranchId(BRANCH_3));
        return ERR_ANS_INNER_NOT_IMPL_EXTENSIONABILITY;
    }
    if (bundleOption->GetAppIndex() > 0) {
        ANS_LOGE("Clone app cannot subscribe.");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message(
            "Clone app cannot subscribe").BranchId(BRANCH_13));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ProcessExtensionSubscriptionInfos(bundleOption, infos, result);
        NotificationAnalyticsUtil::ReportModifyEvent(message.BranchId(BRANCH_12).Message(bundleOption->GetBundleName() +
            ":" + std::to_string(bundleOption->GetUid()) + " subscribe"));
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Notification extension subscribe.");
    return result;
}

ErrCode AdvancedNotificationService::NotificationExtensionSubscribe(int32_t priorityStrategy)
{
    ANS_LOGD("AdvancedNotificationService::NotificationExtensionSubscribe with priorityStrategy");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
    if (!AccessTokenHelper::IsSystemApp()) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_NON_SYSTEM_APP).Message("Not systemApp").BranchId(BRANCH_1));
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }
    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_SYSTEM_SUBSCRIBER)) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message("Permission denied").BranchId(BRANCH_2));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }
    sptr<NotificationBundleOption> bundleOption;
    ErrCode validateResult = ValidateExtensionBundleOption(bundleOption);
    if (validateResult != ERR_OK) {
        return validateResult;
    }

    sptr<NotificationExtensionSubscriptionInfo> systemInfo =
        new (std::nothrow) NotificationExtensionSubscriptionInfo();
    if (systemInfo == nullptr) {
        ANS_LOGE("Failed to create system subscription info.");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    systemInfo->SetType(NotificationConstant::SubscribeType::SYSTEM);
    systemInfo->SetPriorityStrategy(priorityStrategy);

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit([&result, &message, systemInfo, bundleOption]() {
        result = NotificationPreferences::GetInstance()->SetExtensionSubscriptionInfos(
            bundleOption, {systemInfo});
        if (result != ERR_OK) {
            ANS_LOGE("Failed to set extension subscription infos, ret: %{public}d", result);
            return;
        }
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED
        AdvancedNotificationService::GetInstance()->EnsureBundlesCanSubscribePriority(bundleOption);
#endif
        NotificationAnalyticsUtil::ReportModifyEvent(message.BranchId(BRANCH_12).Message(bundleOption->GetBundleName() +
            ":" + std::to_string(bundleOption->GetUid()) + " subscribe notification"));
    });
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult,
        "Notification extension subscribe notification.");
    return result;
}

void AdvancedNotificationService::ProcessExtensionSubscriptionInfos(
    const sptr<NotificationBundleOption>& bundleOption,
    const std::vector<sptr<NotificationExtensionSubscriptionInfo>>& infos, ErrCode& result)
{
    ANS_LOGD("ffrt enter!");
    result = NotificationPreferences::GetInstance()->SetExtensionSubscriptionInfos(bundleOption, infos);
    if (result != ERR_OK) {
        ANS_LOGE("Failed to insert subscription info into db, ret: %{public}d", result);
        return;
    }
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED
    EnsureBundlesCanSubscribeOrUnsubscribe(bundleOption);
#endif
}

ErrCode AdvancedNotificationService::NotificationExtensionUnsubscribe()
{
    ANS_LOGD("AdvancedNotificationService::NotificationExtensionUnsubscribe");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_SUBSCRIBE_NOTIFICATION)) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message("Permission denied").BranchId(BRANCH_1));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        ANS_LOGE("Failed to create NotificationBundleOption");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_INVALID_PARAM).BranchId(BRANCH_5));
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        result = NotificationPreferences::GetInstance()->ClearExtensionSubscriptionInfos(bundleOption);
        if (result != ERR_OK) {
            ANS_LOGE("Failed to clean subscription info into db, ret: %{public}d", result);
            return;
        }
        NotificationAnalyticsUtil::ReportModifyEvent(message.BranchId(BRANCH_11).Message(bundleOption->GetBundleName() +
            ":" + std::to_string(bundleOption->GetUid()) + " unsubscribe"));
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED
        if (!ShutdownExtensionServiceAndUnSubscribed(bundleOption)) {
            return;
        }
#endif
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Notification extension unsubscribe.");

    return result;
}

ErrCode AdvancedNotificationService::GetSubscribeInfo(std::vector<sptr<NotificationExtensionSubscriptionInfo>>& infos)
{
    ANS_LOGD("AdvancedNotificationService::GetSubscribeInfo");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_SUBSCRIBE_NOTIFICATION)) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message("Permission denied").BranchId(BRANCH_1));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        ANS_LOGE("Failed to create NotificationBundleOption");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_INVALID_PARAM).BranchId(BRANCH_5));
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        result = NotificationPreferences::GetInstance()->GetExtensionSubscriptionInfos(bundleOption, infos);
        if (result != ERR_OK) {
            ANS_LOGE("Failed to get subscription info from db, ret: %{public}d", result);
            return;
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get subscribe info.");

    return result;
}

ErrCode AdvancedNotificationService::GetAllSubscriptionBundles(std::vector<sptr<NotificationBundleOption>>& bundles)
{
    ANS_LOGD("AdvancedNotificationService::GetAllSubscriptionBundles");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_NON_SYSTEM_APP).Message("Not systemApp").BranchId(BRANCH_1));
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message("Permission denied").BranchId(BRANCH_1));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }
    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        result = GetNotificationExtensionEnabledBundles(bundles);
        if (result != ERR_OK) {
            ANS_LOGE("Failed to get AllSubscriptionBundles, ret: %{public}d", result);
            return;
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get all subscription bundles.");
    return result;
}

ErrCode AdvancedNotificationService::IsUserGranted(bool& isEnabled)
{
    ANS_LOGD("AdvancedNotificationService::IsUserGranted");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_SUBSCRIBE_NOTIFICATION)) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message("Permission denied").BranchId(BRANCH_1));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        ANS_LOGE("Failed to create NotificationBundleOption");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_INVALID_PARAM).BranchId(BRANCH_5));
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    ErrCode result = ERR_OK;
    NotificationConstant::SWITCH_STATE state;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        result = NotificationPreferences::GetInstance()->GetExtensionSubscriptionEnabled(bundleOption, state);
        if (result != ERR_OK) {
            ANS_LOGE("Failed to get extensionsubscriptionenabled info from db, ret: %{public}d", result);
            return;
        }
        isEnabled = ((state == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON) ? true : false);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Is user granted.");

    return result;
}

ErrCode AdvancedNotificationService::GetUserGrantedState(
    const sptr<NotificationBundleOption>& targetBundle, bool& enabled)
{
    ANS_LOGD("AdvancedNotificationService::GetUserGrantedState");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_NON_SYSTEM_APP).Message("Not systemApp"));
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message("Permission denied").BranchId(BRANCH_1));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundle = GenerateValidBundleOptionV2(targetBundle);
    if (bundle == nullptr) {
        ANS_LOGE("Bundle is null.");
        ReportInvalidBundleOption(targetBundle, message);
        return ERR_ANS_INNER_INVALID_BUNDLE_OPTION;
    }

    if (!BundleManagerHelper::GetInstance()->CheckBundleImplExtensionAbility(bundle)) {
        ANS_LOGE("App Not Implement NotificationSubscriberExtensionAbility.");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_NOT_IMPL_EXTENSIONABILITY).Message(
            "Not implement NotificationSubscriberExtensionAbility").BranchId(BRANCH_3));
        return ERR_ANS_INNER_INVALID_BUNDLE_OPTION;
    }

    ErrCode result = ERR_OK;
    NotificationConstant::SWITCH_STATE state;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter!");
        result = NotificationPreferences::GetInstance()->GetExtensionSubscriptionEnabled(bundle, state);
        if (result != ERR_OK) {
            ANS_LOGE("Failed to get user granted state for bundle: %{public}s, ret: %{public}d",
                targetBundle->GetBundleName().c_str(), result);
            return;
        }
        enabled = ((state == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON) ? true : false);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get user granted state.");

    return result;
}

ErrCode AdvancedNotificationService::SetUserGrantedState(
    const sptr<NotificationBundleOption>& targetBundle, bool enabled)
{
    ANS_LOGD("AdvancedNotificationService::SetUserGrantedState");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_NON_SYSTEM_APP).Message("Not systemApp"));
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message("Permission denied").BranchId(BRANCH_1));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundle = GenerateValidBundleOptionV2(targetBundle);
    if (bundle == nullptr) {
        ANS_LOGE("Bundle is null.");
        ReportInvalidBundleOption(targetBundle, message);
        return ERR_ANS_INNER_INVALID_BUNDLE_OPTION;
    }

    if (!BundleManagerHelper::GetInstance()->CheckBundleImplExtensionAbility(bundle)) {
        ANS_LOGE("App Not Implement NotificationSubscriberExtensionAbility.");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_NOT_IMPL_EXTENSIONABILITY).Message(
            "Not implement NotificationSubscriberExtensionAbility").BranchId(BRANCH_3));
        return ERR_ANS_INNER_INVALID_BUNDLE_OPTION;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ProcessSetUserGrantedState(bundle, enabled, result);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Set user granted state.");
    return result;
}

ErrCode AdvancedNotificationService::GetUserGrantedEnabledBundles(
    const sptr<NotificationBundleOption>& targetBundle, std::vector<sptr<NotificationBundleOption>>& enabledBundles)
{
    ANS_LOGD("AdvancedNotificationService::GetUserGrantedEnabledBundles");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_NON_SYSTEM_APP).Message("Not systemApp"));
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message("Permission denied").BranchId(BRANCH_1));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundle = GenerateValidBundleOptionV2(targetBundle);
    if (bundle == nullptr) {
        ANS_LOGE("Bundle is null.");
        ReportInvalidBundleOption(targetBundle, message);
        return ERR_ANS_INNER_INVALID_BUNDLE_OPTION;
    }

    if (!BundleManagerHelper::GetInstance()->CheckBundleImplExtensionAbility(bundle)) {
        ANS_LOGE("App Not Implement NotificationSubscriberExtensionAbility.");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_NOT_IMPL_EXTENSIONABILITY).Message(
            "Not implement NotificationSubscriberExtensionAbility").BranchId(BRANCH_3));
        return ERR_ANS_INNER_INVALID_BUNDLE_OPTION;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter GetUserGrantedEnabledBundles!");
        result = NotificationPreferences::GetInstance()->GetExtensionSubscriptionBundles(bundle, enabledBundles);
        if (result != ERR_OK) {
            ANS_LOGE("Failed to get enabled bundles from database, ret: %{public}d", result);
            return;
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get user granted enabled bundles.");
    return result;
}

ErrCode AdvancedNotificationService::GetUserGrantedEnabledBundlesForSelf(
    std::vector<sptr<NotificationBundleOption>>& bundles)
{
    ANS_LOGD("AdvancedNotificationService::GetUserGrantedEnabledBundlesForSelf");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_SUBSCRIBE_NOTIFICATION)) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message("Permission denied").BranchId(BRANCH_1));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        ANS_LOGE("Failed to create NotificationBundleOption");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_INVALID_PARAM).BranchId(BRANCH_5));
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ANS_LOGD("ffrt enter GetUserGrantedEnabledBundlesForSelf!");
        result = NotificationPreferences::GetInstance()->GetExtensionSubscriptionBundles(bundleOption, bundles);
        if (result != ERR_OK) {
            ANS_LOGE("Failed to get enabled bundles from database, ret: %{public}d", result);
            return;
        }
        for (auto bundle : bundles) {
            bundle->SetAppName(BundleManagerHelper::GetInstance()->GetBundleLabel(bundle->GetBundleName()));
        }
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get user granted enabled for self.");

    return result;
}

void AdvancedNotificationService::ProcessGetUserGrantedBundleIcon(
    const sptr<NotificationBundleOption>& bundleOption, const std::string& bundleName,
    int32_t& grantedUid, int32_t& grantedAppIndex, ErrCode& result)
{
    ANS_LOGD("ffrt enter GetUserGrantedBundleIcon!");
    std::vector<sptr<NotificationBundleOption>> grantedBundles;
    result = NotificationPreferences::GetInstance()->GetExtensionSubscriptionBundles(bundleOption,
        grantedBundles);
    if (result != ERR_OK) {
        ANS_LOGE("Failed to get enabled bundles from database, ret: %{public}d", result);
        return;
    }
    sptr<NotificationBundleOption> grantedBundle = nullptr;
    for (const auto& candidate : grantedBundles) {
        if (candidate != nullptr && candidate->GetBundleName() == bundleName) {
            grantedBundle = candidate;
            break;
        }
    }
    if (grantedBundle == nullptr) {
        ANS_LOGE("Bundle is not in the granted list, bundleName: %{public}s", bundleName.c_str());
        HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
        sptr<NotificationBundleOption> invalidBundle(
            new (std::nothrow) NotificationBundleOption(bundleName, -1));
        ReportInvalidBundleOption(invalidBundle, message);
        result = ERR_ANS_INNER_INVALID_BUNDLE_OPTION;
        return;
    }
    grantedUid = grantedBundle->GetUid();
    grantedAppIndex = grantedBundle->GetAppIndex();
}

ErrCode AdvancedNotificationService::GetUserGrantedBundleIcon(
    const std::string& bundleName, sptr<NotificationBundleIconInfo>& bundleIcon)
{
    ANS_LOGD("AdvancedNotificationService::GetUserGrantedBundleIcon");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_SUBSCRIBE_NOTIFICATION)) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message("Permission denied").BranchId(BRANCH_1));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    if (bundleName.empty()) {
        ANS_LOGE("Invalid bundle name.");
        sptr<NotificationBundleOption> invalidBundle(new (std::nothrow) NotificationBundleOption(bundleName, -1));
        ReportInvalidBundleOption(invalidBundle, message);
        return ERR_ANS_INNER_INVALID_BUNDLE_OPTION;
    }

    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        ANS_LOGE("Failed to create NotificationBundleOption");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_INVALID_PARAM).BranchId(BRANCH_5));
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    ErrCode result = ERR_OK;
    int32_t grantedUid = -1;
    int32_t grantedAppIndex = -1;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ProcessGetUserGrantedBundleIcon(bundleOption, bundleName, grantedUid, grantedAppIndex, result);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Get user granted bundle icon.");
    if (result != ERR_OK) {
        return result;
    }

    std::shared_ptr<Media::PixelMap> icon = nullptr;
    if (BundleManagerHelper::GetInstance()->GetBundleIcon(bundleName, grantedAppIndex, icon)
        != ERR_OK || icon == nullptr) {
        ANS_LOGE("Failed to get icon for bundle: %{public}s", bundleName.c_str());
        return ERR_ANS_INNER_TASK_ERR;
    }
    bundleIcon = new (std::nothrow) NotificationBundleIconInfo(bundleName, grantedUid, grantedAppIndex, icon);
    if (bundleIcon == nullptr) {
        ANS_LOGE("Failed to create NotificationBundleIconInfo");
        return ERR_ANS_INNER_TASK_ERR;
    }
    return ERR_OK;
}

ErrCode AdvancedNotificationService::SetUserGrantedBundleState(
    const sptr<NotificationBundleOption>& targetBundle,
    const std::vector<sptr<NotificationBundleOption>>& enabledBundles, bool enabled)
{
    ANS_LOGD("AdvancedNotificationService::SetUserGrantedBundleState");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_NON_SYSTEM_APP).Message("Not systemApp"));
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_CONTROLLER)) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message("Permission denied").BranchId(BRANCH_1));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundle = GenerateValidBundleOptionV2(targetBundle);
    if (bundle == nullptr) {
        ANS_LOGE("Bundle is null.");
        ReportInvalidBundleOption(targetBundle, message);
        return ERR_ANS_INNER_INVALID_BUNDLE_OPTION;
    }

    std::vector<sptr<NotificationBundleOption>> enabledBundlesProcessed;
    for (const auto& enabledBundle : enabledBundles) {
        sptr<NotificationBundleOption> bundleProcessed = GenerateValidBundleOptionV2(enabledBundle);
        if (bundleProcessed == nullptr) {
            ANS_LOGE("Failed to create NotificationBundleOption");
            ReportInvalidBundleOption(enabledBundle, message);
            return ERR_ANS_INNER_INVALID_BUNDLE_OPTION;
        }
        enabledBundlesProcessed.emplace_back(bundleProcessed);
    }

    if (!BundleManagerHelper::GetInstance()->CheckBundleImplExtensionAbility(bundle)) {
        ANS_LOGE("App Not Implement NotificationSubscriberExtensionAbility.");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_NOT_IMPL_EXTENSIONABILITY).Message(
            "Not implement NotificationSubscriberExtensionAbility").BranchId(BRANCH_3));
        return ERR_ANS_INNER_INVALID_BUNDLE_OPTION;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ProcessSetUserGrantedBundleState(bundle, enabledBundlesProcessed, enabled, result);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Set user granted bundle state.");
    return result;
}

void AdvancedNotificationService::ProcessDisableUserGrantedByBundle(
    const sptr<NotificationBundleOption>& bundleOption,
    const sptr<NotificationBundleOption>& bundleProcessed, ErrCode& result)
{
    ANS_LOGD("ffrt enter DisableUserGrantedByBundle!");
    std::vector<sptr<NotificationBundleOption>> grantedBundles;
    result = NotificationPreferences::GetInstance()->GetExtensionSubscriptionBundles(bundleOption,
        grantedBundles);
    if (result != ERR_OK) {
        ANS_LOGE("Failed to get enabled bundles from database, ret: %{public}d", result);
        return;
    }
    bool isGranted = false;
    for (const auto& grantedBundle : grantedBundles) {
        if (grantedBundle != nullptr &&
            grantedBundle->GetBundleName() == bundleProcessed->GetBundleName() &&
            grantedBundle->GetUid() == bundleProcessed->GetUid()) {
            isGranted = true;
            break;
        }
    }
    if (!isGranted) {
        ANS_LOGE("Bundle is not in the granted list, bundleName: %{public}s",
            bundleProcessed->GetBundleName().c_str());
        HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
        ReportInvalidBundleOption(bundleProcessed, message);
        result = ERR_ANS_INNER_INVALID_BUNDLE_OPTION;
        return;
    }
    std::vector<sptr<NotificationBundleOption>> toDisable = { bundleProcessed };
    ProcessSetUserGrantedBundleState(bundleOption, toDisable, false, result);
}

ErrCode AdvancedNotificationService::DisableUserGrantedByBundle(const sptr<NotificationBundleOption>& bundle)
{
    ANS_LOGD("AdvancedNotificationService::DisableUserGrantedByBundle");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_SUBSCRIBE_NOTIFICATION)) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message("Permission denied").BranchId(BRANCH_1));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }

    sptr<NotificationBundleOption> bundleProcessed = GenerateValidBundleOptionV2(bundle);
    if (bundleProcessed == nullptr) {
        ANS_LOGE("Failed to create NotificationBundleOption");
        ReportInvalidBundleOption(bundle, message);
        return ERR_ANS_INNER_INVALID_BUNDLE_OPTION;
    }

    sptr<NotificationBundleOption> bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        ANS_LOGE("Failed to create NotificationBundleOption");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_INVALID_PARAM).BranchId(BRANCH_5));
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    ErrCode result = ERR_OK;
    auto submitResult = notificationSvrQueue_.SyncSubmit(std::bind([&]() {
        ProcessDisableUserGrantedByBundle(bundleOption, bundleProcessed, result);
    }));
    ANS_COND_DO_ERR(submitResult != ERR_OK, return submitResult, "Disable user granted by bundle.");
    return result;
}

ErrCode AdvancedNotificationService::CanOpenSubscribeSettings()
{
    ANS_LOGD("AdvancedNotificationService::CanOpenSubscribeSettings");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
    if (!AccessTokenHelper::CheckPermission(OHOS_PERMISSION_SUBSCRIBE_NOTIFICATION)) {
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message("Permission denied").BranchId(BRANCH_1));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }
    sptr<NotificationBundleOption> bundleOption;
    ErrCode result = ValidateExtensionBundleOption(bundleOption);
    if (result != ERR_OK) {
        return result;
    }
    return ERR_OK;
}

ErrCode AdvancedNotificationService::ValidateExtensionBundleOption(
    sptr<NotificationBundleOption> &bundleOption)
{
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_27, EventBranchId::BRANCH_0);
    bundleOption = GenerateBundleOption();
    if (bundleOption == nullptr) {
        ANS_LOGE("Failed to create NotificationBundleOption");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_INVALID_PARAM).BranchId(BRANCH_5));
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    if (!BundleManagerHelper::GetInstance()->CheckBundleImplExtensionAbility(bundleOption)) {
        ANS_LOGE("App Not Implement NotificationSubscriberExtensionAbility.");
        NotificationAnalyticsUtil::ReportModifyEvent(
            message.ErrorCode(ERR_ANS_INNER_NOT_IMPL_EXTENSIONABILITY)
                .Message("Not implement NotificationSubscriberExtensionAbility")
                .BranchId(BRANCH_3));
        return ERR_ANS_INNER_NOT_IMPL_EXTENSIONABILITY;
    }
    if (bundleOption->GetAppIndex() > 0) {
        ANS_LOGE("Clone app cannot open subscription settings.");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_PERMISSION_DENIED).Message(
            "Clone app cannot open subscription settings").BranchId(BRANCH_13));
        return ERR_ANS_INNER_PERMISSION_DENIED;
    }
    return ERR_OK;
}

void AdvancedNotificationService::ProcessSetUserGrantedState(
    const sptr<NotificationBundleOption>& bundle, bool enabled, ErrCode& result)
{
    ANS_LOGD("ffrt enter!");
    if (!HasExtensionSubscriptionStateChanged(bundle, enabled)) {
        ANS_LOGW("User State No change for bundle: %{public}s", bundle->GetBundleName().c_str());
        return;
    }
    NotificationConstant::SWITCH_STATE state = enabled ? NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON
        : NotificationConstant::SWITCH_STATE::USER_MODIFIED_OFF;
    result = NotificationPreferences::GetInstance()->SetExtensionSubscriptionEnabled(bundle, state);
    if (result != ERR_OK) {
        ANS_LOGE("Failed to set user granted state for bundle: %{public}s, ret: %{public}d",
            bundle->GetBundleName().c_str(), result);
    }
    PublishExtensionServiceStateChange(NotificationConstant::USER_GRANTED_STATE, bundle, enabled, {});
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED
    EnsureBundlesCanSubscribeOrUnsubscribe(bundle);
#endif
}

void AdvancedNotificationService::ProcessSetUserGrantedBundleState(
    const sptr<NotificationBundleOption>& bundle,
    const std::vector<sptr<NotificationBundleOption>>& enabledBundles, bool enabled, ErrCode& result)
{
    result = enabled ?
        NotificationPreferences::GetInstance()->AddExtensionSubscriptionBundles(bundle, enabledBundles) :
        NotificationPreferences::GetInstance()->RemoveExtensionSubscriptionBundles(bundle, enabledBundles);
    if (result != ERR_OK) {
        ANS_LOGE("Failed to set enabled bundles to database, ret: %{public}d", result);
        return;
    }
    PublishExtensionServiceStateChange(NotificationConstant::USER_GRANTED_BUNDLE_STATE, bundle, enabled,
        enabledBundles);
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED
    EnsureBundlesCanSubscribeOrUnsubscribe(bundle);
#endif
}
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED
bool AdvancedNotificationService::GetCloneBundleList(
    const sptr<NotificationBundleOption>& bundleOption, std::vector<sptr<NotificationBundleOption>>& cloneBundleList)
{
    std::vector<int32_t> appIndexes;
    int32_t bundleUserId = -1;
    auto result = AccountSA::OsAccountManager::GetOsAccountLocalIdFromUid(bundleOption->GetUid(), bundleUserId);
    if (result != ERR_OK) {
        ANS_LOGE("Failed to GetOsAccountLocalIdFromUid for bundle, name: %{public}s, uid: %{public}d, ret: %{public}d",
            bundleOption->GetBundleName().c_str(), bundleOption->GetUid(), result);
        return false;
    }
    if (!BundleManagerHelper::GetInstance()->GetCloneAppIndexes(
        bundleOption->GetBundleName(), appIndexes, bundleUserId)) {
        ANS_LOGE("Failed to GetCloneAppIndexes for bundle, name: %{public}s, uid: %{public}d",
            bundleOption->GetBundleName().c_str(), bundleOption->GetUid());
        return false;
    }

    int32_t flags = static_cast<int32_t>(AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_DEFAULT);
    for (int32_t appIndex : appIndexes) {
        AppExecFwk::BundleInfo bundleInfo = {};
        if (!BundleManagerHelper::GetInstance()->GetCloneBundleInfo(
            bundleOption->GetBundleName(), flags, appIndex, bundleInfo, bundleUserId)) {
            ANS_LOGE("Failed to GetInstance for bundle, name: %{public}s, uid: %{public}d",
                bundleOption->GetBundleName().c_str(), bundleOption->GetUid());
            continue;
        }

        sptr<NotificationBundleOption> bundle =
            new (std::nothrow) NotificationBundleOption(bundleOption->GetBundleName(), bundleInfo.uid);
        if (bundle == nullptr) {
            ANS_LOGE("Failed to create NotificationBundleOption");
            continue;
        }
        bundle->SetAppIndex(appIndex);
        cloneBundleList.emplace_back(bundle);
    }

    return true;
}
#endif
void AdvancedNotificationService::ReportInvalidBundleOption(
    const sptr<NotificationBundleOption>& targetBundle, HaMetaMessage& message)
{
    std::string msg = "invalid bundle option: ";
    if (targetBundle == nullptr) {
        msg += "<null>";
    } else {
        msg += targetBundle->GetBundleName() + ", uid: " + std::to_string(targetBundle->GetUid());
    }
    NotificationAnalyticsUtil::ReportModifyEvent(
        message.ErrorCode(ERR_ANS_INNER_INVALID_BUNDLE_OPTION).Message(msg).BranchId(BRANCH_6));
}
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED
std::vector<sptr<NotificationBundleOption>>::iterator AdvancedNotificationService::FindBundleInCache(
    const sptr<NotificationBundleOption> &bundleOption)
{
    return std::find_if(cacheNotificationExtensionBundles_.begin(), cacheNotificationExtensionBundles_.end(),
        [&](const sptr<NotificationBundleOption>& option) {
            return option != nullptr && bundleOption != nullptr &&
                option->GetBundleName() == bundleOption->GetBundleName() &&
                option->GetUid() == bundleOption->GetUid();
        });
}
#endif
}  // namespace Notification
}  // namespace OHOS
