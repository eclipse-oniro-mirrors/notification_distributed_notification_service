/*
 * Copyright (c) 2021-2025 Huawei Device Co., Ltd.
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

#include "bundle_manager_helper.h"
#include "access_token_helper.h"
#include "ans_permission_def.h"
#include "if_system_ability_manager.h"
#include "iservice_registry.h"
#include "os_account_manager.h"
#include "system_ability_definition.h"

#include "ans_const_define.h"
#include "ans_log_wrapper.h"
#include "image_source.h"
#include "os_account_manager_helper.h"


namespace OHOS {
namespace Notification {
namespace {
constexpr const char *ICON_DATA_URI_PREFIX = "data:image/png;base64,";
const std::string BASE64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr size_t BASE64_GROUP_SIZE = 4;
constexpr size_t BASE64_MAX_PADDING = 2;
constexpr uint32_t BASE64_BITS_PER_CHAR = 6;
constexpr uint32_t BITS_PER_BYTE = 8;

bool Base64Decode(const std::string &input, std::vector<uint8_t> &output)
{
    output.clear();
    if (input.size() % BASE64_GROUP_SIZE != 0) {
        return false;
    }
    uint32_t buffer = 0;
    int32_t bits = 0;
    for (size_t i = 0; i < input.size(); ++i) {
        char c = input[i];
        if (c == '=') {
            if (i + BASE64_MAX_PADDING < input.size()) {
                return false;
            }
            continue;
        }
        size_t index = BASE64_CHARS.find(c);
        if (index == std::string::npos) {
            return false;
        }
        buffer = (buffer << BASE64_BITS_PER_CHAR) | static_cast<uint32_t>(index);
        bits += BASE64_BITS_PER_CHAR;
        if (bits >= BITS_PER_BYTE) {
            bits -= BITS_PER_BYTE;
            output.push_back(static_cast<uint8_t>((buffer >> bits) & 0xFF));
        }
    }
    return true;
}
}  // namespace

constexpr int32_t APP_TYPE_ONE = 1;
constexpr int32_t APP_TYPE_TWO = 2;
BundleManagerHelper::BundleManagerHelper()
{
    deathRecipient_ = new (std::nothrow)
        RemoteDeathRecipient(std::bind(&BundleManagerHelper::OnRemoteDied, this, std::placeholders::_1));
    if (deathRecipient_ == nullptr) {
        ANS_LOGE("Failed to create RemoteDeathRecipient instance");
    }
}

BundleManagerHelper::~BundleManagerHelper()
{
    std::lock_guard<ffrt::mutex> lock(connectionMutex_);
    Disconnect();
}

void __attribute__((weak)) BundleManagerHelper::OnRemoteDied(const wptr<IRemoteObject> &object)
{
    std::lock_guard<ffrt::mutex> lock(connectionMutex_);
    Disconnect();
}

std::string __attribute__((weak)) BundleManagerHelper::GetBundleNameByUid(int32_t uid)
{
    std::string bundle;

    std::lock_guard<ffrt::mutex> lock(connectionMutex_);

    Connect();

    if (bundleMgr_ != nullptr) {
        std::string identity = IPCSkeleton::ResetCallingIdentity();
        bundleMgr_->GetNameForUid(uid, bundle);
        IPCSkeleton::SetCallingIdentity(identity);
    }

    return bundle;
}
bool __attribute__((weak)) BundleManagerHelper::IsSystemApp(int32_t uid)
{
    bool isSystemApp = false;

    std::lock_guard<ffrt::mutex> lock(connectionMutex_);

    Connect();

    if (bundleMgr_ != nullptr) {
        isSystemApp = bundleMgr_->CheckIsSystemAppByUid(uid);
    }

    return isSystemApp;
}

ErrCode __attribute__((weak)) BundleManagerHelper::GetAllBundleOption(
    std::vector<NotificationBundleOption>& bundleOptions, int32_t userId)
{
    std::vector<AppExecFwk::BundleInfo> bundleInfos;
    {
        std::lock_guard<ffrt::mutex> lock(connectionMutex_);
        Connect();
        if (bundleMgr_ == nullptr) {
            ANS_LOGE("GetBundleInfo bundle proxy failed.");
            return -1;
        }

        int32_t flags = static_cast<int32_t>(AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION);
        std::string identity = IPCSkeleton::ResetCallingIdentity();
        ErrCode result = bundleMgr_->GetBundleInfosV9(flags, bundleInfos, userId);
        IPCSkeleton::SetCallingIdentity(identity);
        if (result != ERR_OK) {
            ANS_LOGE("Get installed bundle failed %{public}d.", result);
            return result;
        }
    }

    for (auto& bundle : bundleInfos) {
        ANS_LOGD("Get bundle %{public}d %{public}s %{public}s.", bundle.applicationInfo.appUid,
            bundle.applicationInfo.bundleName.c_str(), bundle.label.c_str());
        NotificationBundleOption option = NotificationBundleOption(bundle.applicationInfo.bundleName,
            bundle.applicationInfo.appUid);
        option.SetAppName(bundle.label);
        option.SetAppIndex(bundle.applicationInfo.appIndex);
        bundleOptions.emplace_back(option);
    }

    ANS_LOGI("Get bundles size %{public}zu.", bundleOptions.size());
    return ERR_OK;
}

ErrCode __attribute__((weak)) BundleManagerHelper::GetAllBundleInfo(
    std::map<std::string, sptr<NotificationBundleOption>>& bundleOptions, int32_t userId)
{
    std::vector<AppExecFwk::BundleInfo> bundleInfos;
    {
        std::lock_guard<ffrt::mutex> lock(connectionMutex_);
        Connect();
        if (bundleMgr_ == nullptr) {
            ANS_LOGE("GetBundleInfo bundle proxy failed.");
            return -1;
        }

        int32_t flags = static_cast<int32_t>(AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION);
        std::string identity = IPCSkeleton::ResetCallingIdentity();
        ErrCode result = bundleMgr_->GetBundleInfosV9(flags, bundleInfos, userId);
        IPCSkeleton::SetCallingIdentity(identity);
        if (result != ERR_OK) {
            ANS_LOGE("Get installed bundle failed %{public}d.", result);
            return result;
        }
    }
    for (auto& bundle : bundleInfos) {
        if (bundle.applicationInfo.bundleType != AppExecFwk::BundleType::APP ||
            bundle.applicationInfo.codePath == std::to_string(APP_TYPE_ONE) ||
            bundle.applicationInfo.codePath == std::to_string(APP_TYPE_TWO)) {
            ANS_LOGD("Get not app %{public}s", bundle.applicationInfo.bundleName.c_str());
            continue;
        }

        ANS_LOGI("Get bundle %{public}d %{public}s.", bundle.applicationInfo.appUid,
            bundle.applicationInfo.bundleName.c_str());
        sptr<NotificationBundleOption> option = new (std::nothrow) NotificationBundleOption(
            bundle.applicationInfo.bundleName, bundle.applicationInfo.appUid);
        if (option == nullptr) {
            ANS_LOGE("Get bundle failed.");
            continue;
        }
        std::string key = bundle.applicationInfo.bundleName + std::to_string(bundle.applicationInfo.appUid);
        bundleOptions[key] = option;
    }

    ANS_LOGI("Get installed bundle size %{public}zu.", bundleOptions.size());
    return ERR_OK;
}

bool __attribute__((weak)) BundleManagerHelper::CheckApiCompatibility(
    const sptr<NotificationBundleOption> &bundleOption)
{
    if (bundleOption == nullptr) {
        ANS_LOGE("bundleOption is nullptr");
        return false;
    }
    return CheckApiCompatibility(bundleOption->GetBundleName(), bundleOption->GetUid());
}

bool __attribute__((weak)) BundleManagerHelper::CheckApiCompatibility(
    const std::string &bundleName, const int32_t &uid)
{
#ifdef ANS_DISABLE_FA_MODEL
    return false;
#endif
    AppExecFwk::BundleInfo bundleInfo;
    int32_t callingUserId;
    if (AccountSA::OsAccountManager::GetOsAccountLocalIdFromUid(uid, callingUserId) != ERR_OK ||
        callingUserId < 0) {
        ANS_LOGE("Failed to get valid userId from uid, function: %{public}s, uid: %{public}d", __FUNCTION__, uid);
        return false;
    }
    if (!GetBundleInfoByBundleName(bundleName, callingUserId, bundleInfo)) {
        ANS_LOGE("Failed to GetBundleInfoByBundleName, bundlename = %{public}s",
            bundleName.c_str());
        return false;
    }

    for (auto abilityInfo : bundleInfo.abilityInfos) {
        if (abilityInfo.isStageBasedModel) {
            return false;
        }
    }
    return true;
}

bool __attribute__((weak)) BundleManagerHelper::GetBundleInfoByBundleName(
    const std::string bundle, const int32_t userId, AppExecFwk::BundleInfo &bundleInfo)
{
    if (bundle.empty()) {
        ANS_LOGE("bundle is empty");
        return false;
    }
    std::lock_guard<ffrt::mutex> lock(connectionMutex_);
    Connect();

    if (bundleMgr_ == nullptr) {
        return false;
    }
    bool ret = false;
    std::string identity = IPCSkeleton::ResetCallingIdentity();
    ret = bundleMgr_->GetBundleInfo(bundle, AppExecFwk::BundleFlag::GET_BUNDLE_WITH_ABILITIES, bundleInfo, userId);
    IPCSkeleton::SetCallingIdentity(identity);
    return ret;
}

void __attribute__((weak)) BundleManagerHelper::Connect()
{
    if (bundleMgr_ != nullptr) {
        return;
    }

    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (systemAbilityManager == nullptr) {
        return;
    }

    sptr<IRemoteObject> remoteObject = systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    if (remoteObject == nullptr) {
        return;
    }

    bundleMgr_ = iface_cast<AppExecFwk::IBundleMgr>(remoteObject);
    if (bundleMgr_ != nullptr && deathRecipient_ != nullptr) {
        bundleMgr_->AsObject()->AddDeathRecipient(deathRecipient_);
    }
}

void __attribute__((weak)) BundleManagerHelper::Disconnect()
{
    if (bundleMgr_ != nullptr && deathRecipient_ != nullptr) {
        bundleMgr_->AsObject()->RemoveDeathRecipient(deathRecipient_);
        bundleMgr_ = nullptr;
    }
}

int32_t __attribute__((weak)) BundleManagerHelper::GetDefaultUidByBundleName(
    const std::string &bundle, const int32_t userId)
{
    int32_t uid = -1;

    std::lock_guard<ffrt::mutex> lock(connectionMutex_);

    Connect();

    if (bundleMgr_ != nullptr) {
        std::string identity = IPCSkeleton::ResetCallingIdentity();
        uid = bundleMgr_->GetUidByBundleName(bundle, userId);
        if (uid < 0) {
            ANS_LOGW("get invalid uid of bundle %{public}s in userId %{public}d", bundle.c_str(), userId);
        }
        IPCSkeleton::SetCallingIdentity(identity);
    }

    return uid;
}

#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
bool __attribute__((weak)) BundleManagerHelper::GetDistributedNotificationEnabled(
    const std::string &bundleName, const int32_t userId)
{
    if (bundleName.empty()) {
        ANS_LOGE("bundleName is empty, function: %{public}s", __FUNCTION__);
        return false;
    }
    std::lock_guard<ffrt::mutex> lock(connectionMutex_);

    Connect();

    if (bundleMgr_ != nullptr) {
        AppExecFwk::ApplicationInfo appInfo;
        if (bundleMgr_->GetApplicationInfo(
            bundleName, AppExecFwk::ApplicationFlag::GET_BASIC_APPLICATION_INFO, userId, appInfo)) {
            ANS_LOGD("APPLICATION_INFO distributed enabled %{public}d", appInfo.distributedNotificationEnabled);
            return appInfo.distributedNotificationEnabled;
        }
    }

    ANS_LOGD("APPLICATION_INFO distributed enabled is default");
    return DEFAULT_DISTRIBUTED_ENABLE_IN_APPLICATION_INFO;
}
#endif

bool __attribute__((weak)) BundleManagerHelper::GetBundleInfo(const std::string &bundleName,
    const AppExecFwk::BundleFlag flag, int32_t userId, AppExecFwk::BundleInfo &bundleInfo)
{
    std::lock_guard<ffrt::mutex> lock(connectionMutex_);

    Connect();

    if (bundleMgr_ == nullptr) {
        return false;
    }
    int32_t callingUserId = -1;
    if (AccountSA::OsAccountManager::GetOsAccountLocalIdFromUid(userId, callingUserId) != ERR_OK) {
        ANS_LOGE("Failed to get os account local id from uid.");
        return false;
    }
    std::string identity = IPCSkeleton::ResetCallingIdentity();
    bool ret = bundleMgr_->GetBundleInfo(bundleName, flag, bundleInfo, callingUserId);
    IPCSkeleton::SetCallingIdentity(identity);
    return ret;
}

bool __attribute__((weak)) BundleManagerHelper::GetBundleInfos(
    const AppExecFwk::BundleFlag flag, std::vector<AppExecFwk::BundleInfo> &bundleInfos, int32_t userId)
{
    std::lock_guard<ffrt::mutex> lock(connectionMutex_);
    Connect();

    if (bundleMgr_ == nullptr) {
        return false;
    }

    std::string identity = IPCSkeleton::ResetCallingIdentity();
    bool ret = bundleMgr_->GetBundleInfos(flag, bundleInfos, userId);
    IPCSkeleton::SetCallingIdentity(identity);
    return ret;
}

int32_t __attribute__((weak)) BundleManagerHelper::GetAppIndexByUid(const int32_t uid)
{
    int32_t appIndex = 0;
    std::lock_guard<ffrt::mutex> lock(connectionMutex_);
    Connect();
    if (nullptr == bundleMgr_) {
        return appIndex;
    }
    std::string bundleName;
    std::string identity = IPCSkeleton::ResetCallingIdentity();
    ErrCode ret = bundleMgr_->GetNameAndIndexForUid(uid, bundleName, appIndex);
    IPCSkeleton::SetCallingIdentity(identity);
    if (ret != ERR_OK) {
        ANS_LOGW("GetNameAndIndexForUid failed, uid = %{public}d, ret = %{public}d", uid, ret);
        return 0;
    }
    return appIndex;
}

bool __attribute__((weak)) BundleManagerHelper::QueryAbilityInfosV9(const AAFwk::Want& want, int32_t flags,
    int32_t userId, std::vector<AppExecFwk::AbilityInfo>& abilityInfos)
{
    std::lock_guard<ffrt::mutex> lock(connectionMutex_);
    Connect();
    if (nullptr == bundleMgr_) {
        ANS_LOGE("QueryAbilityInfosV9 failed, bundle manager is not connected.");
        return false;
    }
    std::string identity = IPCSkeleton::ResetCallingIdentity();
    ErrCode ret = bundleMgr_->QueryAbilityInfosV9(want, flags, userId, abilityInfos);
    IPCSkeleton::SetCallingIdentity(identity);
    if (ret != ERR_OK) {
        ANS_LOGE("QueryAbilityInfosV9 failed, ret = %{public}d", ret);
        return false;
    }
    return true;
}

int32_t __attribute__((weak)) BundleManagerHelper::GetDefaultUidByBundleName(
    const std::string &bundle, const int32_t userId, const int32_t appIndex)
{
    int32_t uid = -1;
    std::lock_guard<ffrt::mutex> lock(connectionMutex_);
    Connect();
    if (bundleMgr_ != nullptr) {
        std::string identity = IPCSkeleton::ResetCallingIdentity();
        uid = bundleMgr_->GetUidByBundleName(bundle, userId, appIndex);
        if (uid < 0) {
            ANS_LOGW("get invalid uid of bundle %{public}s in userId %{public}d", bundle.c_str(), userId);
        }
        IPCSkeleton::SetCallingIdentity(identity);
    }
    return uid;
}

bool __attribute__((weak)) BundleManagerHelper::GetBundleInfoV9(
    const std::string bundle, const int32_t flag,
    AppExecFwk::BundleInfo &bundleInfo, const int32_t userId)
{
    if (bundle.empty()) {
        ANS_LOGD("empty str");
        return false;
    }
    std::lock_guard<ffrt::mutex> lock(connectionMutex_);
    Connect();

    if (bundleMgr_ == nullptr) {
        return false;
    }
    std::string identity = IPCSkeleton::ResetCallingIdentity();
    int32_t ret = bundleMgr_->GetBundleInfoV9(bundle, flag, bundleInfo, userId);
    IPCSkeleton::SetCallingIdentity(identity);
    if (ret != ERR_OK) {
        ANS_LOGE("Bundle failed %{public}s %{public}d %{public}d %{public}d.", bundle.c_str(),
            flag, userId, ret);
        return false;
    }
    return true;
}

ErrCode __attribute__((weak)) BundleManagerHelper::GetApplicationInfo(
    const std::string &bundleName, int32_t flags, int32_t userId,
    AppExecFwk::ApplicationInfo &appInfo)
{
    ErrCode result = 0;
    std::lock_guard<ffrt::mutex> lock(connectionMutex_);
    Connect();
    if (bundleMgr_ == nullptr) {
        ANS_LOGE("GetBundleInfo bundle proxy failed.");
        return -1;
    }

    std::string identity = IPCSkeleton::ResetCallingIdentity();
    result = bundleMgr_->GetApplicationInfoV9(bundleName, flags, userId, appInfo);
    IPCSkeleton::SetCallingIdentity(identity);
    return result;
}

bool __attribute__((weak)) BundleManagerHelper::CheckSystemApp(const std::string& bundleName, int32_t userId)
{
    if (userId == SUBSCRIBE_USER_INIT) {
        if (OsAccountManagerHelper::GetInstance().GetCurrentActiveUserId(userId) != ERR_OK) {
            ANS_LOGE("GetCurrentActiveUserId failed.");
            return false;
        }
    }
    AppExecFwk::BundleInfo bundleInfo;
    int32_t flags = static_cast<int32_t>(AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION);
    if (!GetBundleInfoV9(bundleName, flags, bundleInfo, userId)) {
        ANS_LOGE("Get installed bundle failed.");
        return false;
    }

    ANS_LOGI("Get installed bundle %{public}s %{public}d.", bundleName.c_str(),
        bundleInfo.applicationInfo.isSystemApp);
    return bundleInfo.applicationInfo.isSystemApp;
}

ErrCode __attribute__((weak)) BundleManagerHelper::GetBundleResourceInfo(const std::string &bundleName,
    AppExecFwk::BundleResourceInfo &bundleResourceInfo, const int32_t appIndex)
{
    ErrCode result = 0;
    std::lock_guard<ffrt::mutex> lock(connectionMutex_);
    Connect();
    if (bundleMgr_ == nullptr) {
        ANS_LOGE("GetBundleInfo bundle proxy failed.");
        return -1;
    }
    sptr<AppExecFwk::IBundleResource> bundleResourceProxy = bundleMgr_->GetBundleResourceProxy();
    if (!bundleResourceProxy) {
        ANS_LOGE("GetBundleInfo, get bundle resource proxy failed.");
        return -1;
    }

    std::string identity = IPCSkeleton::ResetCallingIdentity();
    int32_t flag = static_cast<int32_t>(AppExecFwk::ResourceFlag::GET_RESOURCE_INFO_ALL) |
        static_cast<int32_t>(AppExecFwk::ResourceFlag::GET_RESOURCE_INFO_WITH_LABEL);
    result = bundleResourceProxy->GetBundleResourceInfo(bundleName, flag, bundleResourceInfo, appIndex);
    IPCSkeleton::SetCallingIdentity(identity);
    return result;
}

ErrCode __attribute__((weak)) BundleManagerHelper::GetBundleIcon(const std::string &bundleName,
    int32_t appIndex, std::shared_ptr<Media::PixelMap> &icon)
{
    icon = nullptr;
    AppExecFwk::BundleResourceInfo bundleResourceInfo = {};
    ErrCode result = GetBundleResourceInfo(bundleName, bundleResourceInfo, appIndex);
    if (result != ERR_OK) {
        ANS_LOGE("GetBundleResourceInfo failed, bundleName = %{public}s, result = %{public}d",
            bundleName.c_str(), result);
        return result;
    }

    const std::string &dataUri = bundleResourceInfo.icon;
    size_t prefixLen = std::strlen(ICON_DATA_URI_PREFIX);
    if (dataUri.empty()) {
        ANS_LOGE("Bundle icon is empty, bundleName = %{public}s", bundleName.c_str());
        return -1;
    }
    if (dataUri.size() <= prefixLen || dataUri.compare(0, prefixLen, ICON_DATA_URI_PREFIX) != 0) {
        ANS_LOGE("Invalid bundle icon data uri prefix, bundleName = %{public}s", bundleName.c_str());
        return -1;
    }

    std::vector<uint8_t> pngData;
    if (!Base64Decode(dataUri.substr(prefixLen), pngData) || pngData.empty()) {
        ANS_LOGE("Decode bundle icon base64 failed, bundleName = %{public}s", bundleName.c_str());
        return -1;
    }

    Media::SourceOptions sourceOptions;
    uint32_t res = 0;
    auto imageSource = Media::ImageSource::CreateImageSource(pngData.data(), pngData.size(), sourceOptions, res);
    if (res != ERR_OK || imageSource == nullptr) {
        ANS_LOGE("Create image source failed, res = %{public}u, bundleName = %{public}s", res, bundleName.c_str());
        return -1;
    }

    Media::DecodeOptions decodeOpts;
    auto pixelMapPtr = imageSource->CreatePixelMap(decodeOpts, res);
    if (res != ERR_OK || pixelMapPtr == nullptr) {
        ANS_LOGE("Create pixel map failed, res = %{public}u, bundleName = %{public}s", res, bundleName.c_str());
        return -1;
    }

    icon = std::shared_ptr<Media::PixelMap>(pixelMapPtr.release());
    return ERR_OK;
}

bool __attribute__((weak)) BundleManagerHelper::QueryExtensionInfos(
    std::vector<AppExecFwk::ExtensionAbilityInfo> &extensionInfos, int32_t userId)
{
    std::lock_guard<ffrt::mutex> lock(connectionMutex_);
    Connect();
    if (bundleMgr_ == nullptr) {
        ANS_LOGE("QueryExtensionInfos bundle proxy failed.");
        return false;
    }
    std::string identity = IPCSkeleton::ResetCallingIdentity();
    bundleMgr_->QueryExtensionAbilityInfos(AppExecFwk::ExtensionAbilityType::NOTIFICATION_SUBSCRIBER,
        userId, extensionInfos);
    IPCSkeleton::SetCallingIdentity(identity);
    return true;
}

bool __attribute__((weak)) BundleManagerHelper::CheckBundleImplExtensionAbility(
    const sptr<NotificationBundleOption> &bundleOption)
{
    int32_t userId = -1;
    if (OsAccountManagerHelper::GetInstance().GetOsAccountLocalIdFromUid(bundleOption->GetUid(), userId) != ERR_OK ||
        userId < 0) {
        ANS_LOGE("Failed to get valid userId from uid, function: %{public}s, uid: %{public}d",
            __FUNCTION__, bundleOption->GetUid());
        return false;
    }
    auto flags = static_cast<int32_t>(AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION)
        | static_cast<int32_t>(AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE)
        | static_cast<int32_t>(AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY)
        | static_cast<int32_t>(AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_EXTENSION_ABILITY);

    AppExecFwk::BundleInfo bundleInfo;
    if (!GetBundleInfoV9(bundleOption->GetBundleName(), flags, bundleInfo, userId)) {
        ANS_LOGE("GetBundleInfoV9 error, bundleName = %{public}s, userId = %{public}d",
            bundleOption->GetBundleName().c_str(), userId);
        return false;
    }
    if (!AccessTokenHelper::VerifyCallerPermission(
        bundleInfo.applicationInfo.accessTokenId, OHOS_PERMISSION_SUBSCRIBE_NOTIFICATION) &&
        !AccessTokenHelper::VerifyCallerPermission(
            bundleInfo.applicationInfo.accessTokenId, OHOS_PERMISSION_NOTIFICATION_SYSTEM_SUBSCRIBER)) {
        return false;
    }
    
    for (const auto& hapmodule : bundleInfo.hapModuleInfos) {
        for (const auto& extInfo : hapmodule.extensionInfos) {
            if (extInfo.type == AppExecFwk::ExtensionAbilityType::NOTIFICATION_SUBSCRIBER) {
                return true;
            }
        }
    }
    return false;
}

bool __attribute__((weak)) BundleManagerHelper::CheckCurrentUserIdApp(
    const std::string &bundleName, const int32_t uid, const int32_t userId)
{
    AppExecFwk::BundleInfo bundleInfo;
    int32_t flags = static_cast<int32_t>(AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION);
    if (!GetBundleInfoV9(bundleName, flags, bundleInfo, userId)) {
        ANS_LOGW("Get Bundle bundleName %{public}s, %{public}d", bundleName.c_str(), userId);
        return false;
    }

    return bundleInfo.uid == uid;
}

bool __attribute__((weak)) BundleManagerHelper::IsAncoApp(const std::string &bundleName, int32_t uid)
{
    int32_t userId = -1;
    if (OsAccountManagerHelper::GetInstance().GetOsAccountLocalIdFromUid(uid, userId) != ERR_OK || userId < 0) {
        ANS_LOGE("Failed to get valid userId from uid, function: %{public}s, uid: %{public}d", __FUNCTION__, uid);
        return false;
    }
    if (userId >= DEFAULT_USER_ID) {
        return false;
    }
    userId = ZERO_USERID;
    AppExecFwk::BundleInfo bundleInfo;
    int32_t flags = static_cast<int32_t>(AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION);
    if (!GetBundleInfoV9(bundleName, flags, bundleInfo, userId)) {
        ANS_LOGW("Get Bundle bundleName %{public}s, %{public}d", bundleName.c_str(), userId);
        return false;
    }

    return bundleInfo.applicationInfo.codePath == std::to_string(APP_TYPE_ONE);
}

bool __attribute__((weak)) BundleManagerHelper::GetCloneAppIndexes(
    const std::string& bundleName, std::vector<int32_t>& appIndexes, int32_t userId)
{
    ErrCode result = 0;
    std::lock_guard<ffrt::mutex> lock(connectionMutex_);
    Connect();
    if (bundleMgr_ == nullptr) {
        ANS_LOGE("GetBundleInfo bundle proxy failed.");
        return false;
    }

    std::string identity = IPCSkeleton::ResetCallingIdentity();
    result = bundleMgr_->GetCloneAppIndexes(bundleName, appIndexes, userId);
    IPCSkeleton::SetCallingIdentity(identity);

    if (result != ERR_OK) {
        ANS_LOGE("GetCloneAppIndexes failed %{public}d.", result);
        return false;
    }

    return true;
}

bool __attribute__((weak)) BundleManagerHelper::GetCloneBundleInfo(
    const std::string& bundleName, int32_t flag, int32_t appIndex, AppExecFwk::BundleInfo& bundleInfo, int32_t userId)
{
    ErrCode result = 0;
    std::lock_guard<ffrt::mutex> lock(connectionMutex_);
    Connect();
    if (bundleMgr_ == nullptr) {
        ANS_LOGE("GetCloneBundleInfo bundle proxy failed.");
        return false;
    }

    std::string identity = IPCSkeleton::ResetCallingIdentity();
    result = bundleMgr_->GetCloneBundleInfo(bundleName, flag, appIndex, bundleInfo, userId);
    IPCSkeleton::SetCallingIdentity(identity);

    if (result != ERR_OK) {
        ANS_LOGE("GetCloneBundleInfo failed %{public}d.", result);
        return false;
    }

    return true;
}

std::string __attribute__((weak)) BundleManagerHelper::GetBundleLabel(const std::string& bundleName)
{
    AppExecFwk::BundleResourceInfo bundleResourceInfo = {};
    int32_t result = GetBundleResourceInfo(bundleName, bundleResourceInfo, 0);
    if (result != ERR_OK) {
        ANS_LOGE("GetBundleResourceInfo failed, bundleName = %{public}s, result = %{public}d",
            bundleName.c_str(), result);
        return "";
    }
    return bundleResourceInfo.label;
}

bool __attribute__((weak)) BundleManagerHelper::IsAtomicServiceByBundle(
    const std::string& bundleName, const int32_t userId)
{
    auto flags = static_cast<int32_t>(AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION);
    AppExecFwk::BundleInfo bundleInfo;
    if (!GetBundleInfoV9(bundleName, flags, bundleInfo, userId)) {
        ANS_LOGE("GetBundleInfoV9 error, bundleName = %{public}s uid = %{public}d", bundleName.c_str(), userId);
        return false;
    }
    return bundleInfo.applicationInfo.bundleType == AppExecFwk::BundleType::ATOMIC_SERVICE;
}

bool __attribute__((weak)) BundleManagerHelper::GetSandboxDataDir(
    const std::string &bundleName, int32_t appIndex, std::string &sandboxDataDir)
{
    if (bundleName.empty()) {
        return false;
    }

    std::lock_guard<ffrt::mutex> lock(connectionMutex_);
    Connect();
    if (bundleMgr_ == nullptr) {
        ANS_LOGE("GetSandboxDataDir proxy failed.");
        return false;
    }

    std::string identity = IPCSkeleton::ResetCallingIdentity();
    ErrCode result = 0;
    result = bundleMgr_->GetSandboxDataDir(bundleName, appIndex, sandboxDataDir);
    IPCSkeleton::SetCallingIdentity(identity);

    if (result != ERR_OK) {
        ANS_LOGE("GetSandboxDataDir failed %{public}d.", result);
        return false;
    }

    return true;
}
}  // namespace Notification
}  // namespace OHOS
