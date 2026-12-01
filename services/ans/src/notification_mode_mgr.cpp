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

#include "notification_mode_mgr.h"

#include <algorithm>
#include <cstdint>
#include <unordered_set>

#include "ability_manager_client.h"
#include "ans_const_define.h"
#include "ans_log_wrapper.h"
#include "ans_service_errors.h"
#include "bundle_manager_helper.h"
#include "errors.h"
#include "in_process_call_wrapper.h"
#include "notification_preferences.h"
#include "nlohmann/json.hpp"
#include "parameters.h"
#include "rdb_errno.h"

namespace OHOS {
namespace Notification {
namespace {
const std::unordered_set<std::string> BOPD_MODE_SET = {
    "0x2",
    "0x3",
    "0x6",
    "0x7",
    "0xa",
    "0xe",
    "0xf",
};
}  // namespace

NotificationModeMgr::NotificationModeMgr()
{
    Init();
}

void NotificationModeMgr::Init()
{
    bopdMode_ = BOPD_MODE_SET.find(OHOS::system::GetParameter(BOPD_MODE_PARAM, "NA")) != BOPD_MODE_SET.end();
    rescueMode_ = OHOS::system::GetParameter(SOC_BOOT_MODE_PARAM, "") == BOOT_VALUE_RESCUE;
    safeMode_ = OHOS::system::GetParameter(OHOS_BOOT_MODE_PARAM, "") == BOOT_VALUE_SAFEMODE;
    cleanupMode_ = OHOS::system::GetParameter(CLEANUP_MODE_PARAM, "") == BOOT_VALUE_TRUE;
}

bool NotificationModeMgr::IsModeActive(Mode mode, int32_t userId)
{
    switch (mode) {
        case Mode::SAFE:
            return safeMode_;
        case Mode::KIOSK:
            return QueryKioskModeFromAms();
        case Mode::EXAM:
            return examMode_;
        case Mode::RESTRICTED:
            return IsUserRestricted(userId);
        case Mode::BOPD:
            return bopdMode_;
        case Mode::RESCUE:
            return rescueMode_;
        case Mode::CLEANUP:
            return cleanupMode_;
        default:
            return false;
    }
}

void NotificationModeMgr::SetKioskMode(bool isKioskMode)
{
    kioskMode_ = isKioskMode;
}

void NotificationModeMgr::SetExamMode(bool isExamMode)
{
    examMode_ = isExamMode;
}

bool NotificationModeMgr::QueryKioskModeFromAms()
{
    AAFwk::KioskStatus kioskStatus;
    auto ret = IN_PROCESS_CALL(AAFwk::AbilityManagerClient::GetInstance()->GetKioskStatus(kioskStatus));
    if (ret != ERR_OK) {
        ANS_LOGE("kioskStaFail");
        return kioskMode_;
    }
    kioskMode_ = kioskStatus.isKioskMode_;
    return kioskMode_;
}

bool NotificationModeMgr::IsUserRestricted(int32_t userId)
{
    {
        std::lock_guard<ffrt::mutex> lock(trustListMutex_);
        if (!restrictedTrustListNeedRefreshFromDb_) {
            return restrictedModeTrustList_.find(userId) != restrictedModeTrustList_.end();
        }
    }
    std::unordered_map<int32_t, std::vector<std::string>> restrictedModeTrustList;
    if (!GetRestrictedModeTrustList(restrictedModeTrustList)) {
        return false;
    }
    return restrictedModeTrustList.find(userId) != restrictedModeTrustList.end();
}

bool NotificationModeMgr::SetKioskAppTrustListFromJson(const std::string &value)
{
    std::vector<std::string> kioskAppTrustList;
    if (value.empty() || !nlohmann::json::accept(value)) {
        ANS_LOGE("Invalid json string");
        return false;
    }
    nlohmann::json jsonObject = nlohmann::json::parse(value, nullptr, false);
    if (jsonObject.is_null()) {
        ANS_LOGE("Invalid JSON object");
        return false;
    }
    if (jsonObject.is_discarded() || !jsonObject.is_array()) {
        ANS_LOGE("Parse kiosk app trust list failed due to data is discarded or not array");
        return false;
    }
    for (const auto &item : jsonObject) {
        if (item.is_string()) {
            kioskAppTrustList.push_back(item.get<std::string>());
        }
    }
    std::lock_guard<ffrt::mutex> lock(trustListMutex_);
    kioskAppTrustList_ = kioskAppTrustList;
    kioskTrustListNeedRefreshFromDb_ = true;
    return true;
}

bool NotificationModeMgr::ParseRestrictedModeTrustList(const std::string &value,
    std::unordered_map<int32_t, std::vector<std::string>> &restrictedModeTrustList)
{
    if (value.empty() || !nlohmann::json::accept(value)) {
        ANS_LOGE("Invalid json string");
        return false;
    }
    nlohmann::json jsonObject = nlohmann::json::parse(value, nullptr, false);
    if (jsonObject.is_discarded() || !jsonObject.is_array()) {
        ANS_LOGE("Parse restricted mode trust list failed due to data is discarded or not array");
        return false;
    }
    for (const auto &item : jsonObject) {
        if (!item.contains("userId") || !item["userId"].is_number_integer()) {
            ANS_LOGE("Missing or invalid 'userId' field");
            return false;
        }
        int64_t userIdValue = item["userId"].get<int64_t>();
        if (userIdValue < 0 || userIdValue > INT32_MAX) {
            ANS_LOGE("Invalid 'userId' value");
            return false;
        }
        int32_t userId = static_cast<int32_t>(userIdValue);
        if (!item.contains("trustList") || !item["trustList"].is_array()) {
            ANS_LOGE("Missing or invalid 'trustList' field");
            return false;
        }
        std::vector<std::string> trustList;
        for (const auto &trustItem : item["trustList"]) {
            if (trustItem.is_string()) {
                trustList.push_back(trustItem.get<std::string>());
            }
        }
        restrictedModeTrustList[userId] = trustList;
    }
    return true;
}

bool NotificationModeMgr::SetRestrictedModeTrustListFromJson(const std::string &value)
{
    std::unordered_map<int32_t, std::vector<std::string>> restrictedModeTrustList;
    if (!ParseRestrictedModeTrustList(value, restrictedModeTrustList)) {
        return false;
    }
    std::lock_guard<ffrt::mutex> lock(trustListMutex_);
    restrictedModeTrustList_ = restrictedModeTrustList;
    restrictedTrustListNeedRefreshFromDb_ = true;
    return true;
}

bool NotificationModeMgr::GetKioskAppTrustList(std::vector<std::string> &kioskAppTrustList)
{
    {
        std::lock_guard<ffrt::mutex> lock(trustListMutex_);
        if (!kioskTrustListNeedRefreshFromDb_) {
            kioskAppTrustList = kioskAppTrustList_;
            return true;
        }
    }
    std::string value = "";
    int32_t userId = -1;
    int32_t result = NotificationPreferences::GetInstance()->QueryKvFromDb(KIOSK_APP_TRUST_LIST_KEY,
        value, userId);
    if (result == NativeRdb::E_EMPTY_VALUES_BUCKET || (result == ERR_OK && value.empty())) {
        kioskAppTrustList.clear();
        {
            std::lock_guard<ffrt::mutex> lock(trustListMutex_);
            kioskAppTrustList_.clear();
            kioskTrustListNeedRefreshFromDb_ = false;
        }
        return true;
    }
    if (result != ERR_OK) {
        ANS_LOGE("Get kiosk app trust list failed.");
        return false;
    }
    if (value.empty() || !nlohmann::json::accept(value)) {
        ANS_LOGE("Invalid json string");
        return false;
    }
    nlohmann::json jsonObject = nlohmann::json::parse(value, nullptr, false);
    if (jsonObject.is_null()) {
        ANS_LOGE("Invalid JSON object");
        return false;
    }
    if (jsonObject.is_discarded() || !jsonObject.is_array()) {
        ANS_LOGE("Parse kiosk app trust list failed due to data is discarded or not array");
        return false;
    }
    for (const auto &item : jsonObject) {
        if (item.is_string()) {
            kioskAppTrustList.push_back(item.get<std::string>());
        }
    }
    {
        std::lock_guard<ffrt::mutex> lock(trustListMutex_);
        kioskAppTrustList_ = kioskAppTrustList;
        kioskTrustListNeedRefreshFromDb_ = false;
    }
    return true;
}

bool NotificationModeMgr::GetRestrictedModeTrustList(std::unordered_map<int32_t, std::vector<std::string>>
    &restrictedModeTrustList)
{
    {
        std::lock_guard<ffrt::mutex> lock(trustListMutex_);
        if (!restrictedTrustListNeedRefreshFromDb_) {
            restrictedModeTrustList = restrictedModeTrustList_;
            return true;
        }
    }
    std::string value = "";
    int32_t userId = -1;
    int32_t result = NotificationPreferences::GetInstance()->QueryKvFromDb(RESTRICTED_MODE_TRUST_LIST_KEY,
        value, userId);
    if (result == NativeRdb::E_EMPTY_VALUES_BUCKET || (result == ERR_OK && value.empty())) {
        restrictedModeTrustList.clear();
        {
            std::lock_guard<ffrt::mutex> lock(trustListMutex_);
            restrictedModeTrustList_.clear();
            restrictedTrustListNeedRefreshFromDb_ = false;
        }
        return true;
    }
    if (result != ERR_OK) {
        ANS_LOGE("db get restricted mode TrustList fail");
        return false;
    }
    std::unordered_map<int32_t, std::vector<std::string>> restrictedModeTrustListFromDb;
    if (!ParseRestrictedModeTrustList(value, restrictedModeTrustListFromDb)) {
        return false;
    }
    {
        std::lock_guard<ffrt::mutex> lock(trustListMutex_);
        restrictedModeTrustList_ = restrictedModeTrustListFromDb;
        restrictedTrustListNeedRefreshFromDb_ = false;
    }
    restrictedModeTrustList = restrictedModeTrustListFromDb;
    return true;
}

bool NotificationModeMgr::IsThirdPartyInSafeMode(int32_t ownerUid)
{
    if (!IsModeActive(Mode::SAFE)) {
        return false;
    }
    return !BundleManagerHelper::GetInstance()->IsSystemApp(ownerUid);
}

bool NotificationModeMgr::IsBundleInKioskTrustList(const std::string &bundleName)
{
    {
        std::lock_guard<ffrt::mutex> lock(trustListMutex_);
        if (!kioskTrustListNeedRefreshFromDb_) {
            return std::find(kioskAppTrustList_.begin(), kioskAppTrustList_.end(), bundleName)
                != kioskAppTrustList_.end();
        }
    }
    std::vector<std::string> kioskAppTrustList;
    if (!GetKioskAppTrustList(kioskAppTrustList)) {
        return false;
    }
    return std::find(kioskAppTrustList.begin(), kioskAppTrustList.end(), bundleName)
        != kioskAppTrustList.end();
}

bool NotificationModeMgr::IsBundleInRestrictedTrustList(const std::string &bundleName, int32_t userId)
{
    {
        std::lock_guard<ffrt::mutex> lock(trustListMutex_);
        if (!restrictedTrustListNeedRefreshFromDb_) {
            auto it = restrictedModeTrustList_.find(userId);
            return it != restrictedModeTrustList_.end()
                && std::find(it->second.begin(), it->second.end(), bundleName) != it->second.end();
        }
    }
    std::unordered_map<int32_t, std::vector<std::string>> restrictedModeTrustList;
    if (!GetRestrictedModeTrustList(restrictedModeTrustList)) {
        return false;
    }
    auto it = restrictedModeTrustList.find(userId);
    return it != restrictedModeTrustList.end()
        && std::find(it->second.begin(), it->second.end(), bundleName) != it->second.end();
}

bool NotificationModeMgr::IsExemptedByAnyTrustList(const std::string &bundleName, int32_t userId)
{
    if (IsBundleInKioskTrustList(bundleName)) {
        ANS_LOGI("kioskAppTrustList bundle(%{public}s) is exist.", bundleName.c_str());
        return true;
    }
    ANS_LOGW("kioskAppTrustList bundle(%{public}s) not exist.", bundleName.c_str());
    if (IsBundleInRestrictedTrustList(bundleName, userId)) {
        ANS_LOGI("restrictedModeTrustList bundle(%{public}s) exist in userId(%{public}d).",
            bundleName.c_str(), userId);
        return true;
    }
    ANS_LOGW("restrictedModeTrustList bundle(%{public}s) not exist.", bundleName.c_str());
    return false;
}

const char *NotificationModeMgr::ModeToString(Mode mode)
{
    switch (mode) {
        case Mode::SAFE:
            return "SAFE";
        case Mode::KIOSK:
            return "KIOSK";
        case Mode::EXAM:
            return "EXAM";
        case Mode::RESTRICTED:
            return "RESTRICTED";
        case Mode::BOPD:
            return "BOPD";
        case Mode::RESCUE:
            return "RESCUE";
        case Mode::CLEANUP:
            return "CLEANUP";
        default:
            return "NONE";
    }
}

NotificationModeMgr::Mode NotificationModeMgr::GetBlockingMode(
    const std::string &bundleName, int32_t userId, int32_t ownerUid)
{
    if (IsThirdPartyInSafeMode(ownerUid)) {
        ANS_LOGE("Safe Mode is on.");
        return Mode::SAFE;
    }
    if (IsModeActive(Mode::KIOSK) && !IsModeActive(Mode::EXAM) &&
        !IsExemptedByAnyTrustList(bundleName, userId)) {
        ANS_LOGE("Kiosk Mode is on.");
        return Mode::KIOSK;
    }
    if (IsModeActive(Mode::RESTRICTED, userId) &&
        !IsExemptedByAnyTrustList(bundleName, userId)) {
        ANS_LOGE("Restricted Mode is on.");
        return Mode::RESTRICTED;
    }
    return Mode::NONE;
}

AnsStatus NotificationModeMgr::BlockedStatus(Mode mode)
{
    if (mode == Mode::NONE) {
        return AnsStatus();
    }
    return AnsStatus(ERR_ANS_INNER_REJECTED_WITH_DISABLE_NOTIFICATION,
        std::string("bundle blocked by ") + ModeToString(mode));
}

AnsStatus NotificationModeMgr::CheckPublishBlocked(const std::string &bundleName, int32_t userId,
    int32_t ownerUid)
{
    return BlockedStatus(GetBlockingMode(bundleName, userId, ownerUid));
}

AnsStatus NotificationModeMgr::CheckPublishBlockedForSa(const std::string &bundleName, int32_t userId,
    bool directAgency, int32_t ownerUid)
{
    return BlockedStatus(GetBlockingModeForSa(bundleName, userId, directAgency, ownerUid));
}

NotificationModeMgr::Mode NotificationModeMgr::GetBlockingModeForSa(const std::string &bundleName,
    int32_t userId, bool directAgency, int32_t ownerUid)
{
    bool isAppAgent = !directAgency && !bundleName.empty();
    if (!isAppAgent) {
        return Mode::NONE;
    }
    return GetBlockingMode(bundleName, userId, ownerUid);
}

}  // namespace Notification
}  // namespace OHOS
