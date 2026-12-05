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

#include "notification_preferences.h"
#include "singleton.h"

#include <chrono>
#include <fstream>
#include <memory>
#include <mutex>
#include <algorithm>

#include "ability_manager_client.h"
#include "access_token_helper.h"
#include "ans_const_define.h"
#include "ans_common_utils.h"
#include "ans_service_errors.h"
#include "ans_log_wrapper.h"
#include "ans_trace_wrapper.h"
#include "ans_permission_def.h"
#include "bundle_manager_helper.h"
#include "in_process_call_wrapper.h"
#include "nlohmann/json.hpp"
#include "os_account_manager_helper.h"
#include "notification_analytics_util.h"
#include "notification_clone_notification_switch_info.h"
#include "notification_config_parse.h"
#include "itimer_info.h"
#include "system_sound_helper.h"
#include "os_account_manager.h"
#ifdef ALL_SCENARIO_COLLABORATION
#include "distributed_bundle_service.h"
#endif

namespace OHOS {
namespace Notification {
namespace {
const static std::string KEY_BUNDLE_LABEL = "label_ans_bundle_";
constexpr static const char* KEY_PRIORITY_NOTIFICATION_SWITCH_FOR_BUNDLE = "priorityNotificationSwitchForBundle";
constexpr static const char* KEY_PRIORITY_CONFIG_FOR_BUNDLE = "priorityConfigForBundle";
constexpr static const char* KEY_PRIORITY_NOTIFICATION_SWITCH_FOR_BUNDLE_V2 = "priorityNotificationSwitchForBundleV2";
constexpr static const char* KEY_PRIORITY_NOTIFICATION_STRATEGY_FOR_BUNDLE = "priorityStrategyForBundle";
const static std::string KEY_UNDER_LINE = "_";
constexpr size_t MAX_TEMPLATE_FILE_SIZE = 1024 * 1024;

bool IsSilentAuthBundleMatched(const NotificationSilentAuth &silentAuthInfo, const std::string &bundleName)
{
    // Control purely by list contents, no separate enable flag.
    const std::vector<std::string> &bundleList = silentAuthInfo.GetBundleList();
    return std::find(bundleList.begin(), bundleList.end(), bundleName) != bundleList.end();
}
}

int32_t NotificationPreferences::ResolveStatisticsTableUserId(const NotificationBundleOption &bundle)
{
    int32_t userId = INVALID_USER_ID;
    if (OsAccountManagerHelper::GetInstance().GetOsAccountLocalIdFromUid(bundle.GetUid(), userId) != ERR_OK ||
        userId < 0) {
        ANS_LOGE("Failed to get valid userId from uid, function: %{public}s, uid: %{public}d",
            __FUNCTION__, bundle.GetUid());
        return INVALID_USER_ID;
    }
    bool isAncoApp = BundleManagerHelper::GetInstance()->IsAncoApp(bundle.GetBundleName(), bundle.GetUid());
    return isAncoApp ? ZERO_USERID : userId;
}

NotificationPreferences::NotificationPreferences()
{
    preferncesDB_ = std::make_unique<NotificationPreferencesDatabase>();
    if (preferncesDB_ == nullptr) {
        HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_7, EventBranchId::BRANCH_1)
           .Message("preferncesDB is null.");
        NotificationAnalyticsUtil::ReportModifyEvent(message);
    }
    InitSettingFromDisturbDB();
}

NotificationPreferences::~NotificationPreferences()
{
    StopCacheCleanupTimer();
    preferncesDB_ = nullptr;
}

std::shared_ptr<NotificationPreferences> NotificationPreferences::GetInstance()
{
    static std::shared_ptr<NotificationPreferences> instance = std::make_shared<NotificationPreferences>();
    return instance;
}

void NotificationPreferences::StartCacheCleanupTimer()
{
    std::lock_guard<ffrt::mutex> lock(cleanupHandleMutex_);
    if (cleanupHandle_ != nullptr) {
        return;
    }
    cleanupHandle_ = ffrt::submit_h([this]() {
        this->ExecuteCacheCleanup();
    }, {}, {}, ffrt::task_attr().delay(CACHE_CLEANUP_INTERVAL_US).name("AnsCacheCleanup"));
    if (cleanupHandle_ == nullptr) {
        ANS_LOGE("Failed to submit cache cleanup task");
        return;
    }
    ANS_LOGD("Cache cleanup timer started, interval=%{public}lld us",
        static_cast<long long>(CACHE_CLEANUP_INTERVAL_US));
}

void NotificationPreferences::ExecuteCacheCleanup()
{
    size_t evicted = 0;
    bool cacheEmpty = false;
    {
        std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
        evicted = preferencesInfo_.EvictExpiredBundleCache();
        cacheEmpty = preferencesInfo_.IsBundleCacheEmpty();
    }
    if (evicted > 0) {
        ANS_LOGI("Cache cleanup evicted %{public}zu expired entries", evicted);
    }
    {
        std::lock_guard<ffrt::mutex> handleLock(cleanupHandleMutex_);
        cleanupHandle_ = nullptr;
    }
    if (!cacheEmpty) {
        StartCacheCleanupTimer();
    } else {
        ANS_LOGD("Cache is empty, stopping cleanup timer");
    }
}

void NotificationPreferences::StopCacheCleanupTimer()
{
    std::lock_guard<ffrt::mutex> lock(cleanupHandleMutex_);
    if (cleanupHandle_ != nullptr) {
        ffrt::skip(cleanupHandle_);
        cleanupHandle_ = nullptr;
    }
}

ErrCode NotificationPreferences::AddNotificationSlots(
    const sptr<NotificationBundleOption> &bundleOption, const std::vector<sptr<NotificationSlot>> &slots)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    ANS_LOGD("%{public}s", __FUNCTION__);
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_5, EventBranchId::BRANCH_6)
        .BundleName(bundleOption == nullptr ? "" : bundleOption->GetBundleName());
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty() || slots.empty()) {
        message.Message("Invalid param.");
        NotificationAnalyticsUtil::ReportModifyEvent(message);
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    ErrCode result = ERR_OK;
    for (auto slot : slots) {
        result = CheckSlotForCreateSlot(bundleOption, slot, preferencesInfo);
        if (result != ERR_OK) {
            return result;
        }
#ifdef DISTRIBUTED_FEATURE_MASTER
        if (slot->GetType() == NotificationConstant::SlotType::LIVE_VIEW) {
            DistributedBundleService::GetInstance().HandleLocalSwitchEvent(
                DistributedBundleChangeType::MASTER_LIVEVIEW_ENABLE, bundleOption->GetBundleName(),
                bundleOption->GetUid(), slot->GetEnable());
        }
#endif
    }

    ANS_LOGD("ffrt: add slot to db!");
    if (result == ERR_OK &&
        (!preferncesDB_->PutSlotsToDisturbeDB(bundleOption->GetBundleName(), bundleOption->GetUid(), slots))) {
        message.Message("put slot for to db failed.");
        NotificationAnalyticsUtil::ReportModifyEvent(message);
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }

    if (result == ERR_OK) {
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
    }
    return result;
}

ErrCode NotificationPreferences::TimerCleanExperData()
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    ErrCode result = ERR_OK;

    std::vector<int32_t> userIds;
    result = OsAccountManagerHelper::GetInstance().GetAllActiveOsAccount(userIds);
    if (result != ERR_OK) {
        ANS_LOGE("NotificationPreferences::TimerCleanExperData GetAllActiveOsAccount fail");
        return result;
    }
    userIds.push_back(ZERO_USERID);
    if (!preferncesDB_->TimerCleanExperData(userIds)) {
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }

    UpdateStatisticsAll();
    ANS_LOGD("NotificationPreferences::TimerCleanExperData.result: %{public}d", result);
    return result;
}

ErrCode NotificationPreferences::CleanExperData(const int32_t userId)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    ErrCode result = ERR_OK;

    if (!preferncesDB_->CleanExperDbData(userId)) {
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }

    ANS_LOGD("NotificationPreferences::CleanExperData.result: %{public}d", result);
    return result;
}

ErrCode NotificationPreferences::DeleteStatisticsByBundle(const int32_t userId,
    const std::string &bundleName, int32_t packageId)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    ErrCode result = ERR_OK;

    bool retUserId = preferncesDB_->DeleteStatisticsByBundle(userId, bundleName, packageId);
    bool retZero = preferncesDB_->DeleteStatisticsByBundle(ZERO_USERID, bundleName, packageId);
    if (!retUserId && !retZero) {
        ANS_LOGI("DeleteStatisticsByBundle fail, uid: %{public}d", packageId);
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
        return result;
    }
    preferencesInfo_.RemoveNotificationStatisticsByBundle(packageId);
    return result;
}

ErrCode NotificationPreferences::QueryStatisticsByBundle(const sptr<NotificationBundleOption>& bundle,
    int32_t &recentCount, int64_t &lastTime)
{
    if (!bundle) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    ErrCode result = ERR_OK;
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationStatistics statistics;
    if (preferencesInfo_.GetNotificationStatisticsByBundle(bundle->GetUid(), statistics)) {
        recentCount = statistics.GetRecentCount();
        lastTime = statistics.GetLastTime();
        return result;
    }

    int32_t tableUserId = ResolveStatisticsTableUserId(*bundle);
    if (!preferncesDB_->QueryStatisticsByBundle(bundle->GetUid(), tableUserId, recentCount, lastTime)) {
        ANS_LOGE("NotificationPreferences::QueryStatisticsByBundle failed.");
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
        return result;
    }
    statistics.SetBundleOption(*bundle);
    statistics.SetLastTime(lastTime);
    statistics.SetRecentCount(recentCount);
    preferencesInfo_.UpdateNotificationStatisticsByBundle(bundle->GetUid(), statistics);

    ANS_LOGD("NotificationPreferences::QueryStatisticsByBundle.result: %{public}d", result);
    return result;
}

ErrCode NotificationPreferences::UpdateCustomTimeData(int64_t offsetMs)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    ErrCode result = ERR_OK;

    if (!preferncesDB_->UpdateCustomTimeDbData(offsetMs)) {
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
        return result;
    }
    preferencesInfo_.UpdateNotificationStatisticsTime(offsetMs);
    ANS_LOGD("NotificationPreferences::UpdateCustomTimeData.result: %{public}d", result);
    return result;
}

ErrCode NotificationPreferences::DropStatisticsTable(const int32_t userId)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    ErrCode result = ERR_OK;

    if (!preferncesDB_->DropStatisticsTable(userId)) {
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }

    UpdateStatisticsAll();
    return result;
}

void NotificationPreferences::UpdateStatisticsAll()
{
    std::vector<NotificationStatistics> statisticsVec;
    statisticsVec = preferencesInfo_.GetNotificationStatisticsAll();
    for (auto &statistics : statisticsVec) {
        int32_t recentCount = 0;
        int64_t lastTime = 0;
        int32_t tableUserId = ResolveStatisticsTableUserId(statistics.GetBundleOption());
        if (!preferncesDB_->QueryStatisticsByBundle(statistics.GetBundleOption().GetUid(),
            tableUserId, recentCount, lastTime)) {
            ANS_LOGW("QueryStatisticsByBundle failed, evict stale cache, uid: %{public}d",
                statistics.GetBundleOption().GetUid());
            preferencesInfo_.RemoveNotificationStatisticsByBundle(statistics.GetBundleOption().GetUid());
            continue;
        }
        statistics.SetLastTime(lastTime);
        statistics.SetRecentCount(recentCount);
        if (recentCount == 0) {
            preferencesInfo_.RemoveNotificationStatisticsByBundle(statistics.GetBundleOption().GetUid());
        } else {
            preferencesInfo_.UpdateNotificationStatisticsByBundle(statistics.GetBundleOption().GetUid(), statistics);
        }
    }
}

ErrCode NotificationPreferences::PutNotificationStatistics(const int32_t userId,
    const sptr<NotificationBundleOption> &bundleOption)
{
    ANS_LOGD("NotificationPreferences::PutNotificationStatistics");

    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    ErrCode result = ERR_OK;

    if (!OsAccountManagerHelper::GetInstance().CheckUserExists(userId)) {
        ANS_LOGW("User %{public}d does not exist, skip statistics insert.", userId);
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    int64_t curTime = NotificationAnalyticsUtil::GetCurrentTime();
    if (!preferncesDB_->PutNotificationStatistics(userId, curTime, bundleOption)) {
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
        return result;
    }
    NotificationStatistics statistics;
    if (preferencesInfo_.GetNotificationStatisticsByBundle(bundleOption->GetUid(), statistics)) {
        statistics.SetLastTime(curTime);
        int32_t recentCount = statistics.GetRecentCount() + 1;
        statistics.SetRecentCount(recentCount);
        preferencesInfo_.UpdateNotificationStatisticsByBundle(bundleOption->GetUid(), statistics);
    }
    ANS_LOGD("NotificationPreferences::PutNotificationStatistics result: %{public}d", result);
    return result;
}

ErrCode NotificationPreferences::AddNotificationBundleProperty(const sptr<NotificationBundleOption> &bundleOption)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    preferencesInfo.SetBundleInfo(bundleInfo);
    ErrCode result = ERR_OK;
    if (preferncesDB_->PutBundlePropertyToDisturbeDB(bundleInfo)) {
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
    } else {
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    ANS_LOGD("AddNotificationBundleProperty.result: %{public}d", result);
    return result;
}

ErrCode NotificationPreferences::RemoveNotificationSlot(
    const sptr<NotificationBundleOption> &bundleOption, const NotificationConstant::SlotType &slotType)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_5, EventBranchId::BRANCH_5);
    message.Message(bundleOption->GetBundleName() + "_" +std::to_string(bundleOption->GetUid()) +
        " slotType: " + std::to_string(static_cast<uint32_t>(slotType)));
    message.SlotType(static_cast<uint32_t>(slotType));
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    ErrCode result = ERR_OK;
    result = CheckSlotForRemoveSlot(bundleOption, slotType, preferencesInfo);
    if (result == ERR_OK &&
        (!preferncesDB_->RemoveSlotFromDisturbeDB(GenerateBundleKey(bundleOption), slotType, bundleOption->GetUid()))) {
        message.ErrorCode(result).Append(" Remove slot failed.");
        NotificationAnalyticsUtil::ReportModifyEvent(message);
        ANS_LOGE("%{public}s_%{public}d, remove slot failed.",
            bundleOption->GetBundleName().c_str(), bundleOption->GetUid());
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }

    if (result == ERR_OK) {
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
    }
    ANS_LOGI("%{public}s_%{public}d, Remove slot successful.",
        bundleOption->GetBundleName().c_str(), bundleOption->GetUid());
    return result;
}

ErrCode NotificationPreferences::RemoveNotificationAllSlots(const sptr<NotificationBundleOption> &bundleOption)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_5, EventBranchId::BRANCH_3);
    message.Message(bundleOption->GetBundleName() + "_" +std::to_string(bundleOption->GetUid()));
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    ErrCode result = ERR_OK;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    if (GetBundleInfo(preferencesInfo, bundleOption, bundleInfo)) {
        bundleInfo.RemoveAllSlots();
        preferencesInfo.SetBundleInfo(bundleInfo);
        if (!preferncesDB_->RemoveAllSlotsFromDisturbeDB(GenerateBundleKey(bundleOption), bundleOption->GetUid())) {
            result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
            message.ErrorCode(result).Append(" Db operation failed.");
            ANS_LOGE("%{public}s_%{public}d, Db operation failed.",
                bundleOption->GetBundleName().c_str(), bundleOption->GetUid());
        }
    } else {
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST;
        message.ErrorCode(result).Append(" Notification bundle not exist.");
        ANS_LOGE("%{public}s_%{public}d, Notification bundle not exist.",
            bundleOption->GetBundleName().c_str(), bundleOption->GetUid());
    }

    if (result == ERR_OK) {
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
        message.ErrorCode(result).Append(" Remove all slot successful.");
        ANS_LOGD("%{public}s_%{public}d, Remove all successful.",
            bundleOption->GetBundleName().c_str(), bundleOption->GetUid());
    }
    NotificationAnalyticsUtil::ReportModifyEvent(message);
    return result;
}

ErrCode NotificationPreferences::RemoveNotificationForBundle(const sptr<NotificationBundleOption> &bundleOption)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("preferncesDB_ is null.");
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;

    ErrCode result = ERR_OK;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    if (GetBundleInfo(preferencesInfo, bundleOption, bundleInfo)) {
        sptr<NotificationRingtoneInfo> savedRingtoneInfo = new (std::nothrow) NotificationRingtoneInfo();
        if (savedRingtoneInfo != nullptr) {
            if (preferncesDB_->GetRingtoneInfoByBundle(bundleInfo, savedRingtoneInfo)) {
                auto ansInstance = AdvancedNotificationService::GetInstance();
                if (ansInstance != nullptr) {
                    ansInstance->ReportRingtoneChanged(bundleOption,
                        bundleInfo.GetRingtoneInfo(), NotificationConstant::RingtoneReportType::RINGTONE_REMOVE);
                }
                SystemSoundHelper::GetInstance()->RemoveCustomizedTone(savedRingtoneInfo);
            }
        }
        preferencesInfo.RemoveBundleInfo(bundleOption);
        if (!preferncesDB_->RemoveBundleFromDisturbeDB(GenerateBundleKey(bundleOption), bundleOption->GetUid())) {
            result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
        }
    } else {
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST;
    }

    if (result == ERR_OK) {
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
    }

    return result;
}

ErrCode NotificationPreferences::UpdateNotificationSlots(
    const sptr<NotificationBundleOption> &bundleOption, const std::vector<sptr<NotificationSlot>> &slots)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty() || slots.empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_5, EventBranchId::BRANCH_2)
        .BundleName(bundleOption->GetBundleName());
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    ErrCode result = ERR_OK;
    for (auto slotIter : slots) {
        result = CheckSlotForUpdateSlot(bundleOption, slotIter, preferencesInfo);
        if (result != ERR_OK) {
            message.Message("Check slot for update failed." + std::to_string(result));
            NotificationAnalyticsUtil::ReportModifyEvent(message);
            return result;
        }
    }

    if ((result == ERR_OK) &&
        (!preferncesDB_->PutSlotsToDisturbeDB(bundleOption->GetBundleName(), bundleOption->GetUid(), slots))) {
        message.Message("Update put slot for to db failed.");
        NotificationAnalyticsUtil::ReportModifyEvent(message);
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }

    if (result == ERR_OK) {
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
    }

    return result;
}

ErrCode __attribute__((weak)) NotificationPreferences::GetNotificationSlot(
    const sptr<NotificationBundleOption> &bundleOption,
    const NotificationConstant::SlotType &type, sptr<NotificationSlot> &slot)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    ErrCode result = ERR_OK;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (GetBundleInfo(preferencesInfo_, bundleOption, bundleInfo)) {
        if (!bundleInfo.GetSlot(type, slot)) {
            result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_SLOT_TYPE_NOT_EXIST;
        }
    } else {
        ANS_LOGW("bundle not exist");
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_SLOT_TYPE_NOT_EXIST;
    }
    ANS_LOGD("%{public}s status  = %{public}d ", __FUNCTION__, result);
    return result;
}

ErrCode NotificationPreferences::GetNotificationAllSlots(
    const sptr<NotificationBundleOption> &bundleOption, std::vector<sptr<NotificationSlot>> &slots)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    ErrCode result = ERR_OK;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (GetBundleInfo(preferencesInfo_, bundleOption, bundleInfo)) {
        bundleInfo.GetAllSlots(slots);
    } else {
        ANS_LOGW("Notification bundle does not exsit.");
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST;
    }

    return result;
}

ErrCode NotificationPreferences::GetNotificationSlotsNumForBundle(
    const sptr<NotificationBundleOption> &bundleOption, uint64_t &num)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    ErrCode result = ERR_OK;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (GetBundleInfo(preferencesInfo_, bundleOption, bundleInfo)) {
        num = static_cast<uint64_t>(bundleInfo.GetAllSlotsSize());
    } else {
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST;
    }
    return result;
}

ErrCode NotificationPreferences::GetNotificationSlotFlagsForBundle(
    const sptr<NotificationBundleOption> &bundleOption, uint32_t &slotFlags, int32_t notificationType)
{
    int32_t normalType = static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::NOTIFICATION);
    int32_t priorityType = static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::PRIORITY_NOTIFICATION);
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    if (notificationType != normalType && notificationType != priorityType) {
        ANS_LOGE("Invalid notificationType.");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    BundleType type = (notificationType == priorityType)
        ? BundleType::BUNDLE_PRIORITY_SLOTFLGS_TYPE : BundleType::BUNDLE_SLOTFLGS_TYPE;
    return GetBundleProperty(bundleOption, type, slotFlags);
}


ErrCode NotificationPreferences::SetNotificationSlotFlagsForBundle(
    const sptr<NotificationBundleOption> &bundleOption, uint32_t slotFlags, int32_t notificationType)
{
    int32_t normalType = static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::NOTIFICATION);
    int32_t priorityType = static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::PRIORITY_NOTIFICATION);
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    if (notificationType != normalType && notificationType != priorityType) {
        ANS_LOGE("Invalid notificationType.");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    BundleType type = (notificationType == priorityType)
        ? BundleType::BUNDLE_PRIORITY_SLOTFLGS_TYPE : BundleType::BUNDLE_SLOTFLGS_TYPE;
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    ErrCode result = SetBundleProperty(preferencesInfo, bundleOption, type, slotFlags);
    if (result == ERR_OK) {
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
    }
    return result;
}

ErrCode NotificationPreferences::IsShowBadge(const sptr<NotificationBundleOption> &bundleOption, bool &enable)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    return GetBundleProperty(bundleOption, BundleType::BUNDLE_SHOW_BADGE_TYPE, enable);
}

ErrCode NotificationPreferences::SetShowBadge(const sptr<NotificationBundleOption> &bundleOption, const bool enable)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    ErrCode result = SetBundleProperty(preferencesInfo, bundleOption, BundleType::BUNDLE_SHOW_BADGE_TYPE, enable);
    if (result == ERR_OK) {
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
    }
    return result;
}

ErrCode NotificationPreferences::GetImportance(const sptr<NotificationBundleOption> &bundleOption, int32_t &importance)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    return GetBundleProperty(bundleOption, BundleType::BUNDLE_IMPORTANCE_TYPE, importance);
}


ErrCode NotificationPreferences::SetImportance(
    const sptr<NotificationBundleOption> &bundleOption, const int32_t &importance)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    ErrCode result = SetBundleProperty(preferencesInfo, bundleOption, BundleType::BUNDLE_IMPORTANCE_TYPE, importance);
    if (result == ERR_OK) {
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
    }
    return result;
}

ErrCode NotificationPreferences::GetTotalBadgeNums(
    const sptr<NotificationBundleOption> &bundleOption, int32_t &totalBadgeNum)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    return GetBundleProperty(bundleOption, BundleType::BUNDLE_BADGE_TOTAL_NUM_TYPE, totalBadgeNum);
}

ErrCode NotificationPreferences::SetTotalBadgeNums(
    const sptr<NotificationBundleOption> &bundleOption, const int32_t num)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    ErrCode result = SetBundleProperty(preferencesInfo, bundleOption, BundleType::BUNDLE_BADGE_TOTAL_NUM_TYPE, num);
    if (result == ERR_OK) {
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
    }
    return result;
}

ErrCode NotificationPreferences::GetNotificationsEnabledForBundle(
    const sptr<NotificationBundleOption> &bundleOption, NotificationConstant::SWITCH_STATE &state)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    int32_t val = static_cast<int32_t>(NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF);
    ErrCode result = GetBundleProperty(bundleOption, BundleType::BUNDLE_ENABLE_NOTIFICATION_TYPE, val);
    if (result != ERR_OK) {
        return result;
    }
    state = static_cast<NotificationConstant::SWITCH_STATE>(val);
    return ERR_OK;
}

ErrCode NotificationPreferences::GetBatchBundleEnableStates(
    const std::vector<sptr<NotificationBundleOption>> &bundleOptions,
    std::map<sptr<NotificationBundleOption>, NotificationConstant::SWITCH_STATE> &bundleStates)
{
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("preferences db instance is null.");
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (!preferncesDB_->GetBundleEnableStatesFromDisturbeDB(bundleOptions, bundleStates)) {
        ANS_LOGE("Batch query bundle enable states from DB failed.");
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    return ERR_OK;
}

ErrCode NotificationPreferences::SetNotificationsEnabledForBundle(
    const sptr<NotificationBundleOption> &bundleOption, const NotificationConstant::SWITCH_STATE state)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    ErrCode result = SetBundleProperty(preferencesInfo, bundleOption,
        BundleType::BUNDLE_ENABLE_NOTIFICATION_TYPE, static_cast<int32_t>(state));
    if (result == ERR_OK) {
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
#ifdef DISTRIBUTED_FEATURE_MASTER
        if (state != NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF) {
            bool enable = (state == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON ||
                state == NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON);
            DistributedBundleService::GetInstance().HandleLocalSwitchEvent(
                DistributedBundleChangeType::MASTER_NOTIFICATION_ENABLE,
                bundleOption->GetBundleName(), bundleOption->GetUid(), enable);
        }
#endif
    }
    ANS_LOGI("set ntf auht status %{public}s %{public}d %{public}d %{public}d",
        bundleOption->GetBundleName().c_str(), bundleOption->GetUid(), state, result);
    return result;
}

ErrCode NotificationPreferences::GetNotificationsEnabled(const int32_t &userId, bool &enabled)
{
    if (userId <= SUBSCRIBE_USER_INIT) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    ErrCode result = ERR_OK;
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (!preferencesInfo_.GetEnabledAllNotification(userId, enabled)) {
        result = ERR_ANS_INNER_INVALID_PARAM;
    }
    return result;
}

ErrCode NotificationPreferences::SetNotificationsEnabled(const int32_t &userId, const bool &enabled)
{
    if (userId <= SUBSCRIBE_USER_INIT) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    preferencesInfo.SetEnabledAllNotification(userId, enabled);
    ErrCode result = ERR_OK;
    if (!preferncesDB_->PutNotificationsEnabled(userId, enabled)) {
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }

    if (result == ERR_OK) {
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
    }
    return result;
}

ErrCode NotificationPreferences::GetHasPoppedDialog(const sptr<NotificationBundleOption> &bundleOption, bool &hasPopped)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    return GetBundleProperty(bundleOption, BundleType::BUNDLE_POPPED_DIALOG_TYPE, hasPopped);
}

ErrCode NotificationPreferences::SetHasPoppedDialog(const sptr<NotificationBundleOption> &bundleOption, bool hasPopped)
{
    if (bundleOption == nullptr) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    ErrCode result = ERR_OK;
    result = SetBundleProperty(preferencesInfo, bundleOption, BundleType::BUNDLE_POPPED_DIALOG_TYPE, hasPopped);
    if (result == ERR_OK) {
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
    }
    return result;
}

ErrCode NotificationPreferences::GetDoNotDisturbDate(const int32_t &userId,
    sptr<NotificationDoNotDisturbDate> &date)
{
    if (userId <= SUBSCRIBE_USER_INIT) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    ErrCode result = ERR_OK;
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    if (!preferencesInfo.GetDoNotDisturbDate(userId, date)) {
        result = ERR_ANS_INNER_INVALID_PARAM;
    }
    return result;
}

ErrCode NotificationPreferences::SetDoNotDisturbDate(const int32_t &userId,
    const sptr<NotificationDoNotDisturbDate> date)
{
    ANS_LOGE("called");
    if (userId <= SUBSCRIBE_USER_INIT) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    preferencesInfo.SetDoNotDisturbDate(userId, date);

    ErrCode result = ERR_OK;
    if (!preferncesDB_->PutDoNotDisturbDate(userId, date)) {
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }

    if (result == ERR_OK) {
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
    }
    return result;
}

ErrCode NotificationPreferences::AddDoNotDisturbProfiles(
    int32_t userId, std::vector<sptr<NotificationDoNotDisturbProfile>> profiles)
{
    ANS_LOGD("called");
    for (auto profile : profiles) {
        if (profile == nullptr) {
            ANS_LOGE("The profile is nullptr.");
            return ERR_ANS_INNER_INVALID_PARAM;
        }
        auto trustList = profile->GetProfileTrustList();
        for (auto& bundleInfo : trustList) {
            int32_t index = BundleManagerHelper::GetInstance()->GetAppIndexByUid(bundleInfo.GetUid());
            bundleInfo.SetAppIndex(index);
            ANS_LOGI("Get app index by uid %{public}d %{public}s %{public}d", bundleInfo.GetUid(),
                bundleInfo.GetBundleName().c_str(), index);
        }
        profile->SetProfileTrustList(trustList);
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    preferencesInfo.AddDoNotDisturbProfiles(userId, profiles);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("The prefernces db is nullptr.");
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    if (!preferncesDB_->AddDoNotDisturbProfiles(userId, profiles)) {
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    preferencesInfo_ = preferencesInfo;
    StartCacheCleanupTimer();
    return ERR_OK;
}

bool NotificationPreferences::IsNotificationSlotFlagsExists(
    const sptr<NotificationBundleOption> &bundleOption)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return false;
    }
    return preferncesDB_->IsNotificationSlotFlagsExists(bundleOption);
}

bool NotificationPreferences::GetBundleInfo(NotificationPreferencesInfo &preferencesInfo,
    const sptr<NotificationBundleOption> &bundleOption, NotificationPreferencesInfo::BundleInfo &info) const
{
    if (preferencesInfo.GetBundleInfo(bundleOption, info)) {
        return true;
    }
    if (!preferncesDB_->GetBundleInfo(bundleOption, info)) {
        return false;
    }
    preferencesInfo.SetBundleInfo(info);
    std::vector<sptr<NotificationSlot>> slots;
    info.GetAllSlots(slots);
    std::string strSlotTypes = "|";
    for (auto slot : slots) {
        strSlotTypes.append(std::to_string(static_cast<int32_t>(slot->GetType()))).append("|");
    }
    ANS_LOGI("%{public}s get Bundle info from DB, slot: %{public}s",
        bundleOption->GetBundleName().c_str(), strSlotTypes.c_str());
    return true;
}

ErrCode NotificationPreferences::RemoveDoNotDisturbProfiles(
    int32_t userId, const std::vector<sptr<NotificationDoNotDisturbProfile>> profiles)
{
    ANS_LOGD("called");
    for (auto profile : profiles) {
        if (profile == nullptr) {
            ANS_LOGE("The profile is nullptr.");
            return ERR_ANS_INNER_INVALID_PARAM;
        }
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    preferencesInfo.RemoveDoNotDisturbProfiles(userId, profiles);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("The prefernces db is nullptr.");
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    if (!preferncesDB_->RemoveDoNotDisturbProfiles(userId, profiles)) {
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    preferencesInfo_ = preferencesInfo;
    StartCacheCleanupTimer();
    return ERR_OK;
}

bool NotificationPreferences::BuildCloneSlotInfo(const NotificationCloneBundleInfo& cloneBundleInfo,
    NotificationPreferencesInfo::BundleInfo& bundleInfo,
    std::vector<sptr<NotificationSlot>>& slots)
{
    for (auto& cloneSlot : cloneBundleInfo.GetSlotInfo()) {
        sptr<NotificationSlot> slotInfo = new (std::nothrow) NotificationSlot(cloneSlot.slotType_);
        if (slotInfo == nullptr) {
            return false;
        }
        uint32_t slotFlags = bundleInfo.GetSlotFlags();
        auto configSlotReminderMode = DelayedSingleton<NotificationConfigParse>::GetInstance()->
            GetConfigSlotReminderModeByType(slotInfo->GetType());
        slotInfo->SetReminderModeByType(configSlotReminderMode & slotFlags,
            static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::NOTIFICATION));
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
        slotInfo->SetReminderModeByType(configSlotReminderMode & bundleInfo.GetPrioritySlotFlags(),
            static_cast<int32_t>(NotificationConstant::SlotFlagsNotificationType::PRIORITY_NOTIFICATION));
#endif
        slotInfo->SetEnable(cloneSlot.enable_);
        slotInfo->SetForceControl(cloneSlot.isForceControl_);
        slotInfo->SetAuthorizedStatus(cloneSlot.GetAuthStaus());
        slots.push_back(slotInfo);
        bundleInfo.SetSlot(slotInfo);
    }
    return true;
}

void NotificationPreferences::UpdateCloneBundleInfo(int32_t userId,
    const NotificationCloneBundleInfo& cloneBundleInfo)
{
    ANS_LOGD("Event bundle update %{public}s.", cloneBundleInfo.Dump().c_str());
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption();
    if (bundleOption == nullptr) {
        return;
    }
    bundleOption->SetBundleName(cloneBundleInfo.GetBundleName());
    bundleOption->SetUid(cloneBundleInfo.GetUid());
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    if (!GetBundleInfo(preferencesInfo, bundleOption, bundleInfo)) {
        bundleInfo.SetBundleName(cloneBundleInfo.GetBundleName());
        bundleInfo.SetBundleUid(cloneBundleInfo.GetUid());
    }

    /* after clone, override these witch */
    bundleInfo.SetIsShowBadge(cloneBundleInfo.GetIsShowBadge());
    bundleInfo.SetEnableNotification(cloneBundleInfo.GetEnableNotification());
    /* update property to db */
    if (!preferncesDB_->UpdateBundlePropertyToDisturbeDB(userId, bundleInfo)) {
        ANS_LOGW("Clone bundle info failed %{public}s %{public}d %{public}d.", cloneBundleInfo.GetBundleName().c_str(),
            cloneBundleInfo.GetUid(), cloneBundleInfo.GetAppIndex());
        return;
    }

    if (SaveBundleProperty(bundleInfo, bundleOption,
        BundleType::BUNDLE_SLOTFLGS_TYPE, cloneBundleInfo.GetSlotFlags()) != ERR_OK) {
        ANS_LOGW("Clone bundle slot info %{public}s %{public}d %{public}d.", cloneBundleInfo.GetBundleName().c_str(),
            cloneBundleInfo.GetUid(), cloneBundleInfo.GetAppIndex());
        return;
    }
#ifdef ANS_FEATURE_PRIORITY_NOTIFICATION
    if (SaveBundleProperty(bundleInfo, bundleOption,
        BundleType::BUNDLE_PRIORITY_SLOTFLGS_TYPE, cloneBundleInfo.GetPrioritySlotFlags()) != ERR_OK) {
        ANS_LOGW("Clone bundle priority slot info %{public}s %{public}d %{public}d.",
            cloneBundleInfo.GetBundleName().c_str(), cloneBundleInfo.GetUid(), cloneBundleInfo.GetAppIndex());
        return;
    }
#endif
    preferencesInfo.SetBundleInfo(bundleInfo);

    /* update slot info */
    std::vector<sptr<NotificationSlot>> slots;
    if (!BuildCloneSlotInfo(cloneBundleInfo, bundleInfo, slots)) {
        return;
    }

    if (!preferncesDB_->UpdateBundleSlotToDisturbeDB(userId, cloneBundleInfo.GetBundleName(),
        cloneBundleInfo.GetUid(), slots)) {
        ANS_LOGW("Clone bundle slot failed %{public}s %{public}d %{public}d.", cloneBundleInfo.GetBundleName().c_str(),
            cloneBundleInfo.GetUid(), cloneBundleInfo.GetAppIndex());
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
        return;
    }
    preferencesInfo.SetBundleInfo(bundleInfo);
    preferencesInfo_ = preferencesInfo;
    StartCacheCleanupTimer();
}

void NotificationPreferences::GetLocalDistributedBundles(const std::string& deviceType, int32_t userId,
    std::vector<NotificationDistributedBundle>& bundles)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    std::unordered_map<std::string, std::string> bundlesMap;
    if (GetBatchKvsFromDb(KEY_BUNDLE_LABEL, bundlesMap, userId) != ERR_OK) {
        ANS_LOGE("Get bundle map info failed.");
        return;
    }
    preferncesDB_->ParseDistributedInfoFromDB(deviceType, userId, bundlesMap, bundles);
}

void NotificationPreferences::GetAllCloneBundlesInfo(int32_t dbUserId, int32_t userId,
    std::vector<NotificationCloneBundleInfo> &cloneBundles)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    std::unordered_map<std::string, std::string> bundlesMap;
    if (GetBatchKvsFromDb(KEY_BUNDLE_LABEL, bundlesMap, dbUserId) != ERR_OK) {
        ANS_LOGE("Get bundle map info failed.");
        return;
    }
    preferncesDB_->ParseBundleFromDistureDB(preferencesInfo, bundlesMap, dbUserId);
    preferencesInfo.GetAllCloneBundlesInfo(dbUserId, userId, bundlesMap, cloneBundles);
    preferencesInfo_ = preferencesInfo;
    StartCacheCleanupTimer();
}

void NotificationPreferences::GetAllAncoBundlesInfo(int32_t dbUserId, int32_t userId,
    std::vector<sptr<NotificationBundleOption>> &bundles)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    std::unordered_map<std::string, std::string> bundlesMap;
    if (GetBatchKvsFromDb(KEY_BUNDLE_LABEL, bundlesMap, dbUserId) != ERR_OK) {
        ANS_LOGE("Get bundle map info failed.");
        return;
    }
    std::vector<NotificationPreferencesInfo::BundleInfo> bundlesList;
    preferncesDB_->ParseAncoBundleFromDistureDB(bundlesMap, ZERO_USERID, bundlesList);
    for (auto bundle : bundlesList) {
        if (bundle.GetBundleUserId() != userId) {
            continue;
        }
        sptr<NotificationBundleOption> bundleOption = new (std::nothrow) NotificationBundleOption(
            bundle.GetBundleName(), bundle.GetBundleUid());
        if (bundleOption == nullptr) {
            ANS_LOGE("null bundleOption");
            continue;
        }
        bundles.emplace_back(bundleOption);
    }
}

void NotificationPreferences::SetAncoApplicationUserId(int32_t userId)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    std::unordered_map<std::string, std::string> bundlesMap;
    if (GetBatchKvsFromDb(KEY_BUNDLE_LABEL, bundlesMap, ZERO_USERID) != ERR_OK) {
        ANS_LOGE("Get bundle map info failed.");
        return;
    }
    std::vector<NotificationPreferencesInfo::BundleInfo> bundlesList;
    preferncesDB_->ParseAncoBundleFromDistureDB(bundlesMap, ZERO_USERID, bundlesList);
    std::vector<NotificationPreferencesInfo::BundleInfo> setBundlesList;
    for (auto bundle : bundlesList) {
        if (bundle.GetBundleUserId() != -1) {
            continue;
        }
        if (!BundleManagerHelper::GetInstance()->IsAncoApp(bundle.GetBundleName(), bundle.GetBundleUid())) {
            continue;
        }
        if (BundleManagerHelper::GetInstance()->CheckCurrentUserIdApp(bundle.GetBundleName(),
            bundle.GetBundleUid(), userId)) {
            setBundlesList.push_back(bundle);
            ANS_LOGI("Update bundle info %{public}s, %{public}d, %{public}d.", bundle.GetBundleName().c_str(),
                bundle.GetBundleUid(), userId);
        } else {
            ANS_LOGI("Not userid bundle %{public}s, %{public}d, %{public}d.", bundle.GetBundleName().c_str(),
                bundle.GetBundleUid(), userId);
        }
    }
    ANS_LOGI("Set userid bundle %{public}zu %{public}d.", setBundlesList.size(), userId);
    preferncesDB_->PutBundleUserIdToDisturbeDB(setBundlesList, userId, ZERO_USERID);
}

void NotificationPreferences::SetAncoApplicationUserId(const sptr<NotificationBundleOption>& bundleOption,
    int32_t userId)
{
    if (bundleOption == nullptr) {
        ANS_LOGE("Invalid bundle option.");
        return;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    std::vector<NotificationPreferencesInfo::BundleInfo> setBundlesList;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    bundleInfo.SetBundleName(bundleOption->GetBundleName());
    bundleInfo.SetBundleUid(bundleOption->GetUid());
    setBundlesList.push_back(bundleInfo);
    preferncesDB_->PutBundleUserIdToDisturbeDB(setBundlesList, userId, ZERO_USERID);
}

void NotificationPreferences::GetCloneBundlePriorityInfo(
    std::vector<NotificationClonePriorityInfo> &cloneInfos,
    const int32_t &userId,
    const std::string &key,
    const NotificationClonePriorityInfo::CLONE_PRIORITY_TYPE &type)
{
    std::unordered_map<std::string, std::string> rawMap;
    if (GetBatchKvsFromDbContainsKey(key, rawMap, userId) != ERR_OK) {
        ANS_LOGE("Get priority map info failed, key: %{public}s, userId: %{public}d.", key.c_str(), userId);
        return;
    }
    std::unordered_map<std::string, std::string> priorityMap;
    for (const auto& [fullKey, val] : rawMap) {
        size_t pos = fullKey.find_last_of(KEY_UNDER_LINE);
        if (pos == std::string::npos) {
            continue;
        }
        if (fullKey.compare(pos + 1, std::string::npos, key) == 0) {
            priorityMap.emplace(fullKey, val);
        }
    }
    if (priorityMap.empty()) {
        ANS_LOGW("No valid priority data found for key: %{public}s", key.c_str());
        return;
    }
    preferncesDB_->ParsePriorityInfosFromDisturbeDB(priorityMap, cloneInfos, type);
    return;
}

void NotificationPreferences::GetAllClonePriorityInfo(
    const int32_t userId, std::vector<NotificationClonePriorityInfo> &cloneInfos)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationConstant::SWITCH_STATE enable = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON;
    if (preferncesDB_->GetPriorityEnabled(enable)) {
        NotificationClonePriorityInfo priorityInfo;
        priorityInfo.SetClonePriorityType(NotificationClonePriorityInfo::CLONE_PRIORITY_TYPE::PRIORITY_ENABLE);
        priorityInfo.SetSwitchState(static_cast<int32_t>(enable));
        cloneInfos.emplace_back(priorityInfo);
    }
    if (preferncesDB_->GetPriorityIntelligentEnabled(enable)) {
        NotificationClonePriorityInfo priorityInfo;
        priorityInfo.SetClonePriorityType(
            NotificationClonePriorityInfo::CLONE_PRIORITY_TYPE::PRIORITY_INTELLIGENT_ENABLE);
        priorityInfo.SetSwitchState(static_cast<int32_t>(enable));
        cloneInfos.emplace_back(priorityInfo);
    }

    GetCloneBundlePriorityInfo(cloneInfos, userId, KEY_PRIORITY_NOTIFICATION_SWITCH_FOR_BUNDLE,
        NotificationClonePriorityInfo::CLONE_PRIORITY_TYPE::PRIORITY_ENABLE_FOR_BUNDLE);
    GetCloneBundlePriorityInfo(cloneInfos, userId, KEY_PRIORITY_CONFIG_FOR_BUNDLE,
        NotificationClonePriorityInfo::CLONE_PRIORITY_TYPE::PRIORITY_CONFIG);
    GetCloneBundlePriorityInfo(cloneInfos, userId, KEY_PRIORITY_NOTIFICATION_SWITCH_FOR_BUNDLE_V2,
        NotificationClonePriorityInfo::CLONE_PRIORITY_TYPE::PRIORITY_ENABLE_FOR_BUNDLE_V2);
    GetCloneBundlePriorityInfo(cloneInfos, userId, KEY_PRIORITY_NOTIFICATION_STRATEGY_FOR_BUNDLE,
        NotificationClonePriorityInfo::CLONE_PRIORITY_TYPE::PRIORITY_STRATEGY_FOR_BUNDLE);
    return;
}

ErrCode NotificationPreferences::InitBundlesInfo(int32_t userId,
    std::unordered_map<std::string, std::string>& bundlesMap)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    return GetBatchKvsFromDb(KEY_BUNDLE_LABEL, bundlesMap, userId);
}

ErrCode NotificationPreferences::GetLiveViewConfigVersion(int32_t& version)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    if (preferncesDB_->GetLiveViewConfigVersion(version)) {
        return ERR_OK;
    }
    return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

bool NotificationPreferences::SetLiveViewConfigVersion(const int32_t& version)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
        if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return false;
    }
    return preferncesDB_->SetLiveViewConfigVersion(version);
}

ErrCode NotificationPreferences::GetLiveViewRebuildFlag(std::string& flag, int32_t userId)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    if (preferncesDB_->GetLiveViewRebuildFlag(flag, userId)) {
        return ERR_OK;
    }
    return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

bool NotificationPreferences::SetLiveViewRebuildFlag(int32_t userId)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return false;
    }
    return preferncesDB_->SetLiveViewRebuildFlag(userId);
}

bool NotificationPreferences::RemoveLiveViewRebuildFlag(int32_t userId)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return false;
    }
    return preferncesDB_->RemoveLiveViewRebuildFlag(userId);
}

ErrCode NotificationPreferences::GetAllNotificationEnabledBundlesInner(
    std::vector<NotificationBundleOption> &bundleOption, const int32_t userId)
{
    ANS_LOGD("called");
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    bool Isuccess = false;
    if (userId == SUBSCRIBE_USER_INIT) {
        Isuccess = preferncesDB_->GetAllNotificationEnabledBundles(bundleOption);
    } else {
        Isuccess = preferncesDB_->GetAllNotificationEnabledBundles(bundleOption, userId);
    }
    if (!Isuccess) {
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    return ERR_OK;
}

ErrCode NotificationPreferences::GetAllNotificationEnabledBundles(std::vector<NotificationBundleOption> &bundleOption)
{
    return GetAllNotificationEnabledBundlesInner(bundleOption);
}

ErrCode NotificationPreferences::GetAllNotificationEnabledBundles(
    std::vector<NotificationBundleOption> &bundleOption, const int32_t userId)
{
    ANS_LOGD("called");
    if (!OsAccountManagerHelper::GetInstance().CheckUserExists(userId)) {
        ANS_LOGE("Check user exists failed.");
        return ERR_ANS_INNER_GET_ACTIVE_USER_FAILED;
    }
    return GetAllNotificationEnabledBundlesInner(bundleOption, userId);
}

bool __attribute__((weak)) NotificationPreferences::GetEnabledForBundleSlots(
    const std::vector<sptr<NotificationBundleOption>> &bundleOptions,
    int32_t slotType,
    std::map<sptr<NotificationBundleOption>, bool> &slotEnabled,
    int32_t userId)
{
    ANS_LOGD("called");
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        return false;
    }
    return preferncesDB_->GetEnabledForBundleSlots(bundleOptions, slotType, slotEnabled, userId);
}

bool __attribute__((weak)) NotificationPreferences::GetShowBadgeEnabledForBundles(
    const std::vector<sptr<NotificationBundleOption>> &bundleOptions,
    std::map<sptr<NotificationBundleOption>, bool> &bundleEnable, int32_t userId)
{
    ANS_LOGD("called");
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        return false;
    }
    return preferncesDB_->GetShowBadgeEnabledForBundles(bundleOptions, bundleEnable, userId);
}

ErrCode NotificationPreferences::ClearNotificationInRestoreFactorySettings()
{
    ErrCode result = ERR_OK;
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    StopCacheCleanupTimer();
    if (!preferncesDB_->RemoveAllDataFromDisturbeDB()) {
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }

    if (result == ERR_OK) {
        preferencesInfo_ = NotificationPreferencesInfo();
    }
    return result;
}

ErrCode NotificationPreferences::GetDoNotDisturbProfile(
    int64_t profileId, int32_t userId, sptr<NotificationDoNotDisturbProfile> &profile)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (!preferencesInfo_.GetDoNotDisturbProfiles(profileId, userId, profile)) {
        return ERR_ANS_INNER_NO_PROFILE_TEMPLATE;
    }
    return ERR_OK;
}

void NotificationPreferences::RemoveDoNotDisturbProfileTrustList(
    int32_t userId, const sptr<NotificationBundleOption> &bundleOption)
{
    if (bundleOption == nullptr) {
        ANS_LOGE("The bundle option is nullptr.");
        return;
    }
    int32_t uid = bundleOption->GetUid();
    int32_t appIndex = bundleOption->GetAppIndex();
    auto bundleName = bundleOption->GetBundleName();
    ANS_LOGI("Remove %{public}s %{public}d %{public}d.", bundleName.c_str(), uid, appIndex);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;

    std::vector<sptr<NotificationDoNotDisturbProfile>> profiles;
    preferencesInfo.GetAllDoNotDisturbProfiles(userId, profiles);
    for (auto profile : profiles) {
        if (profile == nullptr) {
            ANS_LOGE("The profile is nullptr.");
            continue;
        }
        auto trustList = profile->GetProfileTrustList();
        for (auto it = trustList.begin(); it != trustList.end(); it++) {
            if (it->GetUid() == uid) {
                trustList.erase(it);
                break;
            }
        }
        profile->SetProfileTrustList(trustList);
    }
    preferencesInfo.AddDoNotDisturbProfiles(userId, profiles);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("The prefernces db is nullptr.");
        return;
    }
    if (!preferncesDB_->AddDoNotDisturbProfiles(userId, profiles)) {
        return;
    }
    preferencesInfo_ = preferencesInfo;
    StartCacheCleanupTimer();
}

ErrCode NotificationPreferences::CheckSlotForCreateSlot(const sptr<NotificationBundleOption> &bundleOption,
    const sptr<NotificationSlot> &slot, NotificationPreferencesInfo &preferencesInfo) const
{
    if (slot == nullptr) {
        ANS_LOGE("Notification slot is nullptr.");
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_SLOT_NOT_EXIST;
    }

    NotificationPreferencesInfo::BundleInfo bundleInfo;
    if (!GetBundleInfo(preferencesInfo, bundleOption, bundleInfo)) {
        bundleInfo.SetBundleName(bundleOption->GetBundleName());
        bundleInfo.SetBundleUid(bundleOption->GetUid());
        NotificationConstant::SWITCH_STATE defaultState = CheckApiCompatibility(bundleOption) ?
            NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON :
            NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
        bundleInfo.SetEnableNotification(defaultState);
    }
    bundleInfo.SetSlot(slot);
    preferencesInfo.SetBundleInfo(bundleInfo);

    return ERR_OK;
}

ErrCode NotificationPreferences::CheckSlotForRemoveSlot(const sptr<NotificationBundleOption> &bundleOption,
    const NotificationConstant::SlotType &slotType, NotificationPreferencesInfo &preferencesInfo) const
{
    ErrCode result = ERR_OK;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    if (GetBundleInfo(preferencesInfo, bundleOption, bundleInfo)) {
        if (bundleInfo.IsExsitSlot(slotType)) {
            bundleInfo.RemoveSlot(slotType);
            preferencesInfo.SetBundleInfo(bundleInfo);
        } else {
            ANS_LOGE("Notification slot type does not exsited.");
            result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_SLOT_TYPE_NOT_EXIST;
        }
    } else {
        ANS_LOGW("Notification bundle does not exsit.");
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST;
    }
    return result;
}

ErrCode NotificationPreferences::CheckSlotForUpdateSlot(const sptr<NotificationBundleOption> &bundleOption,
    const sptr<NotificationSlot> &slot, NotificationPreferencesInfo &preferencesInfo) const
{
    if (slot == nullptr) {
        ANS_LOGE("Notification slot is nullptr.");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    ErrCode result = ERR_OK;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    if (GetBundleInfo(preferencesInfo, bundleOption, bundleInfo)) {
        if (bundleInfo.IsExsitSlot(slot->GetType())) {
            bundleInfo.SetBundleName(bundleOption->GetBundleName());
            bundleInfo.SetBundleUid(bundleOption->GetUid());
            bundleInfo.SetSlot(slot);
            preferencesInfo.SetBundleInfo(bundleInfo);
        } else {
            ANS_LOGE("Notification slot type does not exist.");
            result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_SLOT_TYPE_NOT_EXIST;
        }
    } else {
        ANS_LOGW("Notification bundle does not exsit.");
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST;
    }

    return result;
}

template <typename T>
ErrCode NotificationPreferences::SetBundleProperty(NotificationPreferencesInfo &preferencesInfo,
    const sptr<NotificationBundleOption> &bundleOption, const BundleType &type, const T &value)
{
    ErrCode result = ERR_OK;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    if (!GetBundleInfo(preferencesInfo_, bundleOption, bundleInfo)) {
        bundleInfo.SetBundleName(bundleOption->GetBundleName());
        bundleInfo.SetBundleUid(bundleOption->GetUid());
        NotificationConstant::SWITCH_STATE defaultState = CheckApiCompatibility(bundleOption) ?
            NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON :
            NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
        bundleInfo.SetEnableNotification(defaultState);
    }
    result = SaveBundleProperty(bundleInfo, bundleOption, type, value);
    if (result == ERR_OK) {
        preferencesInfo.SetBundleInfo(bundleInfo);
    }

    return result;
}

template <typename T>
bool NotificationPreferences::SaveEnableNotificationState(
    NotificationPreferencesInfo::BundleInfo &bundleInfo, const T &value)
{
    NotificationConstant::SWITCH_STATE state = static_cast<NotificationConstant::SWITCH_STATE>(value);
    bundleInfo.SetEnableNotification(state);
    bool storeDBResult = preferncesDB_->PutNotificationsEnabledForBundle(bundleInfo, state);
    if (storeDBResult) {
        if (state == NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON ||
            state == NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON) {
            SetDistributedEnabledForBundle(bundleInfo);
        }
    }
    return storeDBResult;
}

template <typename T>
ErrCode NotificationPreferences::SaveBundleProperty(NotificationPreferencesInfo::BundleInfo &bundleInfo,
    const sptr<NotificationBundleOption> &bundleOption, const BundleType &type, const T &value)
{
    bool storeDBResult = true;
    NotificationConstant::SWITCH_STATE state = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
    switch (type) {
        case BundleType::BUNDLE_IMPORTANCE_TYPE:
            bundleInfo.SetImportance(value);
            storeDBResult = preferncesDB_->PutImportance(bundleInfo, value);
            break;
        case BundleType::BUNDLE_BADGE_TOTAL_NUM_TYPE:
            bundleInfo.SetBadgeTotalNum(value);
            storeDBResult = preferncesDB_->PutTotalBadgeNums(bundleInfo, value);
            break;
        case BundleType::BUNDLE_SHOW_BADGE_TYPE:
            bundleInfo.SetIsShowBadge(value);
            storeDBResult = preferncesDB_->PutShowBadge(bundleInfo, value);
            break;
        case BundleType::BUNDLE_ENABLE_NOTIFICATION_TYPE:
            storeDBResult = SaveEnableNotificationState(bundleInfo, value);
            break;
        case BundleType::BUNDLE_POPPED_DIALOG_TYPE:
            ANS_LOGI("Into BUNDLE_POPPED_DIALOG_TYPE:SetHasPoppedDialog.");
            bundleInfo.SetHasPoppedDialog(value);
            storeDBResult = preferncesDB_->PutHasPoppedDialog(bundleInfo, value);
            break;
        case BundleType::BUNDLE_SLOTFLGS_TYPE:
            ANS_LOGI("Into BUNDLE_SLOTFLGS_TYPE:SetSlotFlags.");
            bundleInfo.SetSlotFlags(value);
            storeDBResult = preferncesDB_->PutSlotFlags(bundleInfo, value);
            break;
        case BundleType::BUNDLE_PRIORITY_SLOTFLGS_TYPE:
            ANS_LOGI("Into BUNDLE_PRIORITY_SLOTFLGS_TYPE:SetPrioritySlotFlags.");
            bundleInfo.SetPrioritySlotFlags(value);
            storeDBResult = preferncesDB_->PutPrioritySlotFlags(bundleInfo, value);
            break;
        case BundleType::BUNDLE_EXTENSION_SUBSCRIPTION_ENABLED_TYPE:
            state = static_cast<NotificationConstant::SWITCH_STATE>(value);
            bundleInfo.SetExtensionSubscriptionEnabled(state);
            storeDBResult = preferncesDB_->PutExtensionSubscriptionEnabled(bundleInfo);
            break;
        default:
            break;
    }
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

template <typename T>
ErrCode NotificationPreferences::GetBundleProperty(
    const sptr<NotificationBundleOption> &bundleOption, const BundleType &type, T &value)
{
    ErrCode result = ERR_OK;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (GetBundleInfo(preferencesInfo_, bundleOption, bundleInfo)) {
        switch (type) {
            case BundleType::BUNDLE_IMPORTANCE_TYPE:
                value = bundleInfo.GetImportance();
                break;
            case BundleType::BUNDLE_BADGE_TOTAL_NUM_TYPE:
                value = bundleInfo.GetBadgeTotalNum();
                break;
            case BundleType::BUNDLE_SHOW_BADGE_TYPE:
                value = bundleInfo.GetIsShowBadge();
                break;
            case BundleType::BUNDLE_ENABLE_NOTIFICATION_TYPE:
                value = static_cast<int32_t>(bundleInfo.GetEnableNotification());
                break;
            case BundleType::BUNDLE_POPPED_DIALOG_TYPE:
                ANS_LOGD("Into BUNDLE_POPPED_DIALOG_TYPE:GetHasPoppedDialog.");
                value = bundleInfo.GetHasPoppedDialog();
                break;
            case BundleType::BUNDLE_SLOTFLGS_TYPE:
                value = bundleInfo.GetSlotFlags();
                ANS_LOGD("Into BUNDLE_SLOTFLGS_TYPE:GetSlotFlags.");
                break;
            case BundleType::BUNDLE_PRIORITY_SLOTFLGS_TYPE:
                value = bundleInfo.GetPrioritySlotFlags();
                ANS_LOGD("Into BUNDLE_PRIORITY_SLOTFLGS_TYPE:GetPrioritySlotFlags.");
                break;
            case BundleType::BUNDLE_EXTENSION_SUBSCRIPTION_ENABLED_TYPE:
                value = static_cast<int32_t>(bundleInfo.GetExtensionSubscriptionEnabled());
                break;
            default:
                result = ERR_ANS_INNER_INVALID_PARAM;
                break;
        }
    } else {
        ANS_LOGW("Notification bundle does not exsit.");
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST;
    }
    return result;
}

std::string NotificationPreferences::GenerateBundleKey(const sptr<NotificationBundleOption> &bundleOption) const
{
    return bundleOption->GetBundleName().append(std::to_string(bundleOption->GetUid()));
}

ErrCode NotificationPreferences::GetTemplateSupported(const std::string& templateName, bool &support)
{
    if (templateName.length() == 0) {
        ANS_LOGE("template name is null.");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    if (templateName.size() > static_cast<size_t>(STR_MAX_SIZE)) {
        ANS_LOGE("template name too long: %{public}zu", templateName.size());
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    std::ifstream inFile;
    inFile.open(DEFAULT_TEMPLATE_PATH.c_str(), std::ios::in | std::ios::ate);
    if (!inFile.is_open()) {
        ANS_LOGE("read template config error.");
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_READ_TEMPLATE_CONFIG_FAILED;
    }
    std::streampos fileSize = inFile.tellg();
    if (fileSize < 0 || static_cast<size_t>(fileSize) > MAX_TEMPLATE_FILE_SIZE) {
        ANS_LOGE("template file size invalid: %{public}lld", static_cast<long long>(fileSize));
        inFile.close();
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_READ_TEMPLATE_CONFIG_FAILED;
    }
    inFile.seekg(0, std::ios::beg);

    std::string fileContent((std::istreambuf_iterator<char>(inFile)), std::istreambuf_iterator<char>());
    inFile.close();
    nlohmann::json jsonObj = nlohmann::json::parse(fileContent, nullptr, false);
    if (jsonObj.is_null() || !jsonObj.is_object() || jsonObj.is_discarded()) {
        ANS_LOGE("Invalid template JSON object");
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_READ_TEMPLATE_CONFIG_FAILED;
    }

    if (jsonObj.contains(templateName)) {
        support = true;
    }

    jsonObj.clear();
    return ERR_OK;
}

ErrCode NotificationPreferences::SetDistributedEnabledByBundle(const sptr<NotificationBundleOption> &bundleOption,
    const std::string &deviceType, const bool isNotification, const NotificationConstant::SWITCH_STATE& enabled)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    bundleInfo.SetBundleName(bundleOption->GetBundleName());
    bundleInfo.SetBundleUid(bundleOption->GetUid());
    NotificationConstant::SWITCH_STATE defaultState = CheckApiCompatibility(bundleOption) ?
        NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON :
        NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
    bundleInfo.SetEnableNotification(defaultState);
    bool storeDBResult = preferncesDB_->PutDistributedEnabledForBundle(
        deviceType, isNotification, bundleInfo, enabled);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::SetDistributedBundleOption(
    const std::vector<sptr<DistributedBundleOption>> &bundles,
    const std::string &deviceType)
{
    ANS_LOGD("%{public}s", __FUNCTION__);

    int32_t userId = SUBSCRIBE_USER_INIT;
    OHOS::AccountSA::OsAccountManager::GetForegroundOsAccountLocalId(userId);
    if (userId == SUBSCRIBE_USER_INIT) {
        ANS_LOGE("get foreground userId failed");
        return false;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = true;
    storeDBResult = preferncesDB_->PutDistributedBundleOption(bundles, deviceType, userId);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::IsDistributedEnabledByBundle(const sptr<NotificationBundleOption> &bundleOption,
    const std::string &deviceType, const bool isNotification, int32_t &enabled)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    bundleInfo.SetBundleName(bundleOption->GetBundleName());
    bundleInfo.SetBundleUid(bundleOption->GetUid());
    NotificationConstant::SWITCH_STATE defaultState = CheckApiCompatibility(bundleOption) ?
        NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON :
        NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
    bundleInfo.SetEnableNotification(defaultState);
    bool storeDBResult = true;
    storeDBResult = preferncesDB_->GetDistributedEnabledForBundle(deviceType, isNotification, bundleInfo, enabled);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::SetSilentReminderEnabled(const sptr<NotificationBundleOption> &bundleOption,
    const bool enabled)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo::SilentReminderInfo silentReminderInfo;
    silentReminderInfo.bundleName = bundleOption->GetBundleName();
    silentReminderInfo.uid = bundleOption->GetUid();
    silentReminderInfo.enableStatus = static_cast<NotificationConstant::SWITCH_STATE>(enabled);
    bool storeDBResult = true;
    storeDBResult = preferncesDB_->SetSilentReminderEnabled(silentReminderInfo);
    if (storeDBResult) {
        preferencesInfo_.SetSilentReminderInfo(silentReminderInfo);
    }
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::IsSilentReminderEnabled(const sptr<NotificationBundleOption> &bundleOption,
    NotificationConstant::SWITCH_STATE &enableStatus)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo::SilentReminderInfo silentReminderInfo;
    if (preferencesInfo_.GetSilentReminderInfo(bundleOption, silentReminderInfo)) {
        enableStatus = silentReminderInfo.enableStatus;
        return ERR_OK;
    }
    silentReminderInfo.bundleName = bundleOption->GetBundleName();
    silentReminderInfo.uid = bundleOption->GetUid();
    bool storeDBResult = true;
    storeDBResult = preferncesDB_->IsSilentReminderEnabled(silentReminderInfo);
    if (storeDBResult) {
        enableStatus = silentReminderInfo.enableStatus;
        preferencesInfo_.SetSilentReminderInfo(silentReminderInfo);
    }
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

void NotificationPreferences::RemoveSilentEnabledDbByBundle(const sptr<NotificationBundleOption> &bundleOption)
{
    ANS_LOGE("%{public}s", __FUNCTION__);
    if (preferncesDB_ != nullptr && bundleOption != nullptr) {
        std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
        preferncesDB_->RemoveSilentEnabledDbByBundle(bundleOption->GetBundleName(), bundleOption->GetUid());
        preferencesInfo_.RemoveSilentReminderInfo(bundleOption);
    }
}

ErrCode NotificationPreferences::SetPriorityEnabled(const NotificationConstant::SWITCH_STATE &enableStatus)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = preferncesDB_->PutPriorityEnabled(enableStatus);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::SetPriorityEnabledByBundle(
    const sptr<NotificationBundleOption> &bundleOption, const NotificationConstant::PriorityEnableStatus enableStatus)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult =
        preferncesDB_->PutPriorityEnabledForBundle(bundleOption, enableStatus);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::IsPriorityEnabled(NotificationConstant::SWITCH_STATE &enabled)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = preferncesDB_->GetPriorityEnabled(enabled);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::IsPriorityEnabledByBundle(
    const sptr<NotificationBundleOption> &bundleOption, NotificationConstant::PriorityEnableStatus &enableStatus)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (bundleOption == nullptr) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = preferncesDB_->GetPriorityEnabledForBundle(bundleOption, enableStatus);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::SetBundlePriorityConfig(
    const sptr<NotificationBundleOption> &bundleOption, const std::string &configValue)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = preferncesDB_->SetBundlePriorityConfig(bundleOption, configValue);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::GetBundlePriorityConfig(
    const sptr<NotificationBundleOption> &bundleOption, std::string &configValue)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (bundleOption == nullptr) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = preferncesDB_->GetBundlePriorityConfig(bundleOption, configValue);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::PutPriorityIntelligentEnabled(const NotificationConstant::SWITCH_STATE enabled)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = preferncesDB_->PutPriorityIntelligentEnabled(enabled);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::GetPriorityIntelligentEnabled(NotificationConstant::SWITCH_STATE &enabled)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = preferncesDB_->GetPriorityIntelligentEnabled(enabled);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::PutPriorityEnabledByBundleV2(
    const sptr<NotificationBundleOption> &bundleOption, const NotificationConstant::SWITCH_STATE priorityStatus)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        ANS_LOGW("PutPriorityEnabledByBundleV2 fail invalid bundleOption");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = preferncesDB_->PutPriorityEnabledByBundleV2(bundleOption, priorityStatus);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::GetPriorityEnabledByBundleV2(
    const sptr<NotificationBundleOption> &bundleOption, NotificationConstant::SWITCH_STATE &priorityStatus)
{
    if (bundleOption == nullptr) {
        ANS_LOGW("GetPriorityEnabledByBundleV2 fail invalid bundleOption");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = preferncesDB_->GetPriorityEnabledByBundleV2(bundleOption, priorityStatus);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::PutPriorityStrategyByBundle(
    const sptr<NotificationBundleOption> &bundleOption, const int64_t strategy)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        ANS_LOGW("PutPriorityStrategyByBundle fail invalid bundleOption");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = preferncesDB_->PutPriorityStrategyByBundle(bundleOption, strategy);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::GetPriorityStrategyByBundle(
    const sptr<NotificationBundleOption> &bundleOption, int64_t &strategy)
{
    if (bundleOption == nullptr) {
        ANS_LOGW("GetPriorityStrategyByBundle fail invalid bundleOption");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = preferncesDB_->GetPriorityStrategyByBundle(bundleOption, strategy);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::SetNotificationSwitch(const std::string &switchName,
    const NotificationConstant::SWITCH_STATE &state, const int32_t userId)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = preferncesDB_->SetNotificationSwitch(switchName, state, userId);
    ANS_LOGI("SetNotificationSwitch switchName: %{public}s, userId: %{public}d, state: %{public}d, result: %{public}d",
        switchName.c_str(), userId, static_cast<int32_t>(state), storeDBResult);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::GetNotificationSwitch(const std::string &switchName,
    const int32_t userId, NotificationConstant::SWITCH_STATE &state)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    // Default state: SYSTEM_DEFAULT_ON (aggregation is enabled by default)
    state = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON;
    bool storeDBResult = preferncesDB_->GetNotificationSwitch(switchName, userId, state);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

void NotificationPreferences::GetAllNotificationSwitchInfo(const int32_t userId,
    std::vector<NotificationCloneNotificationSwitchInfo> &notificationSwitchInfos)
{
    ANS_LOGD("GetAllNotificationSwitchInfo called for userId: %{public}d", userId);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("preferncesDB_ is nullptr");
        return;
    }

    std::unordered_map<std::string, std::string> dbNotificationSwitchInfos;
    if (!preferncesDB_->GetAllNotificationSwitchInfo(userId, dbNotificationSwitchInfos)) {
        ANS_LOGW("GetAllNotificationSwitchInfo failed %{public}d.", userId);
        return;
    }

    ANS_LOGI("Get all notification switch info %{public}zu", dbNotificationSwitchInfos.size());
    std::set<std::string> notificationSwitchSet;
    for (const auto &iter : dbNotificationSwitchInfos) {
        auto begin = iter.first.find(KEY_UNDER_LINE);
        auto end = iter.first.rfind(KEY_UNDER_LINE);
        std::string switchName = iter.first.substr(begin + 1, end - begin - 1);
        NotificationCloneNotificationSwitchInfo notificationSwitchInfo;
        notificationSwitchInfo.SetSwitchName(switchName);
        notificationSwitchSet.insert(switchName);
        notificationSwitchInfo.SetSwitchState(
            static_cast<NotificationConstant::SWITCH_STATE>(AnsCommonUtils::StringToInt(iter.second)));
        notificationSwitchInfos.push_back(notificationSwitchInfo);
    }
    // Clone default behavior to new device
    for (const auto &validType : NotificationConstant::NotificationSwitch::VALID_NOTIFICATION_SWITCH_SET) {
        if (notificationSwitchSet.find(validType) == notificationSwitchSet.end()) {
            NotificationCloneNotificationSwitchInfo notificationSwitchInfo;
            notificationSwitchInfo.SetSwitchName(validType);
            notificationSwitchInfo.SetSwitchState(NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON);
            notificationSwitchInfos.push_back(notificationSwitchInfo);
        }
    }
}

ErrCode NotificationPreferences::SetDistributedEnabled(
    const std::string &deviceType, const NotificationConstant::SWITCH_STATE &enableStatus)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = true;
    storeDBResult = preferncesDB_->PutDistributedEnabled(deviceType, enableStatus);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::IsDistributedEnabled(
    const std::string &deviceType, NotificationConstant::SWITCH_STATE &enableStatus)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = true;
    enableStatus = NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
    storeDBResult = preferncesDB_->GetDistributedEnabled(deviceType, enableStatus);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::GetDistributedAuthStatus(
    const std::string &deviceType, const std::string &deviceId, int32_t targetUserId, bool &isAuth)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = true;
    storeDBResult = preferncesDB_->GetDistributedAuthStatus(deviceType, deviceId, targetUserId, isAuth);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::SetDistributedAuthStatus(
    const std::string &deviceType, const std::string &deviceId, int32_t targetUserId, bool isAuth)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = true;
    storeDBResult = preferncesDB_->SetDistributedAuthStatus(deviceType, deviceId, targetUserId, isAuth);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::SetSmartReminderEnabled(const std::string &deviceType, const bool enabled)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (deviceType.empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("preferncesDB_ is null.");
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    bool storeDBResult = true;
    storeDBResult = preferncesDB_->SetSmartReminderEnabled(deviceType, enabled);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::IsSmartReminderEnabled(const std::string &deviceType, bool &enabled)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (deviceType.empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("preferncesDB_ is null.");
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    bool storeDBResult = true;
    storeDBResult = preferncesDB_->IsSmartReminderEnabled(deviceType, enabled);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::SetDistributedEnabledBySlot(const NotificationConstant::SlotType &slotType,
    const std::string &deviceType, const NotificationConstant::SWITCH_STATE &enabled)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (deviceType.empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = true;
    storeDBResult = preferncesDB_->SetDistributedEnabledBySlot(slotType, deviceType, enabled);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::IsDistributedEnabledBySlot(const NotificationConstant::SlotType &slotType,
    const std::string &deviceType, NotificationConstant::SWITCH_STATE &enabled)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (deviceType.empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = true;
    storeDBResult = preferncesDB_->IsDistributedEnabledBySlot(slotType, deviceType, enabled);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

void NotificationPreferences::InitSettingFromDisturbDB(int32_t userId)
{
    ANS_LOGI("%{public}s userId is %{public}d", __FUNCTION__, userId);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ != nullptr) {
        preferncesDB_->ParseFromDisturbeDB(preferencesInfo_, userId);
    }
}

void NotificationPreferences::RemoveSettings(int32_t userId)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    preferencesInfo_.RemoveNotificationEnable(userId);
    preferencesInfo_.RemoveDoNotDisturbDate(userId);
    if (preferncesDB_ != nullptr) {
        preferncesDB_->RemoveNotificationEnable(userId);
        preferncesDB_->RemoveDoNotDisturbDate(userId);
        preferncesDB_->DropUserTable(userId);
    }
}

bool NotificationPreferences::CheckApiCompatibility(const sptr<NotificationBundleOption> &bundleOption) const
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::shared_ptr<BundleManagerHelper> bundleManager = BundleManagerHelper::GetInstance();
    if (bundleManager == nullptr) {
        return false;
    }
    return bundleManager->CheckApiCompatibility(bundleOption);
}

void NotificationPreferences::RemoveAnsBundleDbInfo(const sptr<NotificationBundleOption> &bundleOption)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (preferncesDB_ != nullptr && bundleOption != nullptr) {
        preferncesDB_->RemoveAnsBundleDbInfo(bundleOption->GetBundleName(), bundleOption->GetUid());
    }
}

void NotificationPreferences::RemoveEnabledDbByBundle(const sptr<NotificationBundleOption> &bundleOption)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (preferncesDB_ != nullptr && bundleOption != nullptr) {
        std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
        preferncesDB_->RemoveEnabledDbByBundleName(bundleOption->GetBundleName(), bundleOption->GetUid());
    }
}

bool NotificationPreferences::GetBundleSoundPermission(bool &allPackage, std::set<std::string> &bundleNames)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::string value = "";
    int32_t userId = -1;
    if ((OsAccountManagerHelper::GetInstance().GetCurrentCallingUserId(userId) != ERR_OK) ||
        (userId < 0)) {
        ANS_LOGE("Get valid userId failed, function: %{public}s, userId: %{public}d", __FUNCTION__, userId);
        return false;
    }
    if (GetKvFromDb(RING_TRUST_PKG_KEY, value, userId) != ERR_OK) {
        ANS_LOGD("Get bundle sound permission failed.");
        return false;
    }

    ANS_LOGD("The bundle permission is :%{public}s.", value.c_str());
    nlohmann::json jsonPermission = nlohmann::json::parse(value, nullptr, false);
    if (jsonPermission.is_null() || jsonPermission.empty()) {
        ANS_LOGE("Invalid JSON object");
        return false;
    }
    if (jsonPermission.is_discarded() || !jsonPermission.is_array()) {
        ANS_LOGE("Parse bundle permission failed due to data is discarded or not array");
        return false;
    }

    for (const auto &item : jsonPermission) {
        if (!item.is_string()) {
            continue;
        }
        std::string bundleName = item.get<std::string>();
        bundleNames.insert(bundleName);
        if (bundleName == "ALL_PKG") {
            allPackage = true;
        }
    }
    return true;
}

ErrCode NotificationPreferences::SetRingtoneInfoByBundle(const sptr<NotificationBundleOption> &bundleOption,
    const sptr<NotificationRingtoneInfo> &ringtoneInfo)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty() || ringtoneInfo == nullptr) {
        ANS_LOGE("Invalid parameters");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    if (!GetBundleInfo(preferencesInfo_, bundleOption, bundleInfo)) {
        bundleInfo.SetBundleName(bundleOption->GetBundleName());
        bundleInfo.SetBundleUid(bundleOption->GetUid());
        NotificationConstant::SWITCH_STATE defaultState = CheckApiCompatibility(bundleOption) ?
            NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON :
            NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
        bundleInfo.SetEnableNotification(defaultState);
    }

    bundleInfo.SetRingtoneInfo(ringtoneInfo);
    if (preferncesDB_ == nullptr) {
        ANS_LOGI("Invalid prefernces db.");
        return ERR_ANS_INNER_TASK_ERR;
    }

    if (!preferncesDB_->SetRingtoneInfoByBundle(bundleInfo, ringtoneInfo)) {
        ANS_LOGW("Failed set ringtone: %{public}s %{public}d", bundleOption->GetBundleName().c_str(),
            ringtoneInfo->GetRingtoneType());
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    preferencesInfo_.SetBundleInfo(bundleInfo);
    StartCacheCleanupTimer();
    ANS_LOGI("Set ringtone %{public}s %{public}d %{public}s", bundleOption->GetBundleName().c_str(),
        ringtoneInfo->GetRingtoneType(), StringAnonymous(ringtoneInfo->GetRingtoneUri()).c_str());
    return ERR_OK;
}

bool NotificationPreferences::GetRingtoneInfoByLabel(const int32_t userId, const std::string label,
    sptr<NotificationRingtoneInfo> &ringtoneInfo)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    return preferncesDB_->GetRingtoneInfoByLabel(userId, label, ringtoneInfo);
}

ErrCode NotificationPreferences::GetRingtoneInfoByBundle(const sptr<NotificationBundleOption> &bundleOption,
    sptr<NotificationRingtoneInfo> &ringtoneInfo)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        ANS_LOGE("Invalid parameters");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    if (!GetBundleInfo(preferencesInfo_, bundleOption, bundleInfo)) {
        ANS_LOGW("Get info failed %{public}s %{public}d", bundleOption->GetBundleName().c_str(),
            bundleOption->GetUid());
        return ERR_ANS_INNER_INVALID_BUNDLE_OPTION;
    }

    sptr<NotificationRingtoneInfo> savedRingtoneInfo = bundleInfo.GetRingtoneInfo();
    if (savedRingtoneInfo == nullptr) {
        savedRingtoneInfo = new (std::nothrow) NotificationRingtoneInfo();
        if (savedRingtoneInfo == nullptr) {
            ANS_LOGE("Failed to create NotificationRingtoneInfo.");
            return ERR_ANS_INNER_NO_MEMORY;
        }
        if (preferncesDB_ == nullptr) {
            ANS_LOGE("preferncesDB_ is null.");
            return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
        }
        if (!preferncesDB_->GetRingtoneInfoByBundle(bundleInfo, savedRingtoneInfo)) {
            savedRingtoneInfo = new (std::nothrow) NotificationRingtoneInfo();
            if (savedRingtoneInfo == nullptr) {
                ANS_LOGE("Failed to create NotificationRingtoneInfo.");
                return ERR_ANS_INNER_NO_MEMORY;
            }
        }
        bundleInfo.SetRingtoneInfo(savedRingtoneInfo);
        preferencesInfo_.SetBundleInfo(bundleInfo);
        StartCacheCleanupTimer();
    }

    if (savedRingtoneInfo->GetRingtoneType() == NotificationConstant::RingtoneType::RINGTONE_TYPE_BUTT) {
        ANS_LOGW("Ringtone not found %{public}s", bundleOption->GetBundleName().c_str());
        return ERR_ANS_INNER_NO_CUSTOM_RINGTONE_INFO;
    }
    ringtoneInfo = savedRingtoneInfo;
    ANS_LOGI("Ringtone find : %{public}s %{public}d", bundleOption->GetBundleName().c_str(),
        ringtoneInfo->GetRingtoneType());
    return ERR_OK;
}

void NotificationPreferences::RemoveRingtoneInfoByBundle(const sptr<NotificationBundleOption> &bundleOption)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        ANS_LOGE("Invalid bundle option");
        return;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    if (!GetBundleInfo(preferencesInfo_, bundleOption, bundleInfo)) {
        ANS_LOGW("Get info failed %{public}s %{public}d", bundleOption->GetBundleName().c_str(),
            bundleOption->GetUid());
        return;
    }
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("The prefernces db is nullptr.");
        return;
    }
    sptr<NotificationRingtoneInfo> savedRingtoneInfo = bundleInfo.GetRingtoneInfo();
    if (savedRingtoneInfo == nullptr) {
        if (!preferncesDB_->GetRingtoneInfoByBundle(bundleInfo, savedRingtoneInfo)) {
            return;
        }
    }
    if (savedRingtoneInfo == nullptr) {
        ANS_LOGE("ringtoneInfo is nullptr.");
        return;
    }

    SystemSoundHelper::GetInstance()->RemoveCustomizedTone(savedRingtoneInfo);
    if (preferncesDB_->RemoveRingtoneInfoByBundle(bundleInfo)) {
        bundleInfo.RemoveRingtoneInfo();
        preferencesInfo_.SetBundleInfo(bundleInfo);
        StartCacheCleanupTimer();
        ANS_LOGI("Remove ringtone info successfully for bundle: %{public}s", bundleInfo.GetBundleName().c_str());
        return;
    }
    ANS_LOGE("Failed to remove ringtone info for bundle: %{public}s", bundleInfo.GetBundleName().c_str());
    return;
}

int64_t NotificationPreferences::GetCloneTimeStamp()
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    int32_t userId = SUBSCRIBE_USER_INIT;
    OHOS::AccountSA::OsAccountManager::GetForegroundOsAccountLocalId(userId);
    if (userId == SUBSCRIBE_USER_INIT) {
        ANS_LOGW("Current user acquisition failed");
        return 0;
    }

    if (cloneTimestamp.find(userId) != cloneTimestamp.end()) {
        return cloneTimestamp[userId];
    }

    int64_t timestamp;
    if (!preferncesDB_->GetCloneTimeStamp(userId, timestamp)) {
        ANS_LOGW("Get time stamp failed");
        return 0;
    }
    cloneTimestamp[userId] = timestamp;
    return timestamp;
}

void NotificationPreferences::SetCloneTimeStamp(const int32_t& userId, const int64_t& timestamp)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    cloneTimestamp[userId] = timestamp;
    auto result = preferncesDB_->SetCloneTimeStamp(userId, timestamp);
    ANS_LOGI("Set time stamp %{public}d %{public}d %{public}" PRId64, userId, result, timestamp);
}

void NotificationPreferences::GetCloneRingtoneInfo(const int32_t& userId,
    const NotificationCloneBundleInfo& bundleInfo, NotificationRingtoneInfo& cloneRingtoneInfos)
{
    std::string originData;
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (!preferncesDB_->GetCloneRingtoneInfo(userId, bundleInfo.GetBundleName(),
        bundleInfo.GetAppIndex(), originData)) {
        ANS_LOGW("Get ring tone %{public}s %{public}d failed", bundleInfo.GetBundleName().c_str(),
            bundleInfo.GetAppIndex());
    }
    if (originData.empty()) {
        return;
    }

    cloneRingtoneInfos.FromJson(originData);
    ANS_LOGI("Get ringtone %{public}d %{public}s.", cloneRingtoneInfos.GetRingtoneType(),
        StringAnonymous(cloneRingtoneInfos.GetRingtoneUri()).c_str());
}

bool NotificationPreferences::CheckApplicationRingtone(const NotificationCloneBundleInfo& bundleInfo)
{
    // use current active user id, for anco application not use 0.
    int32_t userId = DEFAULT_USER_ID;
    OHOS::AccountSA::OsAccountManager::GetForegroundOsAccountLocalId(userId);
    int32_t uid = BundleManagerHelper::GetInstance()->GetDefaultUidByBundleName(bundleInfo.GetBundleName(),
        userId, bundleInfo.GetAppIndex());
    if (uid == -1) {
        ANS_LOGW("Get uid %{public}d %{public}d %{public}s", bundleInfo.GetAppIndex(), userId,
            bundleInfo.GetBundleName().c_str());
        return false;
    }

    auto cloneRingtone = bundleInfo.GetRingtoneInfo();
    sptr<NotificationBundleOption> bundle =
        new (std::nothrow) NotificationBundleOption(bundleInfo.GetBundleName(), uid);
    sptr<NotificationRingtoneInfo> oldRingtoneInfo = new (std::nothrow) NotificationRingtoneInfo();
    auto result = NotificationPreferences::GetInstance()->GetRingtoneInfoByBundle(bundle, oldRingtoneInfo);
    if (result == ERR_OK && cloneRingtone != nullptr) {
        if (oldRingtoneInfo->GetRingtoneUri() == cloneRingtone->GetRingtoneUri()) {
            ANS_LOGI("Double clone : %{public}s %{public}s.", bundle->GetBundleName().c_str(),
                StringAnonymous(oldRingtoneInfo->GetRingtoneUri()).c_str());
            return true;
        }
    }
    return false;
}

void NotificationPreferences::UpdateCloneRingtoneInfo(const int32_t& userId,
    const NotificationCloneBundleInfo& bundleInfo)
{
    auto cloneRingtone = bundleInfo.GetRingtoneInfo();
    if (cloneRingtone == nullptr ||
        (cloneRingtone->GetRingtoneType() != NotificationConstant::RingtoneType::RINGTONE_TYPE_LOCAL &&
        cloneRingtone->GetRingtoneType() != NotificationConstant::RingtoneType::RINGTONE_TYPE_ONLINE)) {
        return;
    }

    // clear clone rington info for last not clone information.
    nlohmann::json jsonNewObject = nlohmann::json::array();
    NotificationRingtoneInfo cloneRingtoneInfos;
    GetCloneRingtoneInfo(userId, bundleInfo, cloneRingtoneInfos);
    if (cloneRingtoneInfos.GetRingtoneType() == cloneRingtone->GetRingtoneType() &&
        cloneRingtoneInfos.GetRingtoneTitle() == cloneRingtone->GetRingtoneTitle() &&
        cloneRingtoneInfos.GetRingtoneFileName() == cloneRingtone->GetRingtoneFileName() &&
        cloneRingtoneInfos.GetRingtoneUri() == cloneRingtone->GetRingtoneUri()) {
        return;
    }

    if (cloneRingtoneInfos.GetRingtoneType() == NotificationConstant::RingtoneType::RINGTONE_TYPE_LOCAL ||
        cloneRingtoneInfos.GetRingtoneType() == NotificationConstant::RingtoneType::RINGTONE_TYPE_ONLINE) {
        SystemSoundHelper::GetInstance()->RemoveCustomizedTone(cloneRingtoneInfos.GetRingtoneUri());
    }
    if (CheckApplicationRingtone(bundleInfo)) {
        ANS_LOGW("Exist bundle info %{public}d %{public}s %{public}d %{public}s", userId,
            bundleInfo.GetBundleName().c_str(), bundleInfo.GetAppIndex(),
            StringAnonymous(cloneRingtone->GetRingtoneUri()).c_str());
        return;
    }
    std::string ringtoneNode = cloneRingtone->ToJson();
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    auto result = preferncesDB_->SetCloneRingtoneInfo(userId, bundleInfo.GetBundleName(),
        bundleInfo.GetAppIndex(), ringtoneNode);
    ANS_LOGI("Set info %{public}d %{public}d %{public}s %{public}d", userId, result,
        bundleInfo.GetBundleName().c_str(), bundleInfo.GetAppIndex());
}

void NotificationPreferences::DeleteAllCloneRingtoneInfo(const int32_t& userId)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (!preferncesDB_->DelAllCloneRingtoneInfo(userId)) {
        ANS_LOGW("Clear ringtone failed %{public}d.", userId);
        return;
    }
}

void NotificationPreferences::GetAllCloneRingtoneInfo(const int32_t& userId,
    std::vector<NotificationRingtoneInfo>& cloneRingtoneInfos)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    std::vector<std::string> values;
    if (!preferncesDB_->GetAllCloneRingtoneInfo(userId, values)) {
        ANS_LOGW("Clear all ringtone failed %{public}d.", userId);
        return;
    }
    ANS_LOGI("Get all ringtone value %{public}zu", values.size());
    if (values.empty()) {
        return;
    }

    for (auto& ringtonData : values) {
        NotificationRingtoneInfo info;
        info.FromJson(ringtonData);
        cloneRingtoneInfos.push_back(info);
    }
    ANS_LOGI("Get all ringtone %{public}zu", cloneRingtoneInfos.size());
}

void NotificationPreferences::DeleteCloneRingtoneInfo(const int32_t& userId,
    const NotificationCloneBundleInfo& bundleInfo)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    auto result = preferncesDB_->DelCloneRingtoneInfo(userId, bundleInfo);
    ANS_LOGI("del info %{public}d %{public}d %{public}s %{public}d", userId, result,
        bundleInfo.GetBundleName().c_str(), bundleInfo.GetAppIndex());
}

int32_t NotificationPreferences::SetKvToDb(
    const std::string &key, const std::string &value, const int32_t &userId)
{
    if (preferncesDB_ == nullptr) {
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    if (key == KIOSK_APP_TRUST_LIST_KEY) {
        isKioskTrustListUpdate_ = true;
    }
    if (key == RESTRICTED_MODE_TRUST_LIST_KEY) {
        isRestrictedTrustListUpdate_ = true;
    }
    return preferncesDB_->SetKvToDb(key, value, userId);
}

int32_t NotificationPreferences::SetByteToDb(
    const std::string &key, const std::vector<uint8_t> &value, const int32_t &userId)
{
    if (preferncesDB_ == nullptr) {
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    return preferncesDB_->SetByteToDb(key, value, userId);
}

int32_t NotificationPreferences::GetKvFromDb(
    const std::string &key, std::string &value, const int32_t &userId)
{
    if (preferncesDB_ == nullptr) {
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    return preferncesDB_->GetKvFromDb(key, value, userId);
}

int32_t NotificationPreferences::GetByteFromDb(
    const std::string &key, std::vector<uint8_t> &value, const int32_t &userId)
{
    if (preferncesDB_ == nullptr) {
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    return preferncesDB_->GetByteFromDb(key, value, userId);
}

int32_t NotificationPreferences::GetBatchKvsFromDbContainsKey(
    const std::string &key, std::unordered_map<std::string, std::string> &values, const int32_t &userId)
{
    if (preferncesDB_ == nullptr) {
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    return preferncesDB_->GetBatchKvsFromDbContainsKey(key, values, userId);
}

int32_t NotificationPreferences::GetBatchKvsFromDb(
    const std::string &key, std::unordered_map<std::string, std::string> &values, const int32_t &userId)
{
    if (preferncesDB_ == nullptr) {
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    return preferncesDB_->GetBatchKvsFromDb(key, values, userId);
}

int32_t __attribute__((weak)) NotificationPreferences::DeleteKvFromDb(const std::string &key, const int32_t &userId)
{
    if (preferncesDB_ == nullptr) {
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    return preferncesDB_->DeleteKvFromDb(key, userId);
}

int32_t NotificationPreferences::DeleteBatchKvFromDb(const std::vector<std::string> &keys,  const int32_t &userId)
{
    if (preferncesDB_ == nullptr) {
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    return preferncesDB_->DeleteBatchKvFromDb(keys, userId);
}

bool NotificationPreferences::IsAgentRelationship(const std::string &agentBundleName,
    const std::string &sourceBundleName)
{
    if (AccessTokenHelper::CheckPermission(OHOS_PERMISSION_NOTIFICATION_AGENT_CONTROLLER)) {
        ANS_LOGD("Client has agent permission.");
        return true;
    }

    if (preferncesDB_ == nullptr) {
        ANS_LOGD("perferencdDb is null.");
        return false;
    }

    return preferncesDB_->IsAgentRelationship(agentBundleName, sourceBundleName);
}

std::string NotificationPreferences::GetAdditionalConfig(const std::string &key)
{
    if (preferncesDB_ == nullptr) {
        return "";
    }
    return preferncesDB_->GetAdditionalConfig(key);
}

bool NotificationPreferences::DelClonePriorityInfo(
    const int32_t &userId, const NotificationClonePriorityInfo &cloneInfo)
{
    if (preferncesDB_ == nullptr) {
        return false;
    }
    return preferncesDB_->DelClonePriorityInfo(userId, cloneInfo);
}

bool NotificationPreferences::UpdateClonePriorityInfos(
    const int32_t &userId, const std::vector<NotificationClonePriorityInfo> &cloneInfos)
{
    if (userId <= SUBSCRIBE_USER_INIT) {
        ANS_LOGE("Invalid userId: %{public}d, function: %{public}s", userId, __FUNCTION__);
        return false;
    }
    if (preferncesDB_ == nullptr) {
        return false;
    }
    return preferncesDB_->UpdateClonePriorityInfos(userId, cloneInfos);
}

void NotificationPreferences::GetClonePriorityInfos(
    const int32_t &userId, std::vector<NotificationClonePriorityInfo> &cloneInfos)
{
    if (preferncesDB_ == nullptr) {
        return;
    }
    return preferncesDB_->GetClonePriorityInfos(userId, cloneInfos);
}

bool NotificationPreferences::DelClonePriorityInfos(
    const int32_t &userId, const std::vector<NotificationClonePriorityInfo> &cloneInfos)
{
    if (preferncesDB_ == nullptr) {
        return false;
    }
    return preferncesDB_->DelClonePriorityInfos(userId, cloneInfos);
}

void NotificationPreferences::GetAllCloneBundleInfo(const int32_t &userId,
    std::vector<NotificationCloneBundleInfo>& cloneBundleInfo)
{
    if (preferncesDB_ == nullptr) {
        return;
    }
    return preferncesDB_->GetAllCloneBundleInfo(userId, cloneBundleInfo);
}

bool NotificationPreferences::UpdateBatchCloneBundleInfo(const int32_t &userId,
    const std::vector<NotificationCloneBundleInfo>& cloneBundleInfo)
{
    if (preferncesDB_ == nullptr) {
        return false;
    }
    return preferncesDB_->UpdateBatchCloneBundleInfo(userId, cloneBundleInfo);
}

bool NotificationPreferences::DelCloneBundleInfo(const int32_t &userId,
    const NotificationCloneBundleInfo& cloneBundleInfo)
{
    if (preferncesDB_ == nullptr) {
        return false;
    }
    return preferncesDB_->DelCloneBundleInfo(userId, cloneBundleInfo);
}

bool NotificationPreferences::DelBatchCloneBundleInfo(const int32_t &userId,
    const std::vector<NotificationCloneBundleInfo>& cloneBundleInfo)
{
    if (preferncesDB_ == nullptr) {
        return false;
    }
    return preferncesDB_->DelBatchCloneBundleInfo(userId, cloneBundleInfo);
}

ErrCode NotificationPreferences::SetDisableNotificationInfo(const sptr<NotificationDisable> &notificationDisable)
{
    ANS_LOGD("called");
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    preferencesInfo_.SetDisableNotificationInfo(notificationDisable);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    if (!preferncesDB_->SetDisableNotificationInfo(notificationDisable)) {
        ANS_LOGE("db set disable notification info fail");
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }

    return ERR_OK;
}

bool NotificationPreferences::GetDisableNotificationInfo(NotificationDisable &notificationDisable)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferencesInfo_.GetDisableNotificationInfo(notificationDisable)) {
        ANS_LOGD("info get disable notification success");
        return true;
    }
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return false;
    }
    if (preferncesDB_->GetDisableNotificationInfo(notificationDisable)) {
        ANS_LOGD("db get disable notification success");
        sptr<NotificationDisable> notificationDisablePtr = new (std::nothrow) NotificationDisable(notificationDisable);
        preferencesInfo_.SetDisableNotificationInfo(notificationDisablePtr);
    } else {
        ANS_LOGD("db get disable notification fail");
        return false;
    }
    return true;
}

bool NotificationPreferences::GetUserDisableNotificationInfo(int32_t userId, NotificationDisable &notificationDisable)
{
    if (userId <= SUBSCRIBE_USER_INIT) {
        ANS_LOGE("Invalid userId: %{public}d, function: %{public}s", userId, __FUNCTION__);
        return false;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferencesInfo_.GetUserDisableNotificationInfo(userId, notificationDisable)) {
        ANS_LOGD("info get disable notification success");
        return true;
    }
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return false;
    }
    if (preferncesDB_->GetUserDisableNotificationInfo(userId, notificationDisable)) {
        ANS_LOGD("db get disable notification success");
        sptr<NotificationDisable> notificationDisablePtr = new (std::nothrow) NotificationDisable(notificationDisable);
        preferencesInfo_.SetDisableNotificationInfo(notificationDisablePtr);
    } else {
        ANS_LOGD("db get disable notification fail");
        return false;
    }
    return true;
}

ErrCode NotificationPreferences::SetSilentAuthNotificationInfo(
    const sptr<NotificationSilentAuth> &silentAuthInfo)
{
    ANS_LOGD("called");
    if (silentAuthInfo == nullptr) {
        ANS_LOGE("silentAuthInfo is nullptr");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    // Store to DB first, only swap in memory after DB success to keep both states consistent.
    if (!preferncesDB_->SetSilentAuthNotificationInfo(silentAuthInfo)) {
        ANS_LOGE("db set silent auth notification info fail");
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    preferencesInfo.SetSilentAuthNotificationInfo(silentAuthInfo);
    preferencesInfo_ = preferencesInfo;
    StartCacheCleanupTimer();
    return ERR_OK;
}

bool NotificationPreferences::GetSilentAuthNotificationInfo(NotificationSilentAuth &silentAuthInfo)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferencesInfo_.GetSilentAuthNotificationInfo(silentAuthInfo)) {
        ANS_LOGD("info get silent auth notification success");
        return true;
    }
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return false;
    }
    if (preferncesDB_->GetSilentAuthNotificationInfo(silentAuthInfo)) {
        ANS_LOGD("db get silent auth notification success");
        sptr<NotificationSilentAuth> silentAuthPtr =
            new (std::nothrow) NotificationSilentAuth(silentAuthInfo);
        if (silentAuthPtr == nullptr) {
            ANS_LOGE("Failed to create NotificationSilentAuth");
            return false;
        }
        preferencesInfo_.SetSilentAuthNotificationInfo(silentAuthPtr);
    } else {
        ANS_LOGD("db get silent auth notification fail");
        return false;
    }
    return true;
}

bool NotificationPreferences::GetUserSilentAuthNotificationInfo(
    int32_t userId, NotificationSilentAuth &silentAuthInfo)
{
    if (userId <= SUBSCRIBE_USER_INIT) {
        ANS_LOGE("Invalid userId: %{public}d, function: %{public}s", userId, __FUNCTION__);
        return false;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferencesInfo_.GetUserSilentAuthNotificationInfo(userId, silentAuthInfo)) {
        ANS_LOGD("info get user silent auth notification success");
        return true;
    }
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return false;
    }
    if (preferncesDB_->GetUserSilentAuthNotificationInfo(userId, silentAuthInfo)) {
        ANS_LOGD("db get user silent auth notification success");
        sptr<NotificationSilentAuth> silentAuthPtr =
            new (std::nothrow) NotificationSilentAuth(silentAuthInfo);
        if (silentAuthPtr == nullptr) {
            ANS_LOGE("Failed to create NotificationSilentAuth, userId: %{public}d", userId);
            return false;
        }
        silentAuthPtr->SetUserId(userId);
        preferencesInfo_.SetSilentAuthNotificationInfo(silentAuthPtr);
    } else {
        ANS_LOGD("db get user silent auth notification fail");
        return false;
    }
    return true;
}

bool NotificationPreferences::IsBundleSilentAuthLockedForUser(const std::string &bundleName, int32_t userId)
{
    if (bundleName.empty()) {
        ANS_LOGE("bundleName is empty, function: %{public}s", __FUNCTION__);
        return false;
    }
    NotificationSilentAuth globalInfo;
    if (GetSilentAuthNotificationInfo(globalInfo) &&
        IsSilentAuthBundleMatched(globalInfo, bundleName)) {
        return true;
    }
    if (userId <= SUBSCRIBE_USER_INIT) {
        return false;
    }
    NotificationSilentAuth userInfo;
    if (GetUserSilentAuthNotificationInfo(userId, userInfo) &&
        IsSilentAuthBundleMatched(userInfo, bundleName)) {
        return true;
    }
    return false;
}

bool NotificationPreferences::GetkioskAppTrustList(std::vector<std::string> &kioskAppTrustList)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferencesInfo_.GetkioskAppTrustList(kioskAppTrustList) && !isKioskTrustListUpdate_) {
        ANS_LOGD("info get disable notification success");
        return true;
    }
    std::string value = "";
    int32_t userId = -1;
    if (GetKvFromDb(KIOSK_APP_TRUST_LIST_KEY, value, userId) != ERR_OK) {
        ANS_LOGD("Get kiosk app trust list failed.");
        return false;
    }
    if (value.empty() || !nlohmann::json::accept(value)) {
        ANS_LOGE("Invalid json string");
        return false;
    }
    nlohmann::json jsonObject = nlohmann::json::parse(value, nullptr, false);
    if (jsonObject.is_null() || jsonObject.empty()) {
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
    preferencesInfo_.SetkioskAppTrustList(kioskAppTrustList);
    isKioskTrustListUpdate_ = false;
    return true;
}

bool NotificationPreferences::IsExistKioskAppTrustList(const std::string &bundleName)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::vector<std::string> kioskAppTrustList;
    if (NotificationPreferences::GetInstance()->GetkioskAppTrustList(kioskAppTrustList)) {
        auto it = std::find(kioskAppTrustList.begin(), kioskAppTrustList.end(), bundleName);
        if (it != kioskAppTrustList.end()) {
            return true;
        } else {
            ANS_LOGW("kioskAppTrustList bundle(%{public}s) not exist.", bundleName.c_str());
        }
    }
    return false;
}

bool NotificationPreferences::GetRestrictedModeTrustList(std::unordered_map<int32_t,
    std::vector<std::string>> &restrictedModeTrustList)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferencesInfo_.GetRestrictedModeTrustList(restrictedModeTrustList) && !isRestrictedTrustListUpdate_) {
        ANS_LOGD("info get restricted mode TrustList success");
        return true;
    }
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return false;
    }
    if (preferncesDB_->GetRestrictedModeTrustList(preferencesInfo_)) {
        ANS_LOGD("db get restricted mode TrustList success");
        preferencesInfo_.GetRestrictedModeTrustList(restrictedModeTrustList);
        isRestrictedTrustListUpdate_ = false;
    } else {
        ANS_LOGE("db get restricted mode TrustList fail");
        return false;
    }
    return true;
}

bool NotificationPreferences::IsExistRestrictedModeTrustList(const std::string &bundleName, const int32_t &userId)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (bundleName.empty()) {
        ANS_LOGE("bundleName is empty, function: %{public}s", __FUNCTION__);
        return false;
    }
    std::unordered_map<int32_t, std::vector<std::string>> restrictedModeTrustList;
    if (NotificationPreferences::GetInstance()->GetRestrictedModeTrustList(restrictedModeTrustList)) {
        auto it = restrictedModeTrustList.find(userId);
        if (it == restrictedModeTrustList.end()) {
            ANS_LOGE("restrictedModeTrustList userId(%{public}d) not exist.", userId);
            return false;
        }
        const auto& trustList = it->second;
        auto itBundle = std::find(trustList.begin(), trustList.end(), bundleName);
        if (itBundle != trustList.end()) {
            return true;
        } else {
            ANS_LOGW("restrictedModeTrustList bundle(%{public}s) not exist in userId(%{public}d).",
                bundleName.c_str(), userId);
        }
    }
    return false;
}

bool NotificationPreferences::SetRestrictedModeTrustList(const std::string &value)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    std::unordered_map<int32_t, std::vector<std::string>> restrictedModeTrustList;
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
        int32_t userId = item["userId"].get<int32_t>();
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
    preferencesInfo_.SetRestrictedModeTrustList(restrictedModeTrustList);
    return true;
}

ErrCode NotificationPreferences::SetDistributedDevicelist(std::vector<std::string> &deviceTypes, const int32_t &userId)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = true;
    nlohmann::json deviceTypesJson = deviceTypes;
    std::string deviceTypesjsonString = deviceTypesJson.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    storeDBResult = preferncesDB_->PutDistributedDevicelist(deviceTypesjsonString, userId);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::GetDistributedDevicelist(std::vector<std::string> &deviceTypes)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    std::string value = "";
    auto storeDBResult = preferncesDB_->GetDistributedDevicelist(value);
    if (!storeDBResult) {
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    if (value.empty()) {
        ANS_LOGE("Empty json");
        return ERR_OK;
    }

    if (!nlohmann::json::accept(value)) {
        ANS_LOGE("Invalid json string");
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    nlohmann::json jsonObject = nlohmann::json::parse(value, nullptr, false);
    if (jsonObject.is_null() || jsonObject.empty()) {
        ANS_LOGE("Invalid JSON object");
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    if (jsonObject.is_discarded() || !jsonObject.is_array()) {
        ANS_LOGE("Parse device type list failed due to data is discarded or not array");
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    for (const auto &item : jsonObject) {
        if (item.is_string()) {
            deviceTypes.push_back(item.get<std::string>());
        }
    }
    return ERR_OK;
}

ErrCode NotificationPreferences::GetAllLiveViewEnabledBundles(const int32_t userId,
    std::vector<NotificationBundleOption> &bundleOption)
{
    ANS_LOGD("Called.");
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    return preferencesInfo_.GetAllLiveViewEnabledBundles(userId, bundleOption);
}

ErrCode NotificationPreferences::GetAllDistribuedEnabledBundles(int32_t userId,
    const std::string &deviceType, std::vector<NotificationBundleOption> &bundleOption)
{
    ANS_LOGD("Called.");
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    if (!preferncesDB_->GetAllDistribuedEnabledBundles(userId, deviceType, bundleOption)) {
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    return ERR_OK;
}

ErrCode NotificationPreferences::GetExtensionSubscriptionInfos(const sptr<NotificationBundleOption>& bundleOption,
    std::vector<sptr<NotificationExtensionSubscriptionInfo>>& infos)
{
    ANS_LOGD("called");
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        ANS_LOGE("Invalid bundle option");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    ErrCode result = ERR_OK;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (GetBundleInfo(preferencesInfo_, bundleOption, bundleInfo)) {
        infos = bundleInfo.GetExtensionSubscriptionInfos();
    } else {
        ANS_LOGW("Notification bundle does not exsit.");
        infos.clear();
    }
    return ERR_OK;
}

ErrCode NotificationPreferences::SetExtensionSubscriptionInfos(const sptr<NotificationBundleOption>& bundleOption,
    const std::vector<sptr<NotificationExtensionSubscriptionInfo>>& infos)
{
    ANS_LOGD("called");
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        ANS_LOGE("Invalid bundle option");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    if (!GetBundleInfo(preferencesInfo_, bundleOption, bundleInfo)) {
        bundleInfo.SetBundleName(bundleOption->GetBundleName());
        bundleInfo.SetBundleUid(bundleOption->GetUid());
        NotificationConstant::SWITCH_STATE defaultState = CheckApiCompatibility(bundleOption) ?
            NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON :
            NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
        bundleInfo.SetEnableNotification(defaultState);
    }

    bundleInfo.SetExtensionSubscriptionInfos(infos);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    if (preferncesDB_->PutExtensionSubscriptionInfos(bundleInfo)) {
        preferencesInfo.SetBundleInfo(bundleInfo);
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
        return ERR_OK;
    } else {
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
}

ErrCode NotificationPreferences::ClearExtensionSubscriptionInfos(const sptr<NotificationBundleOption>& bundleOption)
{
    ANS_LOGD("called");
    return SetExtensionSubscriptionInfos(bundleOption, std::vector<sptr<NotificationExtensionSubscriptionInfo>>());
}

ErrCode NotificationPreferences::GetExtensionSubscriptionEnabled(
    const sptr<NotificationBundleOption>& bundleOption, NotificationConstant::SWITCH_STATE& state)
{
    ANS_LOGD("called");
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    int32_t val = static_cast<int32_t>(NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF);
    auto result =  GetBundleProperty(bundleOption, BundleType::BUNDLE_EXTENSION_SUBSCRIPTION_ENABLED_TYPE, val);
    if (result == ERR_ANS_INNER_PREFERENCES_NOTIFICATION_BUNDLE_NOT_EXIST) {
        result = ERR_OK;
    }
    state = static_cast<NotificationConstant::SWITCH_STATE>(val);
    return result;
}

ErrCode NotificationPreferences::SetExtensionSubscriptionEnabled(
    const sptr<NotificationBundleOption>& bundleOption, NotificationConstant::SWITCH_STATE state)
{
    ANS_LOGD("called");
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    ErrCode result = SetBundleProperty(preferencesInfo, bundleOption,
        BundleType::BUNDLE_EXTENSION_SUBSCRIPTION_ENABLED_TYPE, static_cast<int32_t>(state));
    if (result == ERR_OK) {
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
    }
    return result;
}

ErrCode NotificationPreferences::GetExtensionSubscriptionBundles(
    const sptr<NotificationBundleOption>& bundleOption, std::vector<sptr<NotificationBundleOption>>& bundles)
{
    ANS_LOGD("called");
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        ANS_LOGE("Invalid bundle option");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    ErrCode result = ERR_OK;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (GetBundleInfo(preferencesInfo_, bundleOption, bundleInfo)) {
        bundleInfo.GetExtensionSubscriptionBundles(bundles);
    } else {
        ANS_LOGW("Notification bundle does not exsit.");
        bundles.clear();
    }
    return ERR_OK;
}

ErrCode NotificationPreferences::SetExtensionSubscriptionBundles(
    const sptr<NotificationBundleOption>& bundleOption, const std::vector<sptr<NotificationBundleOption>>& bundles)
{
    ANS_LOGD("called");
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        ANS_LOGE("Invalid bundle option");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    if (!GetBundleInfo(preferencesInfo_, bundleOption, bundleInfo)) {
        bundleInfo.SetBundleName(bundleOption->GetBundleName());
        bundleInfo.SetBundleUid(bundleOption->GetUid());
        NotificationConstant::SWITCH_STATE defaultState = CheckApiCompatibility(bundleOption) ?
            NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON :
            NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
        bundleInfo.SetEnableNotification(defaultState);
    }
    bundleInfo.SetExtensionSubscriptionBundles(bundles);
    if (preferncesDB_->PutExtensionSubscriptionBundles(bundleInfo)) {
        preferencesInfo.SetBundleInfo(bundleInfo);
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
        return ERR_OK;
    } else {
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
}
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED
ErrCode NotificationPreferences::SetExtensionSubscriptionClonedInvalidBundles(int32_t userId,
    const sptr<NotificationBundleOption>& bundleOption, const std::vector<sptr<NotificationBundleOption>>& bundles)
{
    ANS_LOGD("called");
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        ANS_LOGE("Invalid bundle option");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    if (bundles.empty()) {
        return ERR_OK;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    std::map<sptr<NotificationBundleOption>, std::vector<sptr<NotificationBundleOption>>> data;
    preferncesDB_->GetExtensionSubscriptionClonedInvalidBundles(userId, data);
    bool exists = false;
    auto invalidBundlesDataIter = data.begin();
    while (invalidBundlesDataIter != data.end()) {
        if (invalidBundlesDataIter->first->GetBundleName() == bundleOption->GetBundleName() &&
            invalidBundlesDataIter->first->GetUid() == bundleOption->GetUid()) {
            invalidBundlesDataIter->second = bundles;
            exists = true;
            break;
        }
        invalidBundlesDataIter++;
    }
    if (!exists) {
        data.insert(std::make_pair(bundleOption, bundles));
    }
    ANS_LOGI("Has invalid granted bundles size %{public}zu", data.size());
    if (!preferncesDB_->PutExtensionSubscriptionClonedInvalidBundles(userId, data)) {
        ANS_LOGE("Failed to set invalid granted bundles for user:%{public}d", userId);
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    return ERR_OK;
}

ErrCode NotificationPreferences::ClearExtensionSubscriptionClonedInvalidBundles(int32_t userId)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    if (!preferncesDB_->ClearExtensionSubscriptionClonedInvalidBundles(userId)) {
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    return ERR_OK;
}

ErrCode NotificationPreferences::GetExtensionSubscriptionCloneUpdatedBundles(int32_t userId,
    const sptr<NotificationBundleOption>& bundleOption, std::vector<sptr<NotificationBundleOption>>& bundles)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        ANS_LOGE("Invalid bundle option");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    std::map<sptr<NotificationBundleOption>, std::vector<sptr<NotificationBundleOption>>> data;
    if (!preferncesDB_->GetExtensionSubscriptionClonedInvalidBundles(userId, data)) {
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    for (auto &item : data) {
        for (auto &invalidBundle: item.second) {
            if (invalidBundle->GetBundleName() == bundleOption->GetBundleName() &&
                invalidBundle->GetAppIndex() == bundleOption->GetAppIndex()) {
                bundles.emplace_back(item.first);
                break;
            }
        }
    }
    return ERR_OK;
}

ErrCode NotificationPreferences::RemoveExtensionSubscriptionCloneUpdatedBundles(int32_t userId,
    const sptr<NotificationBundleOption>& bundleOption)
{
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        ANS_LOGE("Invalid bundle option");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    std::map<sptr<NotificationBundleOption>, std::vector<sptr<NotificationBundleOption>>> data;
    if (!preferncesDB_->GetExtensionSubscriptionClonedInvalidBundles(userId, data)) {
        ANS_LOGE("Failed to get invalid granted bundles for user:%{public}d", userId);
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    auto dataItem = data.begin();
    while (dataItem != data.end()) {
        auto invalidBundleIter = dataItem->second.begin();
        while (invalidBundleIter != dataItem->second.end()) {
            if ((*invalidBundleIter)->GetBundleName() == bundleOption->GetBundleName() &&
                (*invalidBundleIter)->GetAppIndex() == bundleOption->GetAppIndex()) {
                invalidBundleIter = dataItem->second.erase(invalidBundleIter);
                continue;
            }
            invalidBundleIter++;
        }
        if (dataItem->second.empty()) {
            dataItem = data.erase(dataItem);
            continue;
        }
        dataItem++;
    }
    if (!preferncesDB_->PutExtensionSubscriptionClonedInvalidBundles(userId, data)) {
        ANS_LOGE("Failed to update invalid granted bundles for user:%{public}d", userId);
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
    return ERR_OK;
}
#endif
ErrCode NotificationPreferences::AddExtensionSubscriptionBundles(
    const sptr<NotificationBundleOption>& bundleOption, const std::vector<sptr<NotificationBundleOption>>& bundles)
{
    ANS_LOGD("called");
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        ANS_LOGE("Invalid bundle option");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    if (!GetBundleInfo(preferencesInfo_, bundleOption, bundleInfo)) {
        bundleInfo.SetBundleName(bundleOption->GetBundleName());
        bundleInfo.SetBundleUid(bundleOption->GetUid());
        NotificationConstant::SWITCH_STATE defaultState = CheckApiCompatibility(bundleOption) ?
            NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON :
            NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
        bundleInfo.SetEnableNotification(defaultState);
    }
    bundleInfo.AddExtensionSubscriptionBundles(bundles);
    if (preferncesDB_->PutExtensionSubscriptionBundles(bundleInfo)) {
        preferencesInfo.SetBundleInfo(bundleInfo);
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
        return ERR_OK;
    } else {
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
}

ErrCode NotificationPreferences::RemoveExtensionSubscriptionBundles(
    const sptr<NotificationBundleOption>& bundleOption, const std::vector<sptr<NotificationBundleOption>>& bundles)
{
    ANS_LOGD("called");
    if (bundleOption == nullptr || bundleOption->GetBundleName().empty()) {
        ANS_LOGE("Invalid bundle option");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    NotificationPreferencesInfo preferencesInfo = preferencesInfo_;
    NotificationPreferencesInfo::BundleInfo bundleInfo;
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("the prefernces db is nullptr");
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    if (!GetBundleInfo(preferencesInfo_, bundleOption, bundleInfo)) {
        bundleInfo.SetBundleName(bundleOption->GetBundleName());
        bundleInfo.SetBundleUid(bundleOption->GetUid());
        NotificationConstant::SWITCH_STATE defaultState = CheckApiCompatibility(bundleOption) ?
            NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_ON :
            NotificationConstant::SWITCH_STATE::SYSTEM_DEFAULT_OFF;
        bundleInfo.SetEnableNotification(defaultState);
    }
    bundleInfo.RemoveExtensionSubscriptionBundles(bundles);
    if (preferncesDB_->PutExtensionSubscriptionBundles(bundleInfo)) {
        preferencesInfo.SetBundleInfo(bundleInfo);
        preferencesInfo_ = preferencesInfo;
        StartCacheCleanupTimer();
        return ERR_OK;
    } else {
        return ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    }
}

ErrCode NotificationPreferences::SetSubscriberExistFlag(const std::string& deviceType, bool existFlag)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (deviceType.empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    if (preferncesDB_ == nullptr) {
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = preferncesDB_->SetSubscriberExistFlag(deviceType, existFlag);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::GetSubscriberExistFlag(const std::string& deviceType, bool& existFlag)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (deviceType.empty()) {
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    if (preferncesDB_ == nullptr) {
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = preferncesDB_->GetSubscriberExistFlag(deviceType, existFlag);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

void NotificationPreferences::SetDistributedEnabledForBundle(const NotificationPreferencesInfo::BundleInfo& bundleInfo)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (!isCachedMirrorNotificationEnabledStatus_) {
        if (!DelayedSingleton<NotificationConfigParse>::GetInstance()->GetMirrorNotificationEnabledStatus(
            mirrorNotificationEnabledStatus_)) {
            return;
        }
        isCachedMirrorNotificationEnabledStatus_ = true;
    }
    if (mirrorNotificationEnabledStatus_.empty()) {
        ANS_LOGD("mirrorNotificationEnabledStatus_ is empty");
        return;
    }
    if (preferncesDB_ == nullptr) {
        ANS_LOGD("preferncesDB_ is nullptr");
        return;
    }
    for (const auto& deviceType : mirrorNotificationEnabledStatus_) {
        bool ret = preferncesDB_->IsDistributedEnabledEmptyForBundle(deviceType, bundleInfo);
        if (!ret) {
            ANS_LOGD("get %{public}s distributedEnabled is empty", deviceType.c_str());
            preferncesDB_->PutDistributedEnabledForBundle(deviceType, true, bundleInfo,
                NotificationConstant::SWITCH_STATE::USER_MODIFIED_ON);
        }
    }
}

ErrCode NotificationPreferences::SetHashCodeRule(const int32_t uid, const uint32_t type)
{
    ANS_LOGD("%{public}s", __FUNCTION__);

    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = true;
    storeDBResult = preferncesDB_->SetHashCodeRule(uid, type);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::SetHashCodeRule(const int32_t uid, const uint32_t type, const int32_t userId)
{
    ANS_LOGD("%{public}s", __FUNCTION__);

    if (!OsAccountManagerHelper::GetInstance().CheckUserExists(userId)) {
        ANS_LOGE("Check user exists failed.");
        return ERR_ANS_INNER_GET_ACTIVE_USER_FAILED;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    bool storeDBResult = true;
    storeDBResult = preferncesDB_->SetHashCodeRule(uid, type, userId);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

uint32_t NotificationPreferences::GetHashCodeRule(const int32_t uid)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    uint32_t result = 0;
    result = preferncesDB_->GetHashCodeRule(uid);
    ANS_LOGD("uid = %{public}d result = %{public}d", uid, result);
    return result;
}

uint32_t NotificationPreferences::GetHashCodeRule(const int32_t uid, const int32_t userId)
{
    ANS_LOGD("%{public}s", __FUNCTION__);
    if (!OsAccountManagerHelper::GetInstance().CheckUserExists(userId)) {
        ANS_LOGE("Check user exists failed.");
        return 0;
    }
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    uint32_t result = 0;
    result = preferncesDB_->GetHashCodeRule(uid, userId);
    ANS_LOGD("uid = %{public}d result = %{public}d", uid, result);
    return result;
}

bool NotificationPreferences::GetBundleRemoveFlag(const sptr<NotificationBundleOption> &bundleOption,
    const NotificationConstant::SlotType &slotType, int32_t sourceType)
{
    if (preferncesDB_ == nullptr) {
        return true;
    }
    return preferncesDB_->GetBundleRemoveFlag(bundleOption, slotType, sourceType);
}

bool NotificationPreferences::SetBundleRemoveFlag(const sptr<NotificationBundleOption> &bundleOption,
    const NotificationConstant::SlotType &slotType, int32_t sourceType)
{
    if (preferncesDB_ == nullptr) {
        return false;
    }
    return preferncesDB_->SetBundleRemoveFlag(bundleOption, slotType, sourceType);
}

void NotificationPreferences::SetKioskModeStatus(bool isKioskMode)
{
    isKioskMode_ = isKioskMode;
}

bool NotificationPreferences::IsKioskMode()
{
    AAFwk::KioskStatus kioskStatus;
    auto ret = IN_PROCESS_CALL(AAFwk::AbilityManagerClient::GetInstance()->GetKioskStatus(kioskStatus));
    if (ret != ERR_OK) {
        ANS_LOGE("kioskStaFail");
        return isKioskMode_;
    }
    isKioskMode_ = kioskStatus.isKioskMode_;
    return isKioskMode_;
}

void NotificationPreferences::SetSafeModeStatus(bool isSafeMode)
{
    isSafeMode_ = isSafeMode;
}

bool NotificationPreferences::IsSafeMode()
{
    return isSafeMode_;
}

void NotificationPreferences::SetExamStatus(bool isExamStatus)
{
    isExamMode_ = isExamStatus;
}

bool NotificationPreferences::IsExamMode()
{
    return isExamMode_;
}

bool NotificationPreferences::IsRestrictedMode(const int32_t &userId)
{
    std::lock_guard<ffrt::mutex> lock(preferenceMutex_);
    return preferencesInfo_.IsRestrictedMode(userId);
}

ErrCode __attribute__((weak)) NotificationPreferences::SetGeofenceEnabled(bool enabled)
{
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("Invalid prefernces db.");
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }

    auto storeDBResult = preferncesDB_->SetGeofenceEnabled(enabled);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

ErrCode NotificationPreferences::IsGeofenceEnabled(bool &enabled)
{
    if (preferncesDB_ == nullptr) {
        ANS_LOGE("Invalid prefernces db.");
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }

    auto storeDBResult = preferncesDB_->IsGeofenceEnabled(enabled);
    return storeDBResult ? ERR_OK : ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
}

#ifdef ENABLE_ANS_PRIVILEGED_MESSAGE_EXT_WRAPPER
int32_t NotificationPreferences::GetKvFromDb(
    const std::string &key, std::string &value, const int32_t &userId, int32_t &retCode)
{
    if (preferncesDB_ == nullptr) {
        return ERR_ANS_INNER_SERVICE_NOT_READY;
    }
    return preferncesDB_->GetKvFromDb(key, value, userId, retCode);
}
#endif

ErrCode NotificationPreferences::SetCollaborationBlockList(const std::string& blockListJson)
{
    // Step 1: Parse JSON and validate userId
    std::set<std::pair<std::string, int32_t>> blockList;
    int32_t userId = SUBSCRIBE_USER_INIT;
    if (!ParseBlockListJson(blockListJson, blockList, userId)) {
        ANS_LOGE("Failed to parse block list JSON or invalid userId");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    // Step 2: userId is already validated in ParseBlockListJson (exists in system)
    // Step 3: Save to database with userId
    std::lock_guard<ffrt::mutex> lock(collaborationBlockListMutex_);
    ErrCode result = ERR_OK;
    if (SetKvToDb(COLLABORATION_BLOCKLIST, blockListJson, userId) != ERR_OK) {
        ANS_LOGE("Failed to save collaboration block list to database for userId %{public}d", userId);
        result = ERR_ANS_INNER_PREFERENCES_NOTIFICATION_DB_OPERATION_FAILED;
    } else {
        // Step 4: Update memory cache for this userId
        collaborationBlockListCache_[userId] = blockList;
        collaborationBlockListLoadedMap_[userId] = true;  // Mark as loaded
        ANS_LOGI("Set collaboration block list success, userId: %{public}d, size: %{public}zu",
                 userId, blockList.size());
    }
    return result;
}

bool NotificationPreferences::IsCollaborationAllowed(const std::string& bundleName, int32_t uid)
{
    if (bundleName.empty()) {
        return true;
    }
    // Extract userId from uid
    int32_t userId = SUBSCRIBE_USER_INIT;
    ErrCode ret = OsAccountManagerHelper::GetInstance().GetOsAccountLocalIdFromUid(uid, userId);
    if (ret != ERR_OK || userId <= SUBSCRIBE_USER_INIT) {
        ANS_LOGE("Failed to get userId from uid %{public}d, ret: %{public}d", uid, ret);
        return true;  // Failed to get userId, allow by default
    }

    // Extract appIndex from uid
    int32_t appIndex = BundleManagerHelper::GetInstance()->GetAppIndexByUid(uid);

    // Use lock to protect all operations on std::map (thread safety)
    std::lock_guard<ffrt::mutex> lock(collaborationBlockListMutex_);

    // Check if this user's block list is loaded
    auto loadedIt = collaborationBlockListLoadedMap_.find(userId);
    if (loadedIt == collaborationBlockListLoadedMap_.end() || !loadedIt->second) {
        LoadCollaborationBlockListFromDb(userId);
    }

    // Query block list for this userId
    auto userIt = collaborationBlockListCache_.find(userId);
    if (userIt == collaborationBlockListCache_.end()) {
        return true;
    }

    // Check if bundle+appIndex is in this user's block list
    auto key = std::make_pair(bundleName, appIndex);
    auto blockIt = userIt->second.find(key);
    if (blockIt != userIt->second.end()) {
        ANS_LOGI("Bundle %{public}s with appIndex %{public}d %{public}d blocked for userId %{public}d",
            bundleName.c_str(), appIndex, uid, userId);
        return false;
    }

    return true;
}

bool NotificationPreferences::ParseBlockListJson(const std::string& jsonData,
    std::set<std::pair<std::string, int32_t>>& blockList, int32_t& userId)
{
    // Parse JSON without throwing exceptions
    if (jsonData.empty() || !nlohmann::json::accept(jsonData)) {
        ANS_LOGE("Invalid JSON string");
        return false;
    }

    nlohmann::json jsonObject = nlohmann::json::parse(jsonData, nullptr, false);
    if (jsonObject.is_null() || jsonObject.is_discarded()) {
        ANS_LOGE("Invalid JSON object or discarded");
        return false;
    }

    // Parse userId field (required)
    if (!jsonObject.contains("userId") || !jsonObject["userId"].is_number_integer()) {
        ANS_LOGE("JSON data missing userId field or not an integer");
        return false;
    }

    userId = jsonObject["userId"].get<int32_t>();
    // Validate userId: must be > SUBSCRIBE_USER_INIT and exist in system
    if (userId <= SUBSCRIBE_USER_INIT) {
        ANS_LOGE("Invalid userId: %{public}d (must be > 0)", userId);
        return false;
    }

    // Check if userId exists in system using OsAccountManagerHelper
    if (!OsAccountManagerHelper::GetInstance().CheckUserExists(userId)) {
        ANS_LOGE("UserId %{public}d does not exist in system", userId);
        return false;
    }

    // Check if bundleList field exists (required)
    if (!jsonObject.contains("bundleList") || !jsonObject["bundleList"].is_array()) {
        ANS_LOGE("JSON data missing bundleList field or not an array");
        return false;
    }

    for (const auto& item : jsonObject["bundleList"]) {
        if (!item.is_object()) {
            ANS_LOGW("Non-object item in bundleList, skipping");
            continue;
        }

        if (!item.contains("bundleName") || !item["bundleName"].is_string()) {
            ANS_LOGW("Missing bundleName field in bundleList item, skipping");
            continue;
        }

        std::string bundleName = item["bundleName"].get<std::string>();
        if (bundleName.empty()) {
            ANS_LOGW("Invalid bundleName in bundleList skipping.");
            continue;
        }

        // Parse index (default to 0 if not present)
        int32_t appIndex = 0;
        if (item.contains("index") && item["index"].is_number_integer()) {
            appIndex = item["index"].get<int32_t>();
        }

        blockList.insert(std::make_pair(bundleName, appIndex));
    }
    ANS_LOGI("Parsed block list successfully, userId: %{public}d, size: %{public}zu", userId, blockList.size());
    return true;
}

void NotificationPreferences::LoadCollaborationBlockListFromDb(int32_t userId)
{
    ANS_LOGD("%{public}s, userId: %{public}d", __FUNCTION__, userId);
    // Load block list for this specific userId
    std::string blockListData;
    if (GetKvFromDb(COLLABORATION_BLOCKLIST, blockListData, userId) != ERR_OK) {
        ANS_LOGW("No collaboration block list found for userId %{public}d, using empty list", userId);
        collaborationBlockListCache_[userId] = std::set<std::pair<std::string, int32_t>>();
        collaborationBlockListLoadedMap_[userId] = true;
        return;
    }

    // Parse JSON data
    std::set<std::pair<std::string, int32_t>> blockList;
    int32_t parsedUserId = SUBSCRIBE_USER_INIT;
    if (!ParseBlockListJson(blockListData, blockList, parsedUserId)) {
        ANS_LOGE("Failed to parse collaboration block list JSON for userId %{public}d, using empty list", userId);
        collaborationBlockListCache_[userId] = std::set<std::pair<std::string, int32_t>>();
        collaborationBlockListLoadedMap_[userId] = true;
        return;
    }

    // Verify parsed userId matches the requested userId
    if (parsedUserId != userId) {
        ANS_LOGW("Parsed userId %{public}d does not match requested userId %{public}d, using empty list",
            parsedUserId, userId);
        collaborationBlockListCache_[userId] = std::set<std::pair<std::string, int32_t>>();
        collaborationBlockListLoadedMap_[userId] = true;
        return;
    }

    // Update cache for this userId
    collaborationBlockListCache_[userId] = blockList;
    collaborationBlockListLoadedMap_[userId] = true;
    ANS_LOGI("Loaded collaboration block list for userId %{public}d, size: %{public}zu",
        userId, blockList.size());
}
}  // namespace Notification
}  // namespace OHOS
