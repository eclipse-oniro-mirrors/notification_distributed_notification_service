/*
 * Copyright (c) 2023-2026 Huawei Device Co., Ltd.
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

#include "cpp/task.h"
#include "errors.h"
#include "ans_service_errors.h"
#include "notification_constant.h"
#include "notification_record.h"
#include "notification_request.h"
#include "want_params_wrapper.h"
#include "notification_preferences.h"
#include "access_token_helper.h"
#include "accesstoken_kit.h"
#include "ipc_skeleton.h"
#include "image_source.h"
#include "os_account_manager_helper.h"
#include "time_service_client.h"
#include "notification_timer_info.h"
#include "advanced_notification_inline.h"
#include "message_parcel.h"
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <set>
#include "notification_analytics_util.h"
#include "aes_gcm_helper.h"
#include "notification_want_params_helper.h"

namespace OHOS {
namespace Notification {
const std::string LOCK_SCREEN_PICTURE_TAG = "lock_screen_picture";
const std::string PROGRESS_VALUE = "progressValue";
constexpr int32_t BGTASK_UID = 1096;
constexpr int32_t TYPE_CODE_DOWNLOAD = 8;
constexpr int32_t MAX_RESTART_ATTEMPTS = 2;
const std::string RECOVER_FAIL_COUNT_KEY = "ans_recover_fail_count";
// Coalesce window for persisting a single system live view; bounds staleness after a restart.
constexpr int64_t SYSTEM_LIVE_VIEW_PERSIST_INTERVAL_MS = 500;
// Fallback retention for a recovered system live view that carries no auto-delete time.
constexpr int64_t SYSTEM_LIVE_VIEW_RECOVER_TTL_MS = 24 * 60 * 60 * 1000;
std::mutex AdvancedNotificationService::systemLiveViewPersistMutex_;
std::map<std::string, int64_t> AdvancedNotificationService::systemLiveViewPersistTime_;

namespace {
int32_t GetRecoverFailCount(int32_t userId)
{
    std::string value;
    int32_t ret = NotificationPreferences::GetInstance()->GetKvFromDb(
        RECOVER_FAIL_COUNT_KEY, value, userId);
    if (ret != ERR_OK || value.empty()) {
        return 0;
    }
    int32_t count = atoi(value.c_str());
    if (count < 0) {
        ANS_LOGE("Invalid recover fail count value: %{public}s", value.c_str());
        return 0;
    }
    return count;
}

void SetRecoverFailCount(int32_t userId, int32_t count)
{
    int32_t ret = NotificationPreferences::GetInstance()->SetKvToDb(
        RECOVER_FAIL_COUNT_KEY, std::to_string(count), userId);
    if (ret != ERR_OK) {
        ANS_LOGE("Set recover fail count failed, userId: %{public}d, count: %{public}d", userId, count);
    }
}

void CleanLiveViewByPrefix(const std::string &prefix, int32_t userId)
{
    std::unordered_map<std::string, std::string> records;
    int32_t ret = NotificationPreferences::GetInstance()->GetBatchKvsFromDb(prefix, records, userId);
    if (ret != ERR_OK || records.empty()) {
        return;
    }
    std::vector<std::string> keys;
    for (const auto &pair : records) {
        keys.push_back(pair.first);
    }
    NotificationPreferences::GetInstance()->DeleteBatchKvFromDb(keys, userId);
    ANS_LOGI("Cleaned %{public}zu entries with prefix %{public}s for user %{public}d.",
        keys.size(), prefix.c_str(), userId);
}

void CleanUserLiveViewData(int32_t userId)
{
    ANS_LOGE("Cleaning all live view data for user %{public}d.", userId);
    CleanLiveViewByPrefix(REQUEST_STORAGE_KEY_PREFIX, userId);
    CleanLiveViewByPrefix(REQUEST_STORAGE_SECURE_KEY_PREFIX, userId);
    CleanLiveViewByPrefix(REQUEST_STORAGE_SECURE_TRIGGER_LIVE_VIEW_PREFIX, userId);
}

std::string ToPlainLiveViewKey(const std::string &storageKey)
{
    const std::string securePrefix = REQUEST_STORAGE_SECURE_KEY_PREFIX + "_";
    if (storageKey.rfind(securePrefix, 0) == 0) {
        return REQUEST_STORAGE_KEY_PREFIX + "_" + storageKey.substr(securePrefix.size());
    }
    return storageKey;
}

std::string ToSecureLiveViewKey(const std::string &storageKey)
{
    const std::string plainPrefix = REQUEST_STORAGE_KEY_PREFIX + "_";
    if (storageKey.rfind(plainPrefix, 0) == 0) {
        return REQUEST_STORAGE_SECURE_KEY_PREFIX + "_" + storageKey.substr(plainPrefix.size());
    }
    return storageKey;
}

bool TryExtractLiveViewBaseKey(const std::string &storageKey, std::string &baseKey)
{
    const std::string securePrefix = REQUEST_STORAGE_SECURE_KEY_PREFIX + "_";
    const std::string plainPrefix = REQUEST_STORAGE_KEY_PREFIX + "_";
    if (storageKey.rfind(securePrefix, 0) == 0) {
        baseKey = storageKey.substr(securePrefix.size());
        return true;
    }
    if (storageKey.rfind(plainPrefix, 0) == 0) {
        baseKey = storageKey.substr(plainPrefix.size());
        return true;
    }
    return false;
}

void DeleteLiveViewRecordFromDb(const std::string &storageKey, const int32_t userId)
{
    if (storageKey.empty()) {
        return;
    }
    const std::string plainKey = ToPlainLiveViewKey(storageKey);
    const std::string secureKey = ToSecureLiveViewKey(storageKey);
    const std::set<std::string> keysToDelete = {
        storageKey, plainKey, secureKey, LOCK_SCREEN_PICTURE_TAG + plainKey
    };
    for (const auto &key : keysToDelete) {
        int32_t ret = NotificationPreferences::GetInstance()->DeleteKvFromDb(key, userId);
        if (ret != ERR_OK) {
            ANS_LOGE("Delete live view key failed, key %{public}s, userId %{public}d, ret %{public}d.",
                key.c_str(), userId, ret);
        }
    }
}

void ReadInt64FromJsonObject(const nlohmann::json &jsonObject, const std::string &key, int64_t &out)
{
    auto iter = jsonObject.find(key);
    if (iter == jsonObject.end() || !iter->is_number_integer()) {
        return;
    }
    out = iter->get<int64_t>();
}

bool IsLiveViewExpiredInJson(const nlohmann::json &jsonObject, const int64_t curTime)
{
    int64_t slotType = 0;
    int64_t contentType = 0;
    ReadInt64FromJsonObject(jsonObject, "slotType", slotType);
    ReadInt64FromJsonObject(jsonObject, "notificationContentType", contentType);
    if (slotType != static_cast<int64_t>(NotificationConstant::SlotType::LIVE_VIEW) ||
        contentType != static_cast<int64_t>(NotificationContent::Type::LIVE_VIEW)) {
        return false;
    }
    int64_t updateDeadLine = 0;
    int64_t finishDeadLine = 0;
    int64_t triggerDeadLine = 0;
    ReadInt64FromJsonObject(jsonObject, "updateDeadLine", updateDeadLine);
    ReadInt64FromJsonObject(jsonObject, "finishDeadLine", finishDeadLine);
    ReadInt64FromJsonObject(jsonObject, "triggerDeadLine", triggerDeadLine);
    return curTime > updateDeadLine || curTime > finishDeadLine ||
        (triggerDeadLine != static_cast<int64_t>(NotificationConstant::INVALID_DISPLAY_TIME) &&
        curTime > triggerDeadLine);
}

bool IsWantAgentFieldBroken(const nlohmann::json &jsonObject, const std::string &key,
    const std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> &agent)
{
    auto iter = jsonObject.find(key);
    if (iter == jsonObject.end() || !iter->is_string()) {
        // Notifications without a WantAgent are normal: a missing key or a non-string
        // value (never produced by our serializer) is treated as "no agent" and kept.
        return false;
    }
    return !iter->get<std::string>().empty() && agent == nullptr;
}

// Only a non-empty envelope rejected by the strict JSON parser is treated as broken.
bool IsWantParamsFieldBroken(const nlohmann::json &jsonObject, const std::string &key, bool withBrackets)
{
    auto iter = jsonObject.find(key);
    if (iter == jsonObject.end() || !iter->is_string()) {
        return false;
    }
    const std::string text = iter->get<std::string>();
    if (text.empty()) {
        return false;
    }
    AAFwk::WantParams params;
    if (withBrackets) {
        return !NotificationWantParamsHelper::TryParseWantParamsWithBrackets(text, params);
    }
    return !NotificationWantParamsHelper::TryParseWantParams(text, params);
}

// Live view extraInfo is stored in content.content.extraInfo.
bool IsLiveViewContentWantParamsBroken(const nlohmann::json &jsonObject)
{
    auto contentIter = jsonObject.find("content");
    if (contentIter == jsonObject.end() || !contentIter->is_object()) {
        return false;
    }
    auto innerIter = contentIter->find("content");
    if (innerIter == contentIter->end() || !innerIter->is_object()) {
        return false;
    }
    return IsWantParamsFieldBroken(*innerIter, "extraInfo", true);
}

int32_t CollectLiveViewDbRecords(const std::vector<int32_t> &userIds,
    std::unordered_map<std::string, std::string> &dbRecords,
    std::unordered_map<std::string, int32_t> &dbRecordUsers)
{
    for (const int32_t userId : userIds) {
        std::unordered_map<std::string, std::string> records;
        int32_t result = NotificationPreferences::GetInstance()->GetBatchKvsFromDb(
            REQUEST_STORAGE_KEY_PREFIX, records, userId);
        int32_t secureResult = NotificationPreferences::GetInstance()->GetBatchKvsFromDb(
            REQUEST_STORAGE_SECURE_KEY_PREFIX, records, userId);
        if (result != ERR_OK && secureResult != ERR_OK) {
            ANS_LOGE("Get batch notification request failed.");
            return result;
        }
        for (const auto &pair : records) {
            dbRecords[pair.first] = pair.second;
            dbRecordUsers[pair.first] = userId;
        }
    }
    return ERR_OK;
}

bool DecryptLiveViewRecord(const std::string &storageKey, std::string &value)
{
    if (storageKey.rfind(REQUEST_STORAGE_SECURE_KEY_PREFIX, 0) != 0) {
        return true;
    }
    std::string plainText;
    ErrCode errorCode = AesGcmHelper::Decrypt(plainText, value);
    if (errorCode != ERR_OK) {
        ANS_LOGE("Live view record decrypt error %{public}d, key %{public}s.",
            static_cast<int32_t>(errorCode), storageKey.c_str());
        return false;
    }
    value = plainText;
    return true;
}

// Validates one DB record and deletes it when it cannot be recovered. Returns false when the
// record has been disposed of and the caller must skip it.
bool PrepareLiveViewRequestFromDb(const std::string &storageKey, int32_t dbUserId,
    const std::string &decryptValue, std::vector<std::string> *removedBaseKeys,
    nlohmann::json &jsonObject, sptr<NotificationRequest> &request)
{
    if (decryptValue.empty() || !nlohmann::json::accept(decryptValue)) {
        ANS_LOGE("Invalid json, key %{public}s.", storageKey.c_str());
        DeleteLiveViewRecordFromDb(storageKey, dbUserId);
        return false;
    }
    jsonObject = nlohmann::json::parse(decryptValue);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    if (IsLiveViewExpiredInJson(jsonObject, curTime)) {
        ANS_LOGE("The live view record has expired, key %{public}s.", storageKey.c_str());
        if (removedBaseKeys != nullptr) {
            std::string baseKey;
            if (TryExtractLiveViewBaseKey(storageKey, baseKey)) {
                removedBaseKeys->emplace_back(baseKey);
            }
        }
        DeleteLiveViewRecordFromDb(storageKey, dbUserId);
        return false;
    }
    // Validate raw fields because FromJson does not propagate WantParams parse failures.
    if (IsWantParamsFieldBroken(jsonObject, "extraInfo", false) ||
        IsWantParamsFieldBroken(jsonObject, "extendInfo", false) ||
        IsLiveViewContentWantParamsBroken(jsonObject)) {
        ANS_LOGE("Parse wantParams failed, key %{public}s.", storageKey.c_str());
        DeleteLiveViewRecordFromDb(storageKey, dbUserId);
        return false;
    }
    request = NotificationJsonConverter::ConvertFromJson<NotificationRequest>(jsonObject);
    if (request == nullptr) {
        ANS_LOGE("Parse json string to request failed, key %{public}s.", storageKey.c_str());
        DeleteLiveViewRecordFromDb(storageKey, dbUserId);
        return false;
    }
    if (IsWantAgentFieldBroken(jsonObject, "wantAgent", request->GetWantAgent()) ||
        IsWantAgentFieldBroken(jsonObject, "removalWantAgent", request->GetRemovalWantAgent())) {
        ANS_LOGE("Parse wantAgent failed, key %{public}s.", storageKey.c_str());
        DeleteLiveViewRecordFromDb(storageKey, dbUserId);
        return false;
    }
    return true;
}

void PrepareUsersForRecovery(int32_t userId, const std::set<int32_t> &recoveredUserIds,
    std::vector<int32_t> &usersToRecover)
{
    std::vector<int32_t> userIds;
    if (userId == -1) {
        OsAccountManagerHelper::GetInstance().GetAllActiveOsAccount(userIds);
    } else {
        userIds.push_back(userId);
    }
    for (const auto &uid : userIds) {
        // Skip users already recovered in this process: no duplicate work and no
        // repeated fail count accumulation that would trigger a data cleanup.
        if (recoveredUserIds.count(uid) > 0) {
            ANS_LOGI("Skip user %{public}d recovery: already recovered.", uid);
            continue;
        }
        int32_t failCount = GetRecoverFailCount(uid);
        if (failCount >= MAX_RESTART_ATTEMPTS) {
            ANS_LOGE("Skip user %{public}d recovery: fail count %{public}d >= %{public}d, cleaning data.",
                uid, failCount, MAX_RESTART_ATTEMPTS);
            CleanUserLiveViewData(uid);
            SetRecoverFailCount(uid, 0);
        } else {
            SetRecoverFailCount(uid, failCount + 1);
            usersToRecover.push_back(uid);
        }
    }
}

}

void AdvancedNotificationService::RecoverLiveViewFromDb(int32_t userId)
{
    notificationSvrQueue_.Submit(std::bind([this, userId]() { RecoverLiveViewFromDbInner(userId, false); }));
}

void AdvancedNotificationService::RecoverLiveViewFromDbOnUserSwitch(int32_t userId)
{
    notificationSvrQueue_.Submit(std::bind([this, userId]() { RecoverLiveViewFromDbInner(userId, true); }));
}

void AdvancedNotificationService::RecoverLiveViewFromDbInner(int32_t userId, bool dropPersistedSystemLiveView)
{
    ANS_LOGI("Start recover live view. userId:%{public}d", userId);

    std::vector<int32_t> usersToRecover;
    PrepareUsersForRecovery(userId, recoveredLiveViewUserIds_, usersToRecover);
    if (usersToRecover.empty()) {
        ANS_LOGI("No users to recover, all skipped.");
        return;
    }
    for (const auto &uid : usersToRecover) {
        // Only a recovery that this call triggers drops persisted system live views: a user that was
        // already recovered in this process is not in usersToRecover.
        if (RecoverLiveViewForUser(uid, dropPersistedSystemLiveView)) {
            recoveredLiveViewUserIds_.insert(uid);
        }
    }
    ANS_LOGI("End recover live view from db.");
}

bool AdvancedNotificationService::RecoverLiveViewForUser(int32_t userId, bool dropPersistedSystemLiveView)
{
    if (RecoverGeofenceLiveViewFromDb(userId) != ERR_OK) {
        ANS_LOGE("Recover geofence live view from db failed for user %{public}d.", userId);
    }
    std::vector<NotificationRequestDb> requestsdb;
    std::vector<std::string> removedBaseKeys;
    if (GetBatchNotificationRequestsFromDb(requestsdb, userId, &removedBaseKeys) != ERR_OK) {
        ANS_LOGE("Get liveView from db failed for user %{public}d.", userId);
        SetRecoverFailCount(userId, 0);
        return false;
    }
    if (requestsdb.empty() && removedBaseKeys.empty()) {
        SetRecoverFailCount(userId, 0);
        return true;
    }
    ANS_LOGI("User %{public}d: recover %{public}zu live views.", userId, requestsdb.size());
    std::vector<std::string> keys;
    for (size_t i = 0; i < requestsdb.size(); i++) {
        ProcessRecoveryEntry(requestsdb, i, keys, dropPersistedSystemLiveView);
    }
    keys.insert(keys.end(), removedBaseKeys.begin(), removedBaseKeys.end());
    if (!keys.empty()) {
        OnRecoverLiveView(keys);
    }
    StartSnoozeTimer();
    ReplayRecoveredNotifications(userId);
    SetRecoverFailCount(userId, 0);
    return true;
}

void AdvancedNotificationService::ReplayRecoveredNotifications(const int32_t userId)
{
    if (recoverReplayUserIds_.count(userId) > 0) {
        ANS_LOGI("Recovered notifications already replayed for user %{public}d, skip.", userId);
        return;
    }
    if (userId != INVALID_USER_ID) {
        recoverReplayUserIds_.insert(userId);
    }
    // Replay recovered notifications to every online subscriber of this user.
    // Deduplication is per user (one replay round), not per subscriber, so that
    // each subscriber in the loop below can receive the replayed notifications.
    for (const auto &subscriber : NotificationSubscriberManager::GetInstance()->GetSubscriberRecords()) {
        OnSubscriberAdd(subscriber, userId);
    }
}

void AdvancedNotificationService::StartRecoveryTimers(const NotificationRequestDb &requestObj,
    const std::shared_ptr<NotificationRecord> &record)
{
    if (requestObj.request->IsCommonLiveView()) {
        record->slot->SetAuthorizedStatus(NotificationSlot::AuthorizedStatus::AUTHORIZED);
        CancelTimer(record->notification->GetFinishTimer());
        CancelTimer(record->notification->GetUpdateTimer());
        StartFinishTimer(record, requestObj.request->GetFinishDeadLine(),
            NotificationConstant::TRIGGER_EIGHT_HOUR_REASON_DELETE);
        StartUpdateTimer(record, requestObj.request->GetUpdateDeadLine(),
            NotificationConstant::TRIGGER_FOUR_HOUR_REASON_DELETE);
        auto triggerDeadLine = requestObj.request->GetGeofenceTriggerDeadLine();
        if (triggerDeadLine != NotificationConstant::INVALID_DISPLAY_TIME) {
            CancelTimer(record->notification->GetGeofenceTriggerTimer());
            StartGeofenceTriggerTimer(record, triggerDeadLine,
                NotificationConstant::TRIGGER_GEOFENCE_REASON_DELETE);
        }
    } else if (requestObj.request->GetAutoDeletedTime() > GetCurrentTime()) {
        StartAutoDeletedTimer(record);
    } else if (requestObj.request->IsSystemLiveView()) {
        // Fallback TTL so a recovered system live view without an expiry cannot linger forever.
        uint64_t timerId = StartAutoDelete(record,
            GetCurrentTime() + SYSTEM_LIVE_VIEW_RECOVER_TTL_MS,
            NotificationConstant::TRIGGER_AUTO_DELETE_REASON_DELETE);
        if (timerId != NotificationConstant::INVALID_TIMER_ID) {
            record->notification->SetAutoDeletedTimer(timerId);
        }
    }
}

void AdvancedNotificationService::ProcessRecoveryEntry(const std::vector<NotificationRequestDb> &requestsdb,
    size_t index, std::vector<std::string> &keys, bool dropPersistedSystemLiveView)
{
    const auto &requestObj = requestsdb[index];
    if (requestObj.request == nullptr) {
        return;
    }
    if (!IsCanRecoverCommon(requestObj.request)) {
        int32_t recoverUserId = requestObj.request->GetReceiverUserId();
        keys.emplace_back(requestObj.request->GetBaseKey(""));
        DoubleDeleteNotificationFromDb(requestObj.request->GetKey(),
            requestObj.request->GetSecureKey(), recoverUserId);
        return;
    }
    auto record = std::make_shared<NotificationRecord>();
    record->isNeedFlowCtrl = false;
    AnsStatus ansStatus = FillNotificationRecord(requestObj, record);
    if (!ansStatus.Ok()) {
        ANS_LOGE("Fill notification record failed.");
        NotificationAnalyticsUtil::ReportPublishFailedEvent(record->request, ansStatus.BuildMessage(true));
        DoubleDeleteNotificationFromDb(requestObj.request->GetKey(),
            requestObj.request->GetSecureKey(), requestObj.request->GetReceiverUserId());
        return;
    }
    if (IsCanRecoverSnooze(record)) {
        return;
    }
    if (record->bundleOption != nullptr && !record->bundleOption->GetBundleName().empty()) {
        ansStatus = Filter(record, true);
        if (!ansStatus.Ok()) {
            ANS_LOGE("Filter record failed.");
            NotificationAnalyticsUtil::ReportPublishFailedEvent(record->request, ansStatus.BuildMessage(true));
            DoubleDeleteNotificationFromDb(requestObj.request->GetKey(),
                requestObj.request->GetSecureKey(), requestObj.request->GetReceiverUserId());
            return;
        }
    }
    if (AssignToNotificationList(record, true) != ERR_OK) {
        ANS_LOGE("Add notification to record list failed.");
        DoubleDeleteNotificationFromDb(requestObj.request->GetKey(),
            requestObj.request->GetSecureKey(), requestObj.request->GetReceiverUserId());
        return;
    }
    if (dropPersistedSystemLiveView && record->request->IsSystemLiveView()) {
        // The row was persisted before the boot that delivered USER_SWITCHED: drop it so a later
        // service start does not recover the live view again. The in-memory record is kept.
        DoubleDeleteNotificationFromDb(record->request->GetKey(),
            record->request->GetSecureKey(), record->request->GetReceiverUserId());
        ANS_LOGI("Drop persisted system live view recovered on USER_SWITCHED, user %{public}d, id %{public}d.",
            record->request->GetReceiverUserId(), record->request->GetNotificationId());
    }
    UpdateRecentNotification(record->notification, false, 0);
    StartRecoveryTimers(requestObj, record);
}

ErrCode AdvancedNotificationService::UpdateNotificationTimerInfo(const std::shared_ptr<NotificationRecord> &record)
{
    ErrCode result = ERR_OK;

    if (!record->request->IsCommonLiveView()) {
        if ((record->request->GetAutoDeletedTime() > GetCurrentTime())) {
            StartAutoDeletedTimer(record);
        }
        return ERR_OK;
    }

    if (record->request->GetContent() == nullptr ||
        record->request->GetContent()->GetNotificationContent() == nullptr) {
        ANS_LOGE("Invalid content.");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    auto content = record->request->GetContent()->GetNotificationContent();
    auto liveViewContent = std::static_pointer_cast<NotificationLiveViewContent>(content);
    auto status = liveViewContent->GetLiveViewStatus();
    auto extraInfo = liveViewContent->GetExtraInfo();
    switch (status) {
        case NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE:
            result = SetFinishTimer(record);
            if (result != ERR_OK) {
                return result;
            }

            result = SetUpdateTimer(record);
            if (result != ERR_OK) {
                return result;
            }

            if (extraInfo != nullptr && extraInfo->HasParam("TriggerPath")) {
                result = SetGeofenceTriggerTimer(record);
            }

            return result;
        case NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_INCREMENTAL_UPDATE:
        case NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_FULL_UPDATE:
            // delete old, then add new
            CancelUpdateTimer(record);
            result = SetUpdateTimer(record);
            record->request->SetAutoDeletedTime(NotificationConstant::INVALID_AUTO_DELETE_TIME);
            return result;

        case NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_END:
            CancelUpdateTimer(record);
            CancelFinishTimer(record);
            CancelGeofenceTriggerTimer(record);
            StartArchiveTimer(record);
            break;
        default:
            ANS_LOGE("Invalid status %{public}d.", status);
            return ERR_ANS_INNER_INVALID_PARAM;
    }
    return result;
}

void AdvancedNotificationService::ProcForDeleteLiveView(const std::shared_ptr<NotificationRecord> &record)
{
    if ((record->request == nullptr) ||
        (!(record->request->IsCommonLiveView()) && !(record->request->IsSystemLiveView()))) {
        return;
    }
    int32_t userId = record->request->GetReceiverUserId();
    if (DoubleDeleteNotificationFromDb(record->request->GetKey(),
        record->request->GetSecureKey(), userId) != ERR_OK) {
        ANS_LOGE("Live View cancel, delete notification failed.");
    }
    if (record->request->IsSystemLiveView()) {
        std::lock_guard<std::mutex> lock(systemLiveViewPersistMutex_);
        systemLiveViewPersistTime_.erase(record->request->GetBaseKey(""));
    }

    CancelUpdateTimer(record);
    CancelFinishTimer(record);
    CancelGeofenceTriggerTimer(record);
    CancelArchiveTimer(record);
}

void AdvancedNotificationService::ProcForDeleteNotificationFromDb(const std::shared_ptr<NotificationRecord> &record)
{
    if (record->request == nullptr) {
        return;
    }
    if (record->request->IsCommonLiveView() || record->request->IsSystemLiveView()) {
        ProcForDeleteLiveView(record);
        return;
    }

    int32_t userId = record->request->GetReceiverUserId();
    if (DoubleDeleteNotificationFromDb(record->request->GetKey(),
        record->request->GetSecureKey(), userId) != ERR_OK) {
        ANS_LOGE("Live View cancel, delete notification failed.");
    }
}

void AdvancedNotificationService::DeleteNotificationFromDb(const std::shared_ptr<NotificationRecord> &record,
    const int32_t removeReason, const bool isCancel)
{
    if (record->request == nullptr) {
        return;
    }
    if (!IsReasonClickDelete(removeReason)) {
        ProcForDeleteNotificationFromDb(record);
        if (!isCancel) {
            TriggerRemoveWantAgent(record->request, removeReason, record->isThirdparty);
        }
        return;
    }
    if (record->request->IsSystemLiveView()) {
        // A click-deleted system live view must not resurrect from the db after a restart.
        ProcForDeleteLiveView(record);
        return;
    }
    if (!(record->request->IsCommonLiveView() || record->request->IsSystemLiveView())) {
        DoubleDeleteNotificationFromDb(record->request->GetKey(),
            record->request->GetSecureKey(), record->request->GetReceiverUserId());
    }
}

ErrCode AdvancedNotificationService::OnSubscriberAdd(
    const std::shared_ptr<NotificationSubscriberManager::SubscriberRecord> &record, const int32_t userId)
{
    if (record == nullptr) {
        ANS_LOGE("No subscriber to notify.");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    sptr<NotificationSortingMap> sortingMap = GenerateSortingMap();
    std::vector<sptr<Notification>> notifications;
    for (auto notificationRecord : notificationList_) {
        if (notificationRecord != nullptr &&
            notificationRecord->notification != nullptr) {
            if (IsTransientLiveView(notificationRecord->notification->GetNotificationRequestPoint())) {
                continue;
            }
            sptr<NotificationRequest> request =
                new (std::nothrow) NotificationRequest(notificationRecord->notification->GetNotificationRequest());
            ANS_COND_DO_ERR(request == nullptr, return ERR_ANS_INNER_NO_MEMORY, "NotificationRequest malloc error.");
            std::shared_ptr<NotificationFlags> flags = request->GetFlags() == nullptr ?
                nullptr : std::make_shared<NotificationFlags>(request->GetFlags()->GetReminderFlags());
            auto notificationFlagsOfDevices =
                std::make_shared<std::map<std::string, std::shared_ptr<NotificationFlags>>>();
            request->SetFlags(flags);
            (*notificationFlagsOfDevices)[NotificationConstant::CURRENT_DEVICE_TYPE] = flags;
            request->SetDeviceFlags(notificationFlagsOfDevices);
            request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::SOUND_FLAG, false);
            request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::VIBRATION_FLAG, false);
            sptr<Notification> notification = new (std::nothrow) Notification(request);
            ANS_COND_DO_ERR(notification == nullptr, return ERR_ANS_INNER_NO_MEMORY, "Notification malloc error.");
            notifications.emplace_back(notification);
        }
    }

    if (notifications.empty()) {
        ANS_LOGI("No notification to consume %{public}d.", userId);
        return ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS;
    }
    ANS_LOGI("Consume notification count is %{public}zu %{public}d.", notifications.size(), userId);
    NotificationSubscriberManager::GetInstance()->BatchNotifyConsumed(notifications, sortingMap, record);
    return ERR_OK;
}

ErrCode AdvancedNotificationService::OnSubscriberAddWithSilentReplay(
    const std::shared_ptr<NotificationSubscriberManager::SubscriberRecord> &record)
{
    notificationSvrQueue_.Submit(std::bind([=]() {
        sptr<NotificationSortingMap> sortingMap = GenerateSortingMap();
        std::vector<sptr<Notification>> notifications;
        for (auto notificationRecord : notificationList_) {
            if (notificationRecord == nullptr || notificationRecord->notification == nullptr ||
                notificationRecord->notification->GetNotificationRequestPoint() == nullptr) {
                continue;
            }
            if (IsTransientLiveView(notificationRecord->notification->GetNotificationRequestPoint())) {
                continue;
            }
            MessageParcel parcel;
            parcel.SetMaxCapacity(NotificationConstant::CAPACITY_520);
            if (!parcel.WriteParcelable(notificationRecord->notification)) {
                ANS_LOGE("SilentReplay writeParcelable failed.");
                continue;
            }
            sptr<Notification> notification = parcel.ReadParcelable<Notification>();
            if (notification == nullptr) {
                ANS_LOGE("SilentReplay readParcelable failed.");
                continue;
            }
            auto request = notification->GetNotificationRequestPoint();
            if (request == nullptr) {
                ANS_LOGE("SilentReplay request is nullptr.");
                continue;
            }
            request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::SOUND_FLAG, false);
            request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::VIBRATION_FLAG, false);
            if (!request->IsCommonLiveView()) {
                request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::LOCKSCREEN_FLAG, false);
                request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::BANNER_FLAG, false);
                request->SetDistributedFlagBit(NotificationConstant::ReminderFlag::LIGHTSCREEN_FLAG, false);
            }
            notifications.emplace_back(notification);
        }

        if (notifications.empty()) {
            ANS_LOGI("No notification to consume");
            return;
        }
        ANS_LOGI("Consume notification count is %{public}zu.", notifications.size());
        NotificationSubscriberManager::GetInstance()->BatchNotifyConsumed(notifications, sortingMap, record);
        return;
    }));
    return ERR_OK;
}

bool AdvancedNotificationService::IsLiveViewCanRecover(const sptr<NotificationRequest> request)
{
    if (request == nullptr) {
        ANS_LOGE("Invalid liveview.");
        return false;
    }
    if (request->GetContent() == nullptr || request->GetContent()->GetNotificationContent() == nullptr) {
        ANS_LOGE("Invalid liveview content.");
        return false;
    }

    using StatusType = NotificationLiveViewContent::LiveViewStatus;
    auto liveViewContent =
        std::static_pointer_cast<NotificationLiveViewContent>(request->GetContent()->GetNotificationContent());
    auto liveViewStatus = liveViewContent->GetLiveViewStatus();
    if (liveViewStatus == StatusType::LIVE_VIEW_BUTT || liveViewStatus == StatusType::LIVE_VIEW_END) {
        ANS_LOGE("Only update or create status can reconver.");
        return false;
    }

    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    if (curTime > request->GetUpdateDeadLine() || curTime > request->GetFinishDeadLine() ||
        (request->GetGeofenceTriggerDeadLine() != NotificationConstant::INVALID_DISPLAY_TIME &&
        curTime > request->GetGeofenceTriggerDeadLine())) {
        ANS_LOGE("The liveView has expired.");
        return false;
    }

    return true;
}

bool AdvancedNotificationService::IsCanRecoverCommon(const sptr<NotificationRequest> request)
{
    if (request == nullptr) {
        ANS_LOGE("Invalid liveview.");
        return false;
    }
    if (request->IsSystemLiveView()) {
        if (request->GetContent() == nullptr || request->GetContent()->GetNotificationContent() == nullptr) {
            ANS_LOGE("Invalid system live view content.");
            return false;
        }
        int64_t autoDeletedTime = request->GetAutoDeletedTime();
        if (autoDeletedTime != NotificationConstant::INVALID_AUTO_DELETE_TIME &&
            autoDeletedTime > 0 && GetCurrentTime() > autoDeletedTime) {
            ANS_LOGE("The system live view has expired.");
            return false;
        }
        return true;
    }
    if (request->IsCommonLiveView()) {
        return IsLiveViewCanRecover(request);
    }

#ifdef ANS_FEATURE_DIST_NOTIFICATION_PERSIST
    if (request->GetAutoDeletedTime() != NotificationConstant::INVALID_AUTO_DELETE_TIME &&
        GetCurrentTime() > request->GetAutoDeletedTime()) {
        ANS_LOGE("The notification has expired.");
        return false;
    }
    DuplicateMsgControl(request);
    return true;
#else
    ANS_LOGI("Non-LiveView notification recovery skipped when macro is off.");
    return false;
#endif
}

int32_t AdvancedNotificationService::SetNotificationRequestToDb(const NotificationRequestDb &requestDb)
{
    auto request = requestDb.request;
    if (!request->IsCommonLiveView() && !request->IsSystemLiveView()) {
        ANS_LOGD("Slot type %{public}d, content type %{public}d.",
            request->GetSlotType(), request->GetNotificationType());

        return ERR_OK;
    }

    if (request->GetContent() == nullptr || request->GetContent()->GetNotificationContent() == nullptr) {
        ANS_LOGE("Invalid content.");
        return ERR_ANS_INNER_INVALID_PARAM;
    }

    ANS_LOGD("Enter.");
    if (request->IsCommonLiveView()) {
        auto content = std::static_pointer_cast<NotificationLiveViewContent>(
            request->GetContent()->GetNotificationContent());
        if (content == nullptr) {
            ANS_LOGE("Invalid common live view content.");
            return ERR_ANS_INNER_INVALID_PARAM;
        }
        if (request->GetOwnerUid() != DEFAULT_UID) {
            content->SetUid(request->GetOwnerUid());
        }
        if (content->GetLiveViewStatus() == NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_END &&
            request->GetAutoDeletedTime() == NotificationConstant::NO_DELAY_DELETE_TIME) {
            ANS_LOGI("Don't need set to db when liveview is in end status and no delay delete time.");
            return ERR_OK;
        }

        if (content->GetIsOnlyLocalUpdate()) {
            ANS_LOGI("skipDb in localUpdate");
            return ERR_OK;
        }
        if (content->GetRemoveOnProcessExitState() ==
                NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE) {
            ANS_LOGI("Not saving notification request to db for common live view with "
                "RemoveOnProcessExit set to true.");
            return ERR_OK;
        }
    }
    if (IsSystemLiveViewPersistCoalesced(request)) {
        return ERR_OK;
    }
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_6, EventBranchId::BRANCH_3).
        BundleName(request->GetCreatorBundleName()).NotificationId(request->GetNotificationId());
    nlohmann::json jsonObject;
    if (!NotificationJsonConverter::ConvertToJson(request, jsonObject)) {
        ANS_LOGE("Convert request to json object failed, bundle name %{public}s, id %{public}d.",
            request->GetCreatorBundleName().c_str(), request->GetNotificationId());
        NotificationAnalyticsUtil::ReportModifyEvent(message.Message("convert request failed"));
        return ERR_ANS_INNER_TASK_ERR;
    }
    auto bundleOption = requestDb.bundleOption;
    if (!NotificationJsonConverter::ConvertToJson(bundleOption, jsonObject)) {
        ANS_LOGE("Convert bundle to json object failed, bundle name %{public}s, id %{public}d.",
            bundleOption->GetBundleName().c_str(), request->GetNotificationId());
        NotificationAnalyticsUtil::ReportModifyEvent(message.Message("convert option failed"));
        return ERR_ANS_INNER_TASK_ERR;
    }
    std::string encryptValue;
    ErrCode errorCode = AesGcmHelper::Encrypt(
        jsonObject.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace), encryptValue);
    if (errorCode != ERR_OK) {
        ANS_LOGE("SetNotificationRequestToDb encrypt error");
        return static_cast<int>(errorCode);
    }
    auto result = NotificationPreferences::GetInstance()->SetKvToDb(
        request->GetSecureKey(), encryptValue, request->GetReceiverUserId());
    if (result != ERR_OK) {
        ANS_LOGE("Set failed, bundle name %{public}s, id %{public}d, key %{public}s, ret %{public}d.",
            request->GetCreatorBundleName().c_str(), request->GetNotificationId(), request->GetKey().c_str(), result);
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(result).Message("set failed"));
        return result;
    }
    FinalizeLiveViewDbWrite(request);

    result = SetLockScreenPictureToDb(request);
    if (result != ERR_OK) {
        ANS_LOGE("Failed to set lock screen picture to db");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(result).Message("SetToDb failed"));
    }
    return result;
}

int32_t AdvancedNotificationService::SetNotificationRequestToDbCommon(const NotificationRequestDb &requestDb)
{
    auto request = requestDb.request;
    if (request->IsCommonLiveView() || request->IsSystemLiveView()) {
        ANS_LOGD("Slot type %{public}d, content type %{public}d.",
            request->GetSlotType(), request->GetNotificationType());
        return SetNotificationRequestToDb(requestDb);
    }
    return SetNormalNotificationRequestToDb(requestDb);
}

int32_t AdvancedNotificationService::SetNormalNotificationRequestToDb(const NotificationRequestDb &requestDb)
{
#ifdef ANS_FEATURE_DIST_NOTIFICATION_PERSIST
    auto request = requestDb.request;
    ANS_LOGD("Enter.");
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_6, EventBranchId::BRANCH_3).
        BundleName(request->GetCreatorBundleName()).NotificationId(request->GetNotificationId());
    nlohmann::json jsonObject;
    if (!NotificationJsonConverter::ConvertToJson(request, jsonObject)) {
        ANS_LOGE("Convert request to json object failed, bundle name %{public}s, id %{public}d.",
            request->GetCreatorBundleName().c_str(), request->GetNotificationId());
        NotificationAnalyticsUtil::ReportModifyEvent(message.Message("convert request failed"));
        return ERR_ANS_INNER_TASK_ERR;
    }
    auto bundleOption = requestDb.bundleOption;
    if (!NotificationJsonConverter::ConvertToJson(bundleOption, jsonObject)) {
        ANS_LOGE("Convert bundle to json object failed, bundle name %{public}s, id %{public}d.",
            bundleOption->GetBundleName().c_str(), request->GetNotificationId());
        NotificationAnalyticsUtil::ReportModifyEvent(message.Message("convert option failed"));
        return ERR_ANS_INNER_TASK_ERR;
    }

    std::string encryptValue;
    ErrCode errorCode = AesGcmHelper::Encrypt(
        jsonObject.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace), encryptValue);
    if (errorCode != ERR_OK) {
        ANS_LOGE("SetNotificationRequestToDb encrypt error");
        return static_cast<int>(errorCode);
    }
    auto result = NotificationPreferences::GetInstance()->SetKvToDb(
        request->GetSecureKey(), encryptValue, request->GetReceiverUserId());
    if (result != ERR_OK) {
        ANS_LOGE("Set failed, bundle name %{public}s, id %{public}d, key %{public}s, ret %{public}d.",
            request->GetCreatorBundleName().c_str(), request->GetNotificationId(), request->GetKey().c_str(), result);
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(result).Message("set failed"));
        return result;
    }
    DeleteNotificationRequestFromDb(request->GetKey(), request->GetReceiverUserId());
    return result;
#else
    return ERR_OK;
#endif
}

bool AdvancedNotificationService::IsSystemLiveViewPersistCoalesced(const sptr<NotificationRequest> &request)
{
    if (!request->IsSystemLiveView()) {
        return false;
    }
    // Coalesce rapid updates so high-frequency live views do not block the serial publish queue
    // with repeated JSON + encrypt + SQLite writes. Staleness is bounded by the window.
    std::lock_guard<std::mutex> lock(systemLiveViewPersistMutex_);
    auto it = systemLiveViewPersistTime_.find(request->GetBaseKey(""));
    return it != systemLiveViewPersistTime_.end() &&
        GetCurrentTime() - it->second < SYSTEM_LIVE_VIEW_PERSIST_INTERVAL_MS;
}

void AdvancedNotificationService::FinalizeLiveViewDbWrite(const sptr<NotificationRequest> &request)
{
    if (request->IsSystemLiveView()) {
        // Only the secure key is written for system live views; the plain-key and lock-screen
        // picture deletes would be no-ops, so skip them and just record the coalesce timestamp.
        std::lock_guard<std::mutex> lock(systemLiveViewPersistMutex_);
        systemLiveViewPersistTime_[request->GetBaseKey("")] = GetCurrentTime();
        return;
    }
    DeleteNotificationRequestFromDb(request->GetKey(), request->GetReceiverUserId());
}

int32_t AdvancedNotificationService::GetBatchNotificationRequestsFromDb(
    std::vector<NotificationRequestDb> &requests, int32_t userId,
    std::vector<std::string> *removedBaseKeys)
{
    std::unordered_map<std::string, std::string> dbRecords;
    std::unordered_map<std::string, int32_t> dbRecordUsers;
    std::vector<int32_t> userIds;
    int ret = ERR_OK;
    if (userId == -1) {
        ret = OsAccountManagerHelper::GetInstance().GetAllActiveOsAccount(userIds);
    } else {
        userIds.push_back(userId);
    }

    if (ret != ERR_OK) {
        ANS_LOGE("Get all os account failed.");
        return ret;
    }
    int32_t collectResult = CollectLiveViewDbRecords(userIds, dbRecords, dbRecordUsers);
    if (collectResult != ERR_OK) {
        return collectResult;
    }
    for (const auto &iter : dbRecords) {
        std::string decryptValue = iter.second;
        int32_t dbUserId = dbRecordUsers[iter.first];
        if (!DecryptLiveViewRecord(iter.first, decryptValue)) {
            NotificationPreferences::GetInstance()->DeleteKvFromDb(iter.first, dbUserId);
            continue;
        }
        nlohmann::json jsonObject;
        sptr<NotificationRequest> request = nullptr;
        if (!PrepareLiveViewRequestFromDb(iter.first, dbUserId, decryptValue, removedBaseKeys,
            jsonObject, request)) {
            continue;
        }
        sptr<NotificationBundleOption> bundleOption =
            NotificationJsonConverter::ConvertFromJson<NotificationBundleOption>(jsonObject);
        if (bundleOption == nullptr) {
            ANS_LOGE("Parse json string to bundle option failed, key %{public}s.", iter.first.c_str());
            (void)DoubleDeleteNotificationFromDb(request->GetKey(),
                request->GetSecureKey(), request->GetReceiverUserId());
            continue;
        }
        if (!request->IsSystemLiveView() && GetLockScreenPictureFromDb(request) != ERR_OK) {
            ANS_LOGE("Get request lock screen picture failed.");
        }
        NotificationRequestDb requestDb = { .request = request, .bundleOption = bundleOption };
        requests.emplace_back(requestDb);
    }
    return ERR_OK;
}


int32_t AdvancedNotificationService::DoubleDeleteNotificationFromDb(const std::string &key,
    const std::string &secureKey, const int32_t userId)
{
    auto result = NotificationPreferences::GetInstance()->DeleteKvFromDb(secureKey, userId);
    if (result != ERR_OK) {
        ANS_LOGE("Delete notification request failed, key %{public}s.", key.c_str());
        return result;
    }
    result = DeleteNotificationRequestFromDb(key, userId);
    return result;
}

int32_t AdvancedNotificationService::DeleteNotificationRequestFromDb(const std::string &key, const int32_t userId)
{
    auto result = NotificationPreferences::GetInstance()->DeleteKvFromDb(key, userId);
    if (result != ERR_OK) {
        ANS_LOGE("Delete notification request failed, key %{public}s.", key.c_str());
        return result;
    }

    std::string lockScreenPictureKey = LOCK_SCREEN_PICTURE_TAG + key;
    result = NotificationPreferences::GetInstance()->DeleteKvFromDb(lockScreenPictureKey, userId);
    if (result != ERR_OK) {
        ANS_LOGE("Delete notification lock screen picture failed, key %{public}s.", lockScreenPictureKey.c_str());
        return result;
    }
    return ERR_OK;
}

ErrCode AdvancedNotificationService::IsAllowedRemoveSlot(const sptr<NotificationBundleOption> &bundleOption,
    const NotificationConstant::SlotType &slotType)
{
    if (slotType != NotificationConstant::SlotType::LIVE_VIEW) {
        return ERR_OK;
    }

    sptr<NotificationSlot> slot;
    if (NotificationPreferences::GetInstance()->GetNotificationSlot(bundleOption, slotType, slot) != ERR_OK) {
        ANS_LOGE("Failed to get slot.");
        return ERR_OK;
    }

    if (!slot->GetForceControl()) {
        ANS_LOGI("Liveview slot is not force control.");
        return ERR_OK;
    }

    bool isSubsystem = AccessTokenHelper::VerifyNativeToken(IPCSkeleton::GetCallingTokenID());
    if (!isSubsystem && !AccessTokenHelper::IsSystemApp()) {
        ANS_LOGE("Only sa or systemapp can remove liveview slot.");
        return ERR_ANS_INNER_NON_SYSTEM_APP;
    }

    return ERR_OK;
}

void AdvancedNotificationService::FillLockScreenPicture(const sptr<NotificationRequest> &newRequest,
    const sptr<NotificationRequest> &oldRequest)
{
    if (oldRequest->GetContent() == nullptr ||
        newRequest->GetContent() == nullptr) {
        return;
    }
    if (oldRequest->GetContent()->GetNotificationContent() == nullptr ||
        newRequest->GetContent()->GetNotificationContent() == nullptr) {
        return;
    }
    if (newRequest->GetSlotType() != NotificationConstant::SlotType::LIVE_VIEW) {
        return;
    }

    auto oldContent = oldRequest->GetContent()->GetNotificationContent();
    auto newContent = newRequest->GetContent()->GetNotificationContent();
    if (newContent->GetLockScreenPicture() == nullptr) {
        newContent->SetLockScreenPicture(oldContent->GetLockScreenPicture());
    }
}

ErrCode AdvancedNotificationService::SetLockScreenPictureToDb(const sptr<NotificationRequest> &request)
{
    if (request->GetContent() == nullptr || request->GetContent()->GetNotificationContent() == nullptr) {
        ANS_LOGE("Invalid content.");
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    auto lockScreenPicture = request->GetContent()->GetNotificationContent()->GetLockScreenPicture();
    if (!request->IsCommonLiveView() || lockScreenPicture == nullptr) {
        return ERR_OK;
    }

    auto size = static_cast<size_t>(lockScreenPicture->GetCapacity());
    auto pixels = lockScreenPicture->GetPixels();
    std::vector<uint8_t> pixelsVec(pixels, pixels + size);

    std::string key = LOCK_SCREEN_PICTURE_TAG + request->GetKey();
    auto res = NotificationPreferences::GetInstance()->SetByteToDb(key, pixelsVec, request->GetReceiverUserId());
    if (res != ERR_OK) {
        ANS_LOGE("Failed to set lock screen picture to db, res is %{public}d.", res);
        return res;
    }

    return ERR_OK;
}

ErrCode AdvancedNotificationService::GetLockScreenPictureFromDb(NotificationRequest *request)
{
    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_12, EventBranchId::BRANCH_0);
    if (request == nullptr) {
        ANS_LOGE("Request is nullptr");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_INVALID_PARAM));
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    if (request->GetContent() == nullptr || request->GetContent()->GetNotificationContent() == nullptr) {
        ANS_LOGE("Request content is nullptr");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(ERR_ANS_INNER_INVALID_PARAM));
        return ERR_ANS_INNER_INVALID_PARAM;
    }
    std::string key = LOCK_SCREEN_PICTURE_TAG + request->GetKey();
    std::vector<uint8_t> pixelsVec;
    uint32_t res = NotificationPreferences::GetInstance()->GetByteFromDb(key, pixelsVec, request->GetReceiverUserId());
    if (res != ERR_OK) {
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(res).BranchId(BRANCH_1));
        ANS_LOGE("Failed to get lock screen picture from db, res is %{public}d.", res);
        return res;
    }

    Media::SourceOptions sourceOptions;
    auto imageSource = Media::ImageSource::CreateImageSource((const uint8_t *)pixelsVec.data(), pixelsVec.size(),
        sourceOptions, res);
    if (res != ERR_OK) {
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(res).BranchId(BRANCH_2));
        ANS_LOGE("Failed to create image source, res is %{public}d.", res);
        return res;
    }

    Media::DecodeOptions decodeOpts;
    auto pixelMapPtr = imageSource->CreatePixelMap(decodeOpts, res);
    if (res != ERR_OK) {
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(res).BranchId(BRANCH_3));
        ANS_LOGE("Failed to create pixel map, res is %{public}d.", res);
        return res;
    }

    std::shared_ptr<Media::PixelMap> picture = std::shared_ptr<Media::PixelMap>(pixelMapPtr.release());
    request->GetContent()->GetNotificationContent()->SetLockScreenPicture(picture);

    return ERR_OK;
}

void AdvancedNotificationService::UpdateInDelayNotificationList(const std::shared_ptr<NotificationRecord> &record)
{
    std::lock_guard<ffrt::mutex> lock(delayNotificationMutext_);
    auto iter = delayNotificationList_.begin();
    while (iter != delayNotificationList_.end()) {
        if ((*iter).first->notification->GetKey() == record->notification->GetKey()) {
            CancelTimer((*iter).second);
            (*iter).first = record;
            auto request = record->notification->GetNotificationRequest();
            (*iter).second = StartDelayPublishTimer(request.GetOwnerUid(),
                request.GetNotificationId(), request.GetPublishDelayTime());
            break;
        }
        iter++;
    }
}

void AdvancedNotificationService::AddToDelayNotificationList(const std::shared_ptr<NotificationRecord> &record)
{
    std::lock_guard<ffrt::mutex> lock(delayNotificationMutext_);
    auto request = record->notification->GetNotificationRequest();
    auto timerId = StartDelayPublishTimer(
        request.GetOwnerUid(), request.GetNotificationId(), request.GetPublishDelayTime());
    delayNotificationList_.emplace_back(std::make_pair(record, timerId));
}

ErrCode AdvancedNotificationService::SaPublishSystemLiveViewAsBundle(const std::shared_ptr<NotificationRecord> &record)
{
    uint32_t delayTime = record->notification->GetNotificationRequest().GetPublishDelayTime();
    if (delayTime == 0) {
        return StartPublishDelayedNotification(record);
    }

    if (IsNotificationExistsInDelayList(record->notification->GetKey())) {
        UpdateInDelayNotificationList(record);
        return ERR_OK;
    }

    AddToDelayNotificationList(record);
    return ERR_OK;
}

bool AdvancedNotificationService::IsNotificationExistsInDelayList(const std::string &key)
{
    std::lock_guard<ffrt::mutex> lock(delayNotificationMutext_);
    for (auto delayNotification : delayNotificationList_) {
        if (delayNotification.first->notification->GetKey() == key) {
            return true;
        }
    }

    return false;
}

uint64_t AdvancedNotificationService::StartDelayPublishTimer(
    const int32_t ownerUid, const int32_t notificationId, const uint32_t delayTime)
{
    ANS_LOGD("Enter");

    HaMetaMessage message = HaMetaMessage(EventSceneId::SCENE_12, EventBranchId::BRANCH_4);
    wptr<AdvancedNotificationService> wThis = this;
    auto timeoutFunc = [wThis, ownerUid, notificationId] {
        sptr<AdvancedNotificationService> sThis = wThis.promote();
        if (sThis != nullptr) {
            sThis->StartPublishDelayedNotificationTimeOut(ownerUid, notificationId);
        }
    };
    std::shared_ptr<NotificationTimerInfo> notificationTimerInfo = std::make_shared<NotificationTimerInfo>(wThis);
    notificationTimerInfo->SetCallbackInfo(timeoutFunc);

    sptr<MiscServices::TimeServiceClient> timer = MiscServices::TimeServiceClient::GetInstance();
    if (timer == nullptr) {
        ANS_LOGE("Failed to start timer due to get TimeServiceClient is null.");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(NotificationConstant::INVALID_TIMER_ID));
        return NotificationConstant::INVALID_TIMER_ID;
    }

    uint64_t timerId = timer->CreateTimer(notificationTimerInfo);
    if (timerId == NotificationConstant::INVALID_TIMER_ID) {
        ANS_LOGE("Failed to create timer.");
        NotificationAnalyticsUtil::ReportModifyEvent(message.ErrorCode(NotificationConstant::INVALID_TIMER_ID));
        return NotificationConstant::INVALID_TIMER_ID;
    }
    int64_t delayPublishPoint = GetCurrentTime() + delayTime * NotificationConstant::SECOND_TO_MS;
    timer->StartTimer(timerId, delayPublishPoint);
    return timerId;
}

void AdvancedNotificationService::StartPublishDelayedNotificationTimeOut(
    const int32_t ownerUid, const int32_t notificationId)
{
    auto record = GetFromDelayedNotificationList(ownerUid, notificationId);
    if (record == nullptr) {
        ANS_LOGE("Failed to get delayed notification from list.");
        return;
    }

    int ret = StartPublishDelayedNotification(record);
    if (ret != ERR_OK) {
        ANS_LOGE("Failed to StartPublishDelayedNotification, ret is %{public}d", ret);
        return;
    }
}

ErrCode AdvancedNotificationService::StartPublishDelayedNotification(const std::shared_ptr<NotificationRecord> &record)
{
    RemoveFromDelayedNotificationList(record->notification->GetKey());
    ErrCode result = AssignToNotificationList(record);
    if (result != ERR_OK) {
        ANS_LOGE("Failed to assign notification list");
        return result;
    }
    NotificationRequestDb requestDb = { .request = record->request, .bundleOption = record->bundleOption };
    ErrCode dbResult = SetNotificationRequestToDbCommon(requestDb);
    if (dbResult != ERR_OK) {
        ANS_LOGE("Failed to persist delayed system live view, ret=%{public}d", dbResult);
        NotificationAnalyticsUtil::ReportPublishFailedEvent(record->request,
            AnsStatus(dbResult, "SetNotificationRequestToDbCommon fail.").BuildMessage(true));
        return dbResult;
    }

    UpdateRecentNotification(record->notification, false, 0);
    NotificationSubscriberManager::GetInstance()->NotifyConsumed(record->notification, GenerateSortingMap());
    if ((record->request->GetAutoDeletedTime() > GetCurrentTime())) {
        StartAutoDeletedTimer(record);
    }

    record->finish_status = UploadStatus::FIRST_UPDATE_TIME_OUT;
    StartFinishTimer(record, GetCurrentTime() + NotificationConstant::TEN_MINUTES,
        NotificationConstant::TRIGGER_TEN_MINUTES_REASON_DELETE);

    return ERR_OK;
}

bool AdvancedNotificationService::IsUpdateSystemLiveviewByOwner(const sptr<NotificationRequest> &request)
{
    if (!request->IsSystemLiveView()) {
        return false;
    }

    auto ownerUid = IPCSkeleton::GetCallingAppUid();
    auto oldRecord = GetFromDelayedNotificationList(ownerUid, request->GetNotificationId());
    if (oldRecord != nullptr) {
        return true;
    }

    auto submitResult = notificationSvrQueue_.SyncSubmit([&]() {
        oldRecord = GetFromNotificationList(ownerUid, request->GetNotificationId());
    });
    ANS_COND_DO_ERR(submitResult != ERR_OK, return false, "Is update system liveview by owner.");

    return oldRecord != nullptr;
}

bool AdvancedNotificationService::IsSaCreateSystemLiveViewAsBundle(
    const std::shared_ptr<NotificationRecord> &record, int32_t ipcUid)
{
    if (record == nullptr) {
        ANS_LOGE("Invalid record.");
        return false;
    }

    auto request = record->notification->GetNotificationRequest();
    if (!request.IsSystemLiveView()) {
        return false;
    }

    if (request.GetCreatorUid() == ipcUid &&
        request.GetCreatorUid() != request.GetOwnerUid() &&
        !IsNotificationExists(record->notification->GetKey())) {
        return true;
    }

    return false;
}

AnsStatus AdvancedNotificationService::UpdateRecordByOwner(
    const std::shared_ptr<NotificationRecord> &record, bool isSystemApp)
{
    auto creatorUid = record->notification->GetNotificationRequest().GetCreatorUid();
    auto notificationId =  record->notification->GetNotificationRequest().GetNotificationId();
    auto oldRecord = GetFromDelayedNotificationList(creatorUid, notificationId);
    if (oldRecord == nullptr) {
        oldRecord = GetFromNotificationList(creatorUid, notificationId);
    }
    if (oldRecord == nullptr) {
        ANS_LOGI("notification not exist when update");
        return AnsStatus(ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS, "notification not exist when update");
    }
    auto downloadTemplate = record->notification->GetNotificationRequest().GetTemplate();
    auto content = record->notification->GetNotificationRequest().GetContent();
    auto wantAgent = record->notification->GetNotificationRequest().GetWantAgent();
    auto flags = record->request->GetFlags();
    auto deviceFlags = record->request->GetDeviceFlags();
    record->request = new (std::nothrow) NotificationRequest(*(oldRecord->request));
    if (record->request == nullptr) {
        ANS_LOGE("request is nullptr.");
        return AnsStatus();
    }
    if (wantAgent != nullptr) {
        record->request->SetWantAgent(wantAgent);
    }
    if (flags != nullptr) {
        record->request->SetFlags(flags);
    }
    if (deviceFlags != nullptr) {
        record->request->SetDeviceFlags(deviceFlags);
    }
    uint64_t timerId = 0;
    uint64_t process = NotificationConstant::DEFAULT_FINISH_STATUS;
    CancelTimer(oldRecord->notification->GetFinishTimer());
    CancelTimer(oldRecord->notification->GetGeofenceTriggerTimer());
    if (isSystemApp) {
        record->request->SetContent(content);
    } else {
        if (downloadTemplate == nullptr) {
            ANS_LOGE("downloadTemplate is null.");
            StartFinishTimerForUpdate(record, process);
            return AnsStatus();
        }
        record->request->SetTemplate(downloadTemplate);
        auto data = downloadTemplate->GetTemplateData();
        if (data != nullptr && data->HasParam(PROGRESS_VALUE)) {
            process = data->GetIntParam(PROGRESS_VALUE, 0);
        }
    }
    StartFinishTimerForUpdate(record, process);
    timerId = record->notification->GetFinishTimer();
    ANS_LOGI("TimerForUpdate,oldTimeId: %{public}" PRIu64 ", newTimeId: %{public}" PRIu64 "",
        oldRecord->notification->GetFinishTimer(), timerId);
    record->notification = new (std::nothrow) Notification(record->request);
    if (record->notification == nullptr) {
        ANS_LOGE("Failed to create notification.");
        return AnsStatus();
    }
    record->bundleOption = oldRecord->bundleOption;
    record->notification->SetFinishTimer(timerId);
    return AnsStatus();
}

void AdvancedNotificationService::StartFinishTimerForUpdate(
    const std::shared_ptr<NotificationRecord> &record, uint64_t process)
{
    ErrCode result = ERR_OK;
    if (process == NotificationConstant::FINISH_PER) {
        record->finish_status = UploadStatus::FINISH;
        result = StartFinishTimer(record, GetCurrentTime() + NotificationConstant::THIRTY_MINUTES,
            NotificationConstant::TRIGGER_FIFTEEN_MINUTES_REASON_DELETE);
    } else {
        record->finish_status = UploadStatus::CONTINUOUS_UPDATE_TIME_OUT;
        result = StartFinishTimer(record, GetCurrentTime() + NotificationConstant::FIFTEEN_MINUTES,
            NotificationConstant::TRIGGER_THIRTY_MINUTES_REASON_DELETE);
    }
    if (result != ERR_OK) {
        ANS_LOGE("StartFinishTimer failed, result: %{public}d", result);
    }
}

void AdvancedNotificationService::HandleUpdateLiveViewNotificationTimer(const int32_t uid, const bool isPaused)
{
    for (const auto &record : notificationList_) {
        const auto &request = record->request;
        if (!request || request->GetOwnerUid() != uid) {
            continue;
        }
        if (!request->GetContent() || !request->GetContent()->GetNotificationContent()) {
            continue;
        }
        bool isContinuousLiveView = request->IsSystemLiveView() && request->GetCreatorUid() == BGTASK_UID;
        if (!isContinuousLiveView) {
            continue;
        }
        const auto &liveViewContent = std::static_pointer_cast<NotificationLocalLiveViewContent>(
            request->GetContent()->GetNotificationContent());
        if (liveViewContent->GetType() == TYPE_CODE_DOWNLOAD) {
            if (isPaused) {
                ANS_LOGI("liveview notification timer is being cancelled, uid: %{public}d", uid);
                CancelTimer(record->notification->GetFinishTimer());
            } else {
                ANS_LOGI("liveview notification timer is being reset, uid: %{public}d", uid);
                StartFinishTimer(record, GetCurrentTime() + NotificationConstant::FIFTEEN_MINUTES,
                    NotificationConstant::TRIGGER_THIRTY_MINUTES_REASON_DELETE);
            }
        }
    }
}
}
}
