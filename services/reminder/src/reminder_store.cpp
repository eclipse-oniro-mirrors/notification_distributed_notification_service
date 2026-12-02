/*
 * Copyright (c) 2022-2025 Huawei Device Co., Ltd.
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

#include "reminder_store.h"

#include <chrono>
#include <filesystem>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "fa_ability_context.h"
#include "ans_log_wrapper.h"
#include "reminder_table.h"
#include "reminder_table_old.h"
#include "reminder_request_alarm.h"
#include "reminder_request_timer.h"
#include "reminder_request_calendar.h"
#include "reminder_store_strategy.h"
#include "reminder_utils.h"
#include "ffrt_inner.h"

namespace OHOS {
namespace Notification {
namespace {
constexpr int32_t REMINDER_RDB_VERSION_V1 = 1;
constexpr int32_t REMINDER_RDB_VERSION_V2 = 2;
constexpr int32_t REMINDER_RDB_VERSION_V3 = 3;
constexpr int32_t REMINDER_RDB_VERSION_V4 = 4;
constexpr int32_t REMINDER_RDB_VERSION_V5 = 5;
constexpr int32_t REMINDER_RDB_VERSION_V6 = 6;
constexpr int32_t REMINDER_RDB_VERSION_V7 = 7;
constexpr int32_t REMINDER_RDB_VERSION_V8 = 8;
constexpr int32_t REMINDER_RDB_VERSION_V9 = 9;
constexpr int32_t REMINDER_RDB_VERSION_V10 = 10;
constexpr int32_t REMINDER_RDB_VERSION_V11 = 11;
constexpr int32_t REMINDER_RDB_VERSION_V12 = 12;
constexpr int32_t REMINDER_RDB_VERSION_V13 = 13;
constexpr int32_t REMINDER_RDB_VERSION = 14;
constexpr int32_t MAX_RECOVER_FILE_COUNT = 2;
constexpr int64_t DURATION_PRELOAD_TIME = 10 * 60 * 60 * 1000;  // 10h, millisecond
constexpr const char* RECOVER_FAIL_COUNT_KEY = "recover_fail_count";
}

const int32_t ReminderStore::STATE_OK = 0;
const int32_t ReminderStore::STATE_FAIL = -1;
const std::string ReminderStore::REMINDER_DB_DIR = "/data/service/el1/public/notification/";
const std::string ReminderStore::REMINDER_DB_NAME = "notification.db";
std::once_flag ReminderStore::dbColumnsInitFlag_;

ReminderStore::~ReminderStore()
{
    //Cancel the pending close task to void use-after-free: the task captures bare 'this'.
    //cancel is called outside the lock because it may block on ths FFRT queue.
    ffrt::task_handle oldHandle = nullptr;
    {
        std::lock_guard<ffrt::mutex> lock(initMutex_);
        oldHandle = closeTaskHandle_;
        closeTaskHandle_ = nullptr;
        //Bump generation as a fallback in case cancel fails (task already running).
        closeTaskGeneration_++;
        rdbStore_ = nullptr;
    }
    if (oldHandle != nullptr && idleQueue_ != nullptr) {
        idleQueue_->cancel(oldHandle);
    }
}

int32_t ReminderStore::ReminderStoreDataCallBack::OnCreate(NativeRdb::RdbStore& store)
{
    ANSR_LOGI("Create table");
    int32_t ret = CreateTable(store);
    if (ret != ERR_OK) {
        return ret;
    }
    ret = CreateStateTable(store);
    if (ret != ERR_OK) {
        return ret;
    }
    return CreateConfigTable(store);
}

int32_t ReminderStore::ReminderStoreDataCallBack::OnUpgrade(
    NativeRdb::RdbStore& store, int32_t oldVersion, int32_t newVersion)
{
    if (oldVersion <= 0) {
        return STATE_FAIL;
    }
    if (!(oldVersion < newVersion && newVersion == REMINDER_RDB_VERSION)) {
        return NativeRdb::E_OK;
    }
    std::vector<std::function<void(NativeRdb::RdbStore&)>> upgradeList;
    upgradeList.reserve(REMINDER_RDB_VERSION);
    upgradeList.push_back(std::bind(&ReminderStoreDataCallBack::UpgradeV1, this, std::placeholders::_1));
    upgradeList.push_back(std::bind(&ReminderStoreDataCallBack::UpgradeV2, this, std::placeholders::_1));
    upgradeList.push_back(std::bind(&ReminderStoreDataCallBack::UpgradeV3, this, std::placeholders::_1));
    upgradeList.push_back(std::bind(&ReminderStoreDataCallBack::UpgradeV4, this, std::placeholders::_1));
    upgradeList.push_back(std::bind(&ReminderStoreDataCallBack::UpgradeV5, this, std::placeholders::_1));
    upgradeList.push_back(std::bind(&ReminderStoreDataCallBack::UpgradeV6, this, std::placeholders::_1));
    upgradeList.push_back(std::bind(&ReminderStoreDataCallBack::UpgradeV7, this, std::placeholders::_1));
    upgradeList.push_back(std::bind(&ReminderStoreDataCallBack::UpgradeV8, this, std::placeholders::_1));
    upgradeList.push_back(std::bind(&ReminderStoreDataCallBack::UpgradeV9, this, std::placeholders::_1));
    upgradeList.push_back(std::bind(&ReminderStoreDataCallBack::UpgradeV10, this, std::placeholders::_1));
    upgradeList.push_back(std::bind(&ReminderStoreDataCallBack::UpgradeV11, this, std::placeholders::_1));
    upgradeList.push_back(std::bind(&ReminderStoreDataCallBack::UpgradeV12, this, std::placeholders::_1));
    upgradeList.push_back(std::bind(&ReminderStoreDataCallBack::UpgradeV13, this, std::placeholders::_1));
    for (int32_t version = oldVersion; version < newVersion; ++version) {
        upgradeList[version - 1](store);
    }
    store.SetVersion(newVersion);
    return NativeRdb::E_OK;
}

int32_t ReminderStore::ReminderStoreDataCallBack::OnDowngrade(
    NativeRdb::RdbStore& store, int32_t currentVersion, int32_t targetVersion)
{
    ANSR_LOGI("OnDowngrade currentVersion is %{public}d, targetVersion is %{public}d", currentVersion, targetVersion);
    if (currentVersion > targetVersion && targetVersion <= REMINDER_RDB_VERSION_V4) {
        std::string createSql = "CREATE TABLE IF NOT EXISTS " + ReminderTable::TABLE_NAME + " ("
            + ReminderTable::ADD_COLUMNS + ")";
        int32_t ret = store.ExecuteSql(createSql);
        if (ret != NativeRdb::E_OK) {
            ANSR_LOGE("Create reminder table failed:%{public}d", ret);
        }
        return ret;
    }
    store.SetVersion(targetVersion);
    return NativeRdb::E_OK;
}

inline void ReminderStore::ReminderStoreDataCallBack::UpgradeV1(NativeRdb::RdbStore& store)
{
    AddRdbColum(store, ReminderTable::TABLE_NAME, "groupId", "TEXT", "''");
}

inline void ReminderStore::ReminderStoreDataCallBack::UpgradeV2(NativeRdb::RdbStore& store)
{
    AddRdbColum(store, ReminderTable::TABLE_NAME, "custom_ring_uri", "TEXT", "''");
    AddRdbColum(store, ReminderTable::TABLE_NAME, "snooze_slot_id", "INT", "3");
}

inline void ReminderStore::ReminderStoreDataCallBack::UpgradeV3(NativeRdb::RdbStore& store)
{
    AddRdbColum(store, ReminderTable::TABLE_NAME, "creator_bundle_name", "TEXT", "''");
}

inline void ReminderStore::ReminderStoreDataCallBack::UpgradeV4(NativeRdb::RdbStore& store)
{
    CreateTable(store);
    CopyData(store);
}

inline void ReminderStore::ReminderStoreDataCallBack::UpgradeV5(NativeRdb::RdbStore& store)
{
    AddRdbColum(store, ReminderBaseTable::TABLE_NAME, ReminderBaseTable::CREATOR_UID, "INT", "-1");
}

inline void ReminderStore::ReminderStoreDataCallBack::UpgradeV6(NativeRdb::RdbStore& store)
{
    AddRdbColum(store, ReminderCalendarTable::TABLE_NAME, ReminderCalendarTable::CALENDAR_LAST_DATE_TIME,
        "BIGINT", "0");
}

inline void ReminderStore::ReminderStoreDataCallBack::UpgradeV7(NativeRdb::RdbStore& store)
{
    AddRdbColum(store, ReminderBaseTable::TABLE_NAME, ReminderBaseTable::TITLE_RESOURCE_ID, "INT", "0");
    AddRdbColum(store, ReminderBaseTable::TABLE_NAME, ReminderBaseTable::CONTENT_RESOURCE_ID, "INT", "0");
    AddRdbColum(store, ReminderBaseTable::TABLE_NAME, ReminderBaseTable::SNOOZE_CONTENT_RESOURCE_ID, "INT", "0");
    AddRdbColum(store, ReminderBaseTable::TABLE_NAME, ReminderBaseTable::EXPIRED_CONTENT_RESOURCE_ID, "INT", "0");
}

inline void ReminderStore::ReminderStoreDataCallBack::UpgradeV8(NativeRdb::RdbStore& store)
{
    AddRdbColum(store, ReminderBaseTable::TABLE_NAME, ReminderBaseTable::RING_CHANNEL, "INT", "0");
}

inline void ReminderStore::ReminderStoreDataCallBack::UpgradeV9(NativeRdb::RdbStore& store)
{
    AddRdbColum(store, ReminderBaseTable::TABLE_NAME, ReminderBaseTable::FORCE_DISTRIBUTED, "TEXT", "false");
    AddRdbColum(store, ReminderBaseTable::TABLE_NAME, ReminderBaseTable::NOT_DISTRIBUTED, "TEXT", "false");
}

inline void ReminderStore::ReminderStoreDataCallBack::UpgradeV10(NativeRdb::RdbStore& store)
{
    CreateStateTable(store);
}

inline void ReminderStore::ReminderStoreDataCallBack::UpgradeV11(NativeRdb::RdbStore& store)
{
    AddRdbColum(store, ReminderTimerTable::TABLE_NAME, ReminderTimerTable::REPEAT_INTERVAL, "BIGINT", "0");
    AddRdbColum(store, ReminderTimerTable::TABLE_NAME, ReminderTimerTable::REPEAT_COUNT, "INTEGER", "0");
    AddRdbColum(store, ReminderTimerTable::TABLE_NAME, ReminderTimerTable::REMAINED_REPEAT_COUNT, "INTEGER", "0");
}

inline void ReminderStore::ReminderStoreDataCallBack::UpgradeV12(NativeRdb::RdbStore& store)
{
    AddRdbColum(store, ReminderBaseTable::TABLE_NAME, ReminderBaseTable::TIME_ZONE_TYPE, "INT", "0");
    AddRdbColum(store, ReminderBaseTable::TABLE_NAME, ReminderBaseTable::NOTIFICATION_REQUEST_PROXY, "TEXT", "''");
}

inline void ReminderStore::ReminderStoreDataCallBack::UpgradeV13(NativeRdb::RdbStore& store)
{
    CreateConfigTable(store);
}

int32_t ReminderStore::ReminderStoreDataCallBack::CreateTable(NativeRdb::RdbStore& store)
{
    std::string createSql = "CREATE TABLE IF NOT EXISTS " + ReminderBaseTable::TABLE_NAME + " ("
        + ReminderBaseTable::ADD_COLUMNS + ")";
    int32_t ret = store.ExecuteSql(createSql);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Create reminder_base table failed:%{public}d", ret);
        return ret;
    }

    createSql = "CREATE TABLE IF NOT EXISTS " + ReminderAlarmTable::TABLE_NAME + " ("
        + ReminderAlarmTable::ADD_COLUMNS + ")";
    ret = store.ExecuteSql(createSql);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Create reminder_alarm table failed:%{public}d", ret);
        return ret;
    }

    createSql = "CREATE TABLE IF NOT EXISTS " + ReminderCalendarTable::TABLE_NAME + " ("
        + ReminderCalendarTable::ADD_COLUMNS + ")";
    ret = store.ExecuteSql(createSql);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Create reminder_calendar table failed:%{public}d", ret);
        return ret;
    }

    createSql = "CREATE TABLE IF NOT EXISTS " + ReminderTimerTable::TABLE_NAME + " ("
        + ReminderTimerTable::ADD_COLUMNS + ")";
    ret = store.ExecuteSql(createSql);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Create reminder_timer table failed:%{public}d", ret);
        return ret;
    }
    return ret;
}

int32_t ReminderStore::ReminderStoreDataCallBack::CreateStateTable(NativeRdb::RdbStore& store)
{
    std::string createSql;
    createSql.append("CREATE TABLE IF NOT EXISTS ").append(ReminderStateTable::TABLE_NAME)
        .append(" (").append(ReminderStateTable::GetCreateColumns()).append(")");
    int32_t ret = store.ExecuteSql(createSql);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Create reminder_state table failed:%{public}d", ret);
    }
    return ret;
}

int32_t ReminderStore::ReminderStoreDataCallBack::CreateConfigTable(NativeRdb::RdbStore& store)
{
    std::string createSql;
    createSql.append("CREATE TABLE IF NOT EXISTS ").append(ReminderConfigTable::TABLE_NAME)
        .append(" (").append(ReminderConfigTable::GetCreateColumns()).append(")");
    int32_t ret = store.ExecuteSql(createSql);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Create reminder_config table failed:%{public}d", ret);
    }
    return ret;
}

int32_t ReminderStore::ReminderStoreDataCallBack::CopyData(NativeRdb::RdbStore& store)
{
    // select old data
    auto reminders = GetOldReminders(store);
    // insert new data
    if (!reminders.empty()) {
        InsertNewReminders(store, reminders);
    }
    // delete old table
    std::string sql = "DELETE FROM " + ReminderTable::TABLE_NAME;
    store.ExecuteSql(sql);
    return NativeRdb::E_OK;
}

std::vector<sptr<ReminderRequest>> ReminderStore::ReminderStoreDataCallBack::GetOldReminders(NativeRdb::RdbStore& store)
{
    std::string sql = "SELECT " + ReminderTable::SELECT_COLUMNS + " FROM "
        + ReminderTable::TABLE_NAME;
    std::vector<sptr<ReminderRequest>> reminders;
    std::vector<std::string> whereArgs;
    auto queryResult = store.QuerySql(sql, whereArgs);
    if (queryResult == nullptr) {
        return reminders;
    }

    while (queryResult->GoToNextRow() == NativeRdb::E_OK) {
        int32_t reminderId;
        int32_t reminderType;
        GetInt32Val(queryResult, ReminderTable::REMINDER_ID, reminderId);
        GetInt32Val(queryResult, ReminderTable::REMINDER_TYPE, reminderType);

        sptr<ReminderRequest> reminderReq = nullptr;
        switch (reminderType) {
            case (static_cast<int32_t>(ReminderRequest::ReminderType::TIMER)): {
                reminderReq = new (std::nothrow) ReminderRequestTimer(reminderId);
                ReminderTimerStrategy::RecoverFromOldVersion(reminderReq, queryResult);
                break;
            }
            case (static_cast<int32_t>(ReminderRequest::ReminderType::CALENDAR)): {
                reminderReq = new (std::nothrow) ReminderRequestCalendar(reminderId);
                ReminderCalendarStrategy::RecoverFromOldVersion(reminderReq, queryResult);
                break;
            }
            case (static_cast<int32_t>(ReminderRequest::ReminderType::ALARM)): {
                reminderReq = new (std::nothrow) ReminderRequestAlarm(reminderId);
                ReminderAlarmStrategy::RecoverFromOldVersion(reminderReq, queryResult);
                break;
            }
            default: {
                break;
            }
        }
        if (reminderReq != nullptr) {
            reminders.push_back(reminderReq);
        }
    }
    return reminders;
}

void ReminderStore::ReminderStoreDataCallBack::InsertNewReminders(NativeRdb::RdbStore& store,
    const std::vector<sptr<ReminderRequest>>& reminders)
{
    for (auto reminder : reminders) {
        int64_t rowId = STATE_FAIL;
        NativeRdb::ValuesBucket baseValues;
        ReminderStrategy::AppendValuesBucket(reminder, baseValues, true);

        store.BeginTransaction();
        // insert reminder_base
        int32_t ret = store.Insert(rowId, ReminderBaseTable::TABLE_NAME, baseValues);
        if (ret != NativeRdb::E_OK) {
            ANSR_LOGE("Insert reminder_base operation failed, result: %{public}d, reminderId=%{public}d.",
                ret, reminder->GetReminderId());
            store.RollBack();
            continue;
        }

        // insert reminder_alarm or reminder_calendar
        NativeRdb::ValuesBucket values;
        rowId = STATE_FAIL;
        switch (reminder->GetReminderType()) {
            case ReminderRequest::ReminderType::CALENDAR:
                ReminderCalendarStrategy::AppendValuesBucket(reminder, values);
                ret = store.Insert(rowId, ReminderCalendarTable::TABLE_NAME, values);
                break;
            case ReminderRequest::ReminderType::ALARM:
                ReminderAlarmStrategy::AppendValuesBucket(reminder, values);
                ret = store.Insert(rowId, ReminderAlarmTable::TABLE_NAME, values);
                break;
            case ReminderRequest::ReminderType::TIMER:
                ReminderTimerStrategy::AppendValuesBucket(reminder, values);
                ret = store.Insert(rowId, ReminderTimerTable::TABLE_NAME, values);
                break;
            default:
                ANSR_LOGE("Insert reminder_base operation failed, unkown type.");
                ret = STATE_FAIL;
                break;
        }
        if (ret != NativeRdb::E_OK) {
            ANSR_LOGE("Insert operation failed, result: %{public}d, reminderId=%{public}d.",
                ret, reminder->GetReminderId());
            store.RollBack();
            continue;
        }
        store.Commit();
        ANSR_LOGD("Insert successfully, reminderId=%{public}d.", reminder->GetReminderId());
    }
}

void ReminderStore::ReminderStoreDataCallBack::AddRdbColum(NativeRdb::RdbStore& store, const std::string& tableName,
    const std::string& columnName, const std::string& columnType, const std::string& defValue)
{
    std::string sqlStr = "";
    sqlStr = "ALTER TABLE " + tableName + " ADD " + columnName + " " + columnType + " DEFAULT " + defValue + ";";
    ANSR_LOGD("AddRdbColum sqlStr = %{public}s", sqlStr.c_str());
    int errorCode = store.ExecuteSql(sqlStr);
    if (errorCode != NativeRdb::E_OK) {
        ANSR_LOGE("AddRdbColum error,errorCode is = %{public}d", errorCode);
    }
}

__attribute__((no_sanitize("cfi"))) int32_t ReminderStore::OpenRdbStore()
{
    if (access(REMINDER_DB_DIR.c_str(), F_OK) != 0) {
        int createDir = mkdir(REMINDER_DB_DIR.c_str(), S_IRWXU);
        if (createDir != 0) {
            ANSR_LOGE("Failed to create directory %{private}s", REMINDER_DB_DIR.c_str());
            return STATE_FAIL;
        }
    }

    std::string dbConfig = REMINDER_DB_DIR + REMINDER_DB_NAME;
    NativeRdb::RdbStoreConfig config(dbConfig);
    config.SetSecurityLevel(NativeRdb::SecurityLevel::S1);

    ReminderStoreDataCallBack rdbDataCallBack;
    int32_t errCode = STATE_FAIL;
    rdbStore_ = NativeRdb::RdbHelper::GetRdbStore(config, REMINDER_RDB_VERSION, rdbDataCallBack, errCode);
    if (rdbStore_ == nullptr) {
        ANSR_LOGE("ReminderStore open fail, errCode %{public}d.", errCode);
        return STATE_FAIL;
    }

    return STATE_OK;
}

__attribute__((no_sanitize("cfi"))) int32_t ReminderStore::Init()
{
    ANSR_LOGD("Reminder store init.");
    std::lock_guard<ffrt::mutex> lock(initMutex_);
    EnsureDbColumnsInitialized();
    if (idleQueue_ == nullptr) {
        idleQueue_ = std::make_shared<ffrt::queue>("ReminderStoreIdle");
    }
    if (OpenRdbStore() != STATE_OK) {
        return STATE_FAIL;
    }
    int32_t ret = InitData();
    if (ret == STATE_OK) {
        PostDelayCloseTaskLocked();
    }
    return ret;
}

bool ReminderStore::EnsureOpen()
{
    std::lock_guard<ffrt::mutex> lock(initMutex_);
    return EnsureOpenLocked();
}

bool ReminderStore::EnsureOpenLocked()
{
    if (rdbStore_ != nullptr) {
        PostDelayCloseTaskLocked();
        return true;
    }
    ANSR_LOGI("Rdb store is closed, reopening on demand.");
    auto startTime = std::chrono::steady_clock::now();
    int32_t ret = OpenRdbStore();
    auto endTime = std::chrono::steady_clock::now();
    auto durationMs = std::chrono::duration_cast<std::chrono::milliseconds>(endTime - startTime).count();
    ANSR_LOGI("Rdb store reopen latency: %{public}lld ms, result: %{public}d",
        static_cast<long long>(durationMs), ret);
    if (ret == STATE_OK) {
        PostDelayCloseTaskLocked();
    }
    return ret == STATE_OK;
}

void ReminderStore::PostDelayCloseTaskLocked()
{
    if (idleQueue_ == nullptr) {
        return;
    }
    if (closeTaskHandle_ != nullptr) {
        ANSR_LOGI("Cancel previous idle close task before resubmitting.");
        idleQueue_->cancel(closeTaskHandle_);
        closeTaskHandle_ = nullptr;
    }
    closeTaskGeneration_++;
    uint64_t myGen = closeTaskGeneration_;
    ANSR_LOGI("Post new idle close task (gen=%{public}llu, delay=%{public}lld us).",
        static_cast<unsigned long long>(myGen),
        static_cast<long long>(IDLE_CLOSE_DELAY_US));
    closeTaskHandle_ = idleQueue_->submit_h([weakThis = weak_from_this(), myGen]() {
        auto self = weakThis.lock();
        if (self == nullptr) {
            return;
        }
        std::lock_guard<ffrt::mutex> lock(self->initMutex_);
        if (myGen != self->closeTaskGeneration_) {
            ANSR_LOGD("Stale idle close task skipped (gen=%{public}llu, current=%{public}llu).",
                static_cast<unsigned long long>(myGen),
                static_cast<unsigned long long>(self->closeTaskGeneration_));
            return;
        }
        self->closeTaskHandle_ = nullptr;
        if (self->rdbStore_ == nullptr) {
            return;
        }
        ANSR_LOGI("Idle timeout reached, closing reminder DB.");
        self->rdbStore_ = nullptr;
    }, ffrt::task_attr().delay(IDLE_CLOSE_DELAY_US));
}

__attribute__((no_sanitize("cfi"))) int32_t ReminderStore::Delete(const int32_t reminderId)
{
    if (!EnsureOpen()) {
        ANSR_LOGE("Rdb store is not available.");
        return STATE_FAIL;
    }
    std::string condition = ReminderBaseTable::REMINDER_ID + " = " + std::to_string(reminderId);
    rdbStore_->BeginTransaction();
    int32_t delRows = STATE_FAIL;
    std::vector<std::string> whereArgs;
    int32_t ret = rdbStore_->Delete(delRows, ReminderBaseTable::TABLE_NAME, condition, whereArgs);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Delete from %{public}s failed, reminderId = %{public}d",
            ReminderBaseTable::TABLE_NAME.c_str(), reminderId);
        rdbStore_->RollBack();
        return STATE_FAIL;
    }
    delRows = STATE_FAIL;
    ret = rdbStore_->Delete(delRows, ReminderAlarmTable::TABLE_NAME, condition, whereArgs);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Delete from %{public}s failed, reminderId = %{public}d",
            ReminderAlarmTable::TABLE_NAME.c_str(), reminderId);
        rdbStore_->RollBack();
        return STATE_FAIL;
    }
    delRows = STATE_FAIL;
    ret = rdbStore_->Delete(delRows, ReminderCalendarTable::TABLE_NAME, condition, whereArgs);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Delete from %{public}s failed, reminderId = %{public}d",
            ReminderCalendarTable::TABLE_NAME.c_str(), reminderId);
        rdbStore_->RollBack();
        return STATE_FAIL;
    }
    delRows = STATE_FAIL;
    ret = rdbStore_->Delete(delRows, ReminderTimerTable::TABLE_NAME, condition, whereArgs);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Delete from %{public}s failed, reminderId = %{public}d",
            ReminderTimerTable::TABLE_NAME.c_str(), reminderId);
        rdbStore_->RollBack();
        return STATE_FAIL;
    }
    rdbStore_->Commit();
    return STATE_OK;
}

__attribute__((no_sanitize("cfi"))) int32_t ReminderStore::Delete(const std::string& pkg, const int32_t userId,
    const int32_t uid)
{
    if (!EnsureOpen()) {
        ANSR_LOGE("Rdb store is not available.");
        return STATE_FAIL;
    }
    std::string assoConditon = "(SELECT " + ReminderBaseTable::REMINDER_ID + " FROM " + ReminderBaseTable::TABLE_NAME
        + " WHERE " + ReminderBaseTable::TABLE_NAME + "." + ReminderBaseTable::PACKAGE_NAME + " = '" + pkg
        + "' AND " + ReminderBaseTable::TABLE_NAME + "." + ReminderBaseTable::USER_ID + " = " + std::to_string(userId);

    std::string baseCondtion = ReminderBaseTable::PACKAGE_NAME + " = '" + pkg + "' AND "
        + ReminderBaseTable::USER_ID + " = " + std::to_string(userId);

    if (uid != -1) {
        assoConditon += " AND " + ReminderBaseTable::TABLE_NAME + "." + ReminderBaseTable::UID
            + " = " + std::to_string(uid);
        baseCondtion += " AND " + ReminderBaseTable::UID + " = " + std::to_string(uid);
    }
    assoConditon += ")";
    return Delete(baseCondtion, assoConditon);
}

__attribute__((no_sanitize("cfi"))) int32_t ReminderStore::DeleteUser(const int32_t userId)
{
    if (!EnsureOpen()) {
        ANSR_LOGE("Rdb store is not available.");
        return STATE_FAIL;
    }
    std::string assoConditon = "(SELECT " + ReminderBaseTable::REMINDER_ID + " FROM " + ReminderBaseTable::TABLE_NAME
        + " WHERE " + ReminderBaseTable::TABLE_NAME + "." + ReminderBaseTable::USER_ID + " = "
        + std::to_string(userId) + ")";

    std::string baseCondtion = ReminderBaseTable::USER_ID + " = " + std::to_string(userId);
    return Delete(baseCondtion, assoConditon);
}

int32_t ReminderStore::UpdateOrInsert(
    const sptr<ReminderRequest>& reminder)
{
    if (!EnsureOpen()) {
        ANSR_LOGE("Rdb store is not available.");
        return STATE_FAIL;
    }
    if (reminder != nullptr && reminder->IsShare()) {
        return STATE_OK;
    }
    if (IsReminderExist(reminder)) {
        return Update(reminder);
    } else {
        return Insert(reminder);
    }
}

int32_t ReminderStore::GetMaxId()
{
    if (!EnsureOpen()) {
        ANSR_LOGE("Rdb store is not available.");
        return STATE_FAIL;
    }
    std::string queryCondition = "SELECT " + ReminderBaseTable::REMINDER_ID
        + " FROM " + ReminderBaseTable::TABLE_NAME + " ORDER BY "
        + ReminderBaseTable::REMINDER_ID + " DESC";
    auto queryResultSet = Query(queryCondition);
    if (queryResultSet == nullptr) {
        ANSR_LOGE("QueryResultSet is null.");
        return STATE_FAIL;
    }
    int32_t resultNum = 0;
    queryResultSet->GetRowCount(resultNum);
    if (resultNum == 0) {
        ANSR_LOGI("QueryResultSet is zero.");
        return STATE_FAIL;
    }
    queryResultSet->GoToNextRow();
    int32_t maxId = STATE_FAIL;
    int32_t result = queryResultSet->GetInt(0, maxId);
    if (result != NativeRdb::E_OK) {
        ANSR_LOGE("Query operation failed, result %{public}d.", result);
    }
    ANSR_LOGD("MaxId: %{public}d.", maxId);
    return maxId;
}

__attribute__((no_sanitize("cfi"))) std::vector<sptr<ReminderRequest>> ReminderStore::GetAllValidReminders()
{
    if (!EnsureOpen()) {
        ANSR_LOGE("Rdb store is not available.");
        return std::vector<sptr<ReminderRequest>>();
    }
    std::string sql = "SELECT " + ReminderBaseTable::SELECT_COLUMNS + " FROM "
        + ReminderBaseTable::TABLE_NAME + " WHERE "
        + ReminderBaseTable::IS_EXPIRED + " = 'false' ORDER BY "
        + ReminderBaseTable::TRIGGER_TIME + " ASC";
    ANSR_LOGD("GetAllValidReminders sql =%{public}s", sql.c_str());
    return GetReminders(sql);
}

__attribute__((no_sanitize("cfi"))) std::vector<sptr<ReminderRequest>> ReminderStore::GetHalfHourReminders()
{
    std::lock_guard<ffrt::mutex> lock(initMutex_);
    if (!EnsureOpenLocked()) {
        ANSR_LOGE("Failed to reopen rdb store for GetHalfHourReminders.");
        return std::vector<sptr<ReminderRequest>>();
    }
    int32_t recoverFailCount = 0;
    int32_t ret = GetConfigValue(RECOVER_FAIL_COUNT_KEY, recoverFailCount);
    if (ret != STATE_OK) {
        recoverFailCount = 0;
    }

    if (recoverFailCount >= MAX_RECOVER_FILE_COUNT) {
        ANSR_LOGE("Data anomaly detected, recover_fail_count=%{public}d, deleting all reminder data", recoverFailCount);
        DeleteAllData();
        SetConfigValue(RECOVER_FAIL_COUNT_KEY, 0);
        return std::vector<sptr<ReminderRequest>>();
    }
    SetConfigValue(RECOVER_FAIL_COUNT_KEY, recoverFailCount + 1);
    ANSR_LOGI("Increment recover_fail_count: %{public}d", recoverFailCount + 1);

    int64_t nowTime = GetCurrentTime();
    std::string sql = "SELECT * FROM " +
        ReminderBaseTable::TABLE_NAME + " WHERE (" +
        ReminderBaseTable::TABLE_NAME + "." + ReminderBaseTable::IS_EXPIRED + " = 'false' AND " +
        ReminderBaseTable::TABLE_NAME + "." + ReminderBaseTable::REMINDER_TYPE + " != 1 AND " +
        ReminderBaseTable::TABLE_NAME + "." + ReminderBaseTable::TRIGGER_TIME + " < " +
        std::to_string(nowTime + DURATION_PRELOAD_TIME) + ") OR " +
        ReminderBaseTable::TABLE_NAME + "." + ReminderBaseTable::REMINDER_ID + " IN " +
        "(SELECT " + ReminderBaseTable::REMINDER_ID + " FROM " + ReminderCalendarTable::TABLE_NAME + " WHERE (" +
        ReminderCalendarTable::TABLE_NAME + "." + ReminderCalendarTable::CALENDAR_DATE_TIME + " <= " +
        std::to_string(nowTime + DURATION_PRELOAD_TIME) + " AND " +
        ReminderCalendarTable::TABLE_NAME + "." + ReminderCalendarTable::CALENDAR_END_DATE_TIME + " >= " +
        std::to_string(nowTime) + ") OR (" + (ReminderCalendarTable::CALENDAR_DATE_TIME) + " < " +
        std::to_string(nowTime + DURATION_PRELOAD_TIME) + " AND " + ReminderCalendarTable::CALENDAR_END_DATE_TIME +
        " = " + ReminderCalendarTable::CALENDAR_DATE_TIME + ")) ORDER BY " +
        ReminderBaseTable::TRIGGER_TIME + " ASC";
    auto reminders = GetReminders(sql);
    SetConfigValue(RECOVER_FAIL_COUNT_KEY, recoverFailCount);
    ANSR_LOGI("Decrement recover_fail_count: %{public}d", recoverFailCount);
    return reminders;
}

void ReminderStore::GetUInt8Val(const std::shared_ptr<NativeRdb::ResultSet>& resultSet,
    const std::string& name, uint8_t& value)
{
    int32_t val;
    GetInt32Val(resultSet, name, val);
    value = static_cast<uint8_t>(val);
}

void ReminderStore::GetUInt16Val(const std::shared_ptr<NativeRdb::ResultSet>& resultSet,
    const std::string& name, uint16_t& value)
{
    int32_t val;
    GetInt32Val(resultSet, name, val);
    value = static_cast<uint16_t>(val);
}

void ReminderStore::GetInt32Val(const std::shared_ptr<NativeRdb::ResultSet>& resultSet,
    const std::string& name, int32_t& value)
{
    value = 0;
    int32_t columnIndex = -1;
    resultSet->GetColumnIndex(name, columnIndex);
    if (columnIndex == -1) {
        ANSR_LOGE("the column %{public}s does not exsit.", name.c_str());
        return;
    }
    resultSet->GetInt(columnIndex, value);
}

void ReminderStore::GetInt64Val(const std::shared_ptr<NativeRdb::ResultSet>& resultSet,
    const std::string& name, int64_t& value)
{
    value = 0;
    int32_t columnIndex = -1;
    resultSet->GetColumnIndex(name, columnIndex);
    if (columnIndex == -1) {
        ANSR_LOGE("the column %{public}s does not exsit.", name.c_str());
        return;
    }
    resultSet->GetLong(columnIndex, value);
}

void ReminderStore::GetUInt64Val(const std::shared_ptr<NativeRdb::ResultSet>& resultSet,
    const std::string& name, uint64_t& value)
{
    int64_t val;
    GetInt64Val(resultSet, name, val);
    value = static_cast<uint64_t>(val);
}

void ReminderStore::GetStringVal(const std::shared_ptr<NativeRdb::ResultSet>& resultSet,
    const std::string& name, std::string& value)
{
    int32_t columnIndex = -1;
    resultSet->GetColumnIndex(name, columnIndex);
    if (columnIndex == -1) {
        ANSR_LOGE("the column %{public}s does not exsit.", name.c_str());
        return;
    }
    resultSet->GetString(columnIndex, value);
}

void ReminderStore::EnsureDbColumnsInitialized()
{
    std::call_once(dbColumnsInitFlag_, []() {
        ReminderTable::InitDbColumns();
        ReminderBaseTable::InitDbColumns();
        ReminderTimerTable::InitDbColumns();
        ReminderAlarmTable::InitDbColumns();
        ReminderCalendarTable::InitDbColumns();
    });
}

__attribute__((no_sanitize("cfi"))) int32_t ReminderStore::InitData()
{
    ANSR_LOGD("Reminder data init.");
    if (rdbStore_ == nullptr) {
        ANSR_LOGE("Rdb store is not initialized.");
        return STATE_FAIL;
    }
    // delete all the reminders which IS_EXPIRED is true.
    std::string deleteCondition = ReminderBaseTable::IS_EXPIRED + " is true";
    DeleteBase(deleteCondition);

    // set all the value of STATE to ReminderRequest::REMINDER_STATUS_INACTIVE
    NativeRdb::ValuesBucket statusValues;
    statusValues.PutInt(ReminderBaseTable::STATE, ReminderRequest::REMINDER_STATUS_INACTIVE);
    int32_t statusChangedRows = STATE_FAIL;
    int32_t ret = rdbStore_->Update(statusChangedRows, ReminderBaseTable::TABLE_NAME, statusValues);
    ANSR_LOGD("Change status to inactive, changed rows: %{public}d.", statusChangedRows);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Init data failed.");
        return STATE_FAIL;
    }
    return STATE_OK;
}

__attribute__((no_sanitize("cfi"))) int32_t ReminderStore::DeleteBase(const std::string& deleteCondition)
{
    if (rdbStore_ == nullptr) {
        ANSR_LOGE("Rdb store is not initialized.");
        return STATE_FAIL;
    }
    int32_t deletedRows = STATE_FAIL;
    std::vector<std::string> whereArgs;
    int32_t ret = rdbStore_->Delete(deletedRows, ReminderBaseTable::TABLE_NAME, deleteCondition, whereArgs);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Delete operation failed, deleteConditon: %{public}s," \
            "result: %{public}d.", deleteCondition.c_str(), ret);
    }
    ANSR_LOGD("Delete operation done, deleteConditon: %{public}s," \
        "deleted rows: %{public}d.", deleteCondition.c_str(), deletedRows);
    return deletedRows;
}

__attribute__((no_sanitize("cfi"))) int32_t ReminderStore::Delete(const std::string& baseCondition,
    const std::string& assoConditon)
{
    if (rdbStore_ == nullptr) {
        ANSR_LOGE("Rdb store is not initialized.");
        return STATE_FAIL;
    }
    rdbStore_->BeginTransaction();
    // delete reminder_calendar
    std::string sql = "DELETE FROM " + ReminderCalendarTable::TABLE_NAME + " WHERE "
        + ReminderCalendarTable::TABLE_NAME + "." + ReminderCalendarTable::REMINDER_ID
        + " IN " + assoConditon;
    int32_t ret = rdbStore_->ExecuteSql(sql);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Delete from %{public}s failed", ReminderCalendarTable::TABLE_NAME.c_str());
        rdbStore_->RollBack();
        return STATE_FAIL;
    }

    // delete reminder_alarm
    sql = "DELETE FROM " + ReminderAlarmTable::TABLE_NAME + " WHERE "
        + ReminderAlarmTable::TABLE_NAME + "." + ReminderAlarmTable::REMINDER_ID
        + " IN " + assoConditon;
    ret = rdbStore_->ExecuteSql(sql);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Delete from %{public}s failed", ReminderCalendarTable::TABLE_NAME.c_str());
        rdbStore_->RollBack();
        return STATE_FAIL;
    }

    // delete reminder_timer
    sql = "DELETE FROM " + ReminderTimerTable::TABLE_NAME + " WHERE "
        + ReminderTimerTable::TABLE_NAME + "." + std::string(ReminderTimerTable::REMINDER_ID)
        + " IN " + assoConditon;
    ret = rdbStore_->ExecuteSql(sql);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Delete from %{public}s failed", ReminderTimerTable::TABLE_NAME.c_str());
        rdbStore_->RollBack();
        return STATE_FAIL;
    }

    // delete reminder_base
    sql = "DELETE FROM " + ReminderBaseTable::TABLE_NAME + " WHERE " + baseCondition;
    ret = rdbStore_->ExecuteSql(sql);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Delete from %{public}s failed", ReminderCalendarTable::TABLE_NAME.c_str());
        rdbStore_->RollBack();
        return STATE_FAIL;
    }
    rdbStore_->Commit();
    return STATE_OK;
}

int32_t ReminderStore::DeleteAllData()
{
    if (rdbStore_ == nullptr) {
        ANSR_LOGE("Rdb store is not initialized.");
        return STATE_FAIL;
    }
    rdbStore_->BeginTransaction();
    // delete reminder_calendar
    std::string sql = "DELETE FROM " + ReminderCalendarTable::TABLE_NAME;
    int32_t ret = rdbStore_->ExecuteSql(sql);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Delete from %{public}s failed", ReminderCalendarTable::TABLE_NAME.c_str());
        rdbStore_->RollBack();
        return STATE_FAIL;
    }

    // delete reminder_alarm
    sql = "DELETE FROM " + ReminderAlarmTable::TABLE_NAME;
    ret = rdbStore_->ExecuteSql(sql);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Delete from %{public}s failed", ReminderAlarmTable::TABLE_NAME.c_str());
        rdbStore_->RollBack();
        return STATE_FAIL;
    }

    // delete reminder_timer
    sql = "DELETE FROM " + ReminderTimerTable::TABLE_NAME;
    ret = rdbStore_->ExecuteSql(sql);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Delete from %{public}s failed", ReminderTimerTable::TABLE_NAME.c_str());
        rdbStore_->RollBack();
        return STATE_FAIL;
    }

    // delete reminder_base
    sql = "DELETE FROM " + ReminderBaseTable::TABLE_NAME;
    ret = rdbStore_->ExecuteSql(sql);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Delete from %{public}s failed", ReminderBaseTable::TABLE_NAME.c_str());
        rdbStore_->RollBack();
        return STATE_FAIL;
    }
    rdbStore_->Commit();
    return STATE_OK;
}

int32_t ReminderStore::Insert(const sptr<ReminderRequest>& reminder)
{
    if (rdbStore_ == nullptr) {
        ANSR_LOGE("Rdb store is not initialized.");
        return STATE_FAIL;
    }
    int64_t rowId = STATE_FAIL;
    NativeRdb::ValuesBucket baseValues;
    ReminderStrategy::AppendValuesBucket(reminder, baseValues);

    rdbStore_->BeginTransaction();
    // insert reminder_base
    int32_t ret = rdbStore_->Insert(rowId, ReminderBaseTable::TABLE_NAME, baseValues);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Insert reminder_base operation failed, result: %{public}d, reminderId=%{public}d.",
            ret, reminder->GetReminderId());
        rdbStore_->RollBack();
        return STATE_FAIL;
    }

    // insert reminder_alarm or reminder_calendar
    NativeRdb::ValuesBucket values;
    rowId = STATE_FAIL;
    switch (reminder->GetReminderType()) {
        case ReminderRequest::ReminderType::CALENDAR: {
            ReminderCalendarStrategy::AppendValuesBucket(reminder, values);
            ret = rdbStore_->Insert(rowId, ReminderCalendarTable::TABLE_NAME, values);
            break;
        }
        case ReminderRequest::ReminderType::ALARM: {
            ReminderAlarmStrategy::AppendValuesBucket(reminder, values);
            ret = rdbStore_->Insert(rowId, ReminderAlarmTable::TABLE_NAME, values);
            break;
        }
        case ReminderRequest::ReminderType::TIMER: {
            ReminderTimerStrategy::AppendValuesBucket(reminder, values);
            ret = rdbStore_->Insert(rowId, ReminderTimerTable::TABLE_NAME, values);
            break;
        }
        default: {
            ANSR_LOGE("Insert reminder_base operation failed, unkown type.");
            ret = STATE_FAIL;
            break;
        }
    }
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Insert operation failed, result: %{public}d, reminderId=%{public}d.",
            ret, reminder->GetReminderId());
        rdbStore_->RollBack();
        return STATE_FAIL;
    }
    rdbStore_->Commit();
    ANSR_LOGD("Insert successfully, reminderId=%{public}d.", reminder->GetReminderId());
    return STATE_OK;
}

int32_t ReminderStore::Update(
    const sptr<ReminderRequest>& reminder)
{
    if (rdbStore_ == nullptr) {
        ANSR_LOGE("Rdb store is not initialized.");
        return STATE_FAIL;
    }
    int32_t rowId = STATE_FAIL;
    NativeRdb::ValuesBucket baseValues;
    ReminderStrategy::AppendValuesBucket(reminder, baseValues);

    std::string updateCondition = ReminderBaseTable::REMINDER_ID
        + " = " + std::to_string(reminder->GetReminderId());

    rdbStore_->BeginTransaction();
    // update reminder_base
    std::vector<std::string> whereArgs;
    int32_t ret = rdbStore_->Update(rowId, ReminderBaseTable::TABLE_NAME, baseValues, updateCondition, whereArgs);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Update reminder_base operation failed, result: %{public}d, reminderId=%{public}d.",
            ret, reminder->GetReminderId());
        rdbStore_->RollBack();
        return STATE_FAIL;
    }

    // update reminder_alarm or reminder_calendar
    NativeRdb::ValuesBucket values;
    rowId = STATE_FAIL;
    switch (reminder->GetReminderType()) {
        case ReminderRequest::ReminderType::CALENDAR:
            ReminderCalendarStrategy::AppendValuesBucket(reminder, values);
            ret = rdbStore_->Update(rowId, ReminderCalendarTable::TABLE_NAME, values, updateCondition, whereArgs);
            break;
        case ReminderRequest::ReminderType::ALARM:
            ReminderAlarmStrategy::AppendValuesBucket(reminder, values);
            ret = rdbStore_->Update(rowId, ReminderAlarmTable::TABLE_NAME, values, updateCondition, whereArgs);
            break;
        case ReminderRequest::ReminderType::TIMER:
            ReminderTimerStrategy::AppendValuesBucket(reminder, values);
            ret = rdbStore_->Update(rowId, ReminderTimerTable::TABLE_NAME, values, updateCondition, whereArgs);
            break;
        default:
            ANSR_LOGE("Insert reminder_base operation failed, unkown type.");
            ret = STATE_FAIL;
            break;
    }
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Update operation failed, result: %{public}d, reminderId=%{public}d.",
            ret, reminder->GetReminderId());
        rdbStore_->RollBack();
        return STATE_FAIL;
    }
    rdbStore_->Commit();
    ANSR_LOGD("Update successfully, reminderId=%{public}d.", reminder->GetReminderId());
    return STATE_OK;
}

bool ReminderStore::IsReminderExist(const sptr<ReminderRequest>& reminder)
{
    if (rdbStore_ == nullptr) {
        ANSR_LOGE("Rdb store is not initialized.");
        return false;
    }
    NativeRdb::AbsRdbPredicates absRdbPredicates(ReminderBaseTable::TABLE_NAME);
    absRdbPredicates.EqualTo(ReminderBaseTable::REMINDER_ID, std::to_string(reminder->GetReminderId()));
    auto queryResultSet = rdbStore_->Query(absRdbPredicates, std::vector<std::string>());
    if (queryResultSet == nullptr) {
        ANSR_LOGE("QueryResultSet is null.");
        return false;
    }
    int32_t resultNum;
    queryResultSet->GetRowCount(resultNum);
    return resultNum != 0;
}

bool ReminderStore::IsReminderExist(const int32_t reminderId, const int32_t uid)
{
    if (!EnsureOpen()) {
        ANSR_LOGE("Rdb store is not available.");
        return false;
    }
    NativeRdb::AbsRdbPredicates absRdbPredicates(ReminderBaseTable::TABLE_NAME);
    absRdbPredicates.EqualTo(ReminderBaseTable::REMINDER_ID, std::to_string(reminderId));
    absRdbPredicates.EqualTo(ReminderBaseTable::CREATOR_UID, std::to_string(uid));
    if (rdbStore_ == nullptr) {
        ANSR_LOGE("Rdb store is not initialized.");
        return false;
    }
    auto queryResultSet = rdbStore_->Query(absRdbPredicates, std::vector<std::string>());
    if (queryResultSet == nullptr) {
        ANSR_LOGE("QueryResultSet is null.");
        return false;
    }
    int32_t resultNum;
    queryResultSet->GetRowCount(resultNum);
    return resultNum != 0;
}

std::vector<sptr<ReminderRequest>> ReminderStore::GetReminders(const std::string& queryCondition)
{
    std::vector<sptr<ReminderRequest>> reminders;
    if (rdbStore_ == nullptr) {
        ANSR_LOGE("Rdb store is not initialized.");
        return reminders;
    }
    auto queryResultSet = Query(queryCondition);
    if (queryResultSet == nullptr) {
        return reminders;
    }
    while (queryResultSet->GoToNextRow() == NativeRdb::E_OK) {
        sptr<ReminderRequest> reminder = BuildReminder(queryResultSet);
        if (reminder != nullptr) {
            reminders.push_back(reminder);
        }
    }
    ANSR_LOGD("Size=%{public}zu", reminders.size());
    return reminders;
}

sptr<ReminderRequest> ReminderStore::BuildReminder(const std::shared_ptr<NativeRdb::ResultSet>& resultBase)
{
    int32_t reminderId;
    int32_t reminderType;
    GetInt32Val(resultBase, ReminderBaseTable::REMINDER_ID, reminderId);
    GetInt32Val(resultBase, ReminderBaseTable::REMINDER_TYPE, reminderType);

    sptr<ReminderRequest> reminder = nullptr;
    std::shared_ptr<NativeRdb::ResultSet> resultSet;
    switch (reminderType) {
        case (static_cast<int32_t>(ReminderRequest::ReminderType::TIMER)): {
            reminder = new (std::nothrow) ReminderRequestTimer(reminderId);
            resultSet = Query(ReminderTimerTable::TABLE_NAME, ReminderTimerTable::SELECT_COLUMNS, reminderId);
            ReminderTimerStrategy::RecoverFromDb(reminder, resultBase, resultSet);
            break;
        }
        case (static_cast<int32_t>(ReminderRequest::ReminderType::CALENDAR)): {
            reminder = new (std::nothrow) ReminderRequestCalendar(reminderId);
            resultSet = Query(ReminderCalendarTable::TABLE_NAME, ReminderCalendarTable::SELECT_COLUMNS, reminderId);
            ReminderCalendarStrategy::RecoverFromDb(reminder, resultBase, resultSet);
            break;
        }
        case (static_cast<int32_t>(ReminderRequest::ReminderType::ALARM)): {
            reminder = new (std::nothrow) ReminderRequestAlarm(reminderId);
            resultSet = Query(ReminderAlarmTable::TABLE_NAME, ReminderAlarmTable::SELECT_COLUMNS, reminderId);
            ReminderAlarmStrategy::RecoverFromDb(reminder, resultBase, resultSet);
            break;
        }
        default: {
            ANSR_LOGE("ReminderType from database is error, reminderType %{public}d.", reminderType);
            break;
        }
    }
    if (reminder == nullptr) {
        ANSR_LOGW("BuildReminder fail.");
    }
    return reminder;
}

std::shared_ptr<NativeRdb::ResultSet> ReminderStore::Query(const std::string& tableName, const std::string& colums,
    const int32_t reminderId)
{
    if (rdbStore_ == nullptr) {
        ANSR_LOGE("Rdb store is not initialized.");
        return nullptr;
    }
    std::string queryCondition = "SELECT " + colums + " FROM " + tableName
        + " WHERE " + ReminderBaseTable::REMINDER_ID + " = " + std::to_string(reminderId);
    auto queryResultSet = Query(queryCondition);
    if (queryResultSet == nullptr) {
        return nullptr;
    }
    int32_t resultNum = 0;
    queryResultSet->GetRowCount(resultNum);
    if (resultNum == 0) {
        return nullptr;
    }
    queryResultSet->GoToNextRow();
    return queryResultSet;
}

std::shared_ptr<NativeRdb::ResultSet> ReminderStore::Query(const std::string& queryCondition) const
{
    if (rdbStore_ == nullptr) {
        ANSR_LOGE("Rdb store is not initialized.");
        return nullptr;
    }
    std::vector<std::string> whereArgs;
    return rdbStore_->QuerySql(queryCondition, whereArgs);
}

int32_t ReminderStore::QueryActiveReminderCount()
{
    if (!EnsureOpen()) {
        ANSR_LOGE("Rdb store is not available.");
        return 0;
    }
    std::string queryCondition = "SELECT * FROM ";
    queryCondition.append(ReminderBaseTable::TABLE_NAME).append(" WHERE ").append(ReminderBaseTable::IS_EXPIRED)
        .append(" = 'false' AND ").append(ReminderTable::REMINDER_TYPE).append(" != 1");
    std::vector<std::string> whereArgs;
    auto resultSet = rdbStore_->QuerySql(queryCondition, whereArgs);
    if (resultSet == nullptr) {
        ANSR_LOGE("QuerySql failed");
        return 0;
    }
    int32_t baseTableNum = 0;
    resultSet->GetRowCount(baseTableNum);

    queryCondition = "SELECT * FROM ";
    int64_t nowTime = GetCurrentTime();
    queryCondition.append(ReminderCalendarTable::TABLE_NAME).append(" WHERE (")
        .append(ReminderCalendarTable::CALENDAR_DATE_TIME).append(" < ").append(std::to_string(nowTime)).append(" AND ")
        .append(ReminderCalendarTable::CALENDAR_END_DATE_TIME)
        .append(" > ").append(std::to_string(nowTime)).append(" ) OR ")
        .append(ReminderCalendarTable::CALENDAR_DATE_TIME).append("> ").append(std::to_string(nowTime)).append(" OR (")
        .append(ReminderCalendarTable::CALENDAR_DATE_TIME).append("< ").append(std::to_string(nowTime)).append(" AND ")
        .append(ReminderCalendarTable::CALENDAR_DATE_TIME).append(" = ")
        .append(ReminderCalendarTable::CALENDAR_END_DATE_TIME).append(")");
    resultSet = rdbStore_->QuerySql(queryCondition, whereArgs);
    if (resultSet == nullptr) {
        ANSR_LOGE("QuerySql failed");
        return 0;
    }
    int32_t calenderTableNum = 0;
    resultSet->GetRowCount(calenderTableNum);
    return baseTableNum + calenderTableNum;
}

int32_t ReminderStore::InsertState(const int32_t uid, const ReminderState& state)
{
    if (!EnsureOpen()) {
        ANSR_LOGE("Rdb store is not available.");
        return STATE_FAIL;
    }
    int64_t timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    int64_t rowId = STATE_FAIL;
    NativeRdb::ValuesBucket values;
    values.PutInt(ReminderStateTable::REMINDER_ID, state.reminderId_);
    values.PutInt(ReminderStateTable::ACTION_BUTTON_TYPE, static_cast<int32_t>(state.buttonType_));
    values.PutInt(ReminderStateTable::UID, uid);
    values.PutString(ReminderStateTable::IS_RESEND, state.isResend_ ? "true" : "false");
    values.PutLong(ReminderStateTable::TIMESTAMP, timestamp);

    int32_t ret = rdbStore_->Insert(rowId, ReminderStateTable::TABLE_NAME, values);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Insert reminder_state operation failed[%{public}d]", ret);
    }
    return ret;
}

int32_t ReminderStore::DeleteState(const int32_t uid, const int64_t timestamp)
{
    if (!EnsureOpen()) {
        ANSR_LOGE("Rdb store is not available.");
        return STATE_FAIL;
    }
    std::string condition;
    if (timestamp != 0) {
        condition.append(ReminderStateTable::TIMESTAMP).append(" < ").append(std::to_string(timestamp));
    } else {
        condition.append(ReminderStateTable::UID).append(" = ").append(std::to_string(uid));
    }
    int32_t delRows = STATE_FAIL;
    std::vector<std::string> whereArgs;
    int32_t ret = rdbStore_->Delete(delRows, ReminderStateTable::TABLE_NAME, condition, whereArgs);
    if (ret != NativeRdb::E_OK) {
        ANSR_LOGE("Delete from reminder_state failed[%{public}d]", ret);
    }
    return ret;
}

std::vector<ReminderState> ReminderStore::QueryState(const int32_t uid)
{
    std::vector<ReminderState> states;
    if (!EnsureOpen()) {
        ANSR_LOGE("Rdb store is not available.");
        return states;
    }
    std::string querySql;
    querySql.append("SELECT * FROM ").append(ReminderStateTable::TABLE_NAME);
    querySql.append(" WHERE ");
    querySql.append(ReminderStateTable::UID).append(" = ").append(std::to_string(uid));
    std::vector<std::string> whereArgs;
    auto resultSet = rdbStore_->QuerySql(querySql, whereArgs);
    if (resultSet == nullptr) {
        return states;
    }
    while (resultSet->GoToNextRow() == NativeRdb::E_OK) {
        ReminderState state;
        GetInt32Val(resultSet, ReminderStateTable::REMINDER_ID, state.reminderId_);
        int32_t buttonType = static_cast<int32_t>(ReminderRequest::ActionButtonType::CLOSE);
        GetInt32Val(resultSet, ReminderStateTable::ACTION_BUTTON_TYPE, buttonType);
        state.buttonType_ = static_cast<ReminderRequest::ActionButtonType>(buttonType);
        std::string isResend;
        GetStringVal(resultSet, ReminderStateTable::IS_RESEND, isResend);
        state.isResend_ = isResend == "true" ? true : false;
        states.push_back(state);
    }
    return states;
}

int32_t ReminderStore::GetConfigValue(const std::string& key, int32_t& value)
{
    if (rdbStore_ == nullptr) {
        ANSR_LOGE("Rdb store is not initialized.");
        return STATE_FAIL;
    }
    std::string querySql("SELECT ");
    querySql.append(ReminderConfigTable::VALUE).append(" FROM ").append(ReminderConfigTable::TABLE_NAME)
        .append(" WHERE ").append(ReminderConfigTable::KEY).append(" = '").append(key).append("'");
    std::vector<std::string> whereArgs;
    auto resultSet = rdbStore_->QuerySql(querySql, whereArgs);
    if (resultSet == nullptr) {
        ANSR_LOGW("Query config value failed, key=%{public}s", key.c_str());
        return STATE_FAIL;
    }
    int32_t resultNum = 0;
    resultSet->GetRowCount(resultNum);
    if (resultNum == 0) {
        ANSR_LOGD("Config key not found: %{public}s", key.c_str());
        resultSet->Close();
        return STATE_FAIL;
    }
    if (resultSet->GoToNextRow() != NativeRdb::E_OK) {
        ANSR_LOGE("Failed to get config value for key=%{public}s", key.c_str());
        resultSet->Close();
        return STATE_FAIL;
    }
    std::string valueStr;
    int32_t columnIndex = -1;
    resultSet->GetColumnIndex(ReminderConfigTable::VALUE, columnIndex);
    if (columnIndex == -1) {
        ANSR_LOGE("Column value not found");
        resultSet->Close();
        return STATE_FAIL;
    }
    resultSet->GetString(columnIndex, valueStr);
    value = ReminderRequest::StringToInt(valueStr);
    resultSet->Close();
    return STATE_OK;
}

int32_t ReminderStore::SetConfigValue(const std::string& key, int32_t value)
{
    if (rdbStore_ == nullptr) {
        ANSR_LOGE("Rdb store is not initialized.");
        return STATE_FAIL;
    }
    std::string querySql("SELECT * FROM ");
    querySql.append(ReminderConfigTable::TABLE_NAME).append(" WHERE ").append(ReminderConfigTable::KEY)
        .append(" = '").append(key).append("'");
    std::vector<std::string> whereArgs;
    auto resultSet = rdbStore_->QuerySql(querySql, whereArgs);
    if (resultSet == nullptr) {
        ANSR_LOGE("Query config failed");
        return STATE_FAIL;
    }
    int32_t resultNum = 0;
    resultSet->GetRowCount(resultNum);
    resultSet->Close();

    NativeRdb::ValuesBucket values;
    values.PutString(ReminderConfigTable::KEY, key);
    values.PutString(ReminderConfigTable::VALUE, std::to_string(value));

    int32_t ret = STATE_FAIL;
    if (resultNum == 0) {
        int64_t rowId = STATE_FAIL;
        ret = rdbStore_->Insert(rowId, ReminderConfigTable::TABLE_NAME, values);
        if (ret != NativeRdb::E_OK) {
            ANSR_LOGE("Insert config failed, key=%{public}s, value=%{public}d", key.c_str(), value);
            return STATE_FAIL;
        }
    } else {
        int32_t rowId = STATE_FAIL;
        std::string condition = std::string(ReminderConfigTable::KEY) + " = '" + key + "'";
        ret = rdbStore_->Update(rowId, ReminderConfigTable::TABLE_NAME, values, condition, whereArgs);
        if (ret != NativeRdb::E_OK) {
            ANSR_LOGE("Update config failed, key=%{public}s, value=%{public}d", key.c_str(), value);
            return STATE_FAIL;
        }
    }
    return STATE_OK;
}
}  // namespace Notification
}  // namespace OHOS
