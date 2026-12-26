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

#ifndef ANS_NOTIFICATION_RDB_STORE_WRAPPER_H
#define ANS_NOTIFICATION_RDB_STORE_WRAPPER_H

#include <cstdint>
#include <memory>
#include <string>
#include <set>
#include <unordered_map>
#include <vector>
#include "ffrt.h"
#include "notification_rdb_config.h"
#include "notification_rdb_event_handler_type.h"
#include "notification_rdb_hook.h"
#include "notification_rdb_hook_mgr.h"

namespace OHOS {
namespace NativeRdb {
class RdbStore;
class AbsSharedResultSet;
class AbsRdbPredicates;
class RdbStoreConfig;
} // namespace NativeRdb
namespace Notification::Infra {

const std::string NOTIFICATION_STATISTICS_TABLENAME = "notification_statistics";

struct StatisticsWrapperInfo {
    int64_t notificationTime {0};
    std::string bundleName {""};
    int32_t uid {0};
    std::string type {""};
};

/**
 * @class NtfRdbStoreWrapper
 * @brief Notification RDB adapter that provides key-value style operations on top of NativeRdb.
 *
 * The wrapper maintains a default table and may create per-user tables for specific user ids.
 * Reads and deletes may operate on multiple tables depending on the user id.
 *
 * The idle release timer captures a weak reference to the wrapper, so a timer callback can
 * never touch an object that is already being destroyed.
 */
class NtfRdbStoreWrapper : public std::enable_shared_from_this<NtfRdbStoreWrapper> {
public:
    /**
     * @brief Construct the wrapper.
     * @param config Database configuration.
     * @param hooks Callback hooks for upgrade migration, error reporting, and metrics.
     * @param eventHandlerTypes Enabled RDB open/upgrade handlers.
     */
    NtfRdbStoreWrapper(const NotificationRdbConfig& config, const NtfRdbHook &hooks,
        const std::set<RdbEventHandlerType> &eventHandlerTypes);

    ~NtfRdbStoreWrapper();

    /** @brief Create/open the RDB store and cache existing table names. */
    int32_t Init();

    /** @brief Close and delete the underlying database file. */
    int32_t Destroy();

    /**
     * @brief Release the resident store handle when it has been idle long enough.
     *
     * The database file is kept intact; the store is reopened transparently by the
     * next operation. Safe to call from a timer: it never waits for an in-flight
     * operation (returns E_ERROR when the store is busy).
     *
     * @param idleMs Minimum idle time in milliseconds; <= 0 means release immediately.
     * @return Returns E_OK when the store is (already) closed, others when it stays open.
     */
    int32_t ReleaseIfIdle(int64_t idleMs);

    /** @brief Whether the underlying store handle is currently open. */
    bool IsStoreOpen() const;

    /**
     * @brief Insert statistics data in DB.
     * @param struct StatisticsInfo
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t InsertStatisticsData(const int32_t userId, const struct StatisticsWrapperInfo &info);

    /**
     * @brief Clean exper batch data in DB.
     * @param nullptr.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t CleanExperData(const int32_t userId);

    int32_t DeleteStatisticsByBundle(const int32_t userId, const std::string &bundleName, int32_t packageId);

    /**
     * @brief Timer Clean 9 day batch data in DB.
     * @param vector userid.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t CleanExperDataTimer(const std::vector<int32_t> &userIds);

    /**
     * @brief Query last 7 days data in DB.
     * @param vector packageId, vector StatisticsWrapperInfo
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t QueryStatisticsInfosByBundle(const int32_t bundleUid, const int32_t userId, const int64_t beginTime,
        int32_t &totalCount, int64_t &lastTime);

    int32_t GetStatisticsInfos(const int64_t lastTimeMs,
        const int32_t bundleUid, const std::string &tableName, int32_t &totalCount, int64_t &lastTime);

    int32_t CleanExpertotal(const int32_t total, const std::string &tableName);

    int32_t DropStatisticsTable(const int32_t userId);

    /**
     * @brief Update notificationTime data in DB.
     * @param offset MS .
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t UpdateStatisticsTimeStamp(const int32_t userId, int64_t offsetMs);

    /** @brief Insert or replace a string value by key. */
    int32_t InsertData(const std::string &key, const std::string &value, const int32_t &userId = -1);

    /** @brief Insert or replace a blob value by key. */
    int32_t InsertData(const std::string &key, const std::vector<uint8_t> &value, const int32_t &userId = -1);

    /** @brief Batch insert key-value pairs (empty input is treated as success). */
    int32_t InsertBatchData(const std::unordered_map<std::string, std::string> &values,
        const int32_t &userId = -1);

    /** @brief Delete a record by key (may try more than one table depending on userId). */
    int32_t DeleteData(const std::string &key, const int32_t &userId = -1);

    /** @brief Batch delete keys (may try more than one table depending on userId). */
    int32_t DeleteBatchData(const std::vector<std::string> &keys, const int32_t userId = -1);

    /** @brief Query a string value by key (may fall back across tables depending on userId). */
    int32_t QueryData(const std::string &key, std::string &value, const int32_t &userId = -1);

    /** @brief Query a blob value by key (may fall back across tables depending on userId). */
    int32_t QueryData(const std::string &key, std::vector<uint8_t> &value, const int32_t &userId = -1);

    /** @brief Query all records whose key begins with the given prefix. */
    int32_t QueryDataBeginWithKey(const std::string &key,
        std::unordered_map<std::string, std::string> &values, const int32_t &userId = -1);

    /** @brief Query all records whose key contains the given substring. */
    int32_t QueryDataContainsWithKey(const std::string &key,
        std::unordered_map<std::string, std::string> &values, const int32_t &userId = -1);

    /** @brief Query all key-value records. */
    int32_t QueryAllData(std::unordered_map<std::string, std::string> &values, const int32_t &userId = -1);

    /** @brief Query records whose keys are in the given key list (batched IN query). */
    int32_t QueryDataInKeys(const std::vector<std::string> &keys,
        std::unordered_map<std::string, std::string> &values, const int32_t &userId = -1);

    /** @brief Query bundle enabled-notification keys filtered by VALUE IN ('1','3'). */
    int32_t QueryEnabledBundles(std::unordered_map<std::string, std::string> &values, const int32_t &userId = -1);

    /** @brief Drop a per-user table and update the internal created-table cache. */
    int32_t DropUserTable(const int32_t userId);
private:
    /** @brief Create the NativeRdb store instance if not already created. */
    int32_t InitRdbStore();

    /**
     * @brief Reopen the store on demand and refresh the last-used timestamp.
     * Caller must hold rdbStorePtrMutex_.
     */
    bool EnsureRdbStoreLocked();

    /** @brief Refresh the last-used timestamp. Caller must hold rdbStorePtrMutex_. */
    void TouchStoreLocked();

    /** @brief Arm the one-shot idle release timer when enabled and not armed yet. */
    void ScheduleIdleRelease();

    /** @brief Cancel a pending idle release timer. */
    void CancelIdleRelease();

    /** @brief Timer body: release the store when idle, otherwise keep watching. */
    void HandleIdleRelease(int64_t idleMs);

    /** @brief Monotonic time in milliseconds. */
    static int64_t NowMs();

    /** @brief Populate createdTables_ from sqlite_master. */
    int32_t InitCreatedTables();

    /** @brief Drop legacy per-user statistics tables whose userId is in (0, 100). */
    void CleanLegacyStatisticsTables(std::set<std::string> &tableNames);

    /**
     * @brief Build the list of tables that should be operated for the given user id.
     * Callers must reopen the store (so that createdTables_ is populated) before calling this,
     * otherwise the per-user table is missing from the returned list.
     */
    std::vector<std::string> GenerateOperatedTables(const int32_t &userId);

    /** @brief Resolve the actual table name for a user (create it if needed). */
    int32_t GetUserTableName(const int32_t &userId, std::string &tableName);

    /** @brief Resolve the statistics table name for a user (create it if needed). */
    int32_t GetUserStatisticTableName(const int32_t &userId, std::string &tableName);

    /** @brief Try to restore the store when corruption is detected. */
    int32_t RestoreForMasterSlaver();

    /** @brief Full recovery by destroying and reinitializing the store (guarded by isRecovering_). */
    void RecoverDatabase();

    /** @brief Delete one key from a specific table. */
    int32_t DeleteData(const std::string &tableName, const std::string &key, int32_t rowId);

    /** @brief Query a string value from a specific table. */
    int32_t QueryData(const std::string tableName, const std::string key, std::string &value);

    /** @brief Query a blob value from a specific table. */
    int32_t QueryData(const std::string tableName, const std::string key, std::vector<uint8_t> &value);

    /** @brief Query key-value pairs whose key begins with the given prefix from a specific table. */
    int32_t QueryDataBeginWithKey(const std::string tableName, const std::string key,
        std::unordered_map<std::string, std::string> &values);

    /** @brief Query key-value pairs whose key contains the given substring from a specific table. */
    int32_t QueryDataContainsWithKey(const std::string tableName, const std::string key,
        std::unordered_map<std::string, std::string> &values);

    /** @brief Query all key-value pairs from a specific table. */
    int32_t QueryAllData(const std::string tableName, std::unordered_map<std::string, std::string> &datas);

    /** @brief Query records whose keys are in the given batched key list from a specific table. */
    int32_t QueryDataInKeysFromTable(const std::vector<std::vector<std::string>> &batchKeys,
        const std::string &tableName, std::unordered_map<std::string, std::string> &values);

    /** @brief Query enabled-notification keys from a specific table. */
    int32_t QueryEnabledBundlesFromTable(const std::string &tableName,
        std::unordered_map<std::string, std::string> &values);

    /** @brief Split a key list into fixed-size batches for IN(...) predicates. */
    std::vector<std::vector<std::string>> SplitKeysIntoBatches(
        const std::vector<std::string>& keys, size_t batchSize) const;

    /** @brief Delete batched keys from a specific table. */
    int32_t DeleteFromTable(
        const std::vector<std::vector<std::string>>& batchKeys,
        const std::string& tableName) const;

    template<typename Func>
    /** @brief Execute an insert function with corruption detection and error reporting. */
    int32_t InsertDataWithErrorHandling(const int32_t userId, Func insertFunc, bool isBatchMode,
        const int32_t sceneId, const int32_t branchId);
    
    template<typename Func>
    /** @brief Execute an insert function with corruption detection and error reporting. */
    int32_t InsertStatisticsDataWithErrorHandling(const int32_t userId, Func insertFunc, bool isBatchMode,
        const int32_t sceneId, const int32_t branchId);

    template<typename Func>
    /** @brief Execute a query function across multiple tables with corruption detection. */
    int32_t QueryMultiTablesWithErrorHandling(const int32_t userId, Func queryFunc, bool isSingleValueMode);

    /** @brief Execute a query and return status. */
    int32_t ExecuteQuery(const std::string& tableName, NativeRdb::AbsRdbPredicates& predicates,
        std::shared_ptr<NativeRdb::AbsSharedResultSet>& resultSet);

    /** @brief Validate the first row exists and report errors consistently. */
    int32_t CheckFirstRow(std::shared_ptr<NativeRdb::AbsSharedResultSet> resultSet, const std::string& tableName,
        const std::string& key, int32_t sceneId, int32_t branchId);

    /** @brief Extract a string value from the current row and close the result set. */
    int32_t ExtractStringValue(std::shared_ptr<NativeRdb::AbsSharedResultSet> resultSet, const std::string& tableName,
        std::string& value, int32_t sceneId, int32_t branchId);

    /** @brief Extract a blob value from the current row and close the result set. */
    int32_t ExtractBlobValue(std::shared_ptr<NativeRdb::AbsSharedResultSet> resultSet, const std::string& tableName,
        std::vector<uint8_t>& value, int32_t sceneId, int32_t branchId);

    /** @brief Extract all key-value pairs from the result set into a map and close it. */
    int32_t ExtractMapValues(std::shared_ptr<NativeRdb::AbsSharedResultSet> resultSet, const std::string& tableName,
        std::unordered_map<std::string, std::string>& values, int32_t sceneId, int32_t branchId);

    template<typename Func>
    /** @brief Execute a delete function with corruption detection and error reporting. */
    int32_t DeleteDataWithErrorHandling(const int32_t userId, Func deleteFunc, bool isBatchMode,
        const int32_t sceneId, const int32_t branchId);

private:
    /** Database configuration used to open and manage the store. */
    NotificationRdbConfig notificationRdbConfig_;

    /** Hook manager for upgrade migration, failure reporting, and size metrics. */
    std::shared_ptr<NtfRdbHookMgr> hookMgr_{nullptr};

    /** Enabled handler types used when opening the RdbStore. */
    std::set<RdbEventHandlerType> eventHandlerTypes_;

    /** Protects rdbStore_ creation and all direct store operations. */
    mutable ffrt::mutex rdbStorePtrMutex_;

    /** NativeRdb store instance (lazily created). */
    std::shared_ptr<NativeRdb::RdbStore> rdbStore_;

    /** Protects createdTables_. */
    mutable ffrt::mutex createdTableMutex_;

    /** Cache of created table names to avoid redundant CREATE TABLE operations. */
    std::set<std::string> createdTables_;

    /** Guard flag indicating that a recovery flow is in progress. */
    std::atomic<bool> isRecovering_{false};

    /** Last time the store was used, in monotonic milliseconds (0 means closed). Guarded by rdbStorePtrMutex_. */
    int64_t lastUsedTimeMs_ {0};

    /** Protects idleReleaseHandle_. */
    ffrt::mutex idleReleaseMutex_;

    /** Pending one-shot idle release task, null when not armed. */
    ffrt_task_handle_t idleReleaseHandle_ {nullptr};
};
} // namespace Notification::Infra
} // namespace OHOS
#endif // ANS_NOTIFICATION_RDB_STORE_WRAPPER_H