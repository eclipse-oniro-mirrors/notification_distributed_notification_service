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

#include "lease_store/preferences_lease_store.h"

#include <algorithm>
#include <cstdint>
#include <utility>

#include "ans_log_wrapper.h"
#include "json_dump.h"
#include "notification_preferences.h"
#include "preferences_constant.h"
#include "rdb_errno.h"

namespace OHOS {
namespace Notification {
namespace {
constexpr const char* KEY_UID = "uid";
constexpr const char* KEY_PID = "pid";
constexpr const char* KEY_BUNDLE_NAME = "bundleName";
constexpr const char* KEY_USER_ID = "userId";
constexpr const char* KEY_PROCESS_TYPE = "processType";

/**
 * @brief Reads an optional integer field of a persisted record; stored data, JSON int, above min.
 */
bool ReadInt32Field(const nlohmann::json& item, const char* key, int64_t min, int32_t& out)
{
    if (!item.contains(key)) {
        out = -1;
        return min <= -1;
    }
    if (!item[key].is_number_integer()) {
        return false;
    }
    int64_t value = item[key].get<int64_t>();
    if (value < min || value > INT32_MAX) {
        return false;
    }
    out = static_cast<int32_t>(value);
    return true;
}

void MergeLeaseRecords(std::vector<Domain::LeaseRecord>& base, const std::vector<Domain::LeaseRecord>& extra)
{
    for (const auto& record : extra) {
        auto it = std::find_if(base.begin(), base.end(), [&record](const Domain::LeaseRecord& current) {
            return current.uid == record.uid && current.pid == record.pid;
        });
        if (it == base.end()) {
            base.emplace_back(record);
        } else {
            *it = record;
        }
    }
}
} // namespace

PreferencesLeaseStore::PreferencesLeaseStore(std::string key) : key_(std::move(key))
{
}

bool PreferencesLeaseStore::Save(const std::vector<Domain::LeaseRecord>& records)
{
    std::vector<Domain::LeaseRecord> recordsToSave = records;
    if (!loadOk_) {
        // The stored set has not been read: never replace it blindly, a read failure must not wipe
        // the records a crash left; re-read and merge, or keep the old set and report failure.
        std::vector<Domain::LeaseRecord> existing;
        if (!Load(existing)) {
            ANS_LOGE("cannot read existing lease records, refuse to overwrite them");
            return false;
        }
        recordsToSave = std::move(existing);
        MergeLeaseRecords(recordsToSave, records);
    }
    nlohmann::json array = nlohmann::json::array();
    for (const auto& record : recordsToSave) {
        nlohmann::json item;
        item[KEY_UID] = record.uid;
        item[KEY_PID] = record.pid;
        item[KEY_BUNDLE_NAME] = record.bundleName;
        item[KEY_USER_ID] = record.userId;
        item[KEY_PROCESS_TYPE] = record.processType;
        array.emplace_back(item);
    }
    int32_t result = NotificationPreferences::GetInstance()->SetKvToDb(
        key_, Domain::DumpJsonSafely(array), SUBSCRIBE_USER_INIT);
    if (result != ERR_OK) {
        ANS_LOGE("save lease records failed %{public}d, count %{public}zu", result, recordsToSave.size());
        loadOk_ = false;
        return false;
    }
    loadOk_ = true;
    return true;
}

bool PreferencesLeaseStore::Load(std::vector<Domain::LeaseRecord>& records)
{
    records.clear();
    std::string value;
    int32_t result = NotificationPreferences::GetInstance()->GetKvFromDb(key_, value, SUBSCRIBE_USER_INIT);
    if (result == NativeRdb::E_EMPTY_VALUES_BUCKET) {
        // The key is simply absent (first boot): this is a successful empty load, not a failure.
        loadOk_ = true;
        return true;
    }
    if (result != ERR_OK) {
        // A read failure must not look like an empty set: reconciliation could rewrite the marks.
        ANS_LOGW("failed to read lease records %{public}d", result);
        loadOk_ = false;
        return false;
    }
    if (value.empty()) {
        loadOk_ = true;
        return true;
    }
    nlohmann::json array = nlohmann::json::parse(value, nullptr, false);
    if (array.is_discarded() || !array.is_array()) {
        // Corrupted content is kept as-is for a later forensic look; do not replace it with [].
        ANS_LOGW("lease records are not a JSON array, keep the stored value");
        loadOk_ = false;
        return false;
    }
    bool malformed = false;
    for (const auto& item : array) {
        if (!item.is_object() ||
            (item.contains(KEY_BUNDLE_NAME) && !item[KEY_BUNDLE_NAME].is_string())) {
            ANS_LOGW("skip malformed lease record");
            malformed = true;
            continue;
        }
        Domain::LeaseRecord record;
        // uid >= 0, pid > 0, userId >= -1: anything else is a corrupted or tampered row.
        if (!ReadInt32Field(item, KEY_UID, 0, record.uid) || !ReadInt32Field(item, KEY_PID, 1, record.pid) ||
            !ReadInt32Field(item, KEY_USER_ID, -1, record.userId)) {
            ANS_LOGW("skip lease record with an out-of-range integer field");
            malformed = true;
            continue;
        }
        record.bundleName = item.value(KEY_BUNDLE_NAME, std::string {});
        if (item.contains(KEY_PROCESS_TYPE) &&
            !ReadInt32Field(item, KEY_PROCESS_TYPE, 0, record.processType)) {
            ANS_LOGW("skip lease record with an invalid processType field");
            malformed = true;
            continue;
        }
        records.emplace_back(record);
    }
    if (malformed) {
        // Keep the set untouched: reporting a partial load would let reconciliation rewrite it.
        records.clear();
        loadOk_ = false;
        return false;
    }
    loadOk_ = true;
    return true;
}
} // namespace Notification
} // namespace OHOS
