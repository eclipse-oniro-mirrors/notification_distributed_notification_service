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

#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#define private public
#include "notification_preferences.h"
#undef private

#include "ans_const_define.h"
#include "domain_ports.h"
#include "lease_store/preferences_lease_store.h"
#include "rdb_errno.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {
namespace {
int32_t g_keySequence = 0;

Domain::LeaseRecord MakeRecord(int32_t uid, int32_t pid, const std::string& bundleName, int32_t userId,
    int32_t processType = 0)
{
    Domain::LeaseRecord record;
    record.uid = uid;
    record.pid = pid;
    record.bundleName = bundleName;
    record.userId = userId;
    record.processType = processType;
    return record;
}
} // namespace

// The "start using" lease records in the key-value store: JSON round trip, validation of what is
// read back (the stored set is external data), and never replacing a set that could not be read.
class PreferencesLeaseStoreTest : public testing::Test {
protected:
    void SetUp() override
    {
        key_ = "lease_store_test_" + std::to_string(++g_keySequence);
        preferences_ = NotificationPreferences::GetInstance();
        ASSERT_NE(preferences_, nullptr);
        ASSERT_NE(preferences_->preferncesDB_, nullptr);
        ASSERT_TRUE(Deleted(key_));
        ASSERT_TRUE(Deleted(key_ + "_other"));
    }

    void TearDown() override
    {
        RestoreDatabase();
        EXPECT_TRUE(Deleted(key_));
        EXPECT_TRUE(Deleted(key_ + "_other"));
        preferences_ = nullptr;
    }

    /** @brief Deletes the key; true when it is gone (deleted now or never written). */
    bool Deleted(const std::string& key)
    {
        int32_t result = preferences_->DeleteKvFromDb(key, SUBSCRIBE_USER_INIT);
        return result == NativeRdb::E_OK || result == NativeRdb::E_EMPTY_VALUES_BUCKET;
    }

    /** @brief Makes the key-value store report "service not ready" until RestoreDatabase. */
    void TakeDatabaseAway()
    {
        ASSERT_EQ(savedDatabase_, nullptr);
        savedDatabase_ = preferences_->preferncesDB_;
        preferences_->preferncesDB_ = nullptr;
    }

    void RestoreDatabase()
    {
        if (savedDatabase_ != nullptr) {
            preferences_->preferncesDB_ = savedDatabase_;
            savedDatabase_ = nullptr;
        }
    }

    /** @brief Writes a raw value under the test key, the way an older or corrupted install left it. */
    void StoreRaw(const std::string& value)
    {
        ASSERT_EQ(preferences_->SetKvToDb(key_, value, SUBSCRIBE_USER_INIT), NativeRdb::E_OK);
    }

    /** @brief The raw value stored under the test key; empty when the key is absent. */
    std::string StoredValue()
    {
        std::string value;
        int32_t result = preferences_->GetKvFromDb(key_, value, SUBSCRIBE_USER_INIT);
        EXPECT_TRUE(result == NativeRdb::E_OK || result == NativeRdb::E_EMPTY_VALUES_BUCKET);
        return value;
    }

    std::string key_;
    std::shared_ptr<NotificationPreferences> preferences_;
    std::shared_ptr<NotificationPreferencesDatabase> savedDatabase_;
};

/**
 * @tc.name: Load_AbsentKey_IsEmptyAndOk_001
 * @tc.desc: A key that was never written is a successful empty load, not a failure: the caller
 *           gets an empty list and may replace the set afterwards.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Load_AbsentKey_IsEmptyAndOk_001, Function | SmallTest | Level1)
{
    PreferencesLeaseStore store(key_);
    std::vector<Domain::LeaseRecord> records {MakeRecord(1, 2, "stale", 3)};
    EXPECT_TRUE(store.Load(records));
    EXPECT_TRUE(records.empty());
}

/**
 * @tc.name: Save_ThenLoad_RoundTrip_001
 * @tc.desc: Records written by one store instance are read back with every field intact by
 *           another instance, in the order they were written.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Save_ThenLoad_RoundTrip_001, Function | SmallTest | Level1)
{
    PreferencesLeaseStore writer(key_);
    std::vector<Domain::LeaseRecord> written {MakeRecord(20020123, 4321, "com.example.app", 100),
        MakeRecord(0, 1, "", -1, 1)};
    EXPECT_TRUE(writer.Save(written));

    PreferencesLeaseStore reader(key_);
    std::vector<Domain::LeaseRecord> records;
    ASSERT_TRUE(reader.Load(records));
    ASSERT_EQ(records.size(), 2u);
    EXPECT_EQ(records[0].uid, 20020123);
    EXPECT_EQ(records[0].pid, 4321);
    EXPECT_EQ(records[0].bundleName, "com.example.app");
    EXPECT_EQ(records[0].userId, 100);
    EXPECT_EQ(records[0].processType, 0);
    EXPECT_EQ(records[1].uid, 0);
    EXPECT_EQ(records[1].pid, 1);
    EXPECT_TRUE(records[1].bundleName.empty());
    EXPECT_EQ(records[1].userId, -1);
    EXPECT_EQ(records[1].processType, 1);
}

/**
 * @tc.name: Save_EmptySet_LoadsEmpty_001
 * @tc.desc: Saving no records stores an empty JSON array, which loads back as an empty list.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Save_EmptySet_LoadsEmpty_001, Function | SmallTest | Level1)
{
    PreferencesLeaseStore writer(key_);
    EXPECT_TRUE(writer.Save({}));
    EXPECT_EQ(StoredValue(), "[]");

    PreferencesLeaseStore reader(key_);
    std::vector<Domain::LeaseRecord> records {MakeRecord(1, 2, "stale", 3)};
    ASSERT_TRUE(reader.Load(records));
    EXPECT_TRUE(records.empty());
}

/**
 * @tc.name: Save_Again_ReplacesTheSet_001
 * @tc.desc: Once a save succeeded, the next save of the same store replaces the whole set
 *           instead of merging with what was stored before.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Save_Again_ReplacesTheSet_001, Function | SmallTest | Level1)
{
    PreferencesLeaseStore writer(key_);
    ASSERT_TRUE(writer.Save({MakeRecord(1, 11, "com.example.first", 100)}));
    EXPECT_TRUE(writer.Save({MakeRecord(2, 22, "com.example.second", 100)}));

    PreferencesLeaseStore reader(key_);
    std::vector<Domain::LeaseRecord> records;
    ASSERT_TRUE(reader.Load(records));
    ASSERT_EQ(records.size(), 1u);
    EXPECT_EQ(records[0].uid, 2);
    EXPECT_EQ(records[0].bundleName, "com.example.second");
}

/**
 * @tc.name: Load_NotAnArray_Fails_001
 * @tc.desc: Broken JSON, a JSON null, a scalar and a string are all refused: the load fails and
 *           reports no record, so nothing downstream can mistake it for an empty set.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Load_NotAnArray_Fails_001, Function | SmallTest | Level1)
{
    for (const std::string& raw : {std::string("{broken"), std::string("null"), std::string("42"),
             std::string("\"text\"")}) {
        StoreRaw(raw);
        PreferencesLeaseStore store(key_);
        std::vector<Domain::LeaseRecord> records;
        EXPECT_FALSE(store.Load(records)) << "value: " << raw;
        EXPECT_TRUE(records.empty()) << "value: " << raw;
    }
}

/**
 * @tc.name: Load_MalformedItem_FailsWholeSet_001
 * @tc.desc: One malformed row makes the whole load fail: the valid rows are not reported as a
 *           partial set, because a partial set could be written back and lose the rest.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Load_MalformedItem_FailsWholeSet_001, Function | SmallTest | Level1)
{
    StoreRaw(R"([{"uid":20020123,"pid":4321,"bundleName":"com.example.app","userId":100},5])");
    PreferencesLeaseStore store(key_);
    std::vector<Domain::LeaseRecord> records;
    EXPECT_FALSE(store.Load(records));
    EXPECT_TRUE(records.empty());
}

/**
 * @tc.name: Load_BundleNameNotString_Fails_001
 * @tc.desc: A bundle name that is not a string marks the row as malformed.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Load_BundleNameNotString_Fails_001, Function | SmallTest | Level1)
{
    StoreRaw(R"([{"uid":1,"pid":2,"bundleName":7}])");
    PreferencesLeaseStore store(key_);
    std::vector<Domain::LeaseRecord> records;
    EXPECT_FALSE(store.Load(records));
    EXPECT_TRUE(records.empty());
}

/**
 * @tc.name: Load_OutOfRangeIntegerField_Fails_001
 * @tc.desc: uid must be >= 0, pid > 0 and userId >= -1, each within int32 and given as a JSON
 *           integer; anything else is a corrupted or tampered row and fails the load.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Load_OutOfRangeIntegerField_Fails_001, Function | SmallTest | Level1)
{
    const std::vector<std::string> rows = {
        R"([{"uid":-1,"pid":2}])",
        R"([{"uid":1,"pid":0}])",
        R"([{"uid":1,"pid":-5}])",
        R"([{"uid":1,"pid":2,"userId":-2}])",
        R"([{"uid":2147483648,"pid":2}])",
        R"([{"uid":1,"pid":2147483648}])",
        R"([{"uid":1,"pid":2,"userId":2147483648}])",
        R"([{"uid":"1","pid":2}])",
        R"([{"uid":1,"pid":1.5}])",
        R"([{"uid":null,"pid":2}])",
    };
    for (const std::string& row : rows) {
        StoreRaw(row);
        PreferencesLeaseStore store(key_);
        std::vector<Domain::LeaseRecord> records;
        EXPECT_FALSE(store.Load(records)) << "row: " << row;
        EXPECT_TRUE(records.empty()) << "row: " << row;
    }
}

/**
 * @tc.name: Load_MissingOptionalFields_Default_001
 * @tc.desc: The bundle name and the user id are optional: a row that carries only the identity
 *           (uid and pid) still loads, with an empty bundle name and userId -1.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Load_MissingOptionalFields_Default_001, Function | SmallTest | Level1)
{
    StoreRaw(R"([{"uid":7,"pid":8},{"uid":9,"pid":10,"bundleName":"com.example.app","userId":100}])");
    PreferencesLeaseStore store(key_);
    std::vector<Domain::LeaseRecord> records;
    ASSERT_TRUE(store.Load(records));
    ASSERT_EQ(records.size(), 2u);
    EXPECT_EQ(records[0].uid, 7);
    EXPECT_EQ(records[0].pid, 8);
    EXPECT_EQ(records[0].userId, -1);
    EXPECT_TRUE(records[0].bundleName.empty());
    EXPECT_EQ(records[0].processType, 0);
    EXPECT_EQ(records[1].uid, 9);
    EXPECT_EQ(records[1].pid, 10);
    EXPECT_EQ(records[1].userId, 100);
    EXPECT_EQ(records[1].bundleName, "com.example.app");
    EXPECT_EQ(records[1].processType, 0);
}

/**
 * @tc.name: Load_MissingIdentityField_Fails_001
 * @tc.desc: uid and pid are the identity of a mark and are mandatory: a row without either is
 *           treated as corrupted and fails the whole load.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Load_MissingIdentityField_Fails_001, Function | SmallTest | Level1)
{
    for (const std::string& row : {std::string(R"([{"bundleName":"com.example.app"}])"),
             std::string(R"([{"uid":7}])"), std::string(R"([{"pid":8}])"), std::string(R"([{}])")}) {
        StoreRaw(row);
        PreferencesLeaseStore store(key_);
        std::vector<Domain::LeaseRecord> records;
        EXPECT_FALSE(store.Load(records)) << "row: " << row;
        EXPECT_TRUE(records.empty()) << "row: " << row;
    }
}

/**
 * @tc.name: Load_EmptyStringAndEmptyArray_Ok_001
 * @tc.desc: An empty stored value and a stored empty array both load as an empty list.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Load_EmptyStringAndEmptyArray_Ok_001, Function | SmallTest | Level1)
{
    StoreRaw("");
    PreferencesLeaseStore emptyString(key_);
    std::vector<Domain::LeaseRecord> records {MakeRecord(1, 2, "stale", 3)};
    EXPECT_TRUE(emptyString.Load(records));
    EXPECT_TRUE(records.empty());

    StoreRaw("[]");
    PreferencesLeaseStore emptyArray(key_);
    records = {MakeRecord(1, 2, "stale", 3)};
    EXPECT_TRUE(emptyArray.Load(records));
    EXPECT_TRUE(records.empty());
}

/**
 * @tc.name: Load_IntegerBounds_Accepted_001
 * @tc.desc: The smallest and largest values of each field are accepted and read back unchanged.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Load_IntegerBounds_Accepted_001, Function | SmallTest | Level1)
{
    StoreRaw(R"([{"uid":0,"pid":1,"bundleName":"a","userId":-1},)"
             R"({"uid":2147483647,"pid":2147483647,"bundleName":"b","userId":2147483647}])");
    PreferencesLeaseStore store(key_);
    std::vector<Domain::LeaseRecord> records;
    ASSERT_TRUE(store.Load(records));
    ASSERT_EQ(records.size(), 2u);
    EXPECT_EQ(records[0].uid, 0);
    EXPECT_EQ(records[0].pid, 1);
    EXPECT_EQ(records[0].userId, -1);
    EXPECT_EQ(records[1].uid, INT32_MAX);
    EXPECT_EQ(records[1].pid, INT32_MAX);
    EXPECT_EQ(records[1].userId, INT32_MAX);
}

/**
 * @tc.name: Save_AfterCorruptLoad_RefusesAndKeepsStored_001
 * @tc.desc: The stored value is not a JSON array, so it is kept for a forensic look: a save on
 *           that store is refused and the corrupted value is still there afterwards.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Save_AfterCorruptLoad_RefusesAndKeepsStored_001, Function | SmallTest | Level1)
{
    StoreRaw("{broken");
    PreferencesLeaseStore store(key_);
    std::vector<Domain::LeaseRecord> records;
    ASSERT_FALSE(store.Load(records));
    EXPECT_FALSE(store.Save({MakeRecord(1, 2, "com.example.app", 100)}));
    EXPECT_EQ(StoredValue(), "{broken");
}

/**
 * @tc.name: Save_FreshInstance_MergesWithStoredSet_001
 * @tc.desc: A store that has not read the set yet re-reads it before saving: a record with the
 *           same uid and pid replaces the stored one, other stored records are kept.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Save_FreshInstance_MergesWithStoredSet_001, Function | SmallTest | Level1)
{
    PreferencesLeaseStore first(key_);
    ASSERT_TRUE(first.Save({MakeRecord(2, 22, "com.example.second", 100),
        MakeRecord(1, 11, "com.example.old", 100)}));

    PreferencesLeaseStore second(key_);
    EXPECT_TRUE(second.Save({MakeRecord(1, 11, "com.example.new", 100)}));

    PreferencesLeaseStore reader(key_);
    std::vector<Domain::LeaseRecord> records;
    ASSERT_TRUE(reader.Load(records));
    ASSERT_EQ(records.size(), 2u);
    EXPECT_EQ(records[0].uid, 2);
    EXPECT_EQ(records[0].bundleName, "com.example.second");
    EXPECT_EQ(records[1].uid, 1);
    EXPECT_EQ(records[1].pid, 11);
    EXPECT_EQ(records[1].bundleName, "com.example.new");
}

/**
 * @tc.name: Load_DatabaseUnavailable_Fails_001
 * @tc.desc: A read failure is reported as a failure, never as an empty set; once the store is
 *           available again the same store instance loads normally.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Load_DatabaseUnavailable_Fails_001, Function | SmallTest | Level1)
{
    PreferencesLeaseStore store(key_);
    std::vector<Domain::LeaseRecord> records {MakeRecord(1, 2, "stale", 3)};
    TakeDatabaseAway();
    EXPECT_FALSE(store.Load(records));
    EXPECT_TRUE(records.empty());
    RestoreDatabase();
    EXPECT_TRUE(store.Load(records));
    EXPECT_TRUE(records.empty());
}

/**
 * @tc.name: Save_DatabaseUnavailable_FailsAndKeepsStored_001
 * @tc.desc: A write that cannot reach the store fails and leaves the stored set untouched.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Save_DatabaseUnavailable_FailsAndKeepsStored_001, Function | SmallTest | Level1)
{
    PreferencesLeaseStore writer(key_);
    ASSERT_TRUE(writer.Save({MakeRecord(1, 11, "com.example.first", 100)}));
    TakeDatabaseAway();
    EXPECT_FALSE(writer.Save({MakeRecord(2, 22, "com.example.second", 100)}));
    RestoreDatabase();

    PreferencesLeaseStore reader(key_);
    std::vector<Domain::LeaseRecord> records;
    ASSERT_TRUE(reader.Load(records));
    ASSERT_EQ(records.size(), 1u);
    EXPECT_EQ(records[0].uid, 1);
}

/**
 * @tc.name: Save_AfterUnavailableLoad_Merges_001
 * @tc.desc: A store whose first read failed re-reads before its first successful save, so the
 *           new record is added to the stored set instead of replacing it.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Save_AfterUnavailableLoad_Merges_001, Function | SmallTest | Level1)
{
    PreferencesLeaseStore writer(key_);
    ASSERT_TRUE(writer.Save({MakeRecord(1, 11, "com.example.first", 100)}));

    PreferencesLeaseStore late(key_);
    std::vector<Domain::LeaseRecord> records;
    TakeDatabaseAway();
    ASSERT_FALSE(late.Load(records));
    RestoreDatabase();
    EXPECT_TRUE(late.Save({MakeRecord(3, 33, "com.example.third", 100)}));

    PreferencesLeaseStore reader(key_);
    ASSERT_TRUE(reader.Load(records));
    ASSERT_EQ(records.size(), 2u);
    EXPECT_EQ(records[0].uid, 1);
    EXPECT_EQ(records[1].uid, 3);
    EXPECT_EQ(records[1].bundleName, "com.example.third");
}

/**
 * @tc.name: Save_WriteFailedOnce_MergesOnNextSave_001
 * @tc.desc: After a failed write the store no longer trusts its picture of the stored set: the
 *           next save re-reads and merges, so the record of the failed write is not lost either.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Save_WriteFailedOnce_MergesOnNextSave_001, Function | SmallTest | Level1)
{
    PreferencesLeaseStore writer(key_);
    ASSERT_TRUE(writer.Save({MakeRecord(1, 11, "com.example.first", 100)}));
    TakeDatabaseAway();
    EXPECT_FALSE(writer.Save({MakeRecord(2, 22, "com.example.second", 100)}));
    RestoreDatabase();
    EXPECT_TRUE(writer.Save({MakeRecord(3, 33, "com.example.third", 100)}));

    PreferencesLeaseStore reader(key_);
    std::vector<Domain::LeaseRecord> records;
    ASSERT_TRUE(reader.Load(records));
    ASSERT_EQ(records.size(), 2u);
    EXPECT_EQ(records[0].uid, 1);
    EXPECT_EQ(records[1].uid, 3);
}

/**
 * @tc.name: Save_LoadStillFailing_Refuses_001
 * @tc.desc: When the stored set still cannot be read at save time, the save is refused and
 *           nothing is written; the key is still absent once the store is back.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Save_LoadStillFailing_Refuses_001, Function | SmallTest | Level1)
{
    PreferencesLeaseStore store(key_);
    TakeDatabaseAway();
    EXPECT_FALSE(store.Save({MakeRecord(1, 11, "com.example.first", 100)}));
    RestoreDatabase();

    PreferencesLeaseStore reader(key_);
    std::vector<Domain::LeaseRecord> records {MakeRecord(9, 99, "stale", 3)};
    ASSERT_TRUE(reader.Load(records));
    EXPECT_TRUE(records.empty());
}

/**
 * @tc.name: Save_KeysAreIndependent_001
 * @tc.desc: Records saved under one key are invisible under another key.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(PreferencesLeaseStoreTest, Save_KeysAreIndependent_001, Function | SmallTest | Level1)
{
    PreferencesLeaseStore writer(key_);
    ASSERT_TRUE(writer.Save({MakeRecord(1, 11, "com.example.first", 100)}));

    PreferencesLeaseStore other(key_ + "_other");
    std::vector<Domain::LeaseRecord> records {MakeRecord(9, 99, "stale", 3)};
    ASSERT_TRUE(other.Load(records));
    EXPECT_TRUE(records.empty());
    EXPECT_TRUE(other.Save({MakeRecord(2, 22, "com.example.second", 100)}));

    PreferencesLeaseStore reader(key_);
    ASSERT_TRUE(reader.Load(records));
    ASSERT_EQ(records.size(), 1u);
    EXPECT_EQ(records[0].uid, 1);
}
} // namespace Notification
} // namespace OHOS
