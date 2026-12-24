/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include <chrono>
#include <functional>
#include <memory>
#include <thread>

#include "gtest/gtest.h"

#define private public
#include "advanced_notification_service.h"
#include "advanced_notification_inline.h"
#include "ans_inner_errors.h"
#include "ans_service_errors.h"
#include "ans_log_wrapper.h"
#include "accesstoken_kit.h"
#include "notification_preferences.h"
#include "notification_constant.h"
#include "pixel_map.h"
#include "int_wrapper.h"
#include "notification_live_view_content.h"
#include "notification_request.h"
#include "notification_app_state_observer.h"
#include "notification_content.h"
#include "notification_record.h"
#include "want_params_wrapper.h"
#include "want_params_wrapper_json.h"
#include "aes_gcm_helper.h"
#include "notification_json_convert.h"
#include "notification_want_params_helper.h"
#include "nlohmann/json.hpp"
#include "want.h"
#include "want_agent_helper.h"

using namespace testing::ext;
using namespace OHOS::Security::AccessToken;
using namespace OHOS::Media;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace Notification {
extern void MockGetTokenTypeFlag(ATokenTypeEnum mockRet);
extern void MockIsSystemApp(bool isSystemApp);

class AnsLiveViewServiceTest : public testing::Test {
public:
    static void SetUpTestCase() {};
    static void TearDownTestCase() {};
    void SetUp();
    void TearDown();
    std::shared_ptr<PixelMap> MakePixelMap(int32_t width, int32_t height);

private:
    static sptr<AdvancedNotificationService> advancedNotificationService_;
};

sptr<AdvancedNotificationService> AnsLiveViewServiceTest::advancedNotificationService_ = nullptr;

constexpr int32_t TEAR_DOWN_SLEEP_MS = 500;

std::shared_ptr<PixelMap> AnsLiveViewServiceTest::MakePixelMap(int32_t width, int32_t height)
{
    const int32_t PIXEL_BYTES = 4;
    std::shared_ptr<PixelMap> pixelMap = std::make_shared<PixelMap>();
    if (pixelMap == nullptr) {
        return pixelMap;
    }
    ImageInfo info;
    info.size.width = width;
    info.size.height = height;
    info.pixelFormat = PixelFormat::ARGB_8888;
    info.colorSpace = ColorSpace::SRGB;
    pixelMap->SetImageInfo(info);
    int32_t rowDataSize = width * PIXEL_BYTES;
    uint32_t bufferSize = rowDataSize * height;
    void *buffer = malloc(bufferSize);
    if (buffer != nullptr) {
        pixelMap->SetPixelsAddr(buffer, nullptr, bufferSize, AllocatorType::HEAP_ALLOC, nullptr);
    }
    EXPECT_NE(buffer, nullptr);
    return pixelMap;
}

void AnsLiveViewServiceTest::SetUp()
{
    GTEST_LOG_(INFO) << "SetUp start";

    NotificationPreferences::GetInstance()->ClearNotificationInRestoreFactorySettings();
    NotificationPreferences::GetInstance()->DeleteKvFromDb("ans_recover_fail_count", 100);
    NotificationPreferences::GetInstance()->DeleteKvFromDb("ans_recover_fail_count", 101);
    advancedNotificationService_ = new (std::nothrow) AdvancedNotificationService();
    advancedNotificationService_->CancelAll("");
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
    GTEST_LOG_(INFO) << "SetUp end";
}

void AnsLiveViewServiceTest::TearDown()
{
    if (advancedNotificationService_ != nullptr) {
        std::this_thread::sleep_for(std::chrono::milliseconds(TEAR_DOWN_SLEEP_MS));
    }
    delete advancedNotificationService_;
    advancedNotificationService_ = nullptr;
    GTEST_LOG_(INFO) << "TearDown";
}

inline void SleepForFC()
{
    std::this_thread::sleep_for(std::chrono::seconds(1));
}

inline int32_t GetFailCountFromDb(int32_t userId)
{
    std::string value;
    NotificationPreferences::GetInstance()->GetKvFromDb("ans_recover_fail_count", value, userId);
    if (value.empty()) {
        return 0;
    }
    return atoi(value.c_str());
}

inline void SetFailCountToDb(int32_t userId, int32_t count)
{
    NotificationPreferences::GetInstance()->SetKvToDb("ans_recover_fail_count", std::to_string(count), userId);
}

inline int32_t SetRawLiveViewRecordToDb(const std::string &secureKey, const std::string &plainValue,
    int32_t userId)
{
    std::string encryptValue;
    int32_t encryptRet = AesGcmHelper::Encrypt(plainValue, encryptValue);
    if (encryptRet != ERR_OK) {
        return encryptRet;
    }
    return NotificationPreferences::GetInstance()->SetKvToDb(secureKey, encryptValue, userId);
}

inline bool LiveViewKvExists(const std::string &key, int32_t userId)
{
    std::string value;
    return NotificationPreferences::GetInstance()->GetKvFromDb(key, value, userId) == ERR_OK;
}

// Runs after every task already submitted to the service queue: a condition wait instead of sleep.
inline void WaitForSvrQueue()
{
    AnsLiveViewServiceTest::advancedNotificationService_->notificationSvrQueue_.SyncSubmit(
        std::function<void()>([] {}));
}

constexpr int32_t TEST_CREATOR_UID = 100;
constexpr int32_t TEST_NOTIFICATION_ID = 1;
constexpr int64_t TEST_FUTURE_OFFSET_MS = 3600 * 1000;
constexpr int64_t TEST_PAST_OFFSET_MS = 1000;

sptr<NotificationRequest> BuildAppSystemLiveViewRequest(int32_t userId, int32_t notificationId,
    const std::string &label)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    if (request == nullptr) {
        return nullptr;
    }
    request->SetNotificationId(notificationId);
    request->SetLabel(label);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->SetReceiverUserId(userId);
    request->SetCreatorUid(TEST_CREATOR_UID);
    request->SetCreatorBundleName("test_app_system_live_view");
    request->SetOwnerBundleName("test_app_system_live_view");
    auto localContent = std::make_shared<NotificationLocalLiveViewContent>();
    localContent->SetType(1);
    request->SetContent(std::make_shared<NotificationContent>(localContent));
    return request;
}

sptr<NotificationRequest> BuildRecoverableLiveViewRequest(int32_t userId, const std::string &label)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->SetNotificationId(1);
    request->SetLabel(label);
    request->SetCreatorUid(TEST_CREATOR_UID);
    request->SetCreatorUserId(TEST_CREATOR_UID);
    request->SetReceiverUserId(userId);
    request->SetCreatorBundleName("recover_test");
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    liveContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    liveContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    request->SetContent(std::make_shared<NotificationContent>(liveContent));
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t futureTime = curTime + 3600 * 1000;
    request->SetUpdateDeadLine(futureTime);
    request->SetFinishDeadLine(futureTime);
    return request;
}

sptr<NotificationRequest> WriteLiveViewRowWithOverrides(int32_t userId, const std::string &label,
    const nlohmann::json &overrides)
{
    sptr<NotificationRequest> request = BuildRecoverableLiveViewRequest(userId, label);
    if (request == nullptr) {
        return nullptr;
    }
    nlohmann::json jsonObject;
    if (!NotificationJsonConverter::ConvertToJson(request, jsonObject)) {
        return nullptr;
    }
    jsonObject["wantAgent"] = "";
    jsonObject["removalWantAgent"] = "";
    for (const auto &item : overrides.items()) {
        if (item.value().is_null()) {
            jsonObject.erase(item.key());
        } else {
            jsonObject[item.key()] = item.value();
        }
    }
    if (SetRawLiveViewRecordToDb(request->GetSecureKey(), jsonObject.dump(), userId) != ERR_OK) {
        return nullptr;
    }
    return request;
}

sptr<NotificationRequest> WriteLiveViewRowWithContentExtraInfo(int32_t userId, const std::string &label,
    const nlohmann::json &extraInfoValue)
{
    sptr<NotificationRequest> request = BuildRecoverableLiveViewRequest(userId, label);
    if (request == nullptr) {
        return nullptr;
    }
    nlohmann::json jsonObject;
    if (!NotificationJsonConverter::ConvertToJson(request, jsonObject)) {
        return nullptr;
    }
    jsonObject["wantAgent"] = "";
    jsonObject["removalWantAgent"] = "";
    auto contentIter = jsonObject.find("content");
    if (contentIter == jsonObject.end() || !contentIter->is_object()) {
        return nullptr;
    }
    auto innerIter = contentIter->find("content");
    if (innerIter == contentIter->end() || !innerIter->is_object()) {
        return nullptr;
    }
    if (extraInfoValue.is_null()) {
        innerIter->erase("extraInfo");
    } else {
        (*innerIter)["extraInfo"] = extraInfoValue;
    }
    if (SetRawLiveViewRecordToDb(request->GetSecureKey(), jsonObject.dump(), userId) != ERR_OK) {
        return nullptr;
    }
    return request;
}

std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> CreateLiveViewTestWantAgent()
{
    AAFwk::Want want;
    want.SetBundle("com.ohos.launcher");
    std::vector<std::shared_ptr<AAFwk::Want>> wants;
    wants.push_back(std::make_shared<AAFwk::Want>(want));
    std::vector<AbilityRuntime::WantAgent::WantAgentConstant::Flags> flags;
    AbilityRuntime::WantAgent::WantAgentInfo info(TEST_CREATOR_UID,
        AbilityRuntime::WantAgent::WantAgentConstant::OperationType::START_ABILITY, flags, wants, nullptr);
    return AbilityRuntime::WantAgent::WantAgentHelper::GetWantAgent(info);
}

static void ExpectLiveViewRowRemoved(int32_t userId, const sptr<NotificationRequest> &request)
{
    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    (void)AnsLiveViewServiceTest::advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, userId);
    EXPECT_EQ(requestsdb.size(), 0);
    EXPECT_FALSE(LiveViewKvExists(request->GetSecureKey(), userId));
}

static void ExpectLiveViewRowKept(int32_t userId, const sptr<NotificationRequest> &request,
    const std::string &expectedLabel)
{
    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    EXPECT_EQ(AnsLiveViewServiceTest::advancedNotificationService_->GetBatchNotificationRequestsFromDb(
        requestsdb, userId), ERR_OK);
    EXPECT_EQ(requestsdb.size(), 1);
    EXPECT_EQ(requestsdb[0].request->GetLabel(), expectedLabel);
    NotificationPreferences::GetInstance()->DeleteKvFromDb(request->GetSecureKey(), userId);
}

static void CheckAllExpiredRowsRemoved(int32_t userId, int64_t pastTime)
{
    const std::vector<std::string> labels = {"all_expired_a", "all_expired_b"};
    for (const auto &label : labels) {
        ASSERT_NE(WriteLiveViewRowWithOverrides(userId, label,
            {{"updateDeadLine", pastTime}, {"finishDeadLine", pastTime}, {"triggerDeadLine", nullptr}}), nullptr);
    }
    std::vector<AdvancedNotificationService::NotificationRequestDb> allRows;
    std::vector<std::string> allBaseKeys;
    (void)AnsLiveViewServiceTest::advancedNotificationService_->GetBatchNotificationRequestsFromDb(
        allRows, userId, &allBaseKeys);
    EXPECT_EQ(allRows.size(), 0);
    EXPECT_EQ(allBaseKeys.size(), labels.size());
}

/**
 * @tc.name: ProcForDeleteLiveView_00001
 * @tc.desc: Test ProcForDeleteLiveView
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, ProcForDeleteLiveView_00001, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetReceiverUserId(0);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    liveContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t futureTime = curTime + 3600 * 1000;
    request->SetUpdateDeadLine(futureTime);
    request->SetFinishDeadLine(futureTime);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);

    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    AdvancedNotificationService::NotificationRequestDb requestDb =
        { .request = record->request, .bundleOption = bundle};
    auto ret = advancedNotificationService_->SetNotificationRequestToDb(requestDb);
    ASSERT_EQ(ret, (int)ERR_OK);

    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    ret = advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, 0);
    ASSERT_EQ(requestsdb.size(), 1);

    advancedNotificationService_->ProcForDeleteLiveView(record);
    requestsdb.clear();
    ret = advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, 0);
    ASSERT_EQ(requestsdb.size(), 0);
}

/**
 * @tc.name: SetNotificationRequestToDb_00001
 * @tc.desc: Test SetNotificationRequestToDb
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, SetNotificationRequestToDb_00001, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetAutoDeletedTime(NotificationConstant::NO_DELAY_DELETE_TIME);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    liveContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_END);
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);

    AdvancedNotificationService::NotificationRequestDb requestDb =
        { .request = request, .bundleOption = bundle};
    auto ret = advancedNotificationService_->SetNotificationRequestToDb(requestDb);
    ASSERT_EQ(ret, (int)ERR_OK);

    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    ret = advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb);
    ASSERT_EQ(requestsdb.size(), 0);
}

/**
 * @tc.name: SetNotificationRequestToDb_00002
 * @tc.desc: Test SetNotificationRequestToDb
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, SetNotificationRequestToDb_00002, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetReceiverUserId(100);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    auto bundle = new NotificationBundleOption("test", 1);
    AdvancedNotificationService::NotificationRequestDb requestDb =
        { .request = request, .bundleOption = bundle};
    auto ret = advancedNotificationService_->SetNotificationRequestToDb(requestDb);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: FillLockScreenPicture_00001
 * @tc.desc: Test FillLockScreenPicture
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, FillLockScreenPicture_00001, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> newRequest = new (std::nothrow) NotificationRequest();
    newRequest->SetSlotType(slotType);
    newRequest->SetNotificationId(1);
    auto newLiveContent = std::make_shared<NotificationLiveViewContent>();
    auto newContent = std::make_shared<NotificationContent>(newLiveContent);
    newRequest->SetContent(newContent);

    sptr<NotificationRequest> oldRequest = new (std::nothrow) NotificationRequest();
    oldRequest->SetSlotType(slotType);
    oldRequest->SetNotificationId(1);
    auto oldLiveContent = std::make_shared<NotificationLiveViewContent>();
    auto oldContent = std::make_shared<NotificationContent>(oldLiveContent);

    std::shared_ptr<PixelMap> pixelMap = MakePixelMap(1, 1);
    oldLiveContent->SetLockScreenPicture(pixelMap);
    oldRequest->SetContent(oldContent);

    advancedNotificationService_->FillLockScreenPicture(newRequest, oldRequest);
    EXPECT_NE(newRequest->GetContent()->GetNotificationContent()->GetLockScreenPicture(), nullptr);
}

/**
 * @tc.name: SetLockScreenPictureToDb_001
 * @tc.desc: Test SetLockScreenPictureToDb
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, SetLockScreenPictureToDb_001, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetAutoDeletedTime(NotificationConstant::NO_DELAY_DELETE_TIME);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    liveContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    auto content = std::make_shared<NotificationContent>(liveContent);
    std::shared_ptr<PixelMap> pixelMap = MakePixelMap(1024, 1);
    liveContent->SetLockScreenPicture(pixelMap);
    request->SetContent(content);

    auto ret = advancedNotificationService_->SetLockScreenPictureToDb(request);
    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: IsSaCreateSystemLiveViewAsBundle_001
 * @tc.desc: Test IsSaCreateSystemLiveViewAsBundle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, IsSaCreateSystemLiveViewAsBundle_001, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto localLiveViewContent = std::make_shared<NotificationLocalLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(localLiveViewContent);
    request->SetContent(content);
    int creatorUid = 1;
    request->SetCreatorUid(creatorUid);
    int ownerUid = 2;
    request->SetOwnerUid(ownerUid);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", creatorUid);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    bool flag = advancedNotificationService_->IsSaCreateSystemLiveViewAsBundle(record, creatorUid);
    ASSERT_EQ(flag, true);
}

/**
 * @tc.name: IsSaCreateSystemLiveViewAsBundle_002
 * @tc.desc: Test IsSaCreateSystemLiveViewAsBundle return false
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, IsSaCreateSystemLiveViewAsBundle_002, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto localLiveViewContent = std::make_shared<NotificationLocalLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(localLiveViewContent);
    request->SetContent(content);
    int creatorUid = 1;
    request->SetCreatorUid(creatorUid);
    int ownerUid = 2;
    request->SetOwnerUid(ownerUid);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    bool flag = advancedNotificationService_->IsSaCreateSystemLiveViewAsBundle(nullptr, creatorUid);
    ASSERT_EQ(flag, false);

    flag = advancedNotificationService_->IsSaCreateSystemLiveViewAsBundle(record, creatorUid);
    ASSERT_EQ(flag, false);

    record->notification->GetNotificationRequest().SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_HAP);
    flag = advancedNotificationService_->IsSaCreateSystemLiveViewAsBundle(record, creatorUid);
    ASSERT_EQ(flag, false);
}

/**
 * @tc.name: HandleUpdateLiveViewNotificationTimer_001
 * @tc.desc: Test HandleUpdateLiveViewNotificationTimer
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, HandleUpdateLiveViewNotificationTimer_001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    int32_t TYPE_CODE_DOWNLOAD = 8;
    auto localLiveViewContent = std::make_shared<NotificationLocalLiveViewContent>();
    localLiveViewContent->SetType(TYPE_CODE_DOWNLOAD);
    auto content = std::make_shared<NotificationContent>(localLiveViewContent);
    request->SetContent(content);
    int creatorUid = 1096;
    request->SetCreatorUid(creatorUid);
    int ownerUid = 20099999;
    request->SetOwnerUid(ownerUid);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", ownerUid);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    ASSERT_NE(record, nullptr);
    advancedNotificationService_->AddToNotificationList(record);
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
}

/**
 * @tc.name: AddToDelayNotificationList_001
 * @tc.desc: Test AddToDelayNotificationList return 1
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, AddToDelayNotificationList_001, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);

    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToDelayNotificationList(record);
    ASSERT_EQ(advancedNotificationService_->delayNotificationList_.size(), 1);
}

/**
 * @tc.name: OnSubscriberAdd_100
 * @tc.desc: Test OnSubscriberAdd when record is nullptr
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, OnSubscriberAdd_100, Function | SmallTest | Level1)
{
    auto ret = advancedNotificationService_->OnSubscriberAdd(nullptr, 100);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: OnSubscriberAdd_200
 * @tc.desc: Test OnSubscriberAdd when notification doesn't exist
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, OnSubscriberAdd_200, Function | SmallTest | Level1)
{
    auto record = NotificationSubscriberManager::GetInstance()->CreateSubscriberRecord(nullptr);

    auto ret = advancedNotificationService_->OnSubscriberAdd(record, 100);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
}

/**
 * @tc.name: OnSubscriberAdd_300
 * @tc.desc: Test OnSubscriberAdd when notification exists
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, OnSubscriberAdd_300, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto notificationRecord = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(notificationRecord);

    auto record = NotificationSubscriberManager::GetInstance()->CreateSubscriberRecord(nullptr);

    auto ret = advancedNotificationService_->OnSubscriberAdd(record, 100);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: OnSubscriberAdd_400
 * @tc.desc: Test OnSubscriberAdd replays notifications to every subscriber of the same user
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, OnSubscriberAdd_400, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto notificationRecord = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(notificationRecord);

    auto record1 = NotificationSubscriberManager::GetInstance()->CreateSubscriberRecord(nullptr);
    auto record2 = NotificationSubscriberManager::GetInstance()->CreateSubscriberRecord(nullptr);

    // Both subscribers of the same user must receive the replayed notifications.
    // (Previously the second one was wrongly skipped by per-user deduplication.)
    auto ret1 = advancedNotificationService_->OnSubscriberAdd(record1, 100);
    auto ret2 = advancedNotificationService_->OnSubscriberAdd(record2, 100);

    ASSERT_EQ(ret1, (int)ERR_OK);
    ASSERT_EQ(ret2, (int)ERR_OK);
}

/**
 * @tc.name: OnSubscriberAdd_TransientLiveView_500
 * @tc.desc: Test OnSubscriberAdd skips transient system live views during recovery replay.
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, OnSubscriberAdd_TransientLiveView_500, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto localLiveContent = std::make_shared<NotificationLocalLiveViewContent>();
    request->SetContent(std::make_shared<NotificationContent>(localLiveContent));
    ASSERT_TRUE(request->IsSystemLiveView());
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test_not_replay", 1);
    auto notificationRecord = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    ASSERT_NE(notificationRecord, nullptr);
    notificationRecord->isRecovered = true;
    advancedNotificationService_->AddToNotificationList(notificationRecord);

    auto record = NotificationSubscriberManager::GetInstance()->CreateSubscriberRecord(nullptr);
    // The only active notification is a transient system live view, so there is nothing to replay.
    auto ret = advancedNotificationService_->OnSubscriberAdd(record, 100);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
}

/**
 * @tc.name: ReplayRecoveredNotifications_100
 * @tc.desc: Test ReplayRecoveredNotifications marks user as replayed and skips the second round
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, ReplayRecoveredNotifications_100, Function | SmallTest | Level1)
{
    advancedNotificationService_->recoverReplayUserIds_.clear();
    advancedNotificationService_->ReplayRecoveredNotifications(100);
    EXPECT_EQ(advancedNotificationService_->recoverReplayUserIds_.count(100), 1U);

    // Second replay round for the same user must be skipped (no duplicate replay on user switch).
    advancedNotificationService_->ReplayRecoveredNotifications(100);
    EXPECT_EQ(advancedNotificationService_->recoverReplayUserIds_.size(), 1U);

    advancedNotificationService_->recoverReplayUserIds_.clear();
}

/**
 * @tc.name: ReplayRecoveredNotifications_200
 * @tc.desc: Test ReplayRecoveredNotifications does not record invalid user id
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, ReplayRecoveredNotifications_200, Function | SmallTest | Level1)
{
    advancedNotificationService_->recoverReplayUserIds_.clear();
    advancedNotificationService_->ReplayRecoveredNotifications(INVALID_USER_ID);
    EXPECT_EQ(advancedNotificationService_->recoverReplayUserIds_.size(), 0U);

    advancedNotificationService_->recoverReplayUserIds_.clear();
}

/**
 * @tc.name: SetNotificationRequestToDb_100
 * @tc.desc: Test SetNotificationRequestToDb when isOnlyLocalUpdate is true
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, SetNotificationRequestToDb_100, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    liveContent->SetIsOnlyLocalUpdate(true);
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    AdvancedNotificationService::NotificationRequestDb requestDb =
        { .request = request, .bundleOption = bundle};

    auto ret = advancedNotificationService_->SetNotificationRequestToDb(requestDb);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: UpdateInDelayNotificationList_100
 * @tc.desc: Test UpdateInDelayNotificationList when publish immediately
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, UpdateInDelayNotificationList_100, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetPublishDelayTime(0);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToDelayNotificationList(record);

    sptr<NotificationRequest> request1 = new (std::nothrow) NotificationRequest();
    request1->SetSlotType(slotType);
    request1->SetNotificationId(1);
    request1->SetPublishDelayTime(1000);
    auto liveContent1 = std::make_shared<NotificationLiveViewContent>();
    auto content1 = std::make_shared<NotificationContent>(liveContent1);
    request1->SetContent(content1);
    sptr<NotificationBundleOption> bundle1 = new NotificationBundleOption("test", 1);
    auto record1 = advancedNotificationService_->MakeNotificationRecord(request1, bundle1);
    advancedNotificationService_->UpdateInDelayNotificationList(record1);

    auto iter = advancedNotificationService_->delayNotificationList_.begin();
    ASSERT_EQ((*iter).first->request->GetPublishDelayTime(), 1000);
}

/**
 * @tc.name: SaPublishSystemLiveViewAsBundle_100
 * @tc.desc: Test SaPublishSystemLiveViewAsBundle when publish immediately
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, SaPublishSystemLiveViewAsBundle_100, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetPublishDelayTime(0);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    auto ret = advancedNotificationService_->SaPublishSystemLiveViewAsBundle(record);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: SaPublishSystemLiveViewAsBundle_200
 * @tc.desc: Test SaPublishSystemLiveViewAsBundle when notification exists
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, SaPublishSystemLiveViewAsBundle_200, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetPublishDelayTime(1000);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToDelayNotificationList(record);

    auto ret = advancedNotificationService_->SaPublishSystemLiveViewAsBundle(record);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: SaPublishSystemLiveViewAsBundle_300
 * @tc.desc: Test SaPublishSystemLiveViewAsBundle when notification doesn't exist
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, SaPublishSystemLiveViewAsBundle_300, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetPublishDelayTime(1000);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    auto ret = advancedNotificationService_->SaPublishSystemLiveViewAsBundle(record);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: IsNotificationExistsInDelayList_100
 * @tc.desc: Test IsNotificationExistsInDelayList when notification exists
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, IsNotificationExistsInDelayList_100, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToDelayNotificationList(record);
    std::string key = record->notification->GetKey();

    auto ret = advancedNotificationService_->IsNotificationExistsInDelayList(key);

    ASSERT_TRUE(ret);
}

/**
 * @tc.name: IsNotificationExistsInDelayList_200
 * @tc.desc: Test IsNotificationExistsInDelayList when notification doesn't exist
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, IsNotificationExistsInDelayList_200, Function | SmallTest | Level1)
{
    std::string key = "bunlde";

    auto ret = advancedNotificationService_->IsNotificationExistsInDelayList(key);

    ASSERT_FALSE(ret);
}

/**
 * @tc.name: StartPublishDelayedNotificationTimeOut_100
 * @tc.desc: Test StartPublishDelayedNotificationTimeOut when publish with updateOnly is true
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, StartPublishDelayedNotificationTimeOut_100, Function | SmallTest | Level1)
{
    int32_t ownerUid = 1;
    int32_t notificationId = 1;

    advancedNotificationService_->StartPublishDelayedNotificationTimeOut(ownerUid, notificationId);

    auto ret = advancedNotificationService_->GetFromDelayedNotificationList(ownerUid, notificationId);
    ASSERT_EQ(ret, nullptr);
}

/**
 * @tc.name: StartPublishDelayedNotification_100
 * @tc.desc: Test StartPublishDelayedNotification when publish with updateOnly is true
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, StartPublishDelayedNotification_100, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetUpdateOnly(true);
    request->SetNotificationId(1);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    auto ret = advancedNotificationService_->StartPublishDelayedNotification(record);

    ASSERT_EQ(ret, (int)ERR_ANS_INNER_NOTIFICATION_NOT_EXISTS);
}

/**
 * @tc.name: StartPublishDelayedNotification_200
 * @tc.desc: Test StartPublishDelayedNotification when notificationList_ is empty
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, StartPublishDelayedNotification_200, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetAutoDeletedTime(INT64_MAX);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);

    auto ret = advancedNotificationService_->StartPublishDelayedNotification(record);

    ASSERT_EQ(ret, (int)ERR_OK);
}

/**
 * @tc.name: UpdateRecordByOwner_100
 * @tc.desc: Test UpdateRecordByOwner when notificationList_ is empty
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, UpdateRecordByOwner_100, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    bool isSystem = false;

    advancedNotificationService_->UpdateRecordByOwner(record, isSystem);
    auto creatorUid = request->GetCreatorUid();
    auto notificationId = request->GetNotificationId();
    auto ret = advancedNotificationService_->GetFromNotificationList(creatorUid, notificationId);

    ASSERT_EQ(ret, nullptr);
}

/**
 * @tc.name: UpdateRecordByOwner_200
 * @tc.desc: Test UpdateRecordByOwner when isSystem is true and timerId is not 0
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, UpdateRecordByOwner_200, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto localLiveViewContent = std::make_shared<NotificationLocalLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(localLiveViewContent);
    request->SetContent(content);
    request->SetUpdateByOwnerAllowed(true);
    std::shared_ptr<NotificationTemplate> notiTemplate = std::make_shared<NotificationTemplate>();
    std::shared_ptr<AAFwk::WantParams> data = std::make_shared<AAFwk::WantParams>();
    data->SetParam("progressValue", AAFwk::Integer::Box(1));
    notiTemplate->SetTemplateData(data);
    request->SetTemplate(notiTemplate);
    std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> agent =
        std::make_shared<AbilityRuntime::WantAgent::WantAgent>();
    request->SetWantAgent(agent);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    record->notification->SetFinishTimer(1);
    advancedNotificationService_->AddToNotificationList(record);
    bool isSystem = true;

    advancedNotificationService_->UpdateRecordByOwner(record, isSystem);
    auto ret = record->notification->GetFinishTimer();

    ASSERT_NE(ret, 0);
}

/**
 * @tc.name: UpdateRecordByOwner_300
 * @tc.desc: Test UpdateRecordByOwner when isSystem is false and timerId is not 0
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, UpdateRecordByOwner_300, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto localLiveViewContent = std::make_shared<NotificationLocalLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(localLiveViewContent);
    request->SetContent(content);
    request->SetUpdateByOwnerAllowed(true);
    std::shared_ptr<NotificationTemplate> notiTemplate = std::make_shared<NotificationTemplate>();
    std::shared_ptr<AAFwk::WantParams> data = std::make_shared<AAFwk::WantParams>();
    data->SetParam("progressValue", AAFwk::Integer::Box(1));
    notiTemplate->SetTemplateData(data);
    request->SetTemplate(notiTemplate);
    std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> agent =
        std::make_shared<AbilityRuntime::WantAgent::WantAgent>();
    request->SetWantAgent(agent);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    record->notification->SetFinishTimer(1);
    advancedNotificationService_->AddToNotificationList(record);
    bool isSystem = false;

    advancedNotificationService_->UpdateRecordByOwner(record, isSystem);
    auto ret = record->notification->GetFinishTimer();

    ASSERT_NE(ret, 0);
}

/**
 * @tc.name: UpdateRecordByOwner_400
 * @tc.desc: Test UpdateRecordByOwner when isSystem is false and downloadTemplate is null
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, UpdateRecordByOwner_400, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto localLiveViewContent = std::make_shared<NotificationLocalLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(localLiveViewContent);
    request->SetContent(content);
    request->SetUpdateByOwnerAllowed(true);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    record->notification->SetFinishTimer(1);
    advancedNotificationService_->AddToNotificationList(record);
    bool isSystem = false;

    advancedNotificationService_->UpdateRecordByOwner(record, isSystem);
    EXPECT_NE(record->notification, nullptr);
}

/**
 * @tc.name: StartFinishTimerForUpdate_100
 * @tc.desc: Test StartFinishTimerForUpdate when process is FINISH_PER
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, StartFinishTimerForUpdate_100, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    uint64_t process = NotificationConstant::FINISH_PER;

    advancedNotificationService_->StartFinishTimerForUpdate(record, process);

    ASSERT_EQ(record->finish_status, AdvancedNotificationService::UploadStatus::FINISH);
}

/**
 * @tc.name: StartFinishTimerForUpdate_200
 * @tc.desc: Test StartFinishTimerForUpdate when process is not FINISH_PER
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, StartFinishTimerForUpdate_200, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    uint64_t process = NotificationConstant::DEFAULT_FINISH_STATUS;

    advancedNotificationService_->StartFinishTimerForUpdate(record, process);

    ASSERT_EQ(record->finish_status, AdvancedNotificationService::UploadStatus::CONTINUOUS_UPDATE_TIME_OUT);
}

/**
 * @tc.name: SetFinishTimerForCommonLiveView_100
 * @tc.desc: Test SetFinishTimer
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, SetFinishTimerForCommonLiveView_100, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    record->request->SetAutoDeletedTime(100);
    ErrCode res = advancedNotificationService_->SetFinishTimer(record);
    EXPECT_EQ(res, ERR_OK);
}

HWTEST_F(AnsLiveViewServiceTest, AddAppObserverSet_00004, Function | SmallTest | Level1)
{
    auto service = AdvancedNotificationService::GetInstance();
    ASSERT_NE(service, nullptr);
    auto newRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    newRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto newLiveViewContent = std::make_shared<NotificationLiveViewContent>();
    newLiveViewContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto newContent = std::make_shared<NotificationContent>(newLiveViewContent);
    newRequest->SetContent(newContent);
    advancedNotificationService_->AddAppObserver(newRequest);
    advancedNotificationService_->RemoveCommonLiveViewNotification(100);
}

/**
 * @tc.name: RemoveCommonLiveViewNotification_00011
 * @tc.desc: Test RemoveCommonLiveViewNotification with a fully matched CommonLiveView record:
 *           the record passes GetCommonLiveViewRecordList filter, the sanitize loop iterates
 *           valid records (++it branch at line 2629) and removal executes.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, RemoveCommonLiveViewNotification_00011, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetCreatorPid(100);

    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    ASSERT_NE(liveContent, nullptr);
    liveContent->SetCreatePid(100); // must match the pid passed below
    liveContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);

    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);

    // register pid in observers directly (AddAppObserver registration depends on AppMgrClient)
    auto notificationAppObserver = sptr<NotificationAppStateObserver>::MakeSptr();
    advancedNotificationService_->appObserverMap_.insert(std::make_pair(100, notificationAppObserver));

    advancedNotificationService_->RemoveCommonLiveViewNotification(100);

    // matched record is removed from notificationList by the removal flow
    EXPECT_EQ(advancedNotificationService_->notificationList_.size(), 0);
}

HWTEST_F(AnsLiveViewServiceTest, AddAppObserverSet_00006, Function | SmallTest | Level1)
{
    auto newRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    ASSERT_NE(newRequest, nullptr);
    newRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto newLiveViewContent = std::make_shared<NotificationLiveViewContent>();
    newLiveViewContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    newRequest->SetCreatorPid(100);
    newRequest->SetOwnerBundleName("xc");
    auto newContent = std::make_shared<NotificationContent>(newLiveViewContent);
    newRequest->SetContent(newContent);

    auto notificationAppObserver = sptr<NotificationAppStateObserver>::MakeSptr();
    advancedNotificationService_->appObserverMap_.insert(std::make_pair(100, notificationAppObserver));
    advancedNotificationService_->AddAppObserver(newRequest);
    advancedNotificationService_->RemoveAppObserver(100);
    advancedNotificationService_->appObserverMap_.insert(std::make_pair(101, nullptr));
    advancedNotificationService_->RemoveAppObserver(101);
}

HWTEST_F(AnsLiveViewServiceTest, RemoveCommonLiveViewNotification_0003, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::SOCIAL_COMMUNICATION;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetCreatorPid(100);

    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    ASSERT_NE(liveContent, nullptr);
    auto content = std::make_shared<NotificationContent>(liveContent);
    ASSERT_NE(content, nullptr);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    ASSERT_NE(bundle, nullptr);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);

    auto newRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    newRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto newLiveViewContent = std::make_shared<NotificationLiveViewContent>();
    newLiveViewContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto newContent = std::make_shared<NotificationContent>(newLiveViewContent);
    newRequest->SetContent(newContent);
    advancedNotificationService_->AddAppObserver(newRequest);
    advancedNotificationService_->RemoveCommonLiveViewNotification(100);
}

/**
 * @tc.name: RemoveCommonLiveViewNotification_0004
 * @tc.desc: Test RemoveCommonLiveViewNotification with CommonLiveView but null request
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, RemoveCommonLiveViewNotification_0004, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetCreatorPid(100);

    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    ASSERT_NE(liveContent, nullptr);
    auto content = std::make_shared<NotificationContent>(liveContent);
    ASSERT_NE(content, nullptr);

    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    ASSERT_NE(bundle, nullptr);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    record->request = nullptr;
    advancedNotificationService_->AddToNotificationList(record);

    auto newRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    newRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto newLiveViewContent = std::make_shared<NotificationLiveViewContent>();
    newLiveViewContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto newContent = std::make_shared<NotificationContent>(newLiveViewContent);
    newRequest->SetContent(newContent);
    advancedNotificationService_->AddAppObserver(newRequest);
    advancedNotificationService_->RemoveCommonLiveViewNotification(100);
}

/**
 * @tc.name: RemoveCommonLiveViewNotification_0005
 * @tc.desc: Test RemoveCommonLiveViewNotification with CommonLiveView but pid not match
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, RemoveCommonLiveViewNotification_0005, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetCreatorPid(100);

    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    ASSERT_NE(liveContent, nullptr);
    liveContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto content = std::make_shared<NotificationContent>(liveContent);
    ASSERT_NE(content, nullptr);

    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    ASSERT_NE(bundle, nullptr);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);

    auto newRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    newRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto newLiveViewContent = std::make_shared<NotificationLiveViewContent>();
    newLiveViewContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto newContent = std::make_shared<NotificationContent>(newLiveViewContent);
    newRequest->SetContent(newContent);
    advancedNotificationService_->AddAppObserver(newRequest);
    advancedNotificationService_->RemoveCommonLiveViewNotification(200);
}

/**
 * @tc.name: RemoveCommonLiveViewNotification_0006
 * @tc.desc: Test RemoveCommonLiveViewNotification with CommonLiveView, pid matches but IsRemoveOnProcessExit false
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, RemoveCommonLiveViewNotification_0006, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetCreatorPid(100);

    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    ASSERT_NE(liveContent, nullptr);
    liveContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_INVAILD);
    auto content = std::make_shared<NotificationContent>(liveContent);
    ASSERT_NE(content, nullptr);
    request->SetContent(content);

    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    ASSERT_NE(bundle, nullptr);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);

    auto newRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    newRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto newLiveViewContent = std::make_shared<NotificationLiveViewContent>();
    newLiveViewContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto newContent = std::make_shared<NotificationContent>(newLiveViewContent);
    newRequest->SetContent(newContent);
    advancedNotificationService_->AddAppObserver(newRequest);
    advancedNotificationService_->RemoveCommonLiveViewNotification(100);
}

/**
 * @tc.name: RemoveCommonLiveViewNotification_0007
 * @tc.desc: Test RemoveCommonLiveViewNotification with all conditions met
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, RemoveCommonLiveViewNotification_0007, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetCreatorPid(100);

    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    ASSERT_NE(liveContent, nullptr);
    liveContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto content = std::make_shared<NotificationContent>(liveContent);
    ASSERT_NE(content, nullptr);
    request->SetContent(content);

    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    ASSERT_NE(bundle, nullptr);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);

    auto newRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    newRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto newLiveViewContent = std::make_shared<NotificationLiveViewContent>();
    newLiveViewContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto newContent = std::make_shared<NotificationContent>(newLiveViewContent);
    newRequest->SetContent(newContent);
    advancedNotificationService_->AddAppObserver(newRequest);
    advancedNotificationService_->RemoveCommonLiveViewNotification(100);
}

/**
 * @tc.name: RemoveCommonLiveViewNotification_0008
 * @tc.desc: Test RemoveCommonLiveViewNotification with multiple CommonLiveView, partial match
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, RemoveCommonLiveViewNotification_0008, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;

    sptr<NotificationRequest> request1 = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request1, nullptr);
    request1->SetSlotType(slotType);
    request1->SetNotificationId(1);
    request1->SetCreatorPid(100);

    auto liveContent1 = std::make_shared<NotificationLiveViewContent>();
    liveContent1->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto content1 = std::make_shared<NotificationContent>(liveContent1);
    request1->SetContent(content1);

    sptr<NotificationBundleOption> bundle1 = new NotificationBundleOption("test", 1);
    auto record1 = advancedNotificationService_->MakeNotificationRecord(request1, bundle1);
    advancedNotificationService_->AddToNotificationList(record1);

    sptr<NotificationRequest> request2 = new (std::nothrow) NotificationRequest();
    request2->SetSlotType(slotType);
    request2->SetNotificationId(2);
    request2->SetCreatorPid(200);

    auto liveContent2 = std::make_shared<NotificationLiveViewContent>();
    liveContent2->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto content2 = std::make_shared<NotificationContent>(liveContent2);
    request2->SetContent(content2);

    sptr<NotificationBundleOption> bundle2 = new NotificationBundleOption("test", 1);
    auto record2 = advancedNotificationService_->MakeNotificationRecord(request2, bundle2);
    advancedNotificationService_->AddToNotificationList(record2);

    auto newRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    newRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto newLiveViewContent = std::make_shared<NotificationLiveViewContent>();
    newLiveViewContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto newContent = std::make_shared<NotificationContent>(newLiveViewContent);
    newRequest->SetContent(newContent);
    advancedNotificationService_->AddAppObserver(newRequest);
    advancedNotificationService_->RemoveCommonLiveViewNotification(100);
}

/**
 * @tc.name: RemoveCommonLiveViewNotification_0009
 * @tc.desc: Test RemoveCommonLiveViewNotification with multiple CommonLiveView, all match
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, RemoveCommonLiveViewNotification_0009, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;

    sptr<NotificationRequest> request1 = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request1, nullptr);
    request1->SetSlotType(slotType);
    request1->SetNotificationId(1);
    request1->SetCreatorPid(100);

    auto liveContent1 = std::make_shared<NotificationLiveViewContent>();
    liveContent1->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto content1 = std::make_shared<NotificationContent>(liveContent1);
    ASSERT_NE(content1, nullptr);
    request1->SetContent(content1);

    sptr<NotificationBundleOption> bundle1 = new NotificationBundleOption("test", 1);
    auto record1 = advancedNotificationService_->MakeNotificationRecord(request1, bundle1);
    advancedNotificationService_->AddToNotificationList(record1);

    sptr<NotificationRequest> request2 = new (std::nothrow) NotificationRequest();
    request2->SetSlotType(slotType);
    request2->SetNotificationId(2);
    request2->SetCreatorPid(100);

    auto liveContent2 = std::make_shared<NotificationLiveViewContent>();
    liveContent2->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto content2 = std::make_shared<NotificationContent>(liveContent2);
    request2->SetContent(content2);

    sptr<NotificationBundleOption> bundle2 = new NotificationBundleOption("test", 1);
    auto record2 = advancedNotificationService_->MakeNotificationRecord(request2, bundle2);
    advancedNotificationService_->AddToNotificationList(record2);

    auto newRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    newRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto newLiveViewContent = std::make_shared<NotificationLiveViewContent>();
    newLiveViewContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto newContent = std::make_shared<NotificationContent>(newLiveViewContent);
    newRequest->SetContent(newContent);
    advancedNotificationService_->AddAppObserver(newRequest);
    advancedNotificationService_->RemoveCommonLiveViewNotification(100);
}

/**
 * @tc.name: RemoveCommonLiveViewNotification_00010
 * @tc.desc: Test RemoveCommonLiveViewNotification with mixed notification types
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, RemoveCommonLiveViewNotification_00010, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request1 = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request1, nullptr);
    request1->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request1->SetNotificationId(1);
    request1->SetCreatorPid(100);

    auto liveContent1 = std::make_shared<NotificationLiveViewContent>();
    liveContent1->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto content1 = std::make_shared<NotificationContent>(liveContent1);
    request1->SetContent(content1);

    sptr<NotificationBundleOption> bundle1 = new NotificationBundleOption("test", 1);
    auto record1 = advancedNotificationService_->MakeNotificationRecord(request1, bundle1);
    advancedNotificationService_->AddToNotificationList(record1);

    sptr<NotificationRequest> request2 = new (std::nothrow) NotificationRequest();
    request2->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    request2->SetNotificationId(2);
    request2->SetCreatorPid(100);

    auto liveContent2 = std::make_shared<NotificationLiveViewContent>();
    auto content2 = std::make_shared<NotificationContent>(liveContent2);
    request2->SetContent(content2);

    sptr<NotificationBundleOption> bundle2 = new NotificationBundleOption("test", 1);
    ASSERT_NE(bundle2, nullptr);
    auto record2 = advancedNotificationService_->MakeNotificationRecord(request2, bundle2);
    advancedNotificationService_->AddToNotificationList(record2);

    auto newRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    newRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto newLiveViewContent = std::make_shared<NotificationLiveViewContent>();
    newLiveViewContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto newContent = std::make_shared<NotificationContent>(newLiveViewContent);
    newRequest->SetContent(newContent);
    advancedNotificationService_->AddAppObserver(newRequest);
    advancedNotificationService_->RemoveCommonLiveViewNotification(100);
}

/**
 * @tc.name: RemoveCommonLiveViewNotification_00012
 * @tc.desc: Test RemoveCommonLiveViewNotification with a CommonLiveView record whose inner
 *           content is null: GetCommonLiveViewRecordList skips it at line 2658, recordList
 *           stays empty and nothing is removed.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, RemoveCommonLiveViewNotification_00012, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetCreatorPid(100);

    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    ASSERT_NE(liveContent, nullptr);
    liveContent->SetCreatePid(100);
    liveContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content); // sets notificationContentType_ to LIVE_VIEW
    // clear the inner content so GetNotificationContent() returns null (line 2657-2658)
    content->content_ = nullptr;

    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(record);

    auto notificationAppObserver = sptr<NotificationAppStateObserver>::MakeSptr();
    advancedNotificationService_->appObserverMap_.insert(std::make_pair(100, notificationAppObserver));

    advancedNotificationService_->RemoveCommonLiveViewNotification(100);

    // record is skipped by the null-content filter and stays in the list
    EXPECT_EQ(advancedNotificationService_->notificationList_.size(), 1);
}

/**
 * @tc.name: OnSubscriberAddWithSilentReplay_00001
 * @tc.desc: Test OnSubscriberAddWithSilentReplay with empty notification list
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, OnSubscriberAddWithSilentReplay_00001, Function | SmallTest | Level1)
{
    auto record = NotificationSubscriberManager::GetInstance()->CreateSubscriberRecord(nullptr);
    advancedNotificationService_->notificationList_.clear();
    auto ret = advancedNotificationService_->OnSubscriberAddWithSilentReplay(record);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: OnSubscriberAddWithSilentReplay_00002
 * @tc.desc: Test OnSubscriberAddWithSilentReplay with notification in list
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, OnSubscriberAddWithSilentReplay_00002, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto notificationRecord = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    advancedNotificationService_->AddToNotificationList(notificationRecord);

    auto record = NotificationSubscriberManager::GetInstance()->CreateSubscriberRecord(nullptr);
    auto ret = advancedNotificationService_->OnSubscriberAddWithSilentReplay(record);
    advancedNotificationService_->SelfClean(false);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: RecoverLiveViewFromDb_SkipRecovery_00001
 * @tc.desc: Test RecoverLiveViewFromDb skips recovery when fail_count >= 2 and cleans data
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverLiveViewFromDb_SkipRecovery_00001, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetReceiverUserId(100);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    liveContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    liveContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t futureTime = curTime + 3600 * 1000;
    request->SetUpdateDeadLine(futureTime);
    request->SetFinishDeadLine(futureTime);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test_skip", 1);
    AdvancedNotificationService::NotificationRequestDb requestDb =
        { .request = request, .bundleOption = bundle };
    auto ret = advancedNotificationService_->SetNotificationRequestToDb(requestDb);
    ASSERT_EQ(ret, (int)ERR_OK);

    SetFailCountToDb(100, 2);
    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->RecoverLiveViewFromDb(100);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);

    ASSERT_EQ(GetFailCountFromDb(100), 0);

    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, 100);
    ASSERT_EQ(requestsdb.size(), 0);
}

/**
 * @tc.name: RecoverSystemLiveViewFromDb_00001
 * @tc.desc: Test a persisted system live view is restored to the active list after a restart
 *           and is marked as not replayable.
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverSystemLiveViewFromDb_00001, Function | SmallTest | Level1)
{
    constexpr int32_t userId = 4242;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    request->SetNotificationId(1);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->SetReceiverUserId(userId);
    request->SetCreatorBundleName("test_system_recover");
    request->SetOwnerBundleName("test_system_recover");
    auto localContent = std::make_shared<NotificationLocalLiveViewContent>();
    localContent->SetType(1);
    request->SetContent(std::make_shared<NotificationContent>(localContent));
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test_system_recover", 1);
    AdvancedNotificationService::NotificationRequestDb requestDb = { .request = request, .bundleOption = bundle };
    ASSERT_EQ(advancedNotificationService_->SetNotificationRequestToDbCommon(requestDb), ERR_OK);

    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->RecoverLiveViewFromDb(userId);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
    auto record = advancedNotificationService_->notificationList_.front();
    ASSERT_NE(record->request, nullptr);
    EXPECT_TRUE(record->request->IsSystemLiveView());
    EXPECT_EQ(record->request->GetNotificationId(), 1);
    EXPECT_TRUE(record->isRecovered);
    EXPECT_TRUE(AdvancedNotificationService::IsTransientLiveView(record));

    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->DoubleDeleteNotificationFromDb(
        request->GetKey(), request->GetSecureKey(), userId);
}

/**
 * @tc.name: RecoverSystemLiveViewFromDb_UpdateByOwnerFlag_00003
 * @tc.desc: A recovered system live view keeps UpdateByOwnerAllowed so the owner update lookup still matches it.
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverSystemLiveViewFromDb_UpdateByOwnerFlag_00003, Function | SmallTest | Level1)
{
    constexpr int32_t userId = 4244;
    constexpr int32_t ownerUid = 1001;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    request->SetNotificationId(3);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->SetReceiverUserId(userId);
    request->SetCreatorUid(ownerUid);
    request->SetOwnerUid(ownerUid);
    request->SetCreatorBundleName("test_system_update_by_owner");
    request->SetOwnerBundleName("test_system_update_by_owner");
    request->SetUpdateByOwnerAllowed(true);
    auto localContent = std::make_shared<NotificationLocalLiveViewContent>();
    localContent->SetType(1);
    request->SetContent(std::make_shared<NotificationContent>(localContent));
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test_system_update_by_owner", ownerUid);
    AdvancedNotificationService::NotificationRequestDb requestDb = { .request = request, .bundleOption = bundle };
    ASSERT_EQ(advancedNotificationService_->SetNotificationRequestToDbCommon(requestDb), ERR_OK);

    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->RecoverLiveViewFromDb(userId);
    WaitForSvrQueue();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
    auto record = advancedNotificationService_->notificationList_.front();
    ASSERT_NE(record->request, nullptr);
    EXPECT_TRUE(record->request->IsSystemLiveView());
    EXPECT_TRUE(record->request->IsUpdateByOwnerAllowed());
    EXPECT_NE(advancedNotificationService_->GetFromNotificationList(ownerUid, 3), nullptr);

    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->DoubleDeleteNotificationFromDb(
        request->GetKey(), request->GetSecureKey(), userId);
}

/**
 * @tc.name: RecoverSystemLiveViewFromDb_Expired_00002
 * @tc.desc: Test an expired system live view is dropped and removed from the db during recovery.
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverSystemLiveViewFromDb_Expired_00002, Function | SmallTest | Level1)
{
    constexpr int32_t userId = 4243;
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    ASSERT_NE(request, nullptr);
    request->SetNotificationId(2);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->SetReceiverUserId(userId);
    request->SetCreatorBundleName("test_system_expired");
    request->SetOwnerBundleName("test_system_expired");
    request->SetAutoDeletedTime(curTime - 1000);
    auto localContent = std::make_shared<NotificationLocalLiveViewContent>();
    localContent->SetType(1);
    request->SetContent(std::make_shared<NotificationContent>(localContent));
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test_system_expired", 1);
    AdvancedNotificationService::NotificationRequestDb requestDb = { .request = request, .bundleOption = bundle };
    ASSERT_EQ(advancedNotificationService_->SetNotificationRequestToDbCommon(requestDb), ERR_OK);

    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->RecoverLiveViewFromDb(userId);
    SleepForFC();
    EXPECT_EQ(advancedNotificationService_->notificationList_.size(), 0);

    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, userId);
    EXPECT_EQ(requestsdb.size(), 0);
}

/**
 * @tc.name: RecoverLiveViewFromDbOnUserSwitch_DropsPersistedSystemLiveView_00001
 * @tc.desc: A system live view recovered by the recovery that USER_SWITCHED triggers stays in
 *           memory, while its db row is dropped so a later service start does not recover it again.
 * @tc.type: FUNC
 * @tc.require: issue#4470
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverLiveViewFromDbOnUserSwitch_DropsPersistedSystemLiveView_00001,
    Function | SmallTest | Level1)
{
    constexpr int32_t userId = 4244;
    sptr<NotificationRequest> request = BuildAppSystemLiveViewRequest(userId, 3, "user_switch");
    ASSERT_NE(request, nullptr);
    ASSERT_TRUE(request->IsSystemLiveView());
    sptr<NotificationBundleOption> bundle =
        new (std::nothrow) NotificationBundleOption("test_app_system_live_view", TEST_CREATOR_UID);
    AdvancedNotificationService::NotificationRequestDb requestDb = { .request = request, .bundleOption = bundle };
    ASSERT_EQ(advancedNotificationService_->SetNotificationRequestToDbCommon(requestDb), ERR_OK);

    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->RecoverLiveViewFromDbOnUserSwitch(userId);
    WaitForSvrQueue();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1U);
    EXPECT_TRUE(advancedNotificationService_->notificationList_.front()->request->IsSystemLiveView());
    EXPECT_FALSE(LiveViewKvExists(request->GetSecureKey(), userId));

    advancedNotificationService_->notificationList_.clear();
}

/**
 * @tc.name: RecoverLiveViewFromDbOnUserSwitch_KeepsStartRecoveryRows_00002
 * @tc.desc: System live views recovered by the service-start recovery keep their db rows (a
 *           subfoundation crash/restart emits no USER_SWITCHED), and a later USER_SWITCHED for the
 *           same user touches neither the rows nor the records because it triggers no recovery.
 * @tc.type: FUNC
 * @tc.require: issue#4470
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverLiveViewFromDbOnUserSwitch_KeepsStartRecoveryRows_00002,
    Function | SmallTest | Level1)
{
    constexpr int32_t userId = 4245;
    sptr<NotificationRequest> request = BuildAppSystemLiveViewRequest(userId, 4, "start_recovery");
    ASSERT_NE(request, nullptr);
    sptr<NotificationBundleOption> bundle =
        new (std::nothrow) NotificationBundleOption("test_app_system_live_view", TEST_CREATOR_UID);
    AdvancedNotificationService::NotificationRequestDb requestDb = { .request = request, .bundleOption = bundle };
    ASSERT_EQ(advancedNotificationService_->SetNotificationRequestToDbCommon(requestDb), ERR_OK);

    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->RecoverLiveViewFromDb(userId);
    WaitForSvrQueue();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1U);
    EXPECT_TRUE(LiveViewKvExists(request->GetSecureKey(), userId));

    advancedNotificationService_->RecoverLiveViewFromDbOnUserSwitch(userId);
    WaitForSvrQueue();
    EXPECT_EQ(advancedNotificationService_->notificationList_.size(), 1U);
    EXPECT_TRUE(LiveViewKvExists(request->GetSecureKey(), userId));

    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->DoubleDeleteNotificationFromDb(
        request->GetKey(), request->GetSecureKey(), userId);
}

/**
 * @tc.name: RecoverLiveViewFromDbOnUserSwitch_RepeatedSwitchKeepsAppRows_00003
 * @tc.desc: Frequent USER_SWITCHED events are harmless: once the user has recovered, a later event
 *           triggers no recovery and keeps the db rows written by apps since.
 * @tc.type: FUNC
 * @tc.require: issue#4470
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverLiveViewFromDbOnUserSwitch_RepeatedSwitchKeepsAppRows_00003,
    Function | SmallTest | Level1)
{
    constexpr int32_t userId = 4246;
    sptr<NotificationRequest> first = BuildAppSystemLiveViewRequest(userId, 5, "switch_first");
    sptr<NotificationBundleOption> bundle =
        new (std::nothrow) NotificationBundleOption("test_app_system_live_view", TEST_CREATOR_UID);
    ASSERT_NE(first, nullptr);
    AdvancedNotificationService::NotificationRequestDb firstDb = { .request = first, .bundleOption = bundle };
    ASSERT_EQ(advancedNotificationService_->SetNotificationRequestToDbCommon(firstDb), ERR_OK);

    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->RecoverLiveViewFromDbOnUserSwitch(userId);
    WaitForSvrQueue();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1U);
    EXPECT_FALSE(LiveViewKvExists(first->GetSecureKey(), userId));

    // The app publishes again after the switch: its db row must survive the next USER_SWITCHED.
    sptr<NotificationRequest> republished = BuildAppSystemLiveViewRequest(userId, 6, "switch_republished");
    ASSERT_NE(republished, nullptr);
    auto record = advancedNotificationService_->MakeNotificationRecord(republished, bundle);
    ASSERT_NE(record, nullptr);
    ASSERT_EQ(advancedNotificationService_->AssignToNotificationList(record, false), ERR_OK);
    AdvancedNotificationService::NotificationRequestDb republishedDb =
        { .request = republished, .bundleOption = bundle };
    ASSERT_EQ(advancedNotificationService_->SetNotificationRequestToDbCommon(republishedDb), ERR_OK);

    advancedNotificationService_->RecoverLiveViewFromDbOnUserSwitch(userId);
    WaitForSvrQueue();
    EXPECT_EQ(advancedNotificationService_->notificationList_.size(), 2U);
    EXPECT_TRUE(LiveViewKvExists(republished->GetSecureKey(), userId));

    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->DoubleDeleteNotificationFromDb(
        republished->GetKey(), republished->GetSecureKey(), userId);
}

/**
 * @tc.name: RecoverLiveViewFromDbOnUserSwitch_OnlySystemLiveViewsOfTriggeredUser_00004
 * @tc.desc: The recovery that USER_SWITCHED triggers for one user drops only the db rows of that
 *           user's system live views: its common live views and the system live views of another
 *           user are kept.
 * @tc.type: FUNC
 * @tc.require: issue#4470
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverLiveViewFromDbOnUserSwitch_OnlySystemLiveViewsOfTriggeredUser_00004,
    Function | SmallTest | Level1)
{
    constexpr int32_t userId = 4247;
    constexpr int32_t otherUserId = 4248;
    sptr<NotificationBundleOption> systemBundle =
        new (std::nothrow) NotificationBundleOption("test_app_system_live_view", TEST_CREATOR_UID);
    sptr<NotificationBundleOption> commonBundle = new NotificationBundleOption("recover_test", TEST_CREATOR_UID);
    sptr<NotificationRequest> common = BuildRecoverableLiveViewRequest(userId, "switch_common");
    sptr<NotificationRequest> system = BuildAppSystemLiveViewRequest(userId, 7, "switch_system");
    sptr<NotificationRequest> otherSystem = BuildAppSystemLiveViewRequest(otherUserId, 8, "other_system");
    ASSERT_NE(common, nullptr);
    ASSERT_NE(system, nullptr);
    ASSERT_NE(otherSystem, nullptr);
    AdvancedNotificationService::NotificationRequestDb commonDb = { .request = common, .bundleOption = commonBundle };
    AdvancedNotificationService::NotificationRequestDb systemDb =
        { .request = system, .bundleOption = systemBundle };
    AdvancedNotificationService::NotificationRequestDb otherSystemDb =
        { .request = otherSystem, .bundleOption = systemBundle };
    ASSERT_EQ(advancedNotificationService_->SetNotificationRequestToDb(commonDb), ERR_OK);
    ASSERT_EQ(advancedNotificationService_->SetNotificationRequestToDbCommon(systemDb), ERR_OK);
    ASSERT_EQ(advancedNotificationService_->SetNotificationRequestToDbCommon(otherSystemDb), ERR_OK);

    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->RecoverLiveViewFromDbOnUserSwitch(userId);
    WaitForSvrQueue();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 2U);
    EXPECT_FALSE(LiveViewKvExists(system->GetSecureKey(), userId));
    EXPECT_TRUE(LiveViewKvExists(common->GetSecureKey(), userId));
    EXPECT_TRUE(LiveViewKvExists(otherSystem->GetSecureKey(), otherUserId));

    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->DoubleDeleteNotificationFromDb(
        common->GetKey(), common->GetSecureKey(), userId);
    advancedNotificationService_->DoubleDeleteNotificationFromDb(
        otherSystem->GetKey(), otherSystem->GetSecureKey(), otherUserId);
}

/**
 * @tc.name: RecoverLiveViewFromDb_AllUsersSkip_00001
 * @tc.desc: Test RecoverLiveViewFromDb returns early when all users are skipped
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverLiveViewFromDb_AllUsersSkip_00001, Function | SmallTest | Level1)
{
    SetFailCountToDb(100, 2);
    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->RecoverLiveViewFromDb(100);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
    ASSERT_EQ(GetFailCountFromDb(100), 0);
}

/**
 * @tc.name: RecoverLiveViewFromDb_NormalRecovery_00001
 * @tc.desc: Test RecoverLiveViewFromDb with valid live view, fail_count increments then resets
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverLiveViewFromDb_NormalRecovery_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    liveViewContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetCreatorUid(TEST_CREATOR_UID);
    request->SetCreatorUserId(TEST_CREATOR_UID);
    request->SetReceiverUserId(100);
    request->SetLabel("test_normal");
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t futureTime = curTime + 3600 * 1000;
    request->SetUpdateDeadLine(futureTime);
    request->SetFinishDeadLine(futureTime);
    request->SetGeofenceTriggerDeadLine(futureTime);
    std::shared_ptr<NotificationFlags> flags = std::make_shared<NotificationFlags>();
    flags->SetSoundEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetVibrationEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetLockScreenEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetBannerEnabled(NotificationConstant::FlagStatus::OPEN);
    request->SetFlags(flags);
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption("BundleName_normal", 100);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDb(requestDbObj);
    ASSERT_EQ(result, ERR_OK);

    advancedNotificationService_->RecoverLiveViewFromDb(100);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);

    ASSERT_EQ(GetFailCountFromDb(100), 0);

    advancedNotificationService_->DoubleDeleteNotificationFromDb(
        request->GetKey(), request->GetSecureKey(), 100);
}

/**
 * @tc.name: RecoverLiveViewFromDb_ExpiredLiveView_00001
 * @tc.desc: Test RecoverLiveViewFromDb with expired deadline, IsCanRecoverCommon returns false
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverLiveViewFromDb_ExpiredLiveView_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    liveViewContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetCreatorUid(TEST_CREATOR_UID);
    request->SetCreatorUserId(TEST_CREATOR_UID);
    request->SetReceiverUserId(100);
    request->SetLabel("test_expired");
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t pastTime = curTime - 1000;
    request->SetUpdateDeadLine(pastTime);
    request->SetFinishDeadLine(pastTime);
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption("BundleName_expired", 100);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDb(requestDbObj);
    ASSERT_EQ(result, ERR_OK);

    advancedNotificationService_->RecoverLiveViewFromDb(100);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);

    ASSERT_EQ(GetFailCountFromDb(100), 0);

    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, 100);
    ASSERT_EQ(requestsdb.size(), 0);
}

/**
 * @tc.name: RecoverLiveViewFromDb_LiveViewEnd_00001
 * @tc.desc: Test RecoverLiveViewFromDb with LIVE_VIEW_END status, not recoverable
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverLiveViewFromDb_LiveViewEnd_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_END);
    liveViewContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetCreatorUid(TEST_CREATOR_UID);
    request->SetCreatorUserId(TEST_CREATOR_UID);
    request->SetReceiverUserId(100);
    request->SetLabel("test_end");
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption("BundleName_end", 100);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDb(requestDbObj);
    ASSERT_EQ(result, ERR_OK);

    advancedNotificationService_->RecoverLiveViewFromDb(100);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);

    ASSERT_EQ(GetFailCountFromDb(100), 0);

    advancedNotificationService_->DoubleDeleteNotificationFromDb(
        request->GetKey(), request->GetSecureKey(), 100);
}

/**
 * @tc.name: RecoverLiveViewFromDb_EmptyDb_00001
 * @tc.desc: Test RecoverLiveViewFromDb with empty DB, no crash and fail_count reset
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverLiveViewFromDb_EmptyDb_00001, Function | SmallTest | Level1)
{
    SetFailCountToDb(100, 0);
    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->RecoverLiveViewFromDb(100);
    SleepForFC();
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
    ASSERT_EQ(GetFailCountFromDb(100), 0);
}

/**
 * @tc.name: RecoverLiveViewFromDb_EmptyDb_NoAccumulation_00001
 * @tc.desc: Test RecoverLiveViewFromDb with empty DB twice, fail_count should not accumulate to trigger cleanup
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverLiveViewFromDb_EmptyDb_NoAccumulation_00001, Function | SmallTest | Level1)
{
    SetFailCountToDb(100, 0);
    advancedNotificationService_->notificationList_.clear();

    advancedNotificationService_->RecoverLiveViewFromDb(100);
    SleepForFC();
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
    ASSERT_EQ(GetFailCountFromDb(100), 0);

    advancedNotificationService_->RecoverLiveViewFromDb(100);
    SleepForFC();
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
    ASSERT_EQ(GetFailCountFromDb(100), 0);
}

/**
 * @tc.name: RecoverLiveViewFromDb_FailCountOne_00001
 * @tc.desc: Test RecoverLiveViewFromDb with fail_count=1, allows recovery and resets
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverLiveViewFromDb_FailCountOne_00001, Function | SmallTest | Level1)
{
    SetFailCountToDb(100, 1);
    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->RecoverLiveViewFromDb(100);
    SleepForFC();
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
}

/**
 * @tc.name: RecoverLiveViewFromDb_FailCountTwo_00001
 * @tc.desc: Test RecoverLiveViewFromDb with fail_count=2, allows recovery and resets
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverLiveViewFromDb_FailCountTwo_00001, Function | SmallTest | Level1)
{
    SetFailCountToDb(100, 2);
    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->RecoverLiveViewFromDb(100);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
    ASSERT_EQ(GetFailCountFromDb(100), 0);
}

/**
 * @tc.name: ProcessRecoveryEntry_NullRequest_00001
 * @tc.desc: Test ProcessRecoveryEntry with null request
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, ProcessRecoveryEntry_NullRequest_00001, Function | SmallTest | Level1)
{
    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    AdvancedNotificationService::NotificationRequestDb requestDb =
        { .request = nullptr, .bundleOption = nullptr };
    requestsdb.push_back(requestDb);
    std::vector<std::string> keys;
    advancedNotificationService_->ProcessRecoveryEntry(requestsdb, 0, keys);
    ASSERT_TRUE(keys.empty());
}

/**
 * @tc.name: ProcessRecoveryEntry_NormalEntry_00001
 * @tc.desc: Test ProcessRecoveryEntry with valid CommonLiveView request
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, ProcessRecoveryEntry_NormalEntry_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    liveViewContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetCreatorUid(TEST_CREATOR_UID);
    request->SetCreatorUserId(TEST_CREATOR_UID);
    request->SetReceiverUserId(100);
    request->SetLabel("test_entry");
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t futureTime = curTime + 3600 * 1000;
    request->SetUpdateDeadLine(futureTime);
    request->SetFinishDeadLine(futureTime);
    request->SetGeofenceTriggerDeadLine(futureTime);
    std::shared_ptr<NotificationFlags> flags = std::make_shared<NotificationFlags>();
    flags->SetSoundEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetVibrationEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetLockScreenEnabled(NotificationConstant::FlagStatus::OPEN);
    flags->SetBannerEnabled(NotificationConstant::FlagStatus::OPEN);
    request->SetFlags(flags);
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption("BundleName_entry", 100);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDb(requestDbObj);
    ASSERT_EQ(result, ERR_OK);
    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    requestsdb.push_back(requestDbObj);
    std::vector<std::string> keys;
    advancedNotificationService_->ProcessRecoveryEntry(requestsdb, 0, keys);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
    advancedNotificationService_->DoubleDeleteNotificationFromDb(
        request->GetKey(), request->GetSecureKey(), 100);
}

/**
 * @tc.name: ProcessRecoveryEntry_ExpiredEntry_00001
 * @tc.desc: Test ProcessRecoveryEntry with expired deadline
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, ProcessRecoveryEntry_ExpiredEntry_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    liveViewContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetCreatorUid(TEST_CREATOR_UID);
    request->SetCreatorUserId(TEST_CREATOR_UID);
    request->SetReceiverUserId(100);
    request->SetLabel("test_exp_e");
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t pastTime = curTime - 1000;
    request->SetUpdateDeadLine(pastTime);
    request->SetFinishDeadLine(pastTime);
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption("BundleName_exp_e", 100);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDb(requestDbObj);
    ASSERT_EQ(result, ERR_OK);
    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    requestsdb.push_back(requestDbObj);
    std::vector<std::string> keys;
    advancedNotificationService_->ProcessRecoveryEntry(requestsdb, 0, keys);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
    std::vector<AdvancedNotificationService::NotificationRequestDb> checkdb;
    advancedNotificationService_->GetBatchNotificationRequestsFromDb(checkdb, 100);
    ASSERT_EQ(checkdb.size(), 0);
}

/**
 * @tc.name: ProcessRecoveryEntry_LiveViewEnd_00001
 * @tc.desc: Test ProcessRecoveryEntry with LIVE_VIEW_END status
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, ProcessRecoveryEntry_LiveViewEnd_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_END);
    liveViewContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetCreatorUid(TEST_CREATOR_UID);
    request->SetCreatorUserId(TEST_CREATOR_UID);
    request->SetReceiverUserId(100);
    request->SetLabel("test_end_e");
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption("BundleName_end_e", 100);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDb(requestDbObj);
    ASSERT_EQ(result, ERR_OK);
    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    requestsdb.push_back(requestDbObj);
    std::vector<std::string> keys;
    advancedNotificationService_->ProcessRecoveryEntry(requestsdb, 0, keys);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
    advancedNotificationService_->DoubleDeleteNotificationFromDb(
        request->GetKey(), request->GetSecureKey(), 100);
}

/**
 * @tc.name: GetRecoverFailCount_InvalidValue_00001
 * @tc.desc: Test GetRecoverFailCount with invalid value in DB
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, GetRecoverFailCount_InvalidValue_00001, Function | SmallTest | Level1)
{
    NotificationPreferences::GetInstance()->SetKvToDb("ans_recover_fail_count", "abc", 100);
    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->RecoverLiveViewFromDb(100);
    SleepForFC();
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);

    NotificationPreferences::GetInstance()->SetKvToDb("ans_recover_fail_count", "-5", 100);
    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->RecoverLiveViewFromDb(100);
    SleepForFC();
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);

    NotificationPreferences::GetInstance()->DeleteKvFromDb("ans_recover_fail_count", 100);
}

/**
 * @tc.name: CleanUserLiveViewData_WithData_00001
 * @tc.desc: Test CleanUserLiveViewData deletes all live view data
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, CleanUserLiveViewData_WithData_00001, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    request->SetReceiverUserId(100);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    liveContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    liveContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t futureTime = curTime + 3600 * 1000;
    request->SetUpdateDeadLine(futureTime);
    request->SetFinishDeadLine(futureTime);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test_clean2", 1);
    AdvancedNotificationService::NotificationRequestDb requestDb =
        { .request = request, .bundleOption = bundle };
    auto ret = advancedNotificationService_->SetNotificationRequestToDb(requestDb);
    ASSERT_EQ(ret, (int)ERR_OK);
    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    ret = advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, 100);
    ASSERT_EQ(requestsdb.size(), 1);
    SetFailCountToDb(100, 2);
    advancedNotificationService_->RecoverLiveViewFromDb(100);
    SleepForFC();
    requestsdb.clear();
    advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, 100);
    ASSERT_EQ(requestsdb.size(), 0);
}

/**
 * @tc.name: ProcessRecoveryEntry_NoContentFillFail_00001
 * @tc.desc: Test ProcessRecoveryEntry where FillNotificationRecord fails (request without content)
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, ProcessRecoveryEntry_NoContentFillFail_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    request->SetCreatorUid(TEST_CREATOR_UID);
    request->SetCreatorUserId(TEST_CREATOR_UID);
    request->SetReceiverUserId(100);
    request->SetLabel("test_nofill");
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t futureTime = curTime + 3600 * 1000;
    request->SetUpdateDeadLine(futureTime);
    request->SetFinishDeadLine(futureTime);
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption("BundleName_nofill", 100);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDb(requestDbObj);
    ASSERT_EQ(result, ERR_OK);
    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    requestsdb.push_back(requestDbObj);
    std::vector<std::string> keys;
    advancedNotificationService_->ProcessRecoveryEntry(requestsdb, 0, keys);
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
    std::vector<AdvancedNotificationService::NotificationRequestDb> checkdb;
    advancedNotificationService_->GetBatchNotificationRequestsFromDb(checkdb, 100);
    ASSERT_EQ(checkdb.size(), 0);
}

/**
 * @tc.name: ProcessRecoveryEntry_EmptyBundleName_00001
 * @tc.desc: Test ProcessRecoveryEntry with empty bundle name (skip Filter branch)
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, ProcessRecoveryEntry_EmptyBundleName_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    liveViewContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetCreatorUid(TEST_CREATOR_UID);
    request->SetCreatorUserId(TEST_CREATOR_UID);
    request->SetReceiverUserId(100);
    request->SetLabel("test_emptybn");
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t futureTime = curTime + 3600 * 1000;
    request->SetUpdateDeadLine(futureTime);
    request->SetFinishDeadLine(futureTime);
    request->SetGeofenceTriggerDeadLine(futureTime);
    sptr<NotificationBundleOption> bundleOption = new NotificationBundleOption("test_emptybn_ok", 100);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = bundleOption };
    auto result = advancedNotificationService_->SetNotificationRequestToDb(requestDbObj);
    ASSERT_EQ(result, ERR_OK);
    advancedNotificationService_->RecoverLiveViewFromDb(100);
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 1);
    advancedNotificationService_->DoubleDeleteNotificationFromDb(
        request->GetKey(), request->GetSecureKey(), 100);
}

/**
 * @tc.name: StartRecoveryTimers_NonCommonLiveView_00001
 * @tc.desc: Test StartRecoveryTimers with non-CommonLiveView request (else branch)
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, StartRecoveryTimers_NonCommonLiveView_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    request->SetCreatorUid(TEST_CREATOR_UID);
    request->SetCreatorUserId(TEST_CREATOR_UID);
    request->SetReceiverUserId(100);
    request->SetLabel("test_nonclv");
    request->SetSlotType(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t futureTime = curTime + 3600 * 1000;
    request->SetAutoDeletedTime(futureTime);
    auto record = advancedNotificationService_->MakeNotificationRecord(request,
        new NotificationBundleOption("test_nonclv", 100));
    ASSERT_NE(record, nullptr);
    record->slot = new NotificationSlot(NotificationConstant::SlotType::SOCIAL_COMMUNICATION);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = new NotificationBundleOption("test_nonclv", 100) };
    advancedNotificationService_->StartRecoveryTimers(requestDbObj, record);
    ASSERT_NE(record->notification, nullptr);
    ASSERT_NE(record->slot, nullptr);
}

/**
 * @tc.name: StartRecoveryTimers_NoGeofenceTrigger_00001
 * @tc.desc: Test StartRecoveryTimers with CommonLiveView but no GeofenceTriggerDeadLine
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, StartRecoveryTimers_NoGeofenceTrigger_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    sptr<NotificationRequest> request = new NotificationRequest(1);
    std::shared_ptr<NotificationLiveViewContent> liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetLiveViewStatus(NotificationLiveViewContent::LiveViewStatus::LIVE_VIEW_CREATE);
    liveViewContent->SetContentType(static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW));
    std::shared_ptr<NotificationContent> content = std::make_shared<NotificationContent>(liveViewContent);
    request->SetContent(content);
    request->SetCreatorUid(TEST_CREATOR_UID);
    request->SetCreatorUserId(TEST_CREATOR_UID);
    request->SetReceiverUserId(100);
    request->SetLabel("test_nogeo");
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t futureTime = curTime + 3600 * 1000;
    request->SetUpdateDeadLine(futureTime);
    request->SetFinishDeadLine(futureTime);
    auto record = advancedNotificationService_->MakeNotificationRecord(request,
        new NotificationBundleOption("test_nogeo", 100));
    ASSERT_NE(record, nullptr);
    record->slot = new NotificationSlot(NotificationConstant::SlotType::LIVE_VIEW);
    AdvancedNotificationService::NotificationRequestDb requestDbObj =
        { .request = request, .bundleOption = new NotificationBundleOption("test_nogeo", 100) };
    advancedNotificationService_->StartRecoveryTimers(requestDbObj, record);
    ASSERT_NE(record->notification, nullptr);
    ASSERT_NE(record->slot, nullptr);
    ASSERT_EQ(record->slot->GetAuthorizedStatus(), NotificationSlot::AuthorizedStatus::AUTHORIZED);
}

/**
 * @tc.name: GetRecoverFailCount_PartialAndNegative_00001
 * @tc.desc: Test GetRecoverFailCount with partial number and negative value
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, GetRecoverFailCount_PartialAndNegative_00001, Function | SmallTest | Level1)
{
    NotificationPreferences::GetInstance()->SetKvToDb("ans_recover_fail_count", "12abc", 100);
    advancedNotificationService_->RecoverLiveViewFromDb(100);
    SleepForFC();
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
    SetFailCountToDb(100, 0);
    NotificationPreferences::GetInstance()->SetKvToDb("ans_recover_fail_count", "-5", 101);
    advancedNotificationService_->RecoverLiveViewFromDb(101);
    SleepForFC();
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
    NotificationPreferences::GetInstance()->DeleteKvFromDb("ans_recover_fail_count", 100);
    NotificationPreferences::GetInstance()->DeleteKvFromDb("ans_recover_fail_count", 101);
}

/**
 * @tc.name: RecoverLiveViewFromDb_AllUsersPath_00001
 * @tc.desc: Test RecoverLiveViewFromDb with userId=-1 (all users path)
 * @tc.type: FUNC
 * @tc.require: issue#4214
 */
HWTEST_F(AnsLiveViewServiceTest, RecoverLiveViewFromDb_AllUsersPath_00001, Function | SmallTest | Level1)
{
    advancedNotificationService_->notificationList_.clear();
    advancedNotificationService_->RecoverLiveViewFromDb(-1);
    SleepForFC();
    SleepForFC();
    ASSERT_EQ(advancedNotificationService_->notificationList_.size(), 0);
}

/**
 * @tc.name: IsLiveViewCanRecover_NullContent_001
 * @tc.desc: Test IsLiveViewCanRecover returns false (not crash) when IsCommonLiveView is true but content is nullptr,
 *           simulating a deserialized request whose type field is set independently of the content pointer.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, IsLiveViewCanRecover_NullContent_001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->notificationContentType_ = NotificationContent::Type::LIVE_VIEW;
    ASSERT_EQ(request->IsCommonLiveView(), true);
    ASSERT_EQ(request->GetContent(), nullptr);

    ASSERT_EQ(advancedNotificationService_->IsLiveViewCanRecover(request), false);
}

/**
 * @tc.name: GetLockScreenPictureFromDb_NullContent_001
 * @tc.desc: Test GetLockScreenPictureFromDb returns ERR_ANS_INNER_INVALID_PARAM (not crash) when content is nullptr
 *           but IsCommonLiveView is true, simulating a deserialized request from DB.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, GetLockScreenPictureFromDb_NullContent_001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->notificationContentType_ = NotificationContent::Type::LIVE_VIEW;
    ASSERT_EQ(request->IsCommonLiveView(), true);
    ASSERT_EQ(request->GetContent(), nullptr);

    ASSERT_EQ(advancedNotificationService_->GetLockScreenPictureFromDb(request), (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: UpdateNotificationTimerInfo_NullContent_001
 * @tc.desc: Test UpdateNotificationTimerInfo returns ERR_ANS_INNER_INVALID_PARAM (not crash) when IsCommonLiveView
 *           is true but content is nullptr, simulating a deserialized/malformed request reaching the publish path.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, UpdateNotificationTimerInfo_NullContent_001, Function | SmallTest | Level1)
{
    auto record = std::make_shared<NotificationRecord>();
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->notificationContentType_ = NotificationContent::Type::LIVE_VIEW;
    ASSERT_EQ(request->IsCommonLiveView(), true);
    ASSERT_EQ(request->GetContent(), nullptr);
    record->request = request;

    ASSERT_EQ(advancedNotificationService_->UpdateNotificationTimerInfo(record), (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: SetNotificationRequestToDb_NullContent_001
 * @tc.desc: Test SetNotificationRequestToDb returns ERR_ANS_INNER_INVALID_PARAM (not crash) when IsCommonLiveView
 *           is true but content is nullptr, simulating a SA-published request with null content.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, SetNotificationRequestToDb_NullContent_001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->notificationContentType_ = NotificationContent::Type::LIVE_VIEW;
    ASSERT_EQ(request->IsCommonLiveView(), true);
    ASSERT_EQ(request->GetContent(), nullptr);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    AdvancedNotificationService::NotificationRequestDb requestDb =
        { .request = request, .bundleOption = bundle };

    ASSERT_EQ(advancedNotificationService_->SetNotificationRequestToDb(requestDb), (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: SetLockScreenPictureToDb_NullContent_001
 * @tc.desc: Test SetLockScreenPictureToDb returns ERR_ANS_INNER_INVALID_PARAM (not crash) when content is nullptr,
 *           covering the path where the old code dereferenced content before its own IsCommonLiveView check.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, SetLockScreenPictureToDb_NullContent_001, Function | SmallTest | Level1)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->notificationContentType_ = NotificationContent::Type::LIVE_VIEW;
    ASSERT_EQ(request->IsCommonLiveView(), true);
    ASSERT_EQ(request->GetContent(), nullptr);

    ASSERT_EQ(advancedNotificationService_->SetLockScreenPictureToDb(request), (int)ERR_ANS_INNER_INVALID_PARAM);
}

/**
 * @tc.name: SetFinishTimer_InvalidAutoDeletedTime_001
 * @tc.desc: Test SetFinishTimer with autoDeletedTime <= 0 uses default MAX_FINISH_TIME
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, SetFinishTimer_InvalidAutoDeletedTime_001, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    record->request->SetAutoDeletedTime(-1);
    ErrCode res = advancedNotificationService_->SetFinishTimer(record);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.name: SetFinishTimer_InvalidAutoDeletedTime_002
 * @tc.desc: Test SetFinishTimer with autoDeletedTime = 0 uses default
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, SetFinishTimer_InvalidAutoDeletedTime_002, Function | SmallTest | Level1)
{
    auto slotType = NotificationConstant::SlotType::LIVE_VIEW;
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    request->SetSlotType(slotType);
    request->SetNotificationId(1);
    auto liveContent = std::make_shared<NotificationLiveViewContent>();
    auto content = std::make_shared<NotificationContent>(liveContent);
    request->SetContent(content);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("test", 1);
    auto record = advancedNotificationService_->MakeNotificationRecord(request, bundle);
    record->request->SetAutoDeletedTime(0);
    ErrCode res = advancedNotificationService_->SetFinishTimer(record);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.name: LiveViewInvalidDataCleanupTest001
 * @tc.desc: Test invalid json and construct-failed live view rows are deleted on recovery (AC-1.2)
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, LiveViewInvalidDataCleanupTest001, Function | SmallTest | Level1)
{
    int32_t userId = 100;
    sptr<NotificationRequest> request = BuildRecoverableLiveViewRequest(userId, "invalid_json_row");
    ASSERT_NE(request, nullptr);
    const std::string secureKey = request->GetSecureKey();

    ASSERT_EQ(SetRawLiveViewRecordToDb(secureKey, "not-a-json", userId), ERR_OK);
    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    ASSERT_EQ(advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, userId), ERR_OK);
    ASSERT_EQ(requestsdb.size(), 0);
    ASSERT_FALSE(LiveViewKvExists(secureKey, userId));

    nlohmann::json badJson = {
        {"slotType", static_cast<int32_t>(NotificationConstant::SlotType::LIVE_VIEW)},
        {"notificationContentType", static_cast<int32_t>(NotificationContent::Type::LIVE_VIEW)},
        {"content", nlohmann::json::object()},
        {"updateDeadLine", 4102444800000LL},
        {"finishDeadLine", 4102444800000LL},
    };
    ASSERT_EQ(SetRawLiveViewRecordToDb(secureKey, badJson.dump(), userId), ERR_OK);
    requestsdb.clear();
    ASSERT_EQ(advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, userId), ERR_OK);
    ASSERT_EQ(requestsdb.size(), 0);
    ASSERT_FALSE(LiveViewKvExists(secureKey, userId));

    // Empty live view table makes the underlying batch query return an RDB-layer error
    // (pre-existing behavior, see advanced_notification_geofence_service_test.cpp); only the
    // "no row is returned" behavior matters here.
    requestsdb.clear();
    (void)advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, userId);
    ASSERT_EQ(requestsdb.size(), 0);
    // Legacy plain-key row (ans_live_view_*): invalid JSON is removed with related keys.
    sptr<NotificationRequest> plainRequest = BuildRecoverableLiveViewRequest(userId, "legacy_plain_row");
    ASSERT_NE(plainRequest, nullptr);
    ASSERT_EQ(NotificationPreferences::GetInstance()->SetKvToDb(
        plainRequest->GetKey(), "not-a-json", userId), ERR_OK);
    requestsdb.clear();
    (void)advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, userId);
    ASSERT_EQ(requestsdb.size(), 0);
    ASSERT_FALSE(LiveViewKvExists(plainRequest->GetKey(), userId));
    ASSERT_FALSE(LiveViewKvExists(plainRequest->GetSecureKey(), userId));

    // Secure row that cannot be decrypted is removed.
    sptr<NotificationRequest> decryptRequest = BuildRecoverableLiveViewRequest(userId, "decrypt_fail_row");
    ASSERT_NE(decryptRequest, nullptr);
    ASSERT_EQ(NotificationPreferences::GetInstance()->SetKvToDb(
        decryptRequest->GetSecureKey(), "garbage-not-encrypted", userId), ERR_OK);
    requestsdb.clear();
    (void)advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, userId);
    ASSERT_EQ(requestsdb.size(), 0);
    ASSERT_FALSE(LiveViewKvExists(decryptRequest->GetSecureKey(), userId));
}

/**
 * @tc.name: LiveViewRecoveryFailureCleanupTest001
 * @tc.desc: Test rows with broken wantAgent are deleted while empty/no-agent rows are kept (AC-1.1)
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, LiveViewRecoveryFailureCleanupTest001, Function | SmallTest | Level1)
{
    int32_t userId = 100;
    sptr<NotificationRequest> brokenRequest = BuildRecoverableLiveViewRequest(userId, "broken_agent");
    ASSERT_NE(brokenRequest, nullptr);
    nlohmann::json jsonObject;
    ASSERT_TRUE(NotificationJsonConverter::ConvertToJson(brokenRequest, jsonObject));

    jsonObject["wantAgent"] = "not-a-json";
    ASSERT_EQ(SetRawLiveViewRecordToDb(brokenRequest->GetSecureKey(), jsonObject.dump(), userId), ERR_OK);
    ExpectLiveViewRowRemoved(userId, brokenRequest);

    // Non-string value is never produced by our serializer; treat it as "no agent" and keep it.
    jsonObject["wantAgent"] = 123;
    ASSERT_EQ(SetRawLiveViewRecordToDb(brokenRequest->GetSecureKey(), jsonObject.dump(), userId), ERR_OK);
    ExpectLiveViewRowKept(userId, brokenRequest, "broken_agent");

    // Empty string means "no agent" (normal business notification) and must be kept.
    jsonObject["wantAgent"] = "";
    ASSERT_EQ(SetRawLiveViewRecordToDb(brokenRequest->GetSecureKey(), jsonObject.dump(), userId), ERR_OK);
    ExpectLiveViewRowKept(userId, brokenRequest, "broken_agent");

    // Legacy data without the wantAgent key at all: normal notification without agent, keep it.
    jsonObject.erase("wantAgent");
    jsonObject.erase("removalWantAgent");
    ASSERT_EQ(SetRawLiveViewRecordToDb(brokenRequest->GetSecureKey(), jsonObject.dump(), userId), ERR_OK);
    ExpectLiveViewRowKept(userId, brokenRequest, "broken_agent");

    // Business notification that never sets a WantAgent: serialized as empty strings, must recover.
    sptr<NotificationRequest> noAgentRequest = BuildRecoverableLiveViewRequest(userId, "no_agent_row");
    ASSERT_NE(noAgentRequest, nullptr);
    sptr<NotificationBundleOption> noAgentBundle = new NotificationBundleOption("recover_test", 1);
    AdvancedNotificationService::NotificationRequestDb noAgentDb =
        { .request = noAgentRequest, .bundleOption = noAgentBundle };
    ASSERT_EQ(advancedNotificationService_->SetNotificationRequestToDb(noAgentDb), ERR_OK);
    ExpectLiveViewRowKept(userId, noAgentRequest, "no_agent_row");

    auto agent = CreateLiveViewTestWantAgent();
    if (agent != nullptr) {
        sptr<NotificationRequest> validRequest = BuildRecoverableLiveViewRequest(userId, "valid_agent_row");
        ASSERT_NE(validRequest, nullptr);
        nlohmann::json validJson;
        ASSERT_TRUE(NotificationJsonConverter::ConvertToJson(validRequest, validJson));
        validJson["wantAgent"] = AbilityRuntime::WantAgent::WantAgentHelper::ToStringWithEnvelope(agent);
        ASSERT_EQ(SetRawLiveViewRecordToDb(validRequest->GetSecureKey(), validJson.dump(), userId), ERR_OK);
        ExpectLiveViewRowKept(userId, validRequest, "valid_agent_row");
    }
}
/**
 * @tc.name: LiveViewBrokenWantParamsCleanupTest001
 * @tc.desc: Test malformed WantParams envelope in extraInfo/extendInfo/content.content.extraInfo deletes the row
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, LiveViewBrokenWantParamsCleanupTest001, Function | SmallTest | Level1)
{
    int32_t userId = TEST_CREATOR_UID;
    const std::string malformed = std::string("{\"") + AAFwk::WantParamWrapperJson::ENVELOPE_KEY + "\":}";
    ASSERT_TRUE(AAFwk::WantParamWrapperJson::HasEnvelope(malformed));

    for (const std::string &field : {"extraInfo", "extendInfo"}) {
        nlohmann::json overrides;
        overrides[field] = malformed;
        sptr<NotificationRequest> request = WriteLiveViewRowWithOverrides(userId, "broken_" + field, overrides);
        ASSERT_NE(request, nullptr);
        ExpectLiveViewRowRemoved(userId, request);
    }

    sptr<NotificationRequest> nestedRequest =
        WriteLiveViewRowWithContentExtraInfo(userId, "broken_nested_extra", malformed);
    ASSERT_NE(nestedRequest, nullptr);
    ExpectLiveViewRowRemoved(userId, nestedRequest);
}

/**
 * @tc.name: LiveViewTolerantWantParamsRecoveryTest001
 * @tc.desc: Test missing/empty/valid-empty/legacy/non-string WantParams are still recovered
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, LiveViewTolerantWantParamsRecoveryTest001, Function | SmallTest | Level1)
{
    int32_t userId = TEST_CREATOR_UID;
    const std::string emptyEnvelope = NotificationWantParamsHelper::SerializeWantParams(AAFwk::WantParams());
    ASSERT_FALSE(emptyEnvelope.empty());
    AAFwk::WantParams legacyParams;
    legacyParams.SetParam("legacyKey", AAFwk::Integer::Box(1));
    AAFwk::WantParamWrapper legacyWrapper(legacyParams);
    const std::string legacy = legacyWrapper.ToString();
    ASSERT_FALSE(legacy.empty());

    struct KeepCase {
        std::string label;
        nlohmann::json value;
    };
    const std::vector<KeepCase> keepCases = {
        {"keep_missing", nullptr},
        {"keep_empty", ""},
        {"keep_empty_wp", emptyEnvelope},
        {"keep_legacy", legacy},
        {"keep_plain_text", "not-an-envelope"},
        {"keep_non_string", 123},
    };
    for (const auto &keepCase : keepCases) {
        nlohmann::json overrides;
        overrides["extraInfo"] = keepCase.value;
        overrides["extendInfo"] = keepCase.value;
        sptr<NotificationRequest> request = WriteLiveViewRowWithOverrides(userId, keepCase.label, overrides);
        ASSERT_NE(request, nullptr);
        ExpectLiveViewRowKept(userId, request, keepCase.label);

        sptr<NotificationRequest> nestedRequest =
            WriteLiveViewRowWithContentExtraInfo(userId, keepCase.label + "_nested", keepCase.value);
        ASSERT_NE(nestedRequest, nullptr);
        ExpectLiveViewRowKept(userId, nestedRequest, keepCase.label + "_nested");
    }
}

/**
 * @tc.name: LiveViewBrokenWantParamsIsolationTest001
 * @tc.desc: Test a row with broken WantParams does not block recovery of the following normal row
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, LiveViewBrokenWantParamsIsolationTest001, Function | SmallTest | Level1)
{
    int32_t userId = TEST_CREATOR_UID;
    nlohmann::json badOverrides;
    badOverrides["extendInfo"] = std::string("{\"") + AAFwk::WantParamWrapperJson::ENVELOPE_KEY + "\":}";
    sptr<NotificationRequest> brokenRequest =
        WriteLiveViewRowWithOverrides(userId, "broken_isolation", badOverrides);
    ASSERT_NE(brokenRequest, nullptr);

    sptr<NotificationRequest> normalRequest = WriteLiveViewRowWithContentExtraInfo(userId, "normal_isolation",
        NotificationWantParamsHelper::SerializeWantParams(AAFwk::WantParams()));
    ASSERT_NE(normalRequest, nullptr);

    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    ASSERT_EQ(advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, userId), ERR_OK);
    ASSERT_EQ(requestsdb.size(), 1);
    EXPECT_EQ(requestsdb[0].request->GetLabel(), "normal_isolation");
    EXPECT_FALSE(LiveViewKvExists(brokenRequest->GetSecureKey(), userId));
    NotificationPreferences::GetInstance()->DeleteKvFromDb(normalRequest->GetSecureKey(), userId);
}

/**
 * @tc.name: RecoveryFailureIsolationTest001
 * @tc.desc: Test a failed row does not block recovery of following normal rows (AC-1.4)
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, RecoveryFailureIsolationTest001, Function | SmallTest | Level1)
{
    int32_t userId = 100;
    sptr<NotificationRequest> failedRequest = BuildRecoverableLiveViewRequest(userId, "failed_row");
    ASSERT_NE(failedRequest, nullptr);
    ASSERT_EQ(SetRawLiveViewRecordToDb(failedRequest->GetSecureKey(), "not-a-json", userId), ERR_OK);

    sptr<NotificationRequest> normalRequest = BuildRecoverableLiveViewRequest(userId, "normal_row");
    ASSERT_NE(normalRequest, nullptr);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("recover_test", 1);
    AdvancedNotificationService::NotificationRequestDb requestDb =
        { .request = normalRequest, .bundleOption = bundle };
    ASSERT_EQ(advancedNotificationService_->SetNotificationRequestToDb(requestDb), ERR_OK);

    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    ASSERT_EQ(advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, userId), ERR_OK);
    ASSERT_EQ(requestsdb.size(), 1);
    ASSERT_EQ(requestsdb[0].request->GetLabel(), "normal_row");
    ASSERT_FALSE(LiveViewKvExists(failedRequest->GetSecureKey(), userId));
    NotificationPreferences::GetInstance()->DeleteKvFromDb(normalRequest->GetSecureKey(), userId);
}

/**
 * @tc.name: LiveViewExpiredPreParseTest001
 * @tc.desc: Test expired live view row is deleted before request construction (AC-2.1)
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, LiveViewExpiredPreParseTest001, Function | SmallTest | Level1)
{
    int32_t userId = 100;
    sptr<NotificationRequest> request = BuildRecoverableLiveViewRequest(userId, "expired_row");
    ASSERT_NE(request, nullptr);
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t pastTime = curTime - 1000;
    request->SetUpdateDeadLine(pastTime);
    request->SetFinishDeadLine(pastTime);
    sptr<NotificationBundleOption> bundle = new NotificationBundleOption("recover_test", 1);
    AdvancedNotificationService::NotificationRequestDb requestDb =
        { .request = request, .bundleOption = bundle };
    ASSERT_EQ(advancedNotificationService_->SetNotificationRequestToDb(requestDb), ERR_OK);

    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    std::vector<std::string> removedBaseKeys;
    ASSERT_EQ(advancedNotificationService_->GetBatchNotificationRequestsFromDb(
        requestsdb, userId, &removedBaseKeys), ERR_OK);
    ASSERT_EQ(requestsdb.size(), 0);
    ASSERT_EQ(removedBaseKeys.size(), 1);
    ASSERT_EQ(removedBaseKeys[0], request->GetBaseKey(""));
    ASSERT_FALSE(LiveViewKvExists(request->GetSecureKey(), userId));
    ASSERT_FALSE(LiveViewKvExists(request->GetKey(), userId));
    // Legacy plain-key row that is already expired reports its base key.
    sptr<NotificationRequest> plainRequest = BuildRecoverableLiveViewRequest(userId, "expired_plain_row");
    ASSERT_NE(plainRequest, nullptr);
    nlohmann::json plainJson;
    ASSERT_TRUE(NotificationJsonConverter::ConvertToJson(plainRequest, plainJson));
    plainJson["wantAgent"] = "";
    plainJson["updateDeadLine"] = pastTime;
    plainJson["finishDeadLine"] = pastTime;
    ASSERT_EQ(NotificationPreferences::GetInstance()->SetKvToDb(
        plainRequest->GetKey(), plainJson.dump(), userId), ERR_OK);
    requestsdb.clear();
    removedBaseKeys.clear();
    (void)advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, userId, &removedBaseKeys);
    ASSERT_EQ(requestsdb.size(), 0);
    ASSERT_EQ(removedBaseKeys.size(), 1);
    ASSERT_EQ(removedBaseKeys[0], plainRequest->GetBaseKey(""));
    ASSERT_FALSE(LiveViewKvExists(plainRequest->GetKey(), userId));
}

/**
 * @tc.name: LiveViewRecoveryPerfBaseline001
 * @tc.desc: Test recovery of 100 normal rows keeps behavior unchanged and reports elapsed time (AC-2.2)
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, LiveViewRecoveryPerfBaseline001, Function | SmallTest | Level1)
{
    int32_t userId = 100;
    constexpr int32_t rowCount = 100;
    for (int32_t i = 0; i < rowCount; i++) {
        sptr<NotificationRequest> request = BuildRecoverableLiveViewRequest(userId, "perf_" + std::to_string(i));
        ASSERT_NE(request, nullptr);
        sptr<NotificationBundleOption> bundle = new NotificationBundleOption("recover_test", 1);
        AdvancedNotificationService::NotificationRequestDb requestDb =
            { .request = request, .bundleOption = bundle };
        ASSERT_EQ(advancedNotificationService_->SetNotificationRequestToDb(requestDb), ERR_OK);
    }
    auto start = std::chrono::steady_clock::now();
    std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
    ASSERT_EQ(advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, userId), ERR_OK);
    auto end = std::chrono::steady_clock::now();
    auto elapsedUs = std::chrono::duration_cast<std::chrono::microseconds>(end - start).count();
    GTEST_LOG_(INFO) << "LiveViewRecoveryPerfBaseline001 elapsed us: " << elapsedUs
                     << ", rows: " << requestsdb.size();
    ASSERT_EQ(requestsdb.size(), rowCount);
}

/**
 * @tc.name: LiveViewExpiryMatrixTest001
 * @tc.desc: Test the three-deadline expiry predicate branches (AC-2.1/AC-2.3)
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewServiceTest, LiveViewExpiryMatrixTest001, Function | SmallTest | Level1)
{
    int32_t userId = TEST_CREATOR_UID;
    auto epoch = std::chrono::system_clock::now().time_since_epoch();
    auto curTime = std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
    int64_t pastTime = curTime - TEST_PAST_OFFSET_MS;
    int64_t futureTime = curTime + TEST_FUTURE_OFFSET_MS;
    struct ExpiryCase {
        std::string label;
        nlohmann::json overrides;
        bool deleted;
    };
    std::vector<ExpiryCase> cases = {
        {"expire_update", {{"updateDeadLine", pastTime}, {"finishDeadLine", futureTime},
            {"triggerDeadLine", nullptr}}, true},
        {"expire_finish", {{"updateDeadLine", futureTime}, {"finishDeadLine", pastTime},
            {"triggerDeadLine", nullptr}}, true},
        {"expire_trigger", {{"updateDeadLine", futureTime}, {"finishDeadLine", futureTime},
            {"triggerDeadLine", pastTime}}, true},
        {"keep_trigger_future", {{"updateDeadLine", futureTime}, {"finishDeadLine", futureTime},
            {"triggerDeadLine", futureTime}}, false},
        {"expire_no_deadline", {{"updateDeadLine", nullptr}, {"finishDeadLine", nullptr},
            {"triggerDeadLine", nullptr}}, true},
        {"expire_string_deadline", {{"updateDeadLine", "invalid"}, {"finishDeadLine", nullptr},
            {"triggerDeadLine", nullptr}}, true},
        {"keep_slot_mismatch", {{"slotType", static_cast<int32_t>(
            NotificationConstant::SlotType::SOCIAL_COMMUNICATION)},
            {"updateDeadLine", pastTime}, {"finishDeadLine", pastTime}, {"triggerDeadLine", nullptr}}, false},
        {"keep_content_type_mismatch", {{"notificationContentType", static_cast<int32_t>(
            NotificationContent::Type::BASIC_TEXT)},
            {"updateDeadLine", pastTime}, {"finishDeadLine", pastTime}, {"triggerDeadLine", nullptr}}, false},
    };
    for (const auto &expiryCase : cases) {
        sptr<NotificationRequest> request = WriteLiveViewRowWithOverrides(userId, expiryCase.label,
            expiryCase.overrides);
        ASSERT_NE(request, nullptr);
        std::vector<AdvancedNotificationService::NotificationRequestDb> requestsdb;
        (void)advancedNotificationService_->GetBatchNotificationRequestsFromDb(requestsdb, userId);
        if (expiryCase.deleted) {
            EXPECT_EQ(requestsdb.size(), 0) << expiryCase.label;
            EXPECT_FALSE(LiveViewKvExists(request->GetSecureKey(), userId)) << expiryCase.label;
        } else {
            EXPECT_EQ(requestsdb.size(), 1) << expiryCase.label;
            NotificationPreferences::GetInstance()->DeleteKvFromDb(request->GetSecureKey(), userId);
        }
    }
    // All persisted rows expired: every row is removed and each base key is reported.
    CheckAllExpiredRowsRemoved(userId, pastTime);
}

/**
 * @tc.name: SetRemoveOnProcessExitState_00001
 * @tc.desc: Test SetRemoveOnProcessExitState toggle
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, SetRemoveOnProcessExitState_00001, Function | SmallTest | Level1)
{
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    liveViewContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_INVAILD);
    EXPECT_EQ(liveViewContent->GetRemoveOnProcessExitState(),
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_INVAILD);
}

/**
 * @tc.name: GetRemoveOnProcessExitState_00001
 * @tc.desc: Test GetRemoveOnProcessExitState default value
 * @tc.type: FUNC
 * @tc.require: issue
 */
/**
 * @tc.name: GetRemoveOnProcessExitState_00001
 * @tc.desc: Test GetRemoveOnProcessExitState default value
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, GetRemoveOnProcessExitState_00001, Function | SmallTest | Level1)
{
    auto liveViewContent = std::make_shared<NotificationLiveViewContent>();
    auto defaultValue = liveViewContent->GetRemoveOnProcessExitState();
    EXPECT_EQ(defaultValue, NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_INVAILD);
}

/**
 * @tc.name: IncrementalUpdateLiveview_00001
 * @tc.desc: Test IncrementalUpdateLiveview with valid old request, isOnlyLocalUpdate different
 * @tc.type: FUNC
 * @tc.require: issue
 */
/**
 * @tc.name: IncrementalUpdateLiveview_00001
 * @tc.desc: Test IncrementalUpdateLiveview with valid old request, isOnlyLocalUpdate different
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, IncrementalUpdateLiveview_00001, Function | SmallTest | Level1)
{
    auto oldRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    oldRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto oldLiveViewContent = std::make_shared<NotificationLiveViewContent>();
    oldLiveViewContent->SetIsOnlyLocalUpdate(true);
    auto oldContent = std::make_shared<NotificationContent>(oldLiveViewContent);
    oldRequest->SetContent(oldContent);

    auto newRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    newRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto newLiveViewContent = std::make_shared<NotificationLiveViewContent>();
    newLiveViewContent->SetIsOnlyLocalUpdate(false);
    auto newContent = std::make_shared<NotificationContent>(newLiveViewContent);
    newRequest->SetContent(newContent);

    newRequest->IncrementalUpdateLiveview(oldRequest);

    auto updatedContent = newRequest->GetContent();
    ASSERT_NE(updatedContent, nullptr);
    auto updatedLiveViewContent = std::static_pointer_cast<NotificationLiveViewContent>(
        updatedContent->GetNotificationContent());
    ASSERT_NE(updatedLiveViewContent, nullptr);
    EXPECT_EQ(updatedLiveViewContent->GetIsOnlyLocalUpdate(), true);
}

/**
 * @tc.name: IncrementalUpdateLiveview_00002
 * @tc.desc: Test IncrementalUpdateLiveview with valid old request, isOnlyLocalUpdate different
 * @tc.type: FUNC
 * @tc.require: issue
 */
/**
 * @tc.name: IncrementalUpdateLiveview_00002
 * @tc.desc: Test IncrementalUpdateLiveview with valid old request, isOnlyLocalUpdate different
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, IncrementalUpdateLiveview_00002, Function | SmallTest | Level1)
{
    auto oldRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    oldRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto oldLiveViewContent = std::make_shared<NotificationLiveViewContent>();
    oldLiveViewContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    auto oldContent = std::make_shared<NotificationContent>(oldLiveViewContent);
    oldRequest->SetContent(oldContent);

    auto newRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    newRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto newLiveViewContent = std::make_shared<NotificationLiveViewContent>();
    newLiveViewContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_INVAILD);
    auto newContent = std::make_shared<NotificationContent>(newLiveViewContent);
    newRequest->SetContent(newContent);

    newRequest->IncrementalUpdateLiveview(oldRequest);

    auto updatedContent = newRequest->GetContent();
    ASSERT_NE(updatedContent, nullptr);
    auto updatedLiveViewContent = std::static_pointer_cast<NotificationLiveViewContent>(
        updatedContent->GetNotificationContent());
    ASSERT_NE(updatedLiveViewContent, nullptr);
    EXPECT_EQ(updatedLiveViewContent->GetRemoveOnProcessExitState(),
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
}

/**
 * @tc.name: AddAppObserverSet_00001
 * @tc.desc: Test AddAppObserverSet
 * @tc.type: FUNC
 * @tc.require: issue
 */
/**
 * @tc.name: AddAppObserverSet_00001
 * @tc.desc: Test AddAppObserverSet
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, AddAppObserverSet_00001, Function | SmallTest | Level1)
{
    auto service = AdvancedNotificationService::GetInstance();
    ASSERT_NE(service, nullptr);
    service->AddAppObserver(nullptr);
}

/**
 * @tc.name: AddAppObserverSet_00002
 * @tc.desc: Test AddAppObserverSet
 * @tc.type: FUNC
 * @tc.require: issue
 */
/**
 * @tc.name: AddAppObserverSet_00002
 * @tc.desc: Test AddAppObserverSet
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, AddAppObserverSet_00002, Function | SmallTest | Level1)
{
    auto service = AdvancedNotificationService::GetInstance();
    ASSERT_NE(service, nullptr);
    auto newRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    service->AddAppObserver(newRequest);
}

/**
 * @tc.name: AddAppObserverSet_00003
 * @tc.desc: Test AddAppObserverSet
 * @tc.type: FUNC
 * @tc.require: issue
 */
/**
 * @tc.name: AddAppObserverSet_00003
 * @tc.desc: Test AddAppObserverSet
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, AddAppObserverSet_00003, Function | SmallTest | Level1)
{
    auto service = AdvancedNotificationService::GetInstance();
    ASSERT_NE(service, nullptr);
    auto newRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    auto newLiveViewContent = std::make_shared<NotificationLiveViewContent>();
    newLiveViewContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_INVAILD);
    auto newContent = std::make_shared<NotificationContent>(newLiveViewContent);
    newRequest->SetContent(newContent);
    service->AddAppObserver(newRequest);
}

/**
 * @tc.name: AddAppObserverSet_00004
 * @tc.desc: Test AddAppObserverSet
 * @tc.type: FUNC
 * @tc.require: issue
 */
/**
 * @tc.name: AddAppObserverSet_00005
 * @tc.desc: Test AddAppObserverSet
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, AddAppObserverSet_00005, Function | SmallTest | Level1)
{
    auto service = AdvancedNotificationService::GetInstance();
    ASSERT_NE(service, nullptr);
    auto newRequest = sptr<NotificationRequest>(new NotificationRequest(1));
    newRequest->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    auto newLiveViewContent = std::make_shared<NotificationLiveViewContent>();
    newLiveViewContent->SetRemoveOnProcessExitState(
        NotificationLiveViewContent::LiveViewRemoveStatus::LIVE_VIEW_REMOVE);
    newRequest->SetCreatorPid(5);
    newRequest->SetOwnerBundleName("xc");
    auto newContent = std::make_shared<NotificationContent>(newLiveViewContent);
    newRequest->SetContent(newContent);
    service->AddAppObserver(newRequest);
    service->IsExistsPidInObservers(5);
    service->RemoveAppObserver(5);
    service->IsExistsPidInObservers(5);
}

/**
 * @tc.name: AddAppObserverSet_00006
 * @tc.desc: Test AddAppObserverSet
 * @tc.type: FUNC
 * @tc.require: issue
 */
/**
 * @tc.name: OnProcessDied_00001
 * @tc.desc: Test OnProcessDied with valid process data
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, OnProcessDied_00001, Function | SmallTest | Level1)
{
    auto observer = std::make_shared<NotificationAppStateObserver>();
    ASSERT_NE(observer, nullptr);

    ProcessData processData;
    processData.bundleName = "test.bundle";
    processData.pid = 12345;
    processData.processName = "testProcess";

    observer->OnProcessDied(processData);
}

/**
 * @tc.name: RemoveCommonLiveViewNotification_00001
 * @tc.desc: Test RemoveCommonLiveViewNotification with empty notification list
 * @tc.type: FUNC
 * @tc.require: issue
 */
/**
 * @tc.name: RemoveCommonLiveViewNotification_00001
 * @tc.desc: Test RemoveCommonLiveViewNotification with empty notification list
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, RemoveCommonLiveViewNotification_00001, Function | SmallTest | Level1)
{
    auto service = AdvancedNotificationService::GetInstance();
    ASSERT_NE(service, nullptr);

    int32_t pid = 12345;
    service->RemoveCommonLiveViewNotification(pid);
}

/**
 * @tc.name: RemoveCommonLiveViewNotification_00002
 * @tc.desc: Test RemoveCommonLiveViewNotification multiple calls with same pid
 * @tc.type: FUNC
 * @tc.require: issue
 */
/**
 * @tc.name: RemoveCommonLiveViewNotification_00002
 * @tc.desc: Test RemoveCommonLiveViewNotification multiple calls with same pid
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(AnsLiveViewServiceTest, RemoveCommonLiveViewNotification_00002, Function | SmallTest | Level1)
{
    auto service = AdvancedNotificationService::GetInstance();
    ASSERT_NE(service, nullptr);

    int32_t pid = 1;
    service->RemoveCommonLiveViewNotification(pid);
    service->RemoveCommonLiveViewNotification(pid);
    service->RemoveCommonLiveViewNotification(pid);
}

/**
 * @tc.name: RemoveCommonLiveViewNotification_0003
 * @tc.desc: Test RemoveCommonLiveViewNotification with non-empty list but no CommonLiveView
 * @tc.type: FUNC
 * @tc.require: issue
 */

}  // namespace Notification
}  // namespace OHOS
