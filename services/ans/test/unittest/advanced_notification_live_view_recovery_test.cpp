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

#include <chrono>
#include <functional>
#include <memory>
#include <thread>

#include "gtest/gtest.h"

#define private public // NOLINT
#include "accesstoken_kit.h"
#include "advanced_notification_service.h"
#include "ans_const_define.h"
#include "ans_inner_errors.h"
#include "mock_accesstoken_kit.h"
#include "notification_local_live_view_subscriber_manager.h"
#include "notification_preferences.h"
#include "notification_subscriber_manager.h"
#include "want_params_wrapper.h"
#include "string_wrapper.h"
#include "notification_bundle_option.h"
#include "notification_content.h"
#include "notification_constant.h"
#include "notification_local_live_view_content.h"
#include "notification_request.h"

using namespace testing::ext;

namespace OHOS {
namespace Notification {
namespace {
constexpr int32_t TEAR_DOWN_SLEEP_MS = 500;
constexpr int32_t TYPE_CODE_DOWNLOAD = 8;
}

class AnsLiveViewRecoveryTest : public testing::Test {
public:
    static void SetUpTestCase() {};
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

    static sptr<AdvancedNotificationService> service_;
};

sptr<AdvancedNotificationService> AnsLiveViewRecoveryTest::service_ = nullptr;

void AnsLiveViewRecoveryTest::TearDownTestCase()
{
    // Release singleton FFRT queues before process exit so their static destructors do not
    // submit work after the global FFRT runtime has been torn down.
    NotificationSubscriberManager::GetInstance()->ResetFfrtQueue();
    NotificationLocalLiveViewSubscriberManager::GetInstance()->ResetFfrtQueue();
    NotificationPreferences::GetInstance()->StopCacheCleanupTimer();
}

void AnsLiveViewRecoveryTest::SetUp()
{
    NotificationPreferences::GetInstance()->ClearNotificationInRestoreFactorySettings();
    NotificationPreferences::GetInstance()->DeleteKvFromDb("ans_recover_fail_count", 100);
    NotificationPreferences::GetInstance()->DeleteKvFromDb("ans_recover_fail_count", 101);
    service_ = new (std::nothrow) AdvancedNotificationService();
    service_->CancelAll("");
    MockGetTokenTypeFlag(Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE);
    MockIsSystemApp(true);
}

void AnsLiveViewRecoveryTest::TearDown()
{
    if (service_ != nullptr) {
        std::this_thread::sleep_for(std::chrono::milliseconds(TEAR_DOWN_SLEEP_MS));
    }
    delete service_;
    service_ = nullptr;
}

namespace {
inline void WaitForRecoverySvrQueue()
{
    AnsLiveViewRecoveryTest::service_->notificationSvrQueue_.SyncSubmit(
        std::function<void()>([] {}));
}

sptr<NotificationRequest> BuildDirectAgencyRequest(int32_t userId, int32_t creatorUid, int32_t ownerUid,
    int32_t notificationId, const std::string &label)
{
    sptr<NotificationRequest> request = new (std::nothrow) NotificationRequest();
    if (request == nullptr) {
        return nullptr;
    }
    request->SetNotificationId(notificationId);
    request->SetLabel(label);
    request->SetSlotType(NotificationConstant::SlotType::LIVE_VIEW);
    request->SetReceiverUserId(userId);
    request->SetCreatorUid(creatorUid);
    request->SetOwnerUid(ownerUid);
    request->SetCreatorBundleName("com.example.browser");
    request->SetOwnerBundleName("com.example.browser");
    request->SetUpdateByOwnerAllowed(true);
    request->SetAgentBundle(std::make_shared<NotificationBundleOption>("", creatorUid));
    auto extendInfo = std::make_shared<AAFwk::WantParams>();
    extendInfo->SetParam(EXTENDINFO_PUBLISH_BY_DIRECT_AGENCY, AAFwk::String::Box("1"));
    request->SetExtendInfo(extendInfo);
    auto localContent = std::make_shared<NotificationLocalLiveViewContent>();
    localContent->SetType(TYPE_CODE_DOWNLOAD);
    request->SetContent(std::make_shared<NotificationContent>(localContent));
    return request;
}

void VerifyCreatorBundleOptionAndCancel(const sptr<NotificationRequest> &request, int32_t notificationId,
    const std::string &label)
{
    sptr<NotificationBundleOption> cancelBundle = new NotificationBundleOption("", request->GetCreatorUid());
    NotificationKey key;
    key.id = notificationId;
    key.label = label;
    sptr<Notification> notification = nullptr;
    ErrCode ret = AnsLiveViewRecoveryTest::service_->RemoveFromNotificationList(cancelBundle, key, notification,
        NotificationConstant::APP_CANCEL_REASON_DELETE, true);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_NE(notification, nullptr);
    EXPECT_EQ(AnsLiveViewRecoveryTest::service_->notificationList_.size(), 0U);
}
}  // namespace

/**
 * @tc.name: RecoverSystemLiveViewFromDb_CreatorBundleOption_00004
 * @tc.desc: A recovered SA-created system live view keeps the creator-side bundleOption so BGTASK cancel matches.
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewRecoveryTest, RecoverSystemLiveViewFromDb_CreatorBundleOption_00004,
    Function | SmallTest | Level1)
{
    constexpr int32_t userId = 4250;
    constexpr int32_t ownerUid = 20020059;
    constexpr int32_t creatorUid = 1096;
    constexpr int32_t notificationId = 11;
    const std::string label = "bgmode_test_label";
    auto request = BuildDirectAgencyRequest(userId, creatorUid, ownerUid, notificationId, label);
    ASSERT_NE(request, nullptr);
    sptr<NotificationBundleOption> dbBundle = new NotificationBundleOption("com.example.browser", ownerUid);
    AdvancedNotificationService::NotificationRequestDb requestDb = { .request = request, .bundleOption = dbBundle };
    ASSERT_EQ(service_->SetNotificationRequestToDbCommon(requestDb), ERR_OK);

    service_->notificationList_.clear();
    service_->RecoverLiveViewFromDb(userId);
    WaitForRecoverySvrQueue();
    ASSERT_EQ(service_->notificationList_.size(), 1U);
    auto record = service_->notificationList_.front();
    ASSERT_NE(record->bundleOption, nullptr);
    EXPECT_EQ(record->bundleOption->GetBundleName(), "");
    EXPECT_EQ(record->bundleOption->GetUid(), creatorUid);

    VerifyCreatorBundleOptionAndCancel(request, notificationId, label);
}

/**
 * @tc.name: RecoverSystemLiveViewFromDb_DirectAgencySameUid_00005
 * @tc.desc: A direct-agency system live view with creatorUid == ownerUid restores the creator-side
 *           bundleOption from the persisted direct-agency marker.
 * @tc.type: FUNC
 */
HWTEST_F(AnsLiveViewRecoveryTest, RecoverSystemLiveViewFromDb_DirectAgencySameUid_00005,
    Function | SmallTest | Level1)
{
    constexpr int32_t userId = 4251;
    constexpr int32_t sameUid = 20020059;
    constexpr int32_t notificationId = 12;
    const std::string label = "bgmode_same_uid_label";
    auto request = BuildDirectAgencyRequest(userId, sameUid, sameUid, notificationId, label);
    ASSERT_NE(request, nullptr);
    sptr<NotificationBundleOption> dbBundle = new NotificationBundleOption("com.example.browser", sameUid);
    AdvancedNotificationService::NotificationRequestDb requestDb = { .request = request, .bundleOption = dbBundle };
    ASSERT_EQ(service_->SetNotificationRequestToDbCommon(requestDb), ERR_OK);

    service_->notificationList_.clear();
    service_->RecoverLiveViewFromDb(userId);
    WaitForRecoverySvrQueue();
    ASSERT_EQ(service_->notificationList_.size(), 1U);
    auto record = service_->notificationList_.front();
    ASSERT_NE(record->bundleOption, nullptr);
    EXPECT_EQ(record->bundleOption->GetBundleName(), "");
    EXPECT_EQ(record->bundleOption->GetUid(), sameUid);

    VerifyCreatorBundleOptionAndCancel(request, notificationId, label);
}
}  // namespace Notification
}  // namespace OHOS
