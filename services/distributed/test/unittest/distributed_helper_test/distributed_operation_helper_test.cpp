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

#include <string>

#include "gtest/gtest.h"
#include "message_option.h"
#include "message_parcel.h"

#include "distributed_operation_helper.h"
#include "screenlock_callback_interface.h"
#include "screenlock_common.h"

namespace OHOS {
namespace AAFwk {
int32_t MockGetStartAbilityCallCount();
std::string MockGetStartAbilityUri();
void MockResetStartAbility();
}  // namespace AAFwk

namespace Notification {
using namespace testing::ext;

namespace {
constexpr const char* UNLOCK_TEST_EVENT_ID = "unlock_test_event_id";
constexpr const char* UNLOCK_TEST_URI = "notification://unlock_test";
constexpr int32_t UNLOCK_TEST_DEVICE_TYPE = 0;
}  // namespace

class DistributedOperationHelperTest : public testing::Test {
public:
    void SetUp() override
    {
        AAFwk::MockResetStartAbility();
        OperationService::GetInstance().HandleScreenEvent();
    }

    void TearDown() override
    {
        OperationService::GetInstance().HandleScreenEvent();
        AAFwk::MockResetStartAbility();
    }
};

#ifdef SCREENLOCK_MGR_ENABLE
static void AddUnlockOperation(const std::string& eventId)
{
    OperationInfo info;
    info.deviceTypeId = UNLOCK_TEST_DEVICE_TYPE;
    info.type = OperationType::DISTRIBUTE_OPERATION_JUMP;
    info.eventId = eventId;
    info.want.SetUri(UNLOCK_TEST_URI);
    OperationService::GetInstance().AddOperation(info);
}

/**
 * @tc.name      : UnlockScreenCallback_OnCallBack_0100
 * @tc.number    : UnlockScreenCallback_OnCallBack_0100
 * @tc.desc      : test the pending operation is triggered once when unlock succeeds
 */
HWTEST_F(DistributedOperationHelperTest, UnlockScreenCallback_OnCallBack_0100, Function | SmallTest | Level1)
{
    AddUnlockOperation(UNLOCK_TEST_EVENT_ID);
    sptr<UnlockScreenCallback> callback(new (std::nothrow) UnlockScreenCallback(UNLOCK_TEST_EVENT_ID));
    ASSERT_TRUE(callback.GetRefPtr() != nullptr);

    callback->OnCallBack(ScreenLock::ScreenChange::SCREEN_SUCC);

    EXPECT_EQ(AAFwk::MockGetStartAbilityCallCount(), 1);
    EXPECT_EQ(AAFwk::MockGetStartAbilityUri(), UNLOCK_TEST_URI);
    // The operation is consumed on success, so triggering it again must not start the ability again.
    OperationService::GetInstance().TriggerOperation(UNLOCK_TEST_EVENT_ID);
    EXPECT_EQ(AAFwk::MockGetStartAbilityCallCount(), 1);
}

/**
 * @tc.name      : UnlockScreenCallback_OnCallBack_0200
 * @tc.number    : UnlockScreenCallback_OnCallBack_0200
 * @tc.desc      : test the pending operation is dropped when unlock does not succeed
 */
HWTEST_F(DistributedOperationHelperTest, UnlockScreenCallback_OnCallBack_0200, Function | SmallTest | Level1)
{
    AddUnlockOperation(UNLOCK_TEST_EVENT_ID);
    sptr<UnlockScreenCallback> callback(new (std::nothrow) UnlockScreenCallback(UNLOCK_TEST_EVENT_ID));
    ASSERT_TRUE(callback.GetRefPtr() != nullptr);

    callback->OnCallBack(ScreenLock::ScreenChange::SCREEN_CANCEL);

    EXPECT_EQ(AAFwk::MockGetStartAbilityCallCount(), 0);
    OperationService::GetInstance().TriggerOperation(UNLOCK_TEST_EVENT_ID);
    EXPECT_EQ(AAFwk::MockGetStartAbilityCallCount(), 0);
}

/**
 * @tc.name      : UnlockScreenCallback_OnCallBack_0300
 * @tc.number    : UnlockScreenCallback_OnCallBack_0300
 * @tc.desc      : test a callback with an unregistered event id does not start any ability
 */
HWTEST_F(DistributedOperationHelperTest, UnlockScreenCallback_OnCallBack_0300, Function | SmallTest | Level1)
{
    sptr<UnlockScreenCallback> callback(new (std::nothrow) UnlockScreenCallback("unregistered_event_id"));
    ASSERT_TRUE(callback.GetRefPtr() != nullptr);

    callback->OnCallBack(ScreenLock::ScreenChange::SCREEN_SUCC);

    EXPECT_EQ(AAFwk::MockGetStartAbilityCallCount(), 0);
}

/**
 * @tc.name      : UnlockScreenCallback_OnRemoteRequest_0100
 * @tc.number    : UnlockScreenCallback_OnRemoteRequest_0100
 * @tc.desc      : test ON_CALLBACK is dispatched by the stub instead of being rejected as unknown transaction
 */
HWTEST_F(DistributedOperationHelperTest, UnlockScreenCallback_OnRemoteRequest_0100, Function | SmallTest | Level1)
{
    sptr<UnlockScreenCallback> callback(new (std::nothrow) UnlockScreenCallback(UNLOCK_TEST_EVENT_ID));
    ASSERT_TRUE(callback.GetRefPtr() != nullptr);

    MessageParcel data;
    ASSERT_TRUE(data.WriteInterfaceToken(ScreenLock::ScreenLockCallbackInterface::GetDescriptor()));
    ASSERT_TRUE(data.WriteInt32(ScreenLock::ScreenChange::SCREEN_SUCC));
    MessageParcel reply;
    MessageOption option;

    int32_t ret = callback->OnRemoteRequest(
        ScreenLock::ScreenLockCallbackInterface::ON_CALLBACK, data, reply, option);
    // The callback inherits ScreenLockCallbackStub, so ON_CALLBACK is dispatched and then rejected by the
    // caller check with E_SCREENLOCK_TRANSACT_ERROR (a test process is not foundation). With the plain
    // IRemoteStub base class the transaction was rejected before dispatch as an unknown transaction.
    EXPECT_EQ(ret, ScreenLock::E_SCREENLOCK_TRANSACT_ERROR);
}
#endif
}  // namespace Notification
}  // namespace OHOS
