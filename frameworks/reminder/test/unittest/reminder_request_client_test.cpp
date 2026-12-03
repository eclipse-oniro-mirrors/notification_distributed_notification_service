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

#include "errors.h"
#include "if_system_ability_manager.h"
#include "ipc_skeleton.h"
#include "iremote_object.h"
#include "iremote_stub.h"
#include "iservice_registry.h"
#include "message_parcel.h"

#include "ans_inner_errors.h"
#include "reminder_agent_service_proxy.h"
#include "reminder_request_client.h"

#include "mock_i_remote_object.h"
#include "mock_service_registry.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Notification {
namespace {
class TestReminderStateCallback : public ReminderStateCallback {
public:
    void OnReminderState(const std::vector<ReminderState>& states) override
    {
        stateCount_++;
    }

    int32_t stateCount_ = 0;
};

class TestRemoteObject : public MockIRemoteObject {
public:
    bool AddDeathRecipient(const sptr<IRemoteObject::DeathRecipient>& recipient) override
    {
        addCount_++;
        return true;
    }

    bool RemoveDeathRecipient(const sptr<IRemoteObject::DeathRecipient>& recipient) override
    {
        removeCount_++;
        return true;
    }

    int32_t addCount_ = 0;
    int32_t removeCount_ = 0;
};

class MockSystemAbilityManager : public IRemoteStub<ISystemAbilityManager> {
public:
    MockSystemAbilityManager() {};
    virtual ~MockSystemAbilityManager() {};

    MOCK_METHOD1(ListSystemAbilities, std::vector<std::u16string>(unsigned int));
    MOCK_METHOD1(GetSystemAbility, sptr<IRemoteObject>(int32_t));
    MOCK_METHOD2(GetSystemAbility, sptr<IRemoteObject>(int32_t, const std::string &));
    MOCK_METHOD1(CheckSystemAbility, sptr<IRemoteObject>(int32_t));
    MOCK_METHOD2(CheckSystemAbility, sptr<IRemoteObject>(int32_t, const std::string &));
    MOCK_METHOD2(CheckSystemAbility, sptr<IRemoteObject>(int32_t, bool &));
    MOCK_METHOD1(RemoveSystemAbility, int32_t(int32_t));
    MOCK_METHOD2(UnSubscribeSystemAbility, int32_t(int32_t, const sptr<ISystemAbilityStatusChange> &));
    MOCK_METHOD2(AddOnDemandSystemAbilityInfo, int32_t(int32_t, const std::u16string &));
    MOCK_METHOD3(AddSystemAbility, int32_t(int32_t, const sptr<IRemoteObject> &, const SAExtraProp &));
    MOCK_METHOD2(AddSystemProcess, int32_t(const std::u16string &, const sptr<IRemoteObject> &));
    MOCK_METHOD2(LoadSystemAbility, sptr<IRemoteObject>(int32_t, int32_t));
    MOCK_METHOD2(LoadSystemAbility, int32_t(int32_t, const sptr<ISystemAbilityLoadCallback> &));
    MOCK_METHOD3(LoadSystemAbility, int32_t(int32_t, const std::string &, const sptr<ISystemAbilityLoadCallback> &));
    MOCK_METHOD1(UnloadSystemAbility, int32_t(int32_t));
    MOCK_METHOD1(CancelUnloadSystemAbility, int32_t(int32_t));
    MOCK_METHOD1(GetRunningSystemProcess, int32_t(std::list<SystemProcessInfo> &));
    MOCK_METHOD1(SubscribeSystemProcess, int32_t(const sptr<ISystemProcessStatusChange> &));
    MOCK_METHOD4(SendStrategy, int32_t(int32_t, std::vector<int32_t> &, int32_t, std::string &));
    MOCK_METHOD1(UnSubscribeSystemProcess, int32_t(const sptr<ISystemProcessStatusChange> &));
    MOCK_METHOD2(GetOnDemandReasonExtraData, int32_t(int64_t, MessageParcel &));
    MOCK_METHOD2(GetSystemProcessInfo, int32_t(int32_t, SystemProcessInfo &));
    MOCK_METHOD3(GetOnDemandPolicy, int32_t(int32_t, OnDemandPolicyType, std::vector<SystemAbilityOnDemandEvent> &));
    MOCK_METHOD3(
        UpdateOnDemandPolicy, int32_t(int32_t, OnDemandPolicyType, const std::vector<SystemAbilityOnDemandEvent> &));
    MOCK_METHOD1(GetOnDemandSystemAbilityIds, int32_t(std::vector<int32_t> &));
    MOCK_METHOD0(UnloadAllIdleSystemAbility, int32_t());
    MOCK_METHOD2(GetExtensionSaIds, int32_t(const std::string&, std::vector<int32_t> &));
    MOCK_METHOD2(GetExtensionRunningSaList, int32_t(const std::string&, std::vector<sptr<IRemoteObject>>&));
    MOCK_METHOD2(GetRunningSaExtensionInfoList, int32_t(const std::string&, std::vector<SaExtensionInfo>&));
    MOCK_METHOD3(GetCommonEventExtraDataIdlist, int32_t(int32_t, std::vector<int64_t>&, const std::string&));

    int32_t SubscribeSystemAbility(int32_t systemAbilityId, const sptr<ISystemAbilityStatusChange>& listener) override
    {
        return ERR_INVALID_OPERATION;
    }
};
}  // namespace

class ReminderRequestClientTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override;
    void TearDown() override;

protected:
    sptr<MockSystemAbilityManager> mockSAMgr_ = nullptr;
};

void ReminderRequestClientTest::SetUp()
{
    MockServiceRegistry::MockGetSystemAbilityManager(false);
    mockSAMgr_ = new (std::nothrow) MockSystemAbilityManager();
    ON_CALL(*mockSAMgr_, CheckSystemAbility(_)).WillByDefault(Return(nullptr));
    ON_CALL(*mockSAMgr_, GetSystemAbility(_)).WillByDefault(Return(nullptr));
    SystemAbilityManagerClient::GetInstance().systemAbilityManager_ = mockSAMgr_;
}

void ReminderRequestClientTest::TearDown()
{
    SystemAbilityManagerClient::GetInstance().systemAbilityManager_ = nullptr;
    mockSAMgr_ = nullptr;
    MockServiceRegistry::MockGetSystemAbilityManager(false);
}

/**
 * @tc.name      : Constructor_00001
 * @tc.desc      : Test ReminderRequestClient constructor creates death recipient
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, Constructor_00001, Function | SmallTest | Level1)
{
    ReminderRequestClient client;
    EXPECT_NE(client.deathRecipient_.GetRefPtr(), nullptr);
    EXPECT_EQ(client.proxy_.GetRefPtr(), nullptr);
    EXPECT_EQ(client.listenerRegistered_, false);
}

/**
 * @tc.name      : OnRemoteDied_00001
 * @tc.desc      : Test OnRemoteDied with active proxy, proxy and listener flag should be reset
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, OnRemoteDied_00001, Function | SmallTest | Level1)
{
    ReminderRequestClient client;
    sptr<TestRemoteObject> remote = new (std::nothrow) TestRemoteObject();
    client.proxy_ = new ReminderAgentServiceProxy(remote);
    client.listenerRegistered_ = true;

    sptr<IRemoteObject> remoteObj = remote;
    wptr<IRemoteObject> died = remoteObj;
    client.OnRemoteDied(died);

    EXPECT_EQ(client.proxy_.GetRefPtr(), nullptr);
    EXPECT_EQ(client.listenerRegistered_, false);
    EXPECT_EQ(remote->removeCount_, 1);
    EXPECT_EQ(remote->addCount_, 0);

    client.OnRemoteDied(died);
    EXPECT_EQ(client.proxy_.GetRefPtr(), nullptr);
    EXPECT_EQ(remote->removeCount_, 1);
}

/**
 * @tc.name      : DeathRecipient_00001
 * @tc.desc      : Test DeathRecipient dispatch OnRemoteDied to ReminderRequestClient
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, DeathRecipient_00001, Function | SmallTest | Level1)
{
    ReminderRequestClient client;
    sptr<TestRemoteObject> remote = new (std::nothrow) TestRemoteObject();
    client.proxy_ = new ReminderAgentServiceProxy(remote);
    client.listenerRegistered_ = true;

    sptr<IRemoteObject> remoteObj = remote;
    wptr<IRemoteObject> died = remoteObj;
    client.deathRecipient_->OnRemoteDied(died);

    EXPECT_EQ(client.proxy_.GetRefPtr(), nullptr);
    EXPECT_EQ(client.listenerRegistered_, false);
    EXPECT_EQ(remote->removeCount_, 1);
}

/**
 * @tc.name      : OnRemoteDied_00002
 * @tc.desc      : Test OnRemoteDied without proxy, listener flag should be reset
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, OnRemoteDied_00002, Function | SmallTest | Level1)
{
    ReminderRequestClient client;
    client.listenerRegistered_ = true;
    client.OnRemoteDied(nullptr);

    EXPECT_EQ(client.proxy_.GetRefPtr(), nullptr);
    EXPECT_EQ(client.listenerRegistered_, false);
}

/**
 * @tc.name      : Destructor_00001
 * @tc.desc      : Test destructor disconnects proxy and removes death recipient
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, Destructor_00001, Function | SmallTest | Level1)
{
    sptr<TestRemoteObject> remote = new (std::nothrow) TestRemoteObject();
    ReminderRequestClient* client = new (std::nothrow) ReminderRequestClient();
    ASSERT_NE(client, nullptr);
    client->proxy_ = new ReminderAgentServiceProxy(remote);
    delete client;

    EXPECT_EQ(remote->removeCount_, 1);
}

/**
 * @tc.name      : GetReminderServiceProxy_00001
 * @tc.desc      : Test GetReminderServiceProxy returns cached proxy without reconnect
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, GetReminderServiceProxy_00001, Function | SmallTest | Level1)
{
    ReminderRequestClient client;
    sptr<TestRemoteObject> remote = new (std::nothrow) TestRemoteObject();
    client.proxy_ = new ReminderAgentServiceProxy(remote);

    sptr<IReminderAgentService> proxy = client.GetReminderServiceProxy();

    EXPECT_NE(proxy.GetRefPtr(), nullptr);
    EXPECT_EQ(proxy->AsObject().GetRefPtr(), remote.GetRefPtr());
    EXPECT_EQ(client.proxy_.GetRefPtr(), proxy.GetRefPtr());
    EXPECT_EQ(remote->addCount_, 0);
    EXPECT_EQ(remote->removeCount_, 0);
}

/**
 * @tc.name      : GetReminderServiceProxy_00002
 * @tc.desc      : Test GetReminderServiceProxy when system ability manager is unavailable
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, GetReminderServiceProxy_00002, Function | SmallTest | Level1)
{
    MockServiceRegistry::MockGetSystemAbilityManager(true);
    ReminderRequestClient client;

    EXPECT_EQ(client.GetReminderServiceProxy().GetRefPtr(), nullptr);
    EXPECT_EQ(client.proxy_.GetRefPtr(), nullptr);
}

/**
 * @tc.name      : LoadReminderService_00002
 * @tc.desc      : Test LoadReminderService when system ability manager is unavailable
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, LoadReminderService_00002, Function | SmallTest | Level1)
{
    MockServiceRegistry::MockGetSystemAbilityManager(true);
    ReminderRequestClient client;

    EXPECT_EQ(client.LoadReminderService(), false);
    EXPECT_EQ(client.proxy_.GetRefPtr(), nullptr);
}

/**
 * @tc.name      : GetReminderServiceProxy_00003
 * @tc.desc      : Test GetReminderServiceProxy when service is not published and load fails
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, GetReminderServiceProxy_00003, Function | SmallTest | Level1)
{
    ReminderRequestClient client;

    EXPECT_EQ(client.GetReminderServiceProxy().GetRefPtr(), nullptr);
    EXPECT_EQ(client.proxy_.GetRefPtr(), nullptr);
}

/**
 * @tc.name      : LoadReminderService_00001
 * @tc.desc      : Test LoadReminderService attaches death recipient after proxy created
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, LoadReminderService_00001, Function | SmallTest | Level1)
{
    ReminderRequestClient client;
    sptr<TestRemoteObject> remote = new (std::nothrow) TestRemoteObject();
    ON_CALL(*mockSAMgr_, GetSystemAbility(_)).WillByDefault(Return(sptr<IRemoteObject>(remote)));

    EXPECT_EQ(client.LoadReminderService(), true);

    EXPECT_NE(client.proxy_.GetRefPtr(), nullptr);
    EXPECT_EQ(client.proxy_->AsObject().GetRefPtr(), remote.GetRefPtr());
    EXPECT_EQ(remote->addCount_, 1);
}

/**
 * @tc.name      : GetReminderServiceProxy_00004
 * @tc.desc      : Test GetReminderServiceProxy attaches death recipient when service is published
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, GetReminderServiceProxy_00004, Function | SmallTest | Level1)
{
    ReminderRequestClient client;
    sptr<TestRemoteObject> remote = new (std::nothrow) TestRemoteObject();
    ON_CALL(*mockSAMgr_, CheckSystemAbility(_)).WillByDefault(Return(sptr<IRemoteObject>(remote)));

    sptr<IReminderAgentService> proxy = client.GetReminderServiceProxy();

    EXPECT_NE(proxy.GetRefPtr(), nullptr);
    EXPECT_EQ(proxy->AsObject().GetRefPtr(), remote.GetRefPtr());
    EXPECT_EQ(client.proxy_.GetRefPtr(), proxy.GetRefPtr());
    EXPECT_EQ(remote->addCount_, 1);
}

/**
 * @tc.name      : GetReminderServiceProxy_00005
 * @tc.desc      : Test GetReminderServiceProxy loads service on demand when CheckSystemAbility fails
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, GetReminderServiceProxy_00005, Function | SmallTest | Level1)
{
    ReminderRequestClient client;
    sptr<TestRemoteObject> remote = new (std::nothrow) TestRemoteObject();
    ON_CALL(*mockSAMgr_, CheckSystemAbility(_)).WillByDefault(Return(nullptr));
    ON_CALL(*mockSAMgr_, GetSystemAbility(_)).WillByDefault(Return(sptr<IRemoteObject>(remote)));

    sptr<IReminderAgentService> proxy = client.GetReminderServiceProxy();

    EXPECT_NE(proxy.GetRefPtr(), nullptr);
    EXPECT_EQ(proxy->AsObject().GetRefPtr(), remote.GetRefPtr());
    EXPECT_EQ(remote->addCount_, 1);
}

/**
 * @tc.name      : RegisterReminderState_00001
 * @tc.desc      : Test register state, service died, reconnect and re-register
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, RegisterReminderState_00001, Function | SmallTest | Level1)
{
    ReminderRequestClient client;
    sptr<TestRemoteObject> remoteA = new (std::nothrow) TestRemoteObject();
    client.proxy_ = new ReminderAgentServiceProxy(remoteA);
    sptr<ReminderStateCallback> callback = new (std::nothrow) TestReminderStateCallback();

    ErrCode ret = client.RegisterReminderState(callback);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(client.listenerRegistered_, true);
    EXPECT_NE(client.reminderStateListener_.GetRefPtr(), nullptr);
    EXPECT_EQ(client.reminderStateListener_->IsEmpty(), false);

    sptr<IRemoteObject> remoteAObj = remoteA;
    wptr<IRemoteObject> died = remoteAObj;
    client.deathRecipient_->OnRemoteDied(died);
    EXPECT_EQ(client.proxy_.GetRefPtr(), nullptr);
    EXPECT_EQ(client.listenerRegistered_, false);
    EXPECT_EQ(client.reminderStateListener_->IsEmpty(), false);
    EXPECT_EQ(remoteA->removeCount_, 1);

    sptr<TestRemoteObject> remoteB = new (std::nothrow) TestRemoteObject();
    ON_CALL(*mockSAMgr_, CheckSystemAbility(_)).WillByDefault(Return(sptr<IRemoteObject>(remoteB)));
    ret = client.RegisterReminderState(callback);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(client.listenerRegistered_, true);
    EXPECT_EQ(client.reminderStateListener_->IsEmpty(), false);
    EXPECT_EQ(client.proxy_->AsObject().GetRefPtr(), remoteB.GetRefPtr());
    EXPECT_EQ(remoteB->addCount_, 1);

    std::vector<ReminderState> states;
    client.reminderStateListener_->OnReminderState(states);
    EXPECT_EQ(static_cast<TestReminderStateCallback*>(callback.GetRefPtr())->stateCount_, 1);
}

/**
 * @tc.name      : UnRegisterReminderState_00001
 * @tc.desc      : Test UnRegisterReminderState remove callback and unregister listener
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, UnRegisterReminderState_00001, Function | SmallTest | Level1)
{
    ReminderRequestClient client;
    sptr<TestRemoteObject> remote = new (std::nothrow) TestRemoteObject();
    client.proxy_ = new ReminderAgentServiceProxy(remote);
    sptr<ReminderStateCallback> callback1 = new (std::nothrow) TestReminderStateCallback();
    sptr<ReminderStateCallback> callback2 = new (std::nothrow) TestReminderStateCallback();

    ErrCode ret = client.UnRegisterReminderState(callback1);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(client.reminderStateListener_.GetRefPtr(), nullptr);

    ret = client.RegisterReminderState(callback1);
    EXPECT_EQ(ret, ERR_OK);
    ret = client.RegisterReminderState(callback2);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(client.listenerRegistered_, true);
    EXPECT_EQ(client.reminderStateListener_->IsEmpty(), false);

    ret = client.UnRegisterReminderState(callback1);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(client.listenerRegistered_, true);
    EXPECT_EQ(client.reminderStateListener_->IsEmpty(), false);

    ret = client.UnRegisterReminderState(callback2);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(client.listenerRegistered_, false);
    EXPECT_EQ(client.reminderStateListener_->IsEmpty(), true);

    ret = client.UnRegisterReminderState(callback1);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(client.listenerRegistered_, false);
}

/**
 * @tc.name      : RegisterReminderState_00002
 * @tc.desc      : Test RegisterReminderState when register ipc failed
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, RegisterReminderState_00002, Function | SmallTest | Level1)
{
    ReminderRequestClient client;
    sptr<TestRemoteObject> remote = new (std::nothrow) TestRemoteObject();
    client.proxy_ = new ReminderAgentServiceProxy(remote);
    ON_CALL(*remote, SendRequest(_, _, _, _)).WillByDefault(Return(1));
    sptr<ReminderStateCallback> callback = new (std::nothrow) TestReminderStateCallback();

    ErrCode ret = client.RegisterReminderState(callback);
    EXPECT_NE(ret, ERR_OK);
    EXPECT_EQ(client.listenerRegistered_, false);
}

/**
 * @tc.name      : BusinessWithProxy_00001
 * @tc.desc      : Test business interfaces call proxy when proxy is cached
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, BusinessWithProxy_00001, Function | SmallTest | Level1)
{
    ReminderRequestClient client;
    sptr<TestRemoteObject> remote = new (std::nothrow) TestRemoteObject();
    client.proxy_ = new ReminderAgentServiceProxy(remote);
    ReminderRequest reminder;
    int32_t reminderId = -1;
    std::vector<ReminderRequestAdaptation> validReminders;
    std::vector<int64_t> dates;

    EXPECT_NE(client.PublishReminder(reminder, reminderId), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_NE(client.UpdateReminder(1, reminder), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_NE(client.CancelReminder(1), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_NE(client.CancelAllReminders(), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_NE(client.CancelReminderOnDisplay(1), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_NE(client.GetValidReminders(validReminders), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_NE(client.AddExcludeDate(1, 1000), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_NE(client.DelExcludeDates(1), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_NE(client.GetExcludeDates(1, dates), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_NE(client.RegisterReminderState(nullptr), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_NE(client.UnRegisterReminderState(nullptr), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_EQ(client.proxy_.GetRefPtr() != nullptr, true);
}

/**
 * @tc.name      : ServiceNotConnected_00001
 * @tc.desc      : Test business interfaces return ERR_ANS_SERVICE_NOT_CONNECTED when service unavailable
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, ServiceNotConnected_00001, Function | SmallTest | Level1)
{
    MockServiceRegistry::MockGetSystemAbilityManager(true);
    ReminderRequestClient client;
    ReminderRequest reminder;
    int32_t reminderId = -1;
    std::vector<ReminderRequestAdaptation> validReminders;
    std::vector<int64_t> dates;

    EXPECT_EQ(client.PublishReminder(reminder, reminderId), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_EQ(client.UpdateReminder(1, reminder), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_EQ(client.CancelReminder(1), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_EQ(client.CancelAllReminders(), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_EQ(client.CancelReminderOnDisplay(1), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_EQ(client.GetValidReminders(validReminders), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_EQ(client.AddExcludeDate(1, 1000), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_EQ(client.DelExcludeDates(1), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_EQ(client.GetExcludeDates(1, dates), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_EQ(client.RegisterReminderState(nullptr), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_EQ(client.UnRegisterReminderState(nullptr), ERR_ANS_SERVICE_NOT_CONNECTED);
    EXPECT_EQ(client.proxy_.GetRefPtr(), nullptr);
}

/**
 * @tc.name      : StartReminderAgentService_00001
 * @tc.desc      : Test StartReminderAgentService with and without proxy
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, StartReminderAgentService_00001, Function | SmallTest | Level1)
{
    ReminderRequestClient client;
    sptr<TestRemoteObject> remote = new (std::nothrow) TestRemoteObject();
    client.proxy_ = new ReminderAgentServiceProxy(remote);
    client.StartReminderAgentService();
    EXPECT_EQ(client.proxy_.GetRefPtr() != nullptr, true);

    sptr<IRemoteObject> remoteObj = remote;
    client.OnRemoteDied(wptr<IRemoteObject>(remoteObj));
    EXPECT_EQ(client.proxy_.GetRefPtr(), nullptr);
    client.StartReminderAgentService();
    EXPECT_EQ(client.proxy_.GetRefPtr(), nullptr);
}

/**
 * @tc.name      : GetReminderServiceProxy_00006
 * @tc.desc      : Test GetReminderServiceProxy recreates deathRecipient_ when it is nullptr
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, GetReminderServiceProxy_00006, Function | SmallTest | Level1)
{
    ReminderRequestClient client;
    sptr<TestRemoteObject> remote = new (std::nothrow) TestRemoteObject();
    ON_CALL(*mockSAMgr_, CheckSystemAbility(_)).WillByDefault(Return(sptr<IRemoteObject>(remote)));
    client.deathRecipient_ = nullptr;

    sptr<IReminderAgentService> proxy = client.GetReminderServiceProxy();

    EXPECT_NE(proxy.GetRefPtr(), nullptr);
    EXPECT_NE(client.deathRecipient_.GetRefPtr(), nullptr);
    EXPECT_EQ(remote->addCount_, 1);
}

/**
 * @tc.name      : LoadReminderService_00003
 * @tc.desc      : Test LoadReminderService recreates deathRecipient_ when it is nullptr
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, LoadReminderService_00003, Function | SmallTest | Level1)
{
    ReminderRequestClient client;
    sptr<TestRemoteObject> remote = new (std::nothrow) TestRemoteObject();
    ON_CALL(*mockSAMgr_, GetSystemAbility(_)).WillByDefault(Return(sptr<IRemoteObject>(remote)));
    client.deathRecipient_ = nullptr;

    EXPECT_EQ(client.LoadReminderService(), true);

    EXPECT_NE(client.deathRecipient_.GetRefPtr(), nullptr);
    EXPECT_EQ(remote->addCount_, 1);
}

/**
 * @tc.name      : OnRemoteDied_00003
 * @tc.desc      : Test OnRemoteDied without deathRecipient_ should not call RemoveDeathRecipient
 * @tc.type      : FUNC
 * @tc.require   : issueI5WRQ2
 */
HWTEST_F(ReminderRequestClientTest, OnRemoteDied_00003, Function | SmallTest | Level1)
{
    ReminderRequestClient client;
    sptr<TestRemoteObject> remote = new (std::nothrow) TestRemoteObject();
    client.proxy_ = new ReminderAgentServiceProxy(remote);
    client.deathRecipient_ = nullptr;

    sptr<IRemoteObject> remoteObj = remote;
    client.OnRemoteDied(wptr<IRemoteObject>(remoteObj));

    EXPECT_EQ(client.proxy_.GetRefPtr(), nullptr);
    EXPECT_EQ(remote->removeCount_, 0);
}
}  // namespace Notification
}  // namespace OHOS
