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

#include "notification_query_filter.h"

using namespace testing::ext;
namespace OHOS {
namespace Notification {
class NotificationQueryFilterTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() {}
    void TearDown() {}
};

/**
 * @tc.name: SetGroupName_00001
 * @tc.desc: Test SetGroupName and GetGroupName.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationQueryFilterTest, SetGroupName_00001, Function | SmallTest | Level1)
{
    NotificationQueryFilter filter;
    EXPECT_TRUE(filter.GetGroupName().empty());
    filter.SetGroupName("testGroup");
    EXPECT_EQ("testGroup", filter.GetGroupName());
}

/**
 * @tc.name: Marshalling_00001
 * @tc.desc: Test Marshalling and Unmarshalling with a group name.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationQueryFilterTest, Marshalling_00001, Function | SmallTest | Level1)
{
    Parcel parcel;
    NotificationQueryFilter filter;
    filter.SetGroupName("testGroup");
    EXPECT_EQ(true, filter.Marshalling(parcel));
    NotificationQueryFilter *readFilter = filter.Unmarshalling(parcel);
    ASSERT_NE(readFilter, nullptr);
    EXPECT_EQ("testGroup", readFilter->GetGroupName());
    delete readFilter;
}

/**
 * @tc.name: Marshalling_00002
 * @tc.desc: Test Marshalling and Unmarshalling when the group name is not set.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationQueryFilterTest, Marshalling_00002, Function | SmallTest | Level1)
{
    Parcel parcel;
    NotificationQueryFilter filter;
    EXPECT_EQ(true, filter.Marshalling(parcel));
    NotificationQueryFilter *readFilter = filter.Unmarshalling(parcel);
    ASSERT_NE(readFilter, nullptr);
    EXPECT_TRUE(readFilter->GetGroupName().empty());
    delete readFilter;
}

/**
 * @tc.name: Unmarshalling_00001
 * @tc.desc: Test Unmarshalling returns nullptr when the parcel has no group name.
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(NotificationQueryFilterTest, Unmarshalling_00001, Function | SmallTest | Level1)
{
    Parcel parcel;
    NotificationQueryFilter filter;
    EXPECT_EQ(nullptr, filter.Unmarshalling(parcel));
}
}  // namespace Notification
}  // namespace OHOS
