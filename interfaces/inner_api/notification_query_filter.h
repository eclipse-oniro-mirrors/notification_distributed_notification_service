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

#ifndef BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_INTERFACES_INNER_API_NOTIFICATION_QUERY_FILTER_H
#define BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_INTERFACES_INNER_API_NOTIFICATION_QUERY_FILTER_H

#include <string>

#include "parcel.h"

namespace OHOS {
namespace Notification {
class NotificationQueryFilter : public Parcelable {
public:
    NotificationQueryFilter() = default;

    ~NotificationQueryFilter() = default;

    /**
     * @brief Sets the group name as the query condition.
     *
     * @param groupName Indicates the group name of the notifications to query. An empty group name means that the
     *                  query result is not filtered by group.
     */
    void SetGroupName(const std::string &groupName);

    /**
     * @brief Obtains the group name used as the query condition.
     *
     * @return Returns the group name. An empty string means that the query result is not filtered by group.
     */
    std::string GetGroupName() const;

    /**
     * @brief Marshal a object into a Parcel.
     *
     * @param parcel Indicates the object into the parcel
     * @return Returns true if succeed; returns false otherwise.
     */
    virtual bool Marshalling(Parcel &parcel) const override;

    /**
     * @brief Unmarshal object from a Parcel.
     *
     * @param parcel Indicates the parcel object.
     * @return Returns the NotificationQueryFilter
     */
    static NotificationQueryFilter *Unmarshalling(Parcel &parcel);

private:
    /**
     * @brief Read data from a Parcel.
     *
     * @param parcel Indicates the parcel object.
     * @return Returns true if read success; returns false otherwise.
     */
    bool ReadFromParcel(Parcel &parcel);

private:
    std::string groupName_ {};
};
}  // namespace Notification
}  // namespace OHOS

#endif  // BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_INTERFACES_INNER_API_NOTIFICATION_QUERY_FILTER_H
