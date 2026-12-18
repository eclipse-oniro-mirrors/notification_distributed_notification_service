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

#include "notification_query_filter.h"
#include "ans_log_wrapper.h"

namespace OHOS {
namespace Notification {

void NotificationQueryFilter::SetGroupName(const std::string &groupName)
{
    groupName_ = groupName;
}

std::string NotificationQueryFilter::GetGroupName() const
{
    return groupName_;
}

bool NotificationQueryFilter::Marshalling(Parcel &parcel) const
{
    if (!parcel.WriteString(groupName_)) {
        ANS_LOGE("Failed to write group name");
        return false;
    }

    return true;
}

NotificationQueryFilter *NotificationQueryFilter::Unmarshalling(Parcel &parcel)
{
    auto objptr = new (std::nothrow) NotificationQueryFilter();
    if ((objptr != nullptr) && !objptr->ReadFromParcel(parcel)) {
        delete objptr;
        objptr = nullptr;
    }

    return objptr;
}

bool NotificationQueryFilter::ReadFromParcel(Parcel &parcel)
{
    if (!parcel.ReadString(groupName_)) {
        ANS_LOGE("Failed to read group name");
        return false;
    }
    return true;
}
}  // namespace Notification
}  // namespace OHOS
