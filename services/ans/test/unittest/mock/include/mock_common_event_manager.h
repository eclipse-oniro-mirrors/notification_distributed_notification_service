/*
 * Copyright (c) 2021-2024 Huawei Device Co., Ltd.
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

#ifndef BASE_NOTIFICATION_MOCK_COMMON_EVENT_MANAGER_H
#define BASE_NOTIFICATION_MOCK_COMMON_EVENT_MANAGER_H

#include <cstdint>
#include <string>

#include "want.h"

namespace OHOS {
namespace Notification {
void MockPublishCommonEventResult(bool result);
void MockSubscribeCommonEventResult(bool result);
int32_t GetPublishCommonEventCount();
void ResetPublishCommonEventCount();
// EventFwk is an alias of AAFwk, which is the namespace want.h declares.
AAFwk::Want GetLastPublishedWant();
int32_t GetLastPublishedCode();
} // Notification
} // OHOS

#endif // BASE_NOTIFICATION_MOCK_COMMON_EVENT_MANAGER_H
