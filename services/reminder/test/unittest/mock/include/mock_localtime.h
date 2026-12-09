/*
 * Copyright (c) 2026-2026 Huawei Device Co., Ltd.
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

#ifndef BASE_NOTIFICATION_REMINDER_MOCK_LOCALTIME_H
#define BASE_NOTIFICATION_REMINDER_MOCK_LOCALTIME_H

#include <cstdint>

namespace OHOS::Notification {
class MockLocaltime {
public:
    // Make localtime_r return nullptr when enabled, to cover the defensive
    // branch of ReminderDataManager::IsInNightSkipPeriod.
    static void SetFail(const bool enable);
    // Override the local hour returned by localtime_r. The valid range is
    // [0, 24); pass a negative value to disable the override.
    static void SetHour(const int32_t hour);
};
}  // namespace OHOS::Notification
#endif  // BASE_NOTIFICATION_REMINDER_MOCK_LOCALTIME_H
