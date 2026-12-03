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

#include "mock_localtime.h"

#include <ctime>
#include <mutex>

namespace OHOS::Notification {
namespace {
constexpr int32_t HOURS_PER_DAY = 24;
bool g_localtimeFail = false;
int32_t g_localtimeHour = -1;
std::mutex g_localtimeMutex;
}

void MockLocaltime::SetFail(const bool enable)
{
    g_localtimeFail = enable;
}

void MockLocaltime::SetHour(const int32_t hour)
{
    g_localtimeHour = hour;
}

// localtime_r is renamed to LocaltimeRMock by a define of the test target
// (see BUILD.gn), so every call to localtime_r compiled in this test binary
// is redirected here. This makes the time-dependent branches of
// ReminderDataManager deterministic and testable without changing production
// code. The real result is produced by localtime(); g_localtimeMutex guards
// its static buffer, and this file is its only caller in the test binary. The
// injections are only enabled synchronously inside a single test case and
// restored immediately.
extern "C" struct tm* LocaltimeRMock(const time_t* timep, struct tm* result)
{
    if (g_localtimeFail) {
        return nullptr;
    }
    {
        std::lock_guard<std::mutex> lock(g_localtimeMutex);
        struct tm* real = localtime(timep);
        if (real == nullptr) {
            return nullptr;
        }
        *result = *real;
    }
    if (g_localtimeHour >= 0 && g_localtimeHour < HOURS_PER_DAY) {
        result->tm_hour = g_localtimeHour;
    }
    return result;
}
}  // namespace OHOS::Notification
