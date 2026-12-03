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

#ifndef BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_DOMAIN_COMMON_APP_OPERATION_TEST_FAKES_H
#define BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_DOMAIN_COMMON_APP_OPERATION_TEST_FAKES_H

#include <memory>
#include <string>
#include <vector>

#include "domain_test_fakes.h"
#include "app_operation/app_operation_runner.h"

namespace OHOS::Notification::Domain::Test {
/** @brief The runner's adapters on top of the shared runtime, plus the drain helper. */
struct Fixture : TestRuntime {
    std::shared_ptr<FakeCallAdapter> call = std::make_shared<FakeCallAdapter>();
    std::shared_ptr<FakeProcessQuery> query = std::make_shared<FakeProcessQuery>();
    std::shared_ptr<FakeScheduleReport> report = std::make_shared<FakeScheduleReport>();
    std::shared_ptr<FakeWakeLock> wakeLock = std::make_shared<FakeWakeLock>();
    std::shared_ptr<MemoryLeaseStore> store = std::make_shared<MemoryLeaseStore>();

    AppOperationRunner::Deps Deps()
    {
        AppOperationRunner::Deps deps;
        deps.callAdapter = call;
        deps.processQuery = query;
        deps.scheduleReport = report;
        deps.wakeLock = wakeLock;
        deps.clock = clock;
        deps.alarm = alarm;
        deps.runnerQueue = engineQueue;
        deps.ioQueue = ioQueue;
        deps.callbackQueue = callbackQueue;
        deps.leaseStore = store;
        deps.tuning = AppOperationTuning {};
        return deps;
    }
};

/** @brief Result collector used as the completion callback. */
struct Results {
    std::vector<std::pair<int64_t, AppOperationResult>> items;
    AppOperationCallback Callback()
    {
        return [this](int64_t id, AppOperationResult result) { items.emplace_back(id, result); };
    }
    bool Has(int64_t id, AppOperationResult result)
    {
        for (auto& it : items) {
            if (it.first == id && it.second == result) {
                return true;
            }
        }
        return false;
    }
};

/** @brief Builds a request for the standard target, carrying a test body that names the request. */
inline AppOperationRequest MakeRequest(int64_t id)
{
    AppOperationRequest request;
    request.requestId = id;
    request.target.bundleName = "com.example.app";
    request.target.moduleName = "entry";
    request.target.abilityName = "EntryAbility";
    request.target.appIndex = 0;
    request.target.userId = 100;
    request.target.uid = 20020123;
    request.method = "com.example.noop";
    request.body = std::make_shared<FakeBody>(id, "value");
    return request;
}
} // namespace OHOS::Notification::Domain::Test
#endif  // BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_DOMAIN_COMMON_APP_OPERATION_TEST_FAKES_H
