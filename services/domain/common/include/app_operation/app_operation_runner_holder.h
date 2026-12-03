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

#ifndef ANS_DOMAIN_APP_OPERATION_RUNNER_HOLDER_H
#define ANS_DOMAIN_APP_OPERATION_RUNNER_HOLDER_H

#include <memory>

#include "domain_ports.h"

#include "app_operation/app_operation_runner.h"

namespace OHOS::Notification::Domain {
class AppOperationRunner;

/**
 * @brief Everything the shared runner needs apart from the lease store; built by the composition root.
 */
struct AppOperationRunnerPorts {
    std::shared_ptr<Infra::ICallAdapter> callAdapter;
    std::shared_ptr<Infra::IProcessQueryAdapter> processQuery;
    std::shared_ptr<Infra::IScheduleReportAdapter> scheduleReport;
    std::shared_ptr<Infra::IWakeLockAdapter> wakeLock;
    std::shared_ptr<IClock> clock;
    std::shared_ptr<IAlarm> alarm;
    std::shared_ptr<ISerialQueue> runnerQueue;
    std::shared_ptr<ISerialQueue> ioQueue;
    std::shared_ptr<ISerialQueue> callbackQueue;
};

/**
 * @brief Process-wide owner of the shared AppOperationRunner: every business module gets the same
 * one, so the connection pool, lease manager, wake lock, run assurance and deadline table are shared.
 * Start/Stop follow the service lifecycle; business modules only call Get.
 */
std::shared_ptr<AppOperationRunner> GetAppOperationRunner();

/** @brief Creates the shared runner from the given ports and arms startup reconciliation. Idempotent. */
void StartAppOperationRunner(AppOperationRunnerPorts ports, std::shared_ptr<ILeaseStore> leaseStore);

/** @brief Synchronously stops the shared runner and drains its queues. Idempotent. */
void StopAppOperationRunner();
} // namespace OHOS::Notification::Domain
#endif  // ANS_DOMAIN_APP_OPERATION_RUNNER_HOLDER_H
