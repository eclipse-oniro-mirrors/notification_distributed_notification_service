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

#include "app_operation/app_operation_runner_holder.h"

#include <mutex>
#include <utility>

#include "ans_log_wrapper.h"

#include "app_operation/app_operation_runner.h"

namespace OHOS {
namespace Notification {
namespace Domain {
namespace {
std::mutex g_runnerMutex;
std::shared_ptr<AppOperationRunner> g_runner;
std::shared_ptr<ISerialQueue> g_runnerQueue;
std::shared_ptr<ISerialQueue> g_ioQueue;
std::shared_ptr<ISerialQueue> g_callbackQueue;
} // namespace

std::shared_ptr<AppOperationRunner> GetAppOperationRunner()
{
    std::lock_guard<std::mutex> lock(g_runnerMutex);
    return g_runner;
}

void StartAppOperationRunner(AppOperationRunnerPorts ports, std::shared_ptr<ILeaseStore> leaseStore)
{
    std::lock_guard<std::mutex> lock(g_runnerMutex);
    if (g_runner != nullptr) {
        return;
    }
    if (leaseStore == nullptr) {
        ANS_LOGE("app operation runner needs a lease store");
        return;
    }
    // Assembly only: every concrete port comes from the composition root (ARCH-DEC-007 / OPEN-036).
    AppOperationRunner::Deps deps;
    deps.callAdapter = std::move(ports.callAdapter);
    deps.processQuery = std::move(ports.processQuery);
    deps.scheduleReport = std::move(ports.scheduleReport);
    deps.wakeLock = std::move(ports.wakeLock);
    deps.clock = std::move(ports.clock);
    deps.alarm = std::move(ports.alarm);
    deps.runnerQueue = ports.runnerQueue;
    deps.ioQueue = ports.ioQueue;
    deps.callbackQueue = ports.callbackQueue;
    deps.leaseStore = std::move(leaseStore);
    deps.tuning = AppOperationTuning {};

    g_runner = AppOperationRunner::Create(std::move(deps));
    if (g_runner == nullptr) {
        ANS_LOGE("failed to create app operation runner");
        return;
    }
    g_runnerQueue = ports.runnerQueue;
    g_ioQueue = ports.ioQueue;
    g_callbackQueue = ports.callbackQueue;
    g_runner->PostReconcile();
    ANS_LOGI("app operation runner started");
}

void StopAppOperationRunner()
{
    std::shared_ptr<AppOperationRunner> runner;
    std::shared_ptr<ISerialQueue> runnerQueue;
    std::shared_ptr<ISerialQueue> ioQueue;
    std::shared_ptr<ISerialQueue> callbackQueue;
    {
        std::lock_guard<std::mutex> lock(g_runnerMutex);
        runner = std::move(g_runner);
        runnerQueue = g_runnerQueue;
        ioQueue = g_ioQueue;
        callbackQueue = g_callbackQueue;
        g_runnerQueue = nullptr;
        g_ioQueue = nullptr;
        g_callbackQueue = nullptr;
    }
    if (runner != nullptr) {
        runner->Shutdown();
        ANS_LOGI("app operation runner stopped");
    }
    // Reset the runner queue first: it is the only source of new submissions to the other two
    // queues, and resetting a queue while another thread submits races inside FfrtQueueImpl.
    if (runnerQueue != nullptr) {
        runnerQueue->Reset();
    }
    if (callbackQueue != nullptr) {
        callbackQueue->Reset();
    }
    if (ioQueue != nullptr) {
        ioQueue->Reset();
    }
}
} // namespace Domain
} // namespace Notification
} // namespace OHOS
