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

#ifndef ANS_INFRA_SCHEDULE_REPORT_ADAPTER_H
#define ANS_INFRA_SCHEDULE_REPORT_ADAPTER_H

#include <cstdint>

namespace OHOS::Notification::Infra {
/** Status carried by an application control event. */
enum class SaControlAppStatus : int32_t {
    START = 0,
    STOP = 1,
};

/** Fields of an application control event. saId/saName identify this service and are filled by the adapter. */
struct SaControlAppInfo {
    int32_t uid {-1};
    int32_t pid {-1};
    /** ExtensionAbilityType when the target is an extension; -1 omits the field (plain application). */
    int32_t extensionType {-1};
    /** AppExecFwk::ProcessType value of the target process: NORMAL=0, EXTENSION=1. */
    int32_t processType {0};
};

/**
 * @brief Reports scheduling events to the resource schedule service.
 *
 * Submission is asynchronous (no delivery confirmation), so the run-assurance lease relies on the
 * persisted records and the startup reconciliation, never on a report result.
 *
 * May perform IPC; call on the IO queue.
 */
class IScheduleReportAdapter {
public:
    virtual ~IScheduleReportAdapter() = default;

    /** @brief Reports that this service started or stopped using the process. */
    virtual void ReportSaControlApp(SaControlAppStatus status, const SaControlAppInfo& info) = 0;
};

extern "C" IScheduleReportAdapter* CreateAnsScheduleReportAdapter();
} // namespace OHOS::Notification::Infra
#endif  // ANS_INFRA_SCHEDULE_REPORT_ADAPTER_H
