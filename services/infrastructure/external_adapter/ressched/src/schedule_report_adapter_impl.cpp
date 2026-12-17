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

#include "schedule_report_adapter.h"

#include <cinttypes>
#include <cstdint>
#include <new>
#include <string>
#include <unordered_map>

#include "ans_log_wrapper.h"
#ifdef RESOURCE_SCHEDULE_SERVICE_ENABLE
#include "res_sched_client.h"
#include "res_type.h"
#include "system_ability_definition.h"
#endif

namespace OHOS::Notification::Infra {
namespace {
constexpr const char* SA_NAME = "distributed_notification_service";

class ScheduleReportAdapterImpl : public IScheduleReportAdapter {
public:
    ScheduleReportAdapterImpl() = default;
    ~ScheduleReportAdapterImpl() override = default;

    void ReportSaControlApp(SaControlAppStatus status, const SaControlAppInfo& info) override
    {
#ifdef RESOURCE_SCHEDULE_SERVICE_ENABLE
        // The asynchronous interface takes strings only; every other system service sends this event
        // the same way, so the resource schedule side already parses the string form.
        std::unordered_map<std::string, std::string> payload {
            { "saId", std::to_string(ADVANCED_NOTIFICATION_SERVICE_ABILITY_ID) },
            { "saName", SA_NAME },
            { "pid", std::to_string(info.pid) },
            { "uid", std::to_string(info.uid) },
            { "processType", std::to_string(info.processType) },
        };
        if (info.extensionType >= 0) {
            payload["extensionType"] = std::to_string(info.extensionType);
        }
        int64_t value = (status == SaControlAppStatus::START)
            ? ResourceSchedule::ResType::SaControlAppStatus::SA_START_APP
            : ResourceSchedule::ResType::SaControlAppStatus::SA_STOP_APP;
        ResourceSchedule::ResSchedClient::GetInstance().ReportData(
            ResourceSchedule::ResType::RES_TYPE_SA_CONTROL_APP_EVENT, value, payload);
#else
        (void)status;
        (void)info;
        ANS_LOGW("resource schedule is not built in, run-assurance report skipped");
#endif
    }
};
} // namespace

extern "C" IScheduleReportAdapter* CreateAnsScheduleReportAdapter()
{
    return new (std::nothrow) ScheduleReportAdapterImpl();
}
} // namespace OHOS::Notification::Infra
