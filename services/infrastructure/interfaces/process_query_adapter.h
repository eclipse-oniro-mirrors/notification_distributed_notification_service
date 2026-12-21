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

#ifndef ANS_INFRA_PROCESS_QUERY_ADAPTER_H
#define ANS_INFRA_PROCESS_QUERY_ADAPTER_H

#include <cstdint>
#include <string>
#include <vector>

#include "errors.h"

namespace OHOS::Notification::Infra {
/** @brief One running application process as appmgr reports it (mirror of RunningProcessInfo). */
struct ProcessInfo {
    int32_t uid {-1};
    int32_t pid {-1};
    std::string processName;
    /** Clone/instance index when appmgr reports one; -1 when not applicable. */
    int32_t appIndex {-1};
    /** AppExecFwk::ProcessType of the process: NORMAL=0, EXTENSION=1; -1 when unknown. */
    int32_t processType {0};
};

/**
 * @brief The ability or extension whose hosting process is wanted.
 *
 * The element names it; uid selects the application instance (a clone owns another uid than the main
 * application). An empty moduleName matches any module. appIndex selects a clone/instance when known.
 */
struct ElementTarget {
    std::string bundleName;
    std::string moduleName;
    std::string abilityName;
    int32_t uid {-1};
    int32_t appIndex {-1};
};

/**
 * @brief Finds the process an application runs its code in; blocking IPC, call on IO thread.
 *
 * QueryRunningProcesses reports what appmgr returns; selecting by uid, pid or process name is the
 * caller's business. The element queries already select: they answer the process hosting exactly that
 * element of that uid.
 */
class IProcessQueryAdapter {
public:
    virtual ~IProcessQueryAdapter() = default;

    /**
     * @brief Lists the processes of bundleName running for userId.
     *
     * @param processes Outputs the list; empty when none runs.
     * @return ERR_OK when the query succeeded (the list may be empty); an error code on failure,
     *         in which case a retry may succeed.
     */
    virtual ErrCode QueryRunningProcesses(const std::string& bundleName, int32_t userId,
        std::vector<ProcessInfo>& processes) = 0;

    /**
     * @brief Finds the process hosting the UIAbility target through the ability manager.
     *
     * @param process Outputs that process; its pid is -1 when no such ability of that uid is running.
     * @return ERR_OK when the query succeeded, whether or not the ability runs; an error code on
     *         failure, in which case a retry may succeed.
     */
    virtual ErrCode QueryAbilityProcess(const ElementTarget& target, ProcessInfo& process) = 0;

    /**
     * @brief Finds the process hosting the ExtensionAbility target through the ability manager.
     *
     * @param process Outputs that process; its pid is -1 when no such extension of that uid is running.
     * @return ERR_OK when the query succeeded, whether or not the extension runs; an error code on
     *         failure, in which case a retry may succeed.
     */
    virtual ErrCode QueryExtensionProcess(const ElementTarget& target, ProcessInfo& process) = 0;
};

extern "C" IProcessQueryAdapter* CreateAnsProcessQueryAdapter();
} // namespace OHOS::Notification::Infra
#endif  // ANS_INFRA_PROCESS_QUERY_ADAPTER_H
