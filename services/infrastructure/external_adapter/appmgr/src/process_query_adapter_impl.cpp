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

#include "process_query_adapter.h"

#include <vector>

#include "ability_manager_client.h"
#include "ability_running_info.h"
#include "ans_log_wrapper.h"
#include "app_mgr_constants.h"
#include "app_mgr_interface.h"
#include "element_name.h"
#include "extension_manager_client.h"
#include "extension_running_info.h"
#include "iremote_object.h"
#include "iservice_registry.h"
#include "running_process_info.h"
#include "system_ability_definition.h"

namespace OHOS::Notification::Infra {
namespace {
/** The most extension records asked for at once; the same bound the distributed soft bus scans with. */
constexpr int32_t EXTENSION_QUERY_LIMIT = 100;

/** @brief Whether the running record names the target; an empty module in the target matches any module. */
bool Matches(const AppExecFwk::ElementName& element, const ElementTarget& target)
{
    return element.GetBundleName() == target.bundleName && element.GetAbilityName() == target.abilityName &&
        (target.moduleName.empty() || element.GetModuleName() == target.moduleName);
}

bool MatchesAppIndex(int32_t recordAppIndex, const ElementTarget& target)
{
    // Some ability manager versions leave the clone index unset for the main instance. Only reject a
    // mismatch when both sides carry a concrete index.
    return target.appIndex < 0 || recordAppIndex < 0 || recordAppIndex == target.appIndex;
}

class ProcessQueryAdapterImpl : public IProcessQueryAdapter {
public:
    ProcessQueryAdapterImpl() = default;
    ~ProcessQueryAdapterImpl() override = default;

    ErrCode QueryRunningProcesses(const std::string& bundleName, int32_t userId,
        std::vector<ProcessInfo>& processes) override
    {
        processes.clear();
        sptr<AppExecFwk::IAppMgr> appMgr = GetAppMgr();
        if (appMgr == nullptr) {
            ANS_LOGE("appmgr is unavailable");
            return ERR_NO_INIT;
        }
        std::vector<AppExecFwk::RunningProcessInfo> infos;
        int32_t ret = appMgr->GetRunningProcessInformation(bundleName, userId, infos);
        if (ret != ERR_OK) {
            ANS_LOGE("GetRunningProcessInformation failed %{public}d", ret);
            return ERR_INVALID_OPERATION;
        }
        for (const auto& info : infos) {
            processes.push_back(ProcessInfo {info.uid_, info.pid_, info.processName_, info.appCloneIndex,
                static_cast<int32_t>(info.processType_)});
        }
        return ERR_OK;
    }

    ErrCode QueryAbilityProcess(const ElementTarget& target, ProcessInfo& process) override
    {
        process = ProcessInfo {};
        std::vector<AAFwk::AbilityRunningInfo> infos;
        ErrCode ret = AAFwk::AbilityManagerClient::GetInstance()->GetAbilityRunningInfos(infos);
        if (ret != ERR_OK) {
            ANS_LOGE("GetAbilityRunningInfos failed %{public}d", ret);
            return ERR_INVALID_OPERATION;
        }
        for (const auto& info : infos) {
            // The ability manager answers with the process of the ability's own record, so no process
            // name has to be derived from the bundle's configuration.
            if (info.pid > 0 && info.uid == target.uid && Matches(info.ability, target) &&
                MatchesAppIndex(info.appCloneIndex, target)) {
                process = ProcessInfo {info.uid, info.pid, info.processName, info.appCloneIndex,
                    static_cast<int32_t>(AppExecFwk::ProcessType::NORMAL)};
                break;
            }
        }
        return ERR_OK;
    }

    ErrCode QueryExtensionProcess(const ElementTarget& target, ProcessInfo& process) override
    {
        process = ProcessInfo {};
        std::vector<AAFwk::ExtensionRunningInfo> infos;
        ErrCode ret = AAFwk::ExtensionManagerClient::GetInstance().GetExtensionRunningInfos(
            EXTENSION_QUERY_LIMIT, infos);
        if (ret != ERR_OK) {
            ANS_LOGE("GetExtensionRunningInfos failed %{public}d", ret);
            return ERR_INVALID_OPERATION;
        }
        for (const auto& info : infos) {
            if (info.pid > 0 && info.uid == target.uid && Matches(info.extension, target)) {
                process = ProcessInfo {info.uid, info.pid, info.processName, -1,
                    static_cast<int32_t>(AppExecFwk::ProcessType::EXTENSION)};
                break;
            }
        }
        return ERR_OK;
    }

private:
    sptr<AppExecFwk::IAppMgr> GetAppMgr()
    {
        sptr<ISystemAbilityManager> samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
        if (samgr == nullptr) {
            ANS_LOGE("get system ability manager failed");
            return nullptr;
        }
        sptr<IRemoteObject> remote = samgr->GetSystemAbility(APP_MGR_SERVICE_ID);
        if (remote == nullptr) {
            ANS_LOGE("get appmgr remote failed");
            return nullptr;
        }
        return iface_cast<AppExecFwk::IAppMgr>(remote);
    }
};
} // namespace

extern "C" IProcessQueryAdapter* CreateAnsProcessQueryAdapter()
{
    return new (std::nothrow) ProcessQueryAdapterImpl();
}
} // namespace OHOS::Notification::Infra
