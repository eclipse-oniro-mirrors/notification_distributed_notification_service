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

#ifndef BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_ANS_INCLUDE_NOTIFICATION_MODE_MGR_H
#define BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_ANS_INCLUDE_NOTIFICATION_MODE_MGR_H

#include <atomic>
#include <string>
#include <unordered_map>
#include <vector>

#include "ans_status.h"
#include "ffrt_inner.h"
#include "singleton.h"

namespace OHOS {
namespace Notification {

class NotificationModeMgr : public DelayedSingleton<NotificationModeMgr> {
public:
    static constexpr const char *BOPD_MODE_PARAM = "ohos.boot.bopd.mode";
    static constexpr const char *SOC_BOOT_MODE_PARAM = "soc.boot.mode";
    static constexpr const char *OHOS_BOOT_MODE_PARAM = "ohos.boot.mode";
    static constexpr const char *CLEANUP_MODE_PARAM = "ohos.boot.cleanup.mode";
    static constexpr const char *BOOT_VALUE_RESCUE = "rescue";
    static constexpr const char *BOOT_VALUE_SAFEMODE = "safemode";
    static constexpr const char *BOOT_VALUE_TRUE = "true";
    static constexpr const char *KIOSK_EVENT_TYPE_PARAM = "type";
    static constexpr int32_t KIOSK_EVENT_EXAM_TYPE = 1;

    enum class Mode {
        NONE = 0,
        SAFE,
        KIOSK,
        EXAM,
        RESTRICTED,
        BOPD,
        RESCUE,
        CLEANUP,
    };

    NotificationModeMgr();
    ~NotificationModeMgr() = default;

    void Init();

    bool IsModeActive(Mode mode, int32_t userId = -1);

    void SetKioskMode(bool isKioskMode);

    void SetExamMode(bool isExamMode);

    bool SetKioskAppTrustListFromJson(const std::string &value);

    bool SetRestrictedModeTrustListFromJson(const std::string &value);

    AnsStatus CheckPublishBlocked(const std::string &bundleName, int32_t userId, int32_t ownerUid);

    AnsStatus CheckPublishBlockedForSa(const std::string &bundleName, int32_t userId,
        bool directAgency, int32_t ownerUid);

private:
    static const char *ModeToString(Mode mode);

    static AnsStatus BlockedStatus(Mode mode);

    Mode GetBlockingMode(const std::string &bundleName, int32_t userId, int32_t ownerUid);

    Mode GetBlockingModeForSa(const std::string &bundleName, int32_t userId,
        bool directAgency, int32_t ownerUid);

    bool IsExemptedByAnyTrustList(const std::string &bundleName, int32_t userId);

    bool IsBundleInKioskTrustList(const std::string &bundleName);

    bool IsBundleInRestrictedTrustList(const std::string &bundleName, int32_t userId);

    bool QueryKioskModeFromAms();

    bool IsUserRestricted(int32_t userId);

    bool IsThirdPartyInSafeMode(int32_t ownerUid);

    bool GetKioskAppTrustList(std::vector<std::string> &kioskAppTrustList);

    bool GetRestrictedModeTrustList(std::unordered_map<int32_t, std::vector<std::string>>
        &restrictedModeTrustList);

    static bool ParseRestrictedModeTrustList(const std::string &value,
        std::unordered_map<int32_t, std::vector<std::string>> &restrictedModeTrustList);

    std::atomic<bool> examMode_ = false;
    std::atomic<bool> kioskMode_ = false;
    std::atomic<bool> bopdMode_ = false;
    std::atomic<bool> rescueMode_ = false;
    std::atomic<bool> safeMode_ = false;
    std::atomic<bool> cleanupMode_ = false;
    std::vector<std::string> kioskAppTrustList_;
    bool kioskTrustListNeedRefreshFromDb_ = true;
    std::unordered_map<int32_t, std::vector<std::string>> restrictedModeTrustList_;
    bool restrictedTrustListNeedRefreshFromDb_ = true;
    ffrt::mutex trustListMutex_;
};
}  // namespace Notification
}  // namespace OHOS

#endif // BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_ANS_INCLUDE_NOTIFICATION_MODE_MGR_H
