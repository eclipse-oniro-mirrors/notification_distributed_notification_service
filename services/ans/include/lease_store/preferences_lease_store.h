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

#ifndef BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_ANS_INCLUDE_APP_OPERATION_PREFERENCES_LEASE_STORE_H
#define BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_SERVICE_SERVICES_ANS_INCLUDE_APP_OPERATION_PREFERENCES_LEASE_STORE_H

#include <string>
#include <vector>

#include "domain_ports.h"

namespace OHOS {
namespace Notification {
/**
 * @brief Keeps the "start using" lease records as JSON (9.4); older versions ignore the new key.
 */
class PreferencesLeaseStore : public Domain::ILeaseStore {
public:
    explicit PreferencesLeaseStore(std::string key);
    ~PreferencesLeaseStore() override = default;

    /** @brief Blocking; replaces the record set. @return true only when the write succeeded. */
    bool Save(const std::vector<Domain::LeaseRecord>& records) override;

    /** @brief Blocking; an absent key yields an empty list. */
    bool Load(std::vector<Domain::LeaseRecord>& records) override;

private:
    /** @brief True only after a Load that could distinguish an absent key from a read failure. */
    bool loadOk_ {false};
    std::string key_;
};
} // namespace Notification
} // namespace OHOS
#endif  // ANS_PREFERENCES_LEASE_STORE_H
