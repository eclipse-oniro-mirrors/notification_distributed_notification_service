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

#ifndef ANS_DOMAIN_COMMON_JSON_DUMP_H
#define ANS_DOMAIN_COMMON_JSON_DUMP_H

#include <string>

#include "nlohmann/json.hpp"

namespace OHOS::Notification::Domain {
/**
 * @brief Serialises a json value without throwing: bad UTF-8 in application strings is replaced
 * instead of aborting the service (SEC-J09). All dumps of this feature go through here.
 */
inline std::string DumpJsonSafely(const nlohmann::json& value)
{
    return value.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}
} // namespace OHOS::Notification::Domain
#endif  // ANS_DOMAIN_COMMON_JSON_DUMP_H
