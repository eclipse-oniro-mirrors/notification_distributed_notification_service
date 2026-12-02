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

#include <cstdint>
#include <string>

#include "ability_manager_client.h"

namespace OHOS {
namespace AAFwk {
namespace {
int32_t g_startAbilityCallCount = 0;
ErrCode g_startAbilityResult = ERR_OK;
std::string g_startAbilityUri;
}  // namespace

ErrCode AbilityManagerClient::StartAbility(const Want &want, int requestCode, int32_t userId,
    uint64_t specifiedFullTokenId)
{
    (void)requestCode;
    (void)userId;
    (void)specifiedFullTokenId;
    g_startAbilityCallCount++;
    g_startAbilityUri = want.GetUriString();
    return g_startAbilityResult;
}

int32_t MockGetStartAbilityCallCount()
{
    return g_startAbilityCallCount;
}

std::string MockGetStartAbilityUri()
{
    return g_startAbilityUri;
}

void MockResetStartAbility()
{
    g_startAbilityCallCount = 0;
    g_startAbilityResult = ERR_OK;
    g_startAbilityUri.clear();
}
}  // namespace AAFwk
}  // namespace OHOS
