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

#include "fuzz_env.h"

#include <algorithm>
#include <cstdint>

#include "access_token.h"
#include "accesstoken_kit.h"
#include "ans_permission_def.h"
#include "nativetoken_kit.h"
#include "token_setproc.h"

using namespace OHOS::Security::AccessToken;

namespace OHOS {
namespace Notification {
namespace FuzzTest {
namespace {
constexpr int32_t NATIVE_TOKEN_WEIGHT = 45;
constexpr int32_t SYSTEM_HAP_TOKEN_WEIGHT = 45;
constexpr int32_t NORMAL_HAP_TOKEN_WEIGHT = 10;
constexpr int32_t TOTAL_TOKEN_WEIGHT = NATIVE_TOKEN_WEIGHT + SYSTEM_HAP_TOKEN_WEIGHT + NORMAL_HAP_TOKEN_WEIGHT;
constexpr const char *FUZZ_BUNDLE_NAME_PREFIX = "test.fuzz.ans";
constexpr const char *FUZZ_DOMAIN = "test.fuzz.ans";
constexpr const char *GET_DONOTDISTURB_STATE_PERMISSION = "ohos.permission.GET_DONOTDISTURB_STATE";
constexpr size_t MAX_CACHED_TOKENS = 32;

uint32_t HashPermissions(FuzzTokenType tokenType, const std::vector<std::string> &permissions)
{
    uint32_t hash = 2166136261U ^ static_cast<uint32_t>(tokenType);
    for (const auto &permission : permissions) {
        for (char ch : permission) {
            hash ^= static_cast<uint8_t>(ch);
            hash *= 16777619U;
        }
        hash ^= static_cast<uint8_t>('|');
        hash *= 16777619U;
    }
    return hash;
}

std::string BuildBundleName(FuzzTokenType tokenType, const std::vector<std::string> &permissions)
{
    const char *suffix = tokenType == FuzzTokenType::SYSTEM_HAP ? ".system" : ".normal";
    return std::string(FUZZ_BUNDLE_NAME_PREFIX) + suffix + "_" +
        std::to_string(HashPermissions(tokenType, permissions));
}
} // namespace

FuzzEnv &FuzzEnv::GetInstance()
{
    static FuzzEnv instance;
    return instance;
}

FuzzEnv::FuzzEnv()
{
    originalTokenId_ = GetSelfTokenID();
    defaultPermissions_ = {
        OHOS_PERMISSION_NOTIFICATION_CONTROLLER,
        OHOS_PERMISSION_SET_UNREMOVABLE_NOTIFICATION,
        OHOS_PERMISSION_NOTIFICATION_AGENT_CONTROLLER,
        OHOS_PERMISSION_SEND_NOTIFICATION_CROSS_USER,
        OHOS_PERMISSION_MANAGE_EDM_POLICY,
        OHOS_PERMISSION_SUBSCRIBE_NOTIFICATION,
        OHOS_PERMISSION_ACCESS_BLUETOOTH,
        OHOS_PERMISSION_NOTIFICATION_SYSTEM_SUBSCRIBER,
        GET_DONOTDISTURB_STATE_PERMISSION,
    };
}

const std::vector<std::string> &FuzzEnv::GetDefaultPermissions() const
{
    return defaultPermissions_;
}

std::vector<std::string> FuzzEnv::BuildPermissions(const std::vector<std::string> &permissions,
    bool includeDefaultPermissions) const
{
    std::vector<std::string> result;
    auto appendPermission = [&result](const std::string &permission) {
        if (permission.empty()) {
            return;
        }
        if (std::find(result.begin(), result.end(), permission) == result.end()) {
            result.emplace_back(permission);
        }
    };

    if (includeDefaultPermissions) {
        for (const auto &permission : defaultPermissions_) {
            appendPermission(permission);
        }
    }
    for (const auto &permission : permissions) {
        appendPermission(permission);
    }
    return result;
}

FuzzTokenType FuzzEnv::ConsumeTokenType(FuzzedDataProvider *fdp) const
{
    if (fdp == nullptr) {
        return FuzzTokenType::SYSTEM_HAP;
    }
    int32_t weight = fdp->ConsumeIntegralInRange<int32_t>(0, TOTAL_TOKEN_WEIGHT - 1);
    if (weight < NATIVE_TOKEN_WEIGHT) {
        return FuzzTokenType::NATIVE;
    }
    if (weight < NATIVE_TOKEN_WEIGHT + SYSTEM_HAP_TOKEN_WEIGHT) {
        return FuzzTokenType::SYSTEM_HAP;
    }
    return FuzzTokenType::NORMAL_HAP;
}

void FuzzEnv::SetupToken(FuzzedDataProvider *fdp, const std::vector<std::string> &extraPermissions)
{
    FuzzTokenType tokenType = ConsumeTokenType(fdp);
    if (tokenType == FuzzTokenType::NORMAL_HAP) {
        ApplyToken(tokenType, {});
        return;
    }
    std::vector<std::string> permissions = BuildPermissions(extraPermissions, true);
    ApplyToken(tokenType, permissions);
}

void FuzzEnv::SetupTokenWithPermissions(FuzzTokenType tokenType,
    const std::vector<std::string> &permissions, bool includeDefaultPermissions)
{
    std::vector<std::string> finalPermissions = BuildPermissions(permissions, includeDefaultPermissions);
    ApplyToken(tokenType, finalPermissions);
}

void FuzzEnv::ClearTokenCache()
{
    std::lock_guard<std::mutex> lock(cacheMutex_);
    tokenCache_.clear();
}

void FuzzEnv::ApplyToken(FuzzTokenType tokenType, const std::vector<std::string> &permissions)
{
    const std::string cacheKey = BuildCacheKey(tokenType, permissions);
    uint64_t tokenId = 0;
    {
        std::lock_guard<std::mutex> lock(cacheMutex_);
        auto it = tokenCache_.find(cacheKey);
        if (it != tokenCache_.end()) {
            tokenId = it->second;
        }
    }

    if (tokenId == 0) {
        if (originalTokenId_ != 0) {
            SetSelfTokenID(originalTokenId_);
        }
        if (tokenType == FuzzTokenType::NATIVE) {
            tokenId = CreateNativeToken(permissions);
        } else {
            tokenId = CreateHapToken(tokenType, permissions);
        }
        if (tokenId != 0) {
            std::lock_guard<std::mutex> lock(cacheMutex_);
            if (tokenCache_.size() < MAX_CACHED_TOKENS) {
                tokenCache_[cacheKey] = tokenId;
            }
        }
    }

    if (tokenId == 0) {
        return;
    }
    SetSelfTokenID(tokenId);
    if (tokenType == FuzzTokenType::NATIVE) {
        AccessTokenKit::ReloadNativeTokenInfo();
    }
}

uint64_t FuzzEnv::CreateNativeToken(const std::vector<std::string> &permissions)
{
    std::vector<const char *> permPtrs;
    permPtrs.reserve(permissions.size());
    for (const auto &permission : permissions) {
        permPtrs.emplace_back(permission.c_str());
    }

    std::string processName = "AnsFuzzTest_" +
        std::to_string(HashPermissions(FuzzTokenType::NATIVE, permissions));
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .permsNum = static_cast<int32_t>(permPtrs.size()),
        .aclsNum = 0,
        .dcaps = nullptr,
        .perms = permPtrs.empty() ? nullptr : permPtrs.data(),
        .acls = nullptr,
        .aplStr = "system_core",
    };
    infoInstance.processName = processName.c_str();
    return GetAccessTokenId(&infoInstance);
}

uint64_t FuzzEnv::CreateHapToken(FuzzTokenType tokenType, const std::vector<std::string> &permissions)
{
    const bool isSystemApp = (tokenType == FuzzTokenType::SYSTEM_HAP);
    const std::string bundleName = BuildBundleName(tokenType, permissions);
    HapPolicyParams hapPolicyParams = {
        .apl = isSystemApp ? APL_SYSTEM_CORE : APL_NORMAL,
        .domain = FUZZ_DOMAIN,
        .permList = {},
        .permStateList = {}
    };

    for (const auto &permission : permissions) {
        PermissionStateFull permStateFull = {
            .permissionName = permission,
            .isGeneral = false,
            .resDeviceID = {"device 1", "device 2"},
            .grantStatus = {PermissionState::PERMISSION_GRANTED, PermissionState::PERMISSION_GRANTED},
            .grantFlags = {1, 2}
        };
        PermissionDef permDef = {
            .permissionName = permission,
            .bundleName = bundleName,
            .grantMode = 1,
            .availableLevel = isSystemApp ? APL_SYSTEM_CORE : APL_NORMAL,
            .label = "label3",
            .labelId = 1,
            .description = "break the door",
            .descriptionId = 1,
        };
        hapPolicyParams.permList.emplace_back(permDef);
        hapPolicyParams.permStateList.emplace_back(permStateFull);
    }

    HapInfoParams hapInfoParams = {
        .userID = 100,
        .bundleName = bundleName,
        .instIndex = 0,
        .appIDDesc = bundleName,
        .apiVersion = 12,
        .isSystemApp = isSystemApp
    };

    AccessTokenIDEx tokenIdEx = AccessTokenKit::AllocHapToken(hapInfoParams, hapPolicyParams);
    return static_cast<uint64_t>(tokenIdEx.tokenIDEx);
}

std::string FuzzEnv::BuildCacheKey(FuzzTokenType tokenType,
    const std::vector<std::string> &permissions) const
{
    std::string key = std::to_string(static_cast<int32_t>(tokenType));
    for (const auto &permission : permissions) {
        key.append("|").append(permission);
    }
    return key;
}

} // namespace FuzzTest
} // namespace Notification
} // namespace OHOS
