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

#ifndef TEST_FUZZTEST_FUZZ_COMMON_BASE_FUZZ_ENV_H
#define TEST_FUZZTEST_FUZZ_COMMON_BASE_FUZZ_ENV_H

#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

namespace OHOS {
namespace Notification {
namespace FuzzTest {

enum class FuzzTokenType {
    NATIVE = 0,
    SYSTEM_HAP = 1,
    NORMAL_HAP = 2,
};

class FuzzEnv {
public:
    static FuzzEnv &GetInstance();

    const std::vector<std::string> &GetDefaultPermissions() const;

    std::vector<std::string> BuildPermissions(const std::vector<std::string> &permissions,
        bool includeDefaultPermissions) const;

    void SetupToken(FuzzedDataProvider *fdp, const std::vector<std::string> &extraPermissions = {});

    void SetupTokenWithPermissions(FuzzTokenType tokenType,
        const std::vector<std::string> &permissions, bool includeDefaultPermissions = false);

    void ClearTokenCache();

private:
    FuzzEnv();
    ~FuzzEnv() = default;
    FuzzEnv(const FuzzEnv &) = delete;
    FuzzEnv &operator=(const FuzzEnv &) = delete;

    FuzzTokenType ConsumeTokenType(FuzzedDataProvider *fdp) const;
    void ApplyToken(FuzzTokenType tokenType, const std::vector<std::string> &permissions);
    uint64_t CreateNativeToken(const std::vector<std::string> &permissions);
    uint64_t CreateHapToken(FuzzTokenType tokenType, const std::vector<std::string> &permissions);
    std::string BuildCacheKey(FuzzTokenType tokenType,
        const std::vector<std::string> &permissions) const;

    std::vector<std::string> defaultPermissions_;
    std::map<std::string, uint64_t> tokenCache_;
    std::mutex cacheMutex_;
    uint64_t originalTokenId_ = 0;
};

} // namespace FuzzTest
} // namespace Notification
} // namespace OHOS
#endif // TEST_FUZZTEST_FUZZ_COMMON_BASE_FUZZ_ENV_H
