/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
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

#include "notificationshellcommand_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>
#include <getopt.h>

#include "notification_shell_command.h"

#include <string>
#include <vector>

namespace OHOS {
namespace {
constexpr size_t MAX_TOKEN_LENGTH = 32;
constexpr size_t BUNDLE_SEGMENT_LENGTH = 12;
constexpr size_t SINGLE_OPTION_LENGTH = 1;
constexpr int32_t VALID_RECENT_MIN = 1;
constexpr int32_t VALID_RECENT_MAX = 1024;
constexpr int32_t VALID_SLOT_TYPE = 1;
constexpr int32_t INVALID_SLOT_TYPE = 999999;

class ArgvHolder {
public:
    explicit ArgvHolder(const std::vector<std::string> &args) : args_(args)
    {
        argv_.reserve(args_.size());
        for (auto &arg : args_) {
            argv_.push_back(arg.empty() ? const_cast<char *>("") : arg.data());
        }
    }

    int GetArgc() const
    {
        return static_cast<int>(argv_.size());
    }

    char **GetArgv()
    {
        return argv_.data();
    }

private:
    std::vector<std::string> args_;
    std::vector<char *> argv_;
};

void ResetGetOptState()
{
    optind = 0;
    optopt = 0;
    optarg = nullptr;
    opterr = 0;
}

std::string ConsumeToken(FuzzedDataProvider &fdp, size_t maxLength = MAX_TOKEN_LENGTH)
{
    size_t length = fdp.ConsumeIntegralInRange<size_t>(1, maxLength);
    std::string result;
    result.reserve(length);
    for (size_t i = 0; i < length; ++i) {
        char ch = static_cast<char>(fdp.ConsumeIntegralInRange<uint32_t>('a', 'z'));
        result.push_back(ch);
    }
    return result;
}

std::string ConsumeBundleName(FuzzedDataProvider &fdp)
{
    return ConsumeToken(fdp, BUNDLE_SEGMENT_LENGTH) + "." + ConsumeToken(fdp, BUNDLE_SEGMENT_LENGTH);
}

std::string ConsumeDeviceType(FuzzedDataProvider &fdp)
{
    static const std::vector<std::string> deviceTypes = {
        "phone", "wearable", "pad", "pc", "2in1",
    };
    return deviceTypes[fdp.ConsumeIntegralInRange<size_t>(0, deviceTypes.size() - 1)];
}

std::string ConsumeIntString(FuzzedDataProvider &fdp)
{
    return std::to_string(fdp.ConsumeIntegral<int32_t>());
}

std::string ConsumeBoolString(FuzzedDataProvider &fdp)
{
    return fdp.ConsumeBool() ? "1" : "0";
}

std::string BuildEnableInfo(FuzzedDataProvider &fdp)
{
    return ConsumeBundleName(fdp) + ":" + ConsumeIntString(fdp) + ":" + ConsumeBoolString(fdp);
}

std::string BuildDeviceStatusInfo(FuzzedDataProvider &fdp)
{
    return ConsumeDeviceType(fdp) + ":" + ConsumeIntString(fdp);
}

std::string BuildDistributedBundleInfo(FuzzedDataProvider &fdp)
{
    return ConsumeDeviceType(fdp) + ":" + ConsumeBundleName(fdp) + ":" + ConsumeIntString(fdp) + ":" +
        ConsumeBoolString(fdp);
}

std::string BuildDistributedSlotInfo(FuzzedDataProvider &fdp, bool validSlot)
{
    int32_t slotType = validSlot ? VALID_SLOT_TYPE : INVALID_SLOT_TYPE;
    return ConsumeDeviceType(fdp) + ":" + std::to_string(slotType) + ":" + ConsumeBoolString(fdp);
}

template<typename Callback>
void WithCommand(const std::vector<std::string> &args, Callback callback)
{
    ArgvHolder holder(args);
    ResetGetOptState();
    Notification::NotificationShellCommand command(holder.GetArgc(), holder.GetArgv());
    callback(command);
}

void FuzzDumpExec(FuzzedDataProvider &fdp)
{
    std::string bundle = ConsumeBundleName(fdp);
    std::string userId = ConsumeIntString(fdp);
    std::string recvUserId = ConsumeIntString(fdp);

    std::vector<std::vector<std::string>> argvSets = {
        {"anm"},
        {"anm", "help"},
        {"anm", "dump"},
        {"anm", "dump", "-h"},
        {"anm", "dump", "-A"},
        {"anm", "dump", "-R"},
        {"anm", "dump", "-A", "-b", bundle},
        {"anm", "dump", "-R", "-u", userId},
        {"anm", "dump", "-A", "-r", recvUserId},
        {"anm", "dump", "-A", "-b"},
        {"anm", "dump", "-u"},
        {"anm", "dump", "-" + ConsumeToken(fdp, SINGLE_OPTION_LENGTH)},
    };
#ifdef ANS_FEATURE_ORIGINAL_DISTRIBUTED
    argvSets.push_back({"anm", "dump", "-D"});
#endif

    for (const auto &args : argvSets) {
        WithCommand(args, [](Notification::NotificationShellCommand &command) {
            (void)command.ExecCommand();
        });
    }
}

void FuzzSettingExec(FuzzedDataProvider &fdp)
{
    std::string recentCount = std::to_string(fdp.ConsumeIntegralInRange<int32_t>(VALID_RECENT_MIN, VALID_RECENT_MAX));
    std::string invalidCount = std::to_string(fdp.ConsumeBool() ? 0 : (VALID_RECENT_MAX + 1));
    std::string enableInfo = BuildEnableInfo(fdp);
    std::string invalidEnableInfo = ConsumeToken(fdp, BUNDLE_SEGMENT_LENGTH);
    std::string deviceStatusInfo = BuildDeviceStatusInfo(fdp);
    std::string distributedBundleInfo = BuildDistributedBundleInfo(fdp);
    std::string distributedSlotInfo = BuildDistributedSlotInfo(fdp, true);
    std::string invalidDistributedSlotInfo = BuildDistributedSlotInfo(fdp, false);
    std::string deviceType = ConsumeDeviceType(fdp);

    std::vector<std::vector<std::string>> argvSets = {
        {"anm", "setting", "-h"},
        {"anm", "setting", "-c", recentCount},
        {"anm", "setting", "-c", invalidCount},
        {"anm", "setting", "-e", enableInfo},
        {"anm", "setting", "-e", invalidEnableInfo},
        {"anm", "setting", "-d", deviceStatusInfo},
        {"anm", "setting", "-k", deviceStatusInfo},
        {"anm", "setting", "-b", distributedBundleInfo},
        {"anm", "setting", "-o", distributedSlotInfo},
        {"anm", "setting", "-o", invalidDistributedSlotInfo},
        {"anm", "setting", "-g", deviceType},
        {"anm", "setting", "-e"},
        {"anm", "setting", "-d"},
        {"anm", "setting", "-k"},
        {"anm", "setting", "-b"},
        {"anm", "setting", "-o"},
        {"anm", "setting", "-g"},
        {"anm", "setting", "-" + ConsumeToken(fdp, SINGLE_OPTION_LENGTH)},
    };

    for (const auto &args : argvSets) {
        WithCommand(args, [](Notification::NotificationShellCommand &command) {
            (void)command.ExecCommand();
        });
    }
}

bool DoSomethingInterestingWithMyAPI(FuzzedDataProvider &fdp)
{
    FuzzDumpExec(fdp);
    FuzzSettingExec(fdp);
    return true;
}
}  // namespace

bool DoSomethingInterestingWithMyAPI(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    return DoSomethingInterestingWithMyAPI(fdp);
}
}  // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DoSomethingInterestingWithMyAPI(data, size);
    return 0;
}
