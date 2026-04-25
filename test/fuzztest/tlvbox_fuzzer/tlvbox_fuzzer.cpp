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

#include "tlvbox_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "tlv_box.h"

namespace OHOS {
namespace Notification {
namespace {
constexpr size_t MAX_STRING_LENGTH = 64;
constexpr size_t MAX_BUFFER_LENGTH = 256;

std::string ConsumeString(FuzzedDataProvider &fdp, size_t maxLength = MAX_STRING_LENGTH)
{
    return fdp.ConsumeRandomLengthString(maxLength);
}

std::vector<uint8_t> ConsumeBytes(FuzzedDataProvider &fdp, size_t maxLength = MAX_BUFFER_LENGTH)
{
    return fdp.ConsumeBytes<uint8_t>(fdp.ConsumeIntegralInRange<size_t>(0, maxLength));
}

TlvBox BuildValidBox(FuzzedDataProvider &fdp)
{
    TlvBox box;
    (void)box.SetMessageType(fdp.ConsumeIntegral<int32_t>());
    (void)box.PutValue(std::make_shared<TlvItem>(LOCAL_DEVICE_ID, ConsumeString(fdp, 32)));
    (void)box.PutValue(std::make_shared<TlvItem>(LOCAL_DEVICE_STATUS, fdp.ConsumeIntegral<int32_t>()));
    (void)box.PutValue(std::make_shared<TlvItem>(LIVEVIEW_SYNC_ENABLE, fdp.ConsumeBool()));

    std::vector<uint8_t> bytes = ConsumeBytes(fdp, 64);
    const unsigned char *begin = bytes.empty() ? nullptr : bytes.data();
    (void)box.PutValue(std::make_shared<TlvItem>(CHECK_SUM + 1, begin,
        static_cast<uint32_t>(bytes.size())));
    return box;
}

void FuzzPutAndGetApis(FuzzedDataProvider &fdp)
{
    TlvBox box;
    bool boolValue = false;
    std::string stringValue;
    std::vector<uint8_t> bytesValue;

    auto firstItem = std::make_shared<TlvItem>(LIVEVIEW_SYNC_ENABLE, true);
    auto replaceItem = std::make_shared<TlvItem>(LIVEVIEW_SYNC_ENABLE, fdp.ConsumeBool());
    (void)box.PutValue(firstItem);
    (void)box.PutValue(replaceItem);

    std::string text = ConsumeString(fdp, 32);
    (void)box.PutValue(std::make_shared<TlvItem>(LOCAL_DEVICE_ID, text));

    std::vector<uint8_t> bytes = ConsumeBytes(fdp, 64);
    const unsigned char *begin = bytes.empty() ? nullptr : bytes.data();
    (void)box.PutValue(std::make_shared<TlvItem>(PEER_DEVICE_ID, begin,
        static_cast<uint32_t>(bytes.size())));

    std::vector<uint8_t> zeroBytes;
    (void)box.PutValue(std::make_shared<TlvItem>(LOCAL_DEVICE_TYPE, zeroBytes.data(), 0));
    (void)box.PutValue(std::make_shared<TlvItem>(PEER_DEVICE_TYPE, zeroBytes.data(), 0));
    (void)box.PutValue(std::make_shared<TlvItem>(LOCAL_VERSION, zeroBytes.data(), 0));

    (void)box.GetBoolValue(LIVEVIEW_SYNC_ENABLE, boolValue);
    (void)box.GetBoolValue(LOCAL_DEVICE_TYPE, boolValue);
    (void)box.GetBoolValue(123456, boolValue);

    (void)box.GetBytes(PEER_DEVICE_ID, bytesValue);
    (void)box.GetBytes(PEER_DEVICE_TYPE, bytesValue);
    (void)box.GetBytes(123456, bytesValue);

    (void)box.GetStringValue(LOCAL_DEVICE_ID, stringValue);
    (void)box.GetStringValue(LOCAL_VERSION, stringValue);
    (void)box.GetStringValue(123456, stringValue);
}

void FuzzSerializeAndParse(FuzzedDataProvider &fdp)
{
    TlvBox validBox = BuildValidBox(fdp);
    if (validBox.Serialize(false) && validBox.byteBuffer_ != nullptr) {
        TlvBox parsedBox;
        (void)parsedBox.Parse(validBox.byteBuffer_, validBox.bytesLength_);

        TlvBox truncatedType;
        (void)truncatedType.Parse(validBox.byteBuffer_, 1);

        if (validBox.bytesLength_ > static_cast<uint32_t>(sizeof(int32_t))) {
            TlvBox truncatedLength;
            (void)truncatedLength.Parse(validBox.byteBuffer_, sizeof(int32_t) + 1);
        }

        std::vector<uint8_t> malformed(validBox.byteBuffer_, validBox.byteBuffer_ + validBox.bytesLength_);
        if (malformed.size() >= sizeof(int32_t) * 2) {
            malformed[sizeof(int32_t)] = 0x7F;
            malformed[sizeof(int32_t) + 1] = 0x7F;
            malformed[sizeof(int32_t) + 2] = 0x7F;
            malformed[sizeof(int32_t) + 3] = 0x7F;
            TlvBox invalidLength;
            (void)invalidLength.Parse(malformed.data(), static_cast<uint32_t>(malformed.size()));
        }
    }

    TlvBox boxWithCheck = BuildValidBox(fdp);
    (void)boxWithCheck.Serialize(true);

    TlvBox invalidItemBox;
    std::vector<uint8_t> zeroBytes;
    (void)invalidItemBox.PutValue(std::make_shared<TlvItem>(LOCAL_DEVICE_ID, zeroBytes.data(), 0));
    (void)invalidItemBox.Serialize(false);

    std::vector<uint8_t> randomBytes = ConsumeBytes(fdp, MAX_BUFFER_LENGTH);
    TlvBox randomBox;
    (void)randomBox.Parse(nullptr, static_cast<uint32_t>(randomBytes.size()));
    if (!randomBytes.empty()) {
        (void)randomBox.Parse(randomBytes.data(), static_cast<uint32_t>(randomBytes.size()));
    }
}

void FuzzCheckMessageCRC(FuzzedDataProvider &fdp)
{
    (void)TlvBox::CheckMessageCRC(nullptr, 0);
    std::vector<uint8_t> smallBuffer = ConsumeBytes(fdp, 3);
    if (!smallBuffer.empty()) {
        (void)TlvBox::CheckMessageCRC(smallBuffer.data(), static_cast<uint32_t>(smallBuffer.size()));
    } else {
        (void)TlvBox::CheckMessageCRC(reinterpret_cast<const unsigned char *>("a"), 1);
    }

    TlvBox crcBox = BuildValidBox(fdp);
    if (crcBox.Serialize(true) && crcBox.byteBuffer_ != nullptr) {
        (void)TlvBox::CheckMessageCRC(crcBox.byteBuffer_, crcBox.bytesLength_);

        std::vector<uint8_t> corrupted(crcBox.byteBuffer_, crcBox.byteBuffer_ + crcBox.bytesLength_);
        if (!corrupted.empty()) {
            corrupted.back() ^= 0xFF;
            (void)TlvBox::CheckMessageCRC(corrupted.data(), static_cast<uint32_t>(corrupted.size()));
        }
    }
}

void FuzzTlvBox(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    FuzzPutAndGetApis(fdp);
    FuzzSerializeAndParse(fdp);
    FuzzCheckMessageCRC(fdp);
}
} // namespace
} // namespace Notification
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::Notification::FuzzTlvBox(data, size);
    return 0;
}
