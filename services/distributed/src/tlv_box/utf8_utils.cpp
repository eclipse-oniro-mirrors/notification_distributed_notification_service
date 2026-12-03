/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#include "utf8_utils.h"

namespace OHOS {
namespace Notification {
namespace Utf8Utils {
size_t GetCharBytes(const std::string& text, size_t pos)
{
    const unsigned char first = static_cast<unsigned char>(text[pos]);
    if ((first & 0x80) == 0x00) {          // ASCII
        return 1;
    }

    size_t charLen = 0;
    if ((first & 0xE0) == 0xC0) {          // 2-byte character
        charLen = 2;
    } else if ((first & 0xF0) == 0xE0) {   // 3-byte character
        charLen = 3;
    } else if ((first & 0xF8) == 0xF0) {   // 4-byte character
        charLen = 4;
    } else {
        return 0;
    }

    if (pos + charLen > text.size()) {
        return 0;
    }
    for (size_t i = 1; i < charLen; ++i) {
        if ((static_cast<unsigned char>(text[pos + i]) & 0xC0) != 0x80) {
            return 0;
        }
    }
    return charLen;
}

std::string TruncateByBytes(const std::string& text, uint32_t maxBytes)
{
    if (maxBytes == 0) {
        return "";
    }
    if (text.size() <= maxBytes) {
        return text;
    }

    std::string truncated;
    truncated.reserve(static_cast<size_t>(maxBytes));
    size_t pos = 0;
    while (pos < text.size()) {
        size_t charLen = GetCharBytes(text, pos);
        if (charLen == 0) {
            ++pos;
            continue;
        }
        if (truncated.size() + charLen > static_cast<size_t>(maxBytes)) {
            break;
        }
        truncated.append(text, pos, charLen);
        pos += charLen;
    }
    return truncated;
}
} // namespace Utf8Utils
} // namespace Notification
} // namespace OHOS
