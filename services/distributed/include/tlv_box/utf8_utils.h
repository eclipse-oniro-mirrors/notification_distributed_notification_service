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

#ifndef BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_UTF8_UTILS_H
#define BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_UTF8_UTILS_H

#include <cstddef>
#include <cstdint>
#include <string>

namespace OHOS {
namespace Notification {
namespace Utf8Utils {
// Returns the byte length of the UTF-8 character at pos, or 0 for a malformed sequence.
// This performs structural validation only (lead-byte prefix and continuation bytes).
// Overlong encodings and UTF-16 surrogate code points are not rejected here.
size_t GetCharBytes(const std::string& text, size_t pos);

// Truncates text to at most maxBytes without splitting a UTF-8 character.
// Malformed bytes are dropped so the returned string stays valid UTF-8.
std::string TruncateByBytes(const std::string& text, uint32_t maxBytes);
} // namespace Utf8Utils
} // namespace Notification
} // namespace OHOS

#endif // BASE_NOTIFICATION_DISTRIBUTED_NOTIFICATION_UTF8_UTILS_H
