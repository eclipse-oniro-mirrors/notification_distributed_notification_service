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

#include "mock_notification_config_parse_report.h"

#include "notification_config_parse.h"

namespace OHOS {
namespace Notification {
namespace {
std::set<std::string> g_reportTrustBundles;
}

void MockReportTrustBundles(const std::set<std::string>& bundles)
{
    g_reportTrustBundles = bundles;
}

void ResetReportTrustBundles()
{
    g_reportTrustBundles.clear();
}

// Overrides the weak production implementation, which reads the trust list from the config file.
bool NotificationConfigParse::IsReportTrustBundles(const std::string& bundleName) const
{
    return g_reportTrustBundles.count(bundleName) > 0;
}
} // namespace Notification
} // namespace OHOS
