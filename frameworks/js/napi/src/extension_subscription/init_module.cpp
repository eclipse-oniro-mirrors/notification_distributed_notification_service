/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "constant.h"
#include "init_module.h"
#include "napi_notification_extension.h"

namespace OHOS {
namespace NotificationNapi {
using namespace OHOS::Notification;

EXTERN_C_START

napi_value NotificationSubscribeInit(napi_env env, napi_value exports)
{
    ANS_LOGD("called");

    napi_property_descriptor desc[] = {
        DECLARE_NAPI_FUNCTION("subscribe", NapiNotificationExtensionSubscribe),
#ifdef NOTIFICATION_EXTENSION_SUBSCRIPTION_SUPPORTED
        DECLARE_NAPI_FUNCTION("subscribeNotification", NapiNotificationExtensionSubscribeNotification),
        DECLARE_NAPI_FUNCTION("getUserGrantedBundleIcon", NapiGetUserGrantedBundleIcon),
        DECLARE_NAPI_FUNCTION("disableUserGrantedByBundle", NapiDisableUserGrantedByBundle),
#else
        DECLARE_NAPI_FUNCTION("subscribeNotification", Common::NapiReturnCapErr),
        DECLARE_NAPI_FUNCTION("getUserGrantedBundleIcon", Common::NapiReturnCapErr),
        DECLARE_NAPI_FUNCTION("disableUserGrantedByBundle", Common::NapiReturnCapErr),
#endif
        DECLARE_NAPI_FUNCTION("unsubscribe", NapiNotificationExtensionUnsubscribe),
        DECLARE_NAPI_FUNCTION("getSubscribeInfo", NapiGetSubscribeInfo),
        DECLARE_NAPI_FUNCTION("isUserGranted", NapiIsUserGranted),
        DECLARE_NAPI_FUNCTION("getUserGrantedState", NapiGetUserGrantedState),
        DECLARE_NAPI_FUNCTION("setUserGrantedState", NapiSetUserGrantedState),
        DECLARE_NAPI_FUNCTION("getUserGrantedEnabledBundles", NapiGetUserGrantedEnabledBundles),
        DECLARE_NAPI_FUNCTION("setUserGrantedBundleState", NapiSetUserGrantedBundleState),
        DECLARE_NAPI_FUNCTION("openSubscriptionSettings", NapiNotificationExtensionOpenSubscriptionSettings),
        DECLARE_NAPI_FUNCTION("openSubscriptionSettingsWithResult",
            NapiNotificationExtensionOpenSubscriptionSettingsWithResult),
        DECLARE_NAPI_FUNCTION("getAllSubscriptionBundles", NapiGetAllSubscriptionBundles)
    };

    NAPI_CALL(env, napi_define_properties(env, exports, sizeof(desc) / sizeof(desc[0]), desc));

    return exports;
}
/*
 * Module export function
 */
static napi_value Init(napi_env env, napi_value exports)
{
    /*
     * Propertise define
     */
    NotificationSubscribeInit(env, exports);
    ConstantInit(env, exports);

    return exports;
}

/*
 * Module register function
 */
__attribute__((constructor)) void RegisterModule(void)
{
    napi_module_register(&_module_subscribe);
}
EXTERN_C_END
}  // namespace NotificationNapi
}  // namespace OHOS