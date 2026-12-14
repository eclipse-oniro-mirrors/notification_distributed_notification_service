/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License"),
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { AsyncCallback, BusinessError } from '@ohos.base';
import util from '@ohos.util';
import { BundleOption } from 'notification.NotificationCommonDef';
import { NotificationSubscribeInfo } from 'notification.notificationSubscribeInfo';
import { NotificationSubscriber } from 'notification.notificationSubscriber';

type ResolveCallback<T> = (data: T) => void;
type RejectCallback = (err: Error) => void;

const ERROR_OK = 0;
const ERROR_PARAM_INVALID = 401;
const ERROR_INTERNAL_ERROR = 160001;

const rejectInternalError: BusinessError<string> = {code: ERROR_INTERNAL_ERROR, data: "Internal error."};
const callbackInternalError: BusinessError = {code: ERROR_INTERNAL_ERROR, data: undefined};
const successCallbackError: BusinessError = {code: ERROR_OK, data: undefined};

const errorParamInvalid: BusinessError<string> = {code: ERROR_PARAM_INVALID, message: "Invalid parameter"};

function isInvalidParameter(bundle: BundleOption): BusinessError
{
    let error: BusinessError = {
        code: ERROR_OK,
        message: ""
    }

    let errorCode: BusinessError = {
        code: ERROR_PARAM_INVALID,
        message: "Invalid parameter"
    }

    if (bundle == null) {
        return errorCode;
    }
    if (bundle.bundle == null || bundle.bundle?.length === 0) {
        return errorCode;
    }
    return error;
}

function isInvalidParameter(info?: NotificationSubscribeInfo): boolean
{
    if (info != undefined && info?.deviceType != undefined && info?.deviceType?.length === 0) {
        return false;
    }
    return true;
}

export default namespace notificationSubscribe {
    loadLibraryWithPermissionCheck("notification_subscribe_ani.z", "@ohos.notificationSubscribe")
    export interface NotificationKey {
        id: int;
        label?: string;
    }

    class NotificationKeyInner implements NotificationKey {
        id: int = -1;
        label?: string;
    }

    export enum RemoveReason {
        CLICK_REASON_REMOVE = 1,
        CANCEL_REASON_REMOVE = 2
    }

    export native function nativeRemove(
        bundle: BundleOption,
        notificationKey: NotificationKey,
        reason: RemoveReason): void;
    export native function nativeRemove(hashCode: string, reason: RemoveReason): void;
    export native function nativeRemove(hashCodes: Array<String>, reason: RemoveReason): void;
    export native function nativeDistributeOperation(hashcode: string, operationInfo?: OperationInfo): Promise<int>;
    export native function nativeTriggerUserReply(operationName: string, hashcode: string,
        operationInfo: OperationInfo): Promise<void>;
    export native function nativeSleep(seconds: int): void;
    export native function nativeSubscribe(subscriber: NotificationSubscriber, info?: NotificationSubscribeInfo): void;
    export native function nativeSubscribeNotificationWithInfo(subscriber: NotificationSubscriber, info: NotificationSubscribeInfo): void;
    export native function nativeSubscribeNotification(subscriber: NotificationSubscriber): void;
    export native function nativeUnSubscribe(subscriber: NotificationSubscriber): void
    export native function nativeSubscribeSelf(subscriber: NotificationSubscriber): void
    export native function nativeRemoveAllForBundle(bundle?: BundleOption): void;
    export native function nativeRemoveAllForUserId(userId: int): void;
    export native function nativeRemoveAll(): void;

    export function subscribeNotification(subscriber: NotificationSubscriber): Promise<void> {
        if (subscriber == undefined) {
            throw errorParamInvalid;
        }
        let pPromise = new Promise<void>((resolve: ResolveCallback<void>, reject: RejectCallback): void =>{
            let p = taskpool.execute((): void => { notificationSubscribe.nativeSubscribeNotification(subscriber)});
            p.then(
                (e: Any): void => {
                    resolve(undefined);
                }, (error: Error): void => {
                    reject(error);
                }
            )
        });
        return pPromise;
    }

    export function subscribeNotification(subscriber: NotificationSubscriber, info: NotificationSubscribeInfo): Promise<void> {
        if (subscriber == undefined) {
            throw errorParamInvalid;
        }
        if (!isInvalidParameter(info)) {
            throw errorParamInvalid;
        }
        let pPromise = new Promise<void>((resolve: ResolveCallback<void>, reject: RejectCallback): void =>{
            let p = taskpool.execute((): void => { notificationSubscribe.nativeSubscribeNotificationWithInfo(subscriber, info)});
            p.then(
                (e: Any): void => {
                    resolve(undefined);
                }, (error: Error): void => {
                    reject(error);
                }
            )
        });
        return pPromise;
    }

    export function subscribe(subscriber: NotificationSubscriber, callback: AsyncCallback<void>): void {
        if (subscriber == undefined || callback == undefined) {
            throw errorParamInvalid;
        }
        let p = taskpool.execute((): void => { notificationSubscribe.nativeSubscribe(subscriber) });
        p.then(
            (e: Any): void => {
                callback(null, undefined);
            }, (error: Error): void => {
                let err: BusinessError = error as BusinessError;
                callback(err, undefined);
            }
        )
    }
    export function subscribe(
        subscriber: NotificationSubscriber,
        info: NotificationSubscribeInfo,
        callback: AsyncCallback<void>
    ): void {
        if (subscriber == undefined || info == undefined || callback == undefined) {
            throw errorParamInvalid;
        }
        if (!isInvalidParameter(info)) {
            throw errorParamInvalid;
        }
        let p = taskpool.execute((): void => { notificationSubscribe.nativeSubscribe(subscriber, info) });
        p.then(
            (e: Any): void => {
                callback(null, undefined);
            }, (error: Error): void => {
                let err: BusinessError = error as BusinessError;
                callback(err, undefined);
            }
        )
    }
    export function subscribe(subscriber: NotificationSubscriber, info?: NotificationSubscribeInfo): Promise<void> {
        if (subscriber == undefined) {
            throw errorParamInvalid;
        }
        if (!isInvalidParameter(info)) {
            throw errorParamInvalid;
        }
        let pPromise = new Promise<void>((resolve: ResolveCallback<void>, reject: RejectCallback): void =>{
            let p = taskpool.execute((): void => { notificationSubscribe.nativeSubscribe(subscriber, info)});
            p.then(
                (e: Any): void => {
                    resolve(undefined);
                }, (error: Error): void => {
                    reject(error);
                }
            )
        });
        return pPromise;
    }

    export function unsubscribe(subscriber: NotificationSubscriber, callback: AsyncCallback<void>): void {
        if (subscriber == undefined || callback == undefined) {
            throw errorParamInvalid;
        }
        let p = taskpool.execute((): void => { notificationSubscribe.nativeUnSubscribe(subscriber) });
        p.then(
            (e: Any): void => {
                callback(null, undefined);
            }, (error: Error): void => {
                let err: BusinessError = error as BusinessError;
                callback(err, undefined);
            }
        )
    }

    export function unsubscribe(subscriber: NotificationSubscriber): Promise<void> {
        if (subscriber == undefined) {
            throw errorParamInvalid;
        }
        let pPromise = new Promise<void>((resolve: ResolveCallback<void>, reject: RejectCallback): void =>{
            let p = taskpool.execute((): void => { notificationSubscribe.nativeUnSubscribe(subscriber) });
            p.then(
                (e: Any): void => {
                    resolve(undefined);
                }, (error: Error): void => {
                    reject(error);
                }
            )
        });
        return pPromise;
    }

    export function remove(
        bundle: BundleOption,
        notificationKey: NotificationKey,
        reason: RemoveReason,
        callback: AsyncCallback<void>
    ): void {
        if (bundle == undefined || notificationKey == undefined || reason == undefined || callback == undefined) {
            throw errorParamInvalid;
        }
        let p = taskpool.execute((): void => {
            notificationSubscribe.nativeRemove(bundle, notificationKey, reason);
        });
        p.then(
            (e: Any): void => {
                callback(null, undefined);
            }, (error: Error): void => {
                let err: BusinessError = error as BusinessError;
                callback(err, undefined);
            }
        )
    }

    export function remove(
        bundle: BundleOption,
        notificationKey: NotificationKey,
        reason: RemoveReason
    ): Promise<void> {
        if (bundle == undefined || notificationKey == undefined || reason == undefined) {
            throw errorParamInvalid;
        }
        let pPromise = new Promise<void>((resolve: ResolveCallback<void>, reject: RejectCallback): void =>{
            let p = taskpool.execute((): void => {
                notificationSubscribe.nativeRemove(bundle, notificationKey, reason);
            });
            p.then(
                (e: Any): void => {
                    resolve(undefined);
                }, (error: Error): void => {
                    reject(error);
                }
            )
        });
        return pPromise;
    }

    export function remove(hashCode: string, reason: RemoveReason, callback: AsyncCallback<void>): void {
        if (hashCode == undefined || reason == undefined || callback == undefined) {
            throw errorParamInvalid;
        }
        let p = taskpool.execute((): void => {
            return notificationSubscribe.nativeRemove(hashCode, reason);
        });
        p.then(
            (e: Any): void => {
                callback(null, undefined);
            }, (error: Error): void => {
                let err: BusinessError = error as BusinessError;
                callback(err, undefined);
            }
        )
    }

    export function remove(hashCode: string, reason: RemoveReason): Promise<void> {
        if (hashCode == undefined || reason == undefined) {
            throw errorParamInvalid;
        }
        let pPromise = new Promise<void>((resolve: ResolveCallback<void>, reject: RejectCallback): void =>{
            let p = taskpool.execute((): void => {
                return notificationSubscribe.nativeRemove(hashCode, reason);
            });
            p.then(
                (e: Any): void => {
                    resolve(undefined);
                }, (error: Error): void => {
                    reject(error);
                }
            )
        });
        return pPromise;
    }

    export function remove(hashCodes: Array<String>, reason: RemoveReason, callback: AsyncCallback<void>): void {
        if (hashCodes == undefined || reason == undefined || callback == undefined) {
            throw errorParamInvalid;
        }
        let p = taskpool.execute((): void => {
            notificationSubscribe.nativeRemove(hashCodes, reason);
        });
        p.then(
            (e: Any): void => {
                callback(null, undefined);
            }, (error: Error): void => {
                let err: BusinessError = error as BusinessError;
                callback(err, undefined);
            }
        )
    }

    export function remove(hashCodes: Array<String>, reason: RemoveReason): Promise<void> {
        if (hashCodes == undefined || reason == undefined) {
            throw errorParamInvalid;
        }
        let pPromise = new Promise<void>((resolve: ResolveCallback<void>, reject: RejectCallback): void =>{
            let p = taskpool.execute((): void => {
                notificationSubscribe.nativeRemove(hashCodes, reason);
            });
            p.then(
                (e: Any): void => {
                    resolve(undefined);
                }, (error: Error): void => {
                    reject(error);
                }
            )
        });
        return pPromise;
    }

    export function distributeOperation(hashcode: string, operationInfo?: OperationInfo): Promise<void> {
        if (hashcode == undefined || hashcode.length === 0) {
            throw errorParamInvalid;
        }
        let pPromise = new Promise<void>((resolve: ResolveCallback<void>, reject: RejectCallback): void => {
            let p = taskpool.execute((): Promise<int> => {
                if (operationInfo == undefined) {
                    return notificationSubscribe.nativeDistributeOperation(hashcode);
                } else {
                    return notificationSubscribe.nativeDistributeOperation(hashcode, operationInfo);
                }
            });
            p.then(
                (e: Any): void => {
                    if (e == undefined) {
                        reject(rejectInternalError);
                    }
                    let result: int = e as int;
                    if (result != 0) {
                        reject(rejectInternalError);
                    } else {
                        resolve(undefined);
                    }
                }, (error: Error): void => {
                    reject(error);
                }
            )
        });
        return pPromise;
    }

    export interface OperationInfo {
        actionName?: string;
        userInput?: string;
        operationType?: int;
        buttonIndex?: int;
    }

    /**
     * Triggers a reply to the live view notification. The notification service starts the publisher
     * application in the background and passes the user's selection to the callback registered by the
     * application. The promise is resolved when the application reports that the reply has been handled,
     * and rejected if the application rejects the reply, fails to handle it, or does not report the
     * result in time. If no result is reported within 25 seconds, the promise is rejected with 1600021.
     *
     * @param { string } operationName - Identifier of the operation to reply with; the interface is
     *        shared by several scenarios, so this value selects the scenario. It cannot be empty and
     *        must not exceed 203 bytes. Currently supported: 'com.ohos.liveview.userReply'; other
     *        values are rejected with 401.
     * @param { string } hashcode - Unique notification ID, the hashCode of the NotificationRequest
     *        received in the onConsume callback.
     * @param { OperationInfo } operationInfo - Information about the user's selection. buttonIndex is
     *        the index of the clicked button in replyButtons (required); operationType is not read.
     * @returns { Promise<void> } Promise that returns no value.
     * @throws { BusinessError } 201 - Permission denied.
     * @throws { BusinessError } 202 - Not system application to call the interface.
     * @throws { BusinessError } 401 - Parameter error.
     * @throws { BusinessError } 1600001 - Internal error.
     * @throws { BusinessError } 1600002 - Marshalling or unmarshalling error.
     * @throws { BusinessError } 1600003 - Failed to connect to the service.
     * @throws { BusinessError } 1600007 - The notification does not exist.
     * @throws { BusinessError } 1600010 - Reply failed.
     * @throws { BusinessError } 1600021 - Reply timed out.
     * @syscap SystemCapability.Notification.Notification
     * @systemapi
     * @since 20
     */
    export function triggerUserReply(
        operationName: string, hashcode: string, operationInfo: OperationInfo): Promise<void> {
        if (operationName == undefined || operationName == null || operationName.length === 0 ||
            new util.TextEncoder().encodeInto(operationName).length > 203) {
            throw errorParamInvalid;
        }
        if (hashcode == undefined || hashcode == null || hashcode.length === 0 ||
            new util.TextEncoder().encodeInto(hashcode).length > 203) {
            throw errorParamInvalid;
        }
        if (operationInfo == undefined || operationInfo == null || typeof operationInfo !== 'object') {
            throw errorParamInvalid;
        }
        // buttonIndex is mandatory (OPEN-008); its range is validated by the service.
        if (operationInfo.buttonIndex == undefined || operationInfo.buttonIndex == null) {
            throw errorParamInvalid;
        }
        if (operationInfo.actionName != undefined && operationInfo.actionName != null &&
            new util.TextEncoder().encodeInto(operationInfo.actionName).length > 203) {
            throw errorParamInvalid;
        }
        if (operationInfo.userInput != undefined && operationInfo.userInput != null &&
            new util.TextEncoder().encodeInto(operationInfo.userInput).length > 1027) {
            throw errorParamInvalid;
        }
        let name: string = operationName;
        let code: string = hashcode;
        let info: OperationInfo = operationInfo;
        let pPromise = new Promise<void>((resolve: ResolveCallback<void>, reject: RejectCallback): void => {
            let p = taskpool.execute((): Promise<void> => {
                return notificationSubscribe.nativeTriggerUserReply(name, code, info);
            });
            p.then(
                (e: Any): void => {
                    resolve(undefined);
                }, (error: Error): void => {
                    reject(error);
                }
            )
        });
        return pPromise;
    }

    class OperationInfoInner implements OperationInfo {
        public actionName?: string | undefined;
        public userInput?: string | undefined;
        public operationType?: int | undefined;
        public buttonIndex?: int | undefined;
    }

    export function subscribeSelf(subscriber: NotificationSubscriber): Promise<void> {
        if (subscriber == undefined) {
            throw errorParamInvalid;
        }
        let pPromise = new Promise<void>((resolve: ResolveCallback<void>, reject: RejectCallback): void =>{
            let p = taskpool.execute((): void => { notificationSubscribe.nativeSubscribeSelf(subscriber)});
            p.then(
                (e: Any): void => {
                    resolve(undefined);
                }, (error: Error): void => {
                    reject(error);
                }
            )
        });
        return pPromise;
    }

    export function removeAll(bundle: BundleOption, callback: AsyncCallback<void>): void {
        let error: BusinessError = isInvalidParameter(bundle);
        if (error.code !== ERROR_OK) {
            throw error;
        }
        if (callback == undefined) {
            throw errorParamInvalid;
        }
        let p = taskpool.execute((): void => {
            return notificationSubscribe.nativeRemoveAllForBundle(bundle);
        });
        p.then(
            (e: Any): void => {
                callback(null, undefined);
            }, (error: Object): void => {
                let err: BusinessError = error as BusinessError;
                callback(err, undefined);
            }
        )
    }

	export function removeAll(bundle?: BundleOption): Promise<void>
    {
        let pPromise = new Promise<void>((resolve: ResolveCallback<void>, reject: RejectCallback): void => {
            let p = taskpool.execute((): void => {
                if (bundle == undefined) {
                    return notificationSubscribe.nativeRemoveAll();
                } else {
                    return notificationSubscribe.nativeRemoveAllForBundle(bundle);
                }
            });
            p.then((data: Any): void => {
                resolve(undefined);
            }, (error: Error): void => {
                reject(error);
            });
        });
        return pPromise;
    }

    export function removeAll(callback: AsyncCallback<void>): void {
        if (callback == undefined) {
            throw errorParamInvalid;
        }
        let p = taskpool.execute((): void => {
            return notificationSubscribe.nativeRemoveAll();
        });
        p.then(
            (e: Any): void => {
                callback(null, undefined);
            }, (error: Object): void => {
                let err: BusinessError = error as BusinessError;
                callback(err, undefined);
            }
        )
    }

    export function removeAll(userId: int, callback: AsyncCallback<void>): void {
        if (callback == undefined) {
            throw errorParamInvalid;
        }
        let p = taskpool.execute((): void => {
            return notificationSubscribe.nativeRemoveAllForUserId(userId);
        });
        p.then(
            (e: Any): void => {
                callback(null, undefined);
            }, (error: Object): void => {
                let err: BusinessError = error as BusinessError;
                callback(err, undefined);
            }
        )
    }

    export function removeAll(userId: int): Promise<void> {
    let pPromise = new Promise<void>((resolve: ResolveCallback<void>, reject: RejectCallback): void => {
        let p = taskpool.execute((): void => { return notificationSubscribe.nativeRemoveAllForUserId(userId); });
        p.then((data: Any): void => {
            resolve(undefined);
        }, (error: Error): void => {
            reject(error);
        });
    });
        return pPromise;
    }
}
