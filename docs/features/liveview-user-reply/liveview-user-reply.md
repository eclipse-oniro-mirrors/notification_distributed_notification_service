# 实况通知用户回复（liveview-user-reply）完整设计

> 本文是特性的唯一完整说明，由三份历史文档合并而成：设计基线 v1.5（需求、契约、架构、五阶段、异常路径、代码依据）、执行机制下沉 `domain/common` 的落地设计、以及实现总结（与设计的差异、测试与检视记录）。原三份文档已并入本文并删除。
>
> 合并原则：决策结论只保留一处；设计动机、关键数值、代码陷阱与验证状态不删；三份文档中重复的描述收敛为一处。决策编号（ARCH-DEC-xxx / OPEN-xxx）保留，用于追溯，正文不再展开"待决策—决策"的过程块。

## 文档信息

| 项 | 内容 |
|---|---|
| 特性 | 实况通知携带最多 3 个回复按钮，`triggerUserReply` 由通知服务后台拉起发布应用，把被点击按钮的 Want 交给应用处理，结果异步返回触发方 |
| 触发方 | SystemUI，实况卡片（OPEN-010） |
| 涉及仓库 | 仅本仓 `distributed_notification_service`。只依赖、不改动：元能力 `ability_runtime`、电源管理 `power_manager`、资源调度服务、appmgr |
| 范围 | 设计 1.4"包含的功能"一次交付，不加特性开关（ARCH-DEC-004），不分期 |
| 代码基线 | 含 `services/domain/common`（七个机制块 + `app_operation`）、`services/domain/user_reply`、`services/ans/src/live_view_user_reply`、`services/ans/src/lease_store` |
| 验证状态 | 编译：2026-12-04 协议调整（方法名 `com.ohos.liveview.receiveUserReply` + 按钮 Want + 结果 proxy）后，服务本体与 4 个相关单测 target 在 x86 主机（产品 wukong100）编译通过，0 warning；模糊测试未重新编译。单测运行与上板**未执行**，见第 12、13 章 |

**怎么读**

- 第 1~3 章是全景：需求、对外契约、总体架构。读完即可串讲整体方案。
- 第 4~8 章按一次操作的五个阶段展开：受理、准备、下发、回传与终态、收尾。
- 第 9~10 章是横切面：进程死亡后的资源清理、权限/打点/兼容性。
- 第 11 章把设计与本地实现逐项对齐，是改代码时的入口。
- 第 12~14 章是测试、检视记录与风险/待办。附录供查证。
- 测试同事：功能/端到端验收直接看同目录 `test-guide.md`，按其中"测什么/不测什么"执行，不必先读完全文。
- 应用侧接入：`callee.on` 回调、Want 反序列化与结果回传的完整代码见同目录 `app-side-integration.md`。
- 引擎与机制深潜（架构图、七块机制、扩展新业务/新资源/新适配器）：见同目录 `app-operation-engine.md`。

**代码路径约定**：未注明仓库的相对本仓根目录，其他仓会写明仓名与相对路径。

---

## 1. 需求与范围

### 1.1 需求

**需求原文归纳**

1. 应用发布一条实况通知，携带 N 个按钮（N ≤ 3，本次新增 `replyButtons`）。
2. 用户点击按钮后，触发方调用 `triggerUserReply(operationName, hashcode, operationInfo)`，把用户的选择回传通知服务。
3. 通知服务通过元能力的 `StartAbilityByCall` 后台拉起应用，经 Caller 把用户消息下发给应用注册的 Callee 回调。
4. 应用处理完成后把结果返回通知服务，通知服务再把结果返回触发方。

**架构师评审补充的要求**

5. 应用被拉起时可能在前台、后台或未启动（例如通知来自云推），耗时差别很大；用户不能一直等，需要超时机制。
6. 应用被拉起后要执行处理，处理可能依赖网络，需要让应用在这段时间内保持运行。
7. 这套"用户反馈操作"应抽象为通用机制，不同场景只在传递的数据、需要的资源或权限、保活策略、超时策略上有差异。
8. 拉起连接和已申请的资源应能复用；较短时间内的相同请求复用此前申请的资源。
9. 系统休眠时应用主线程会被挂起，需要延迟这种挂起。手段是 `PowerMgrClient::CreateRunningLock` 创建唤醒锁。

### 1.2 现状与差距

| 现有能力 | 为什么不满足 |
|---|---|
| 实况通知的 `NotificationRequest.actionButtons` | 点击后执行 WantAgent，只能前台拉起页面或启动扩展，应用无法在后台处理并让触发方拿到结果 |
| `distributeOperation`（跨端协同回复） | 具备"回复 + 结果回传"能力，但只对开启跨端协同的通知生效：服务端在 `DistributeOperationInner` 中对未开启协同的记录直接跳过并返回参数错误（`services/ans/src/distributed_manager/advanced_notification_distributed_manager_service.cpp:397-416`），且整条链路在 `ALL_SCENARIO_COLLABORATION` 宏内。本机没有同类能力 |

### 1.3 价值

- 用户无需打开应用界面，即可完成"选择 → 应用处理 → 得到结果"的闭环。
- 应用无需为每个按钮准备 WantAgent 目标页面，一个 Callee 回调即可处理全部按钮。
- 触发方可以感知成功、失败、超时，用于向用户提示。
- 通用引擎建成后，后续同类场景只需组装一个请求，不再写引擎。

影响面中等：改动集中在本仓，元能力仓不改动。主要风险在应用侧注册时序与保活效果的不确定性（第 14 章）。

### 1.4 范围

**包含的功能**

| 功能点 | 实现范围 |
|---|---|
| `replyButtons` 数据模型 | 读写、Parcel 与 JSON 序列化、数量上限、实况更新时的合并规则 |
| `triggerUserReply` 接口 | ArkTS 动态与静态两套绑定、客户端转发、IPC |
| 通用执行引擎 | 状态机、分阶段超时、连接池、资源租约、重试、结果回传桩 |
| 场景业务 | 鉴权、找通知、解析目标、准备下发的 Want、给出超时与保活策略、结果映射 |
| 结果回传 | 异步下发不等待回包；结果经 proxy 回传 |
| 防系统休眠 | 通知服务持有后台唤醒锁，操作在途期间阻止系统休眠 |
| 服务停止与崩溃后的资源清理 | `OnStop` 同步归还，租约落盘，启动后对账 |
| DFX | 关键节点日志与打点 |

**不包含的功能**

| 功能点 | 原因 |
|---|---|
| sdk-js 的 `.d.ts` 声明 | 由 SDK 仓单独维护（ARCH-DEC-006） |
| 元能力仓改动 | 现有 Native 接口已满足（ARCH-DEC-005） |
| 特性开关 | 不加，新代码无条件编译（ARCH-DEC-004） |
| 新增对外接口 | 本期不新增。"应用上报接口"与"通知服务轮询"只保留为扩展点（ARCH-DEC-017） |
| 代应用申请短时任务、能效资源、长时任务 | 系统没有为系统服务提供代申请能力，改用资源调度的冻结控制通道（5.6） |
| 后台网络策略 | 没有临时放行接口；`ohos.permission.INTERNET` 是普通权限，由应用自行声明 |
| 仓颉绑定 | `frameworks/cj` 没有 `distributeOperation`，保持一致 |
| 回传业务数据 | 接口为 `Promise<void>`，只回传成功、失败、超时（ARCH-DEC-002） |
| 本机通知栏渲染 `replyButtons` | UI 在其他仓，由触发方渲染 |
| 整操作级别的重试、触发限流 | 整操作重试由触发方决定；措施级别的重试见 5.11 |
| 迁移现有 `ExtensionServiceConnection` 到连接池 | 属于其他特性的改造 |
| 跨设备拉起 | 暂不支持（OPEN-005：仅本机、仅后台） |
| 实况协同、实况分享 | 与 `replyButtons` 互斥。协同由闭源统一处理，分享由 SystemUI 负责；ANS 不针对 `replyButtons` 做发布侧协同/分享拦截，只保留回复受理侧的副本兜底，见 4.4 |
| S4 休眠与强制休眠的防护 | 唤醒锁对这两条路径无效 |

**论述起点**：需求未给出具体业务场景，本文以"触发方 = 渲染实况按钮并订阅通知的 SystemUI"为前提展开。

### 1.5 术语

| 术语 | 含义 |
|---|---|
| 触发方 | 调用 `triggerUserReply` 的系统应用，本项目为 SystemUI |
| 发布应用 / Callee | 发布实况通知、注册 Callee 回调、处理回复的应用 |
| 操作（operation） | 一次 `triggerUserReply` 对应的完整执行过程，以 `requestId` 标识 |
| 阶段 | 受理、准备、下发、回传与终态、收尾 |
| 租约（lease） | 引用计数 + 空闲过期的资源复用单元：连接、运行保障、唤醒锁 |
| 截止时刻表 | 单闹钟驱动的定时结构，承载全部阶段时限、重试间隔、空闲回收 |

---

## 2. 对外契约

本章定义四处契约：发布方携带的数据、触发方调用的接口、应用侧的回调约定、结果回传通道。模块间传递的数据先给全景，细节放在使用它的章节。

### 2.1 数据全景

```mermaid
graph LR
    PUB["发布应用"] -->|"D1 replyButtons"| SDK["客户端 SDK"]
    TRG["触发方<br/>SystemUI"] -->|"D3 triggerUserReply"| SDK
    SDK -->|"D1 / D3 Parcel"| SVC["通知服务"]
    SVC -->|"D2 订阅回调"| TRG
    SVC -->|"D7 结果回调"| TRG
    SVC -->|"D5 下发<br/>D6 proxy 回传"| APP["发布应用 Callee"]
    SVC -->|"D8 现有接口"| SYS["元能力、appmgr<br/>电源管理、资源调度"]
    SVC -->|"D9 落盘"| RDB[("通知 RDB")]
```

| 编号 | 从 | 到 | 数据项 | 载体 | 时机 | 详见 |
|---|---|---|---|---|---|---|
| D1 | 发布应用 | 通知服务 | `replyButtons` | IPC Parcel | 发布或更新实况通知 | 2.2 |
| D2 | 通知服务 | 触发方 | `replyButtons` | IPC Parcel | 订阅回调 `onConsume` | 2.2 |
| D3 | 触发方 | 通知服务 | `operationName`、`hashcode`、`operationInfo`、回调对象 | IPC Parcel | 用户点击回复按钮 | 2.3 |
| D4 | 服务入口 | 执行引擎 | `AppOperationRequest` | 进程内，不可变快照 | 受理通过 | 4.5 |
| D5 | 通知服务 | 应用 | 方法名、被点击按钮的 Want、结果 proxy | Caller 到 Callee 的 IPC | 连接建立后 | 6 |
| D6 | 应用 | 通知服务 | 结果码 | 应用到 proxy 的 IPC | 处理完成或受理时 | 7.1 |
| D7 | 通知服务 | 触发方 | 结果码 | `IAnsOperationCallback` | 操作到终态 | 7.5 |
| D8 | 通知服务 | 系统服务 | 调用参数与事件 payload | 各服务的现有接口 | 准备、收尾 | 5.5~5.7 |
| D9 | 通知服务 | 存储 | 通知 JSON、租约落盘记录 | 通知 RDB | 持久化、租约从无到有时 | 9.4 |

**通用约定**

- **顺序即契约。** Parcel 与 IPC 消息里的字段顺序就是协议，新增字段只能追加在末尾。
- **嵌套对象无法判断发送方版本。** 实况内容嵌套在通知内容与通知请求内部，反序列化读到尾部时后面还有外层字段，不能用剩余字节数判断新旧版本。本仓既有行为是 SDK 动态库与服务在同一次镜像升级中更新，不存在跨版本互通。
- **长度上限。** 普通字符串 204 字节、长字符串 1028 字节的既有缓冲区；本特性超长一律返回 401，不静默截断（OPEN-034）。
- **`userInput` 是用户内容。** 只出现在触发方到通知服务的 IPC 里，不下发给应用（6.2），不写入日志，不进打点。

### 2.2 数据模型：`NotificationLiveViewContent.replyButtons`

**ArkTS 声明**（`frameworks/ets/ets/notification/notificationContent.ets`）

```ts
export interface NotificationLiveViewContent extends NotificationBasicContent {
    replyButtons?: Array<NotificationActionButton>;   // 1~3 个；未设置或空数组表示不支持回复
}
```

| 参数 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `replyButtons` | `Array<NotificationActionButton>` | 否 | 1 到 3 个 |
| `replyButtons[i].title` | string | 是 | 按钮标题。触发方渲染，服务端不再用它匹配按钮 |
| `replyButtons[i].wantAgent` | WantAgent | 是 | 目标 Ability 的来源，须封装显式 Want（含 `bundleName` 与 `abilityName`）。最终只取 `abilityName`/`moduleName`，见 4.3 |
| `replyButtons[i].userInput` | `NotificationUserInput` | 否 | 表示该按钮需要用户输入，输入内容经 `OperationInfo.userInput` 回传 |
| `replyButtons[i].extras` | Record | 否 | 本特性不解析 |

**C++ 模型**：`NotificationLiveViewContent` 新增 `SetReplyButtons`、`AddReplyButton`、`GetReplyButtons`、`GetReplyButtonCount`，常量 `MAX_REPLY_BUTTONS = 3`。

**Parcel 布局**：追加在实况内容末尾（现有最后两个字段是 `removeState` 与 `createPid`，`frameworks/ans/src/notification_live_view_content.cpp`）。

```
…                         实况内容的既有字段
uint32    removeState     既有
int32     createPid       既有
uint64    count           新增，按钮个数（写侧恒 ≤ 3）
count ×   NotificationActionButton   新增，每个按钮是一个 Parcelable
bool      hasReplyButtons 新增，是否显式携带 replyButtons（区分未携带与空数组）
```

**JSON 布局**：用于持久化与分布式同步；未携带时不写该键，显式空数组写 `[]`，非空写按钮数组。

```json
"replyButtons": [
    { "icon": "", "title": "同意", "wantAgent": "<序列化字符串>", "extras": "<序列化字符串>" }
]
```

按钮 JSON 沿用 `NotificationActionButton::ToJson` 的四个键，不含 `userInput`（OPEN-032：接受现状，触发方不依赖该标志）。旧版本读到未知键会忽略，新版本读不到键视为未携带，读到 `[]` 视为显式清空。

**从发布到触发**：`replyButtons` 走通知内容的既有通道，没有新增传输路径；业务在触发时才读取它解析目标。

```mermaid
flowchart LR
    P["发布应用"] --> S1["SDK 入口解析与校验"]
    S1 --> M1["NotificationLiveViewContent.replyButtons"]
    M1 -->|"IPC Parcel"| SRV["通知服务内存中的通知记录"]
    SRV -->|"IPC Parcel"| SUB["触发方 onConsume 回调"]
    SRV -->|"ToJson"| DB["持久化与分布式同步"]
    SUB --> UI["触发方渲染按钮"]
    UI -->|"triggerUserReply"| SC["业务按 buttonIndex 取按钮"]
```

**增量更新与校验**

| 规则 | 在哪里 | 失败 |
|---|---|---|
| 数组、元素为对象、个数 ≤ 3、`title` 非空、`wantAgent` 为 WantAgent 对象 | SDK 入口三处：ArkTS 静态校验 `isInvalidLiveView`（`frameworks/ets/ets/@ohos.notificationManager.ets`）、NAPI `GetNotificationLiveViewContentDetailed`（`frameworks/js/napi/src/common_convert_liveview.cpp`）、ANI `UnWarpNotificationLiveViewContentByOther`（`frameworks/ets/ani/src/sts_notification_content.cpp`） | 401 |
| 个数 ≤ 3 | 服务端 `CheckNotificationRequest` 兜底，覆盖 C++ 发布方 | 401 |
| `wantAgent` 封装显式 Want | 发布时不拦截，触发时校验（4.3） | 1600010 |
| 增量更新未携带 `replyButtons` | 继承旧值及其“是否携带”状态，与 `extensionWantAgent` 规则一致（ARCH-DEC-011）。服务端在增量合并阶段把旧按钮并入请求 | 不适用 |
| 增量更新携带空数组 `replyButtons: []` | 显式清空旧按钮，合并后按钮数为 0 且保持“已携带”状态 | 不适用 |
| 增量更新携带 1~3 个按钮 | 整体替换旧按钮 | 不适用 |
| 全量更新 | 不继承旧按钮，按新内容整体替换（未携带即无按钮） | 不适用 |
| 协同/分享 | 协同由闭源统一处理，分享由 SystemUI 负责；ANS 不针对 `replyButtons` 做发布侧拦截（4.4） | 不适用，通知照常发布 |

**数量上限落在写入侧**（OPEN-035）。读侧钳制不是保护手段：`NotificationRequest::ReadFromParcel` 读到 3 个就接着读下一个字段，若写侧写了 count=5，反序列化会整体错位。因此 `AddReplyButton` 在第 4 个拒绝、`SetReplyButtons` 只保留前 3 个、`Marshalling` 写出的 count 恒 ≤ 3；当前超限是静默丢弃（打 warning 日志），读侧钳制只作防御。模型用 `hasReplyButtons_` / `HasReplyButtons()` 记录“是否显式携带”，`SetReplyButtons({})` 与 Parcel/JSON 中的空数组都会置位。

### 2.3 接口：`triggerUserReply`

**ArkTS 声明**（`frameworks/ets/ets/@ohos.notificationSubscribe.ets`）

```ts
function triggerUserReply(operationName: string, hashcode: string, operationInfo: OperationInfo): Promise<void>;
```

| 参数 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `operationName` | string | 是 | 操作场景标识，接口后续由多个场景复用、靠它区分（OPEN-003）。必须非空且 ≤ 203 字节；服务端只接受受支持场景，当前为 `com.ohos.liveview.userReply`（`USER_REPLY_OPERATION_NAME`），未知值返回 401。不再下发给应用：应用按自己 Want 的参数区分操作（见下文） |
| `hashcode` | string | 是 | 通知唯一标识，取自 `onConsume` 回调中的 `request.hashCode` |
| `operationInfo.actionName` | string | 否 | 被点击按钮的标题，与 `replyButtons[i].title` 一致。仅透传，不参与匹配 |
| `operationInfo.userInput` | string | 否 | 用户输入的文本 |
| `operationInfo.buttonIndex` | int | 是 | 被点击按钮在 `replyButtons` 中的下标，从 0 开始。越界或未传返回 401（OPEN-008） |
| `operationInfo.operationType` | int | 否 | 本接口不使用，SDK 不读取（ARCH-DEC-013 修订） |

`OperationInfo` 沿用 `@ohos.notificationSubscribe` 的现有定义，不新增字段。

**下发内容**（ARCH-DEC-001 再次修订，与应用方对齐后确定）：通知服务下发给应用的消息有三段——固定方法名 `com.ohos.liveview.receiveUserReply`、被点击按钮的 Want、结果 proxy。应用用 `callee.on('com.ohos.liveview.receiveUserReply', callback)` 接收，在回调里读取 Want，按它发布按钮时写进 Want 的参数区分操作。`operationName`、`actionName`、`userInput`、`hashcode`、`requestId`、`deadline` 都不下发。

方法名必须是消息的第一个字段：框架的 `CalleeImpl` 先读第一个字符串作为方法名，再按它查找已注册的回调，查不到就丢弃整条消息（元能力仓 `frameworks/ets/ets/application/Callee.ets`）。

代价：触发方传入的用户输入到不了应用，需要用户输入的按钮无法工作（见 14.1）。

历史：初版设计的固定方法名是 `com.ohos.notification_service.userReply`，消息体是 JSON 字符串。本次随应用侧对齐改为上述方法名，消息体改为按钮的 Want。

**返回值与错误码**（ARCH-DEC-002/003）：`Promise<void>`，成功 resolve，失败或超时 reject `BusinessError`。结果经 `IAnsOperationCallback(int)` 异步回传，不扩展 IPC 回传内容。

| 错误码 | 场景 | 产生位置 |
|---|---|---|
| 201 | 无 `ohos.permission.NOTIFICATION_CONTROLLER` | 服务端同步返回 |
| 202 | 非系统应用 | 服务端同步返回 |
| 401 | 参数缺失、类型错误、超长、`operationName` 为空或不是受支持场景、`hashcode` 为空、`buttonIndex` 越界 | SDK 入口，或服务端同步返回 |
| 1600001 | 内部错误。唯一来源是"没能为这次操作建立登记"：引擎队列提交失败，或唯一的闹钟启动失败。此时尚未拉起应用，无副作用。**不重试**（这两类失败在当前进程状态下重试不会成功） | 服务端同步返回 |
| 1600002 | IPC 序列化错误 | 客户端 |
| 1600003 | 服务未连接 | 客户端 |
| 1600007 | 通知不存在 | 服务端同步返回 |
| 1600010 | 回复失败。覆盖参数错误、权限不足、内部错误、通知不存在、各类超时以外的全部失败，以及应用经 proxy 回传的非 0 结果码 | 服务端同步返回，或异步回调 |
| 1600021 | 回复超时。覆盖连接、处理两个阶段与总时限。应用未注册方法、回调抛异常、未按约定回传，也都表现为超时 | 异步回调 |

失败复用 1600010 与 1600021（ARCH-DEC-003、OPEN-018 方案 A）：消息原文不动，用 `Possible cause:` 补本特性的原因。已接受的代价：消息里的 "Distributed" 对本特性仍误导，按错误码统计时回复失败与跨端失败混在一起。

**1600001 的两种原因各用一个内部码**（ARCH-DEC-028），对外码同为 1600001，消息写明具体原因：

| 原因 | 内部码 | SDK 描述 |
|---|---|---|
| 引擎队列提交失败：服务正在停止，或内存不足 | `ERR_ANS_INNER_REPLY_SCHEDULE_FAILED` | The notification service is stopping or running out of memory. |
| 闹钟启动失败：引擎从空闲变为有截止时刻时启动唯一的闹钟失败 | `ERR_ANS_INNER_REPLY_TIMER_FAILED` | The timeout for the reply could not be scheduled. |

映射表每行是"内部码、native 码、对外码、消息"四元组，同一对外码可对应多行（`frameworks/core/common/src/ans_service_errors.cpp`）。客户端构造错误对象时先用内部码取消息，再把内部码转成对外码写进 `error.code`。因此两套绑定都必须把**内部码原样**交给错误构造函数（ARCH-DEC-009）；现有的 `DistributedOperationCallback` 先转对外码再构造，会丢消息，新接口不要照搬。现有 `distributeOperation` 的 ArkTS 静态包装还会把非零结果一律改写成 1600001（`frameworks/ets/ets/@ohos.notificationSubscribe.ets`），新接口必须让具体错误码原样透出。

**长度上限**（OPEN-034）：`operationName`、`hashcode`、`actionName` ≤ 203 字节（`STR_MAX_SIZE - 1`），`userInput` ≤ 1027 字节，超长返回 401，不截断。`operationName` 另外承担**场景区分**职责（OPEN-003）：SDK 与两套绑定只校验形状（非空、长度），**受支持场景的判定只在服务端**——服务端用一张 `SUPPORTED_OPERATIONS` 表判断，未知值返回 401。这样后续复用本接口区分场景时，只改服务端的表与对应处理器，SDK、两套绑定和接口签名都不用动。`userInput` 是用户内容，静默截掉一截再发给应用会让用户与应用都不知情；SystemUI 在输入框上限制长度即可。两套绑定行为必须统一（现有 ANI 侧截断、NAPI 侧不截断，见遗留问题）。

**SDK 转换：JS 到 C++**

| JS 侧 | C++ 侧 | 规则 |
|---|---|---|
| `hashcode`，独立参数 | `hashCode_` | 必须非空，否则 401 |
| `operationName`，独立参数 | IDL 的单独 `String` 参数 | 非空、≤ 203 字节；受支持场景由服务端判定（当前 `com.ohos.liveview.userReply`），未知值 401 |
| `operationInfo.actionName` | `actionName_` | 可选，≤ 203 字节 |
| `operationInfo.userInput` | `userInput_` | 可选，≤ 1027 字节 |
| `operationInfo.buttonIndex` | `btnIndex_` | 事实必填。SDK 只校验类型，范围由服务端校验；未传为 -1，服务端返回 401 |
| 不读取 | `operationType_` | 暂设为 `DISTRIBUTE_OPERATION_REPLY`，服务端不读 |
| 不读取 | `jumpType_` | 暂设为 -1，服务端不读 |
| 不读取 | `eventId_`、`notificationUdid_` | 置空。服务端用 `requestId` 标识操作 |

新接口单独写转换，**不复用** `distributeOperation` 的两个转换函数（`GetParamOperationInfo`、`UnwarpOperationInfo`）：两套绑定对 `operationInfo` 的处理规则不一致（动态绑定在 `userInput` 非空时忽略 `operationType`，静态绑定要求 `operationType == -1` 才识别为回复，-1 这个哨兵值文档未写），复用会继承缺陷，属独立问题单独上报。

**IPC 定义**（`frameworks/ans/IAnsManager.idl` 末尾追加）

```idl
void TriggerUserReply([in] String operationName,
    [in] null_sptr<NotificationOperationInfo> operationInfo,
    [in] IAnsOperationCallback operationCallback);
```

- IPC 形态为场景专用接口，不做通用化（ARCH-DEC-014）。
- `operationName` 作为单独 IDL 参数（ARCH-DEC-008 修订）：语义上是路由信息，与 `actionName`（用户点了哪个按钮）不同；`NotificationOperationInfo` 被 `IAnsManager::DistributeOperation` 与 `IAnsSubscriber::OnOperationResponse` 两条接口携带，加字段会同时改两条线上格式；IDL 首参与 JS 接口首参对齐。`hashcode` 仍留在 `operationInfo` 里，避免两个来源。
- `NotificationOperationInfo` 的 Parcel 布局不变：`actionName`、`userInput`、`hashCode`、`eventId`、`operationType`、`btnIndex`、`jumpType`、`notificationUdid`。
- 手写桩需同步补该方法：`tools/test/mock/mock_ans_manager_stub.h`、`frameworks/core/test/unittest/mock/mock_ans_manager_proxy.h`，另有重写 `DistributeOperation` 的用例（`ans_notification_branch_test.cpp`），改 IDL 后以编译错误兜底。

### 2.4 应用侧约定：解析消息与回传结果

| 项 | 约定 | 依据 |
|---|---|---|
| 目标 Ability 类型 | Stage 模型、`type` 为 `page`。`launchType` 不限，服务端不拦截（OPEN-027）；多实例模式下每次新建连接会新起后台实例，`ReleaseCall` 不终止它，应用应使用单实例 | AMS 校验（元能力仓 `services/abilitymgr/src/ability_manager_service.cpp`） |
| 回调注册 | 在 Ability 的 `onCreate` 中 `this.callee.on('com.ohos.liveview.receiveUserReply', callback)`；所有应用同一方法名，回调内按 Want 的参数区分操作 | ARCH-DEC-001 再次修订 |
| 收到的数据 | 回调拿到的是方法名之后的数据：依次是按钮的 Want 与结果 proxy，布局见 6.2 | 本特性定义 |
| 回调返回 | 必须快速返回，并返回一个非空对象（框架要求）；返回值不被通知服务使用 | ARCH-DEC-023 |
| 结果回传 | 一律经 proxy。受理即成功的场景立即回传 0；拒绝回传非 0；异步处理在完成后回传 | 本特性定义 |
| 回传失败 | 回传有应答。未收到应答应在 `deadline` 内重试；遇到服务已死亡一类错误立即放弃。通知服务以第一次收到的结果为准，重复回传丢弃 | ARCH-DEC-040 |
| 运行保障 | 在途期间通知服务上报"开始使用"并持有后台唤醒锁，应用无需额外处理，也不必自己申请唤醒锁；`deadline` 不再下发给应用，处理时限是固定的 10 s（5.10） | 5.5~5.6 |
| 网络权限 | 应用自行声明 `ohos.permission.INTERNET` | 普通权限 |
| 后台启动 | 通知服务以后台方式拉起，窗口不前置 | 与现有跨端回复一致 |

回调拿到的数据从方法名之后开始。下面是读取与回传的 C++ 写法；ArkTS 回调里的 `readRemoteObject()` 与其中的 `ReadRemoteObject()` 对应。读取按钮的 Want 用的是 Want 自带的反序列化，本版本 ArkTS 没有对应的接口，需要由应用的原生代码完成（14.1）。

```cpp
// 回调拿到的数据（方法名之后），C++ 写法
std::shared_ptr<AAFwk::Want> want(data.ReadParcelable<AAFwk::Want>());  // 第一段：按钮的 Want
sptr<IRemoteObject> resultProxy = data.ReadRemoteObject();              // 第二段：结果回传通道
// 受理即成功：现在就回传，然后返回
// 异步处理：保存 resultProxy，处理完成后再执行回传
MessageParcel request;
MessageParcel reply;
request.WriteInt32(0);                                    // 结果码：0 成功，非 0 失败
resultProxy->SendRequest(1, request, reply, MessageOption());   // 消息码 1
int32_t accepted = -1;
reply.ReadInt32(accepted);                                // 0 已接收；非 0 不必重试
```

**"成功"的两种含义**（ARCH-DEC-019）：proxy 方案下"成功"取决于应用何时回传。

| 应用回传的时机 | 触发方得到的"成功"含义 | 适用 |
|---|---|---|
| 回调里立即回传 0 | 应用已受理 | 只需确认应用接下这次操作 |
| 异步处理完成后再回传 0 | 应用处理完成 | 需要确认真的成功，例如网络提交 |

### 2.5 结果回传：`IAnsOperationCallback`

沿用现有接口，传内部结果码：

```idl
interface OHOS.Notification.IAnsOperationCallback {
    void OnOperationCallback([in] int operationResult);
}
```

| 内部结果码 | 对外错误码 | 触发方看到 |
|---|---|---|
| 0 | 无 | resolve |
| `ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED` | 1600010 | reject |
| `ERR_ANS_INNER_OPERATION_TIMEOUT` | 1600021 | reject |

1600001 只在同步段产生，由 IPC 返回值携带，不走这条回调。

---

## 3. 总体架构

### 3.1 分层与模块

四层职责，一条判据：**是否直接包装外部模块**。

| 层 | 目录 | 职责 | 编译 |
|---|---|---|---|
| 基础设施 | `services/infrastructure`（`ans_base`） | 封装元能力、appmgr、资源调度、电源管理，提供原始能力；外部模块头文件只出现在这里的 `.cpp` | 进 `ans_base` |
| 领域 · 机制 | `services/domain/common` | 与业务无关的可复用块：截止时刻表、重试、租约、唤醒锁提供者、运行保障提供者、进程守护策略、连接池；外加 `app_operation` 执行引擎 | 源文件编进服务 so |
| 领域 · 业务 | `services/domain/user_reply` | 实况记录解析、按钮/Want 校验、准备下发的 Want、策略数值、结果映射；只组装请求并 `Submit` | 源文件编进服务 so |
| 服务 | `services/ans` | 参数/权限校验，注入记录来源、记录队列执行器、结果回调 | 已在服务 so |

**基础设施适配器**（四个业务无关接口 + 按外部模块分目录的实现）

| 接口（`services/infrastructure/interfaces/`） | 职责 |
|---|---|
| `ICallAdapter` | `StartAbilityByCall`（调用选项由调用方给）、`ReleaseCall`、把调用方组好的 Parcel 发给 Callee 桩；把 AMS 的回答翻译成"受理/瞬时失败/拒绝"，把发送结果翻译成"已送达/对端已死/失败"；管理每个连接回调对象的生命周期 |
| `IProcessQueryAdapter` | 三个查询：经 appmgr 列出某包某用户的运行中进程（uid、pid、进程名，不做筛选）；经 ability 管理器按 `ElementName + uid` 找到某个 UIAbility、某个扩展能力所在的进程 |
| `IScheduleReportAdapter` | 向资源调度异步上报应用控制事件（`SaControlApp`，开始/结束使用），字段由领域层以内部结构体给出；单向提交、不返回送达结果（ARCH-DEC-045） |
| `IWakeLockAdapter` | 后台唤醒锁的创建、加锁、`IsUsed` 确认、解锁；同锁操作串行（ARCH-DEC-037） |

实现位于 `services/infrastructure/external_adapter/{ability,appmgr,ressched,powermgr}/src/`，四个 `.cpp` 结构一致（类在匿名命名空间，`extern "C"` 工厂在文件末尾）。工厂 `Infra::CreateAns*Adapter()` 登记在 `libans_base.map`——该文件是精确 mangled 白名单，用 C 工厂避免手算 mangled 名。

**领域机制块**（`services/domain/common`）

| 块 | 职责 |
|---|---|
| `DeadlineTable` | 一个闹钟一张截止时刻表（OPEN-020）：登记、取消、到期处理、重设失败后随手恢复；`Post` 是所有线程把工作交给所属串行队列的统一入口 |
| `Retrier` | 有界重试（ARCH-DEC-027）：措施在 IO 队列跑，等待走截止时刻表，只报告最终结果；取消后到达的结果丢弃 |
| `LeaseManager` + `ILeaseResource` | 引用计数、空闲过期、"获取中/归还中"排队、复用时的 `OnRefAdded`、强制归还（作废现有句柄，排队者在归还完成后重新获取） |
| `WakeLockLease` | 提供者：进程级后台唤醒锁；加锁重试 3 次后降级；复用时重加锁并回报是否仍持有；释放/停服解锁 |
| `RunAssuranceLease` | 提供者：ARCH-DEC-040 借还协议（ARCH-DEC-045 起为尽力上报）——先落盘再异步上报开始、释放时先提交上报再删记录、启动对账、停服提交上报并保留记录；按 (uid, 进程名) 一份资源 |
| `ProcessRunGuard` | "让进程 X 在后台活着"的策略（ARCH-DEC-036）：连接后持运行保障租约、复用缓存 pid、连接死亡即归还并忘记 pid；ARCH-DEC-045 起不再在拉起前解冻 |
| `CallConnectionPool` | 按键池化 Call 连接：一次拉起多处等待、连接超时、瞬态重试、建立中补发、多余/迟到连接释放、断连分类、LRU 软上限、释放重试；只认识条目与持有者，不认识"操作" |

**领域执行引擎**（`services/domain/common/app_operation`）

| 组件 | 职责 |
|---|---|
| `AppOperationRunner` | 受理与总时限、按固定顺序取三类资源（防休眠 → 连接 → 运行保障）、下发方法名、调用方给定的消息体与结果通道、分阶段超时、未进入应用的请求可重试一次、终态释放 |
| `AppOperationResultStub` | 每操作一个结果回传桩，校验调用方 uid，终态后失效 |
| `app_operation_ffrt_ports.h` | 时钟/队列/闹钟的 ffrt 生产实现（不碰外部模块头，按同一原则留在领域层） |
| `AppOperationRunnerHolder` | 进程级共享 runner：所有业务复用同一套连接池、租约表、截止时刻表 |

**隔离规则**

- 适配器只暴露内部类型，元能力/电源/资源调度/appmgr 的头文件不向上泄漏。
- 适配器只做类型镜像、参数组装、错误码翻译，**不内置任何场景策略**：拉起选项、上报字段、下发消息布局都由领域层决定，适配器原样执行。
- 领域层只依赖基础库的适配器接口，不引用 `services/ans` 的头文件；服务层只依赖领域层接口，不直接调用适配器。
- `domain/common` 的接口词汇里不出现"操作"；抽块判据：能否用自身词汇说清接口、能否点名使用方、能否脱离操作流程写测试，三条都满足才抽。
- 单测用假实现替换适配器接口，领域层状态机不依赖链接期替换的桩。

### 3.2 技术架构快照

```mermaid
graph TB
    subgraph APP["发布应用（Callee）"]
        CALLEE["UIAbility 中 callee.on 注册回调"]
    end
    subgraph SDK["客户端 SDK frameworks"]
        NAPI["ArkTS 动态绑定"]
        ANI["ArkTS 静态绑定"]
        CORE["AnsNotification / NotificationHelper"]
    end
    subgraph TRI["触发方 SystemUI"]
        T["triggerUserReply / onConsume"]
    end
    subgraph ANS["服务层 services/ans"]
        ENTRY["AdvancedNotificationService::TriggerUserReply"]
        BIZ["user_reply: UserReplyService"]
    end
    subgraph DOM["领域层 services/domain（编进服务 so）"]
        RUNNER["app_operation: AppOperationRunner"]
        BLOCKS["common: DeadlineTable/Retrier/LeaseManager/ProcessRunGuard/CallConnectionPool"]
        STUB["AppOperationResultStub"]
    end
    subgraph INFRA["基础设施 ans_base"]
        CALL["Call 适配器"]
        PROC["进程查询适配器"]
        RS["调度上报适配器"]
        AWAKE["唤醒锁适配器"]
    end
    subgraph SYS["外部系统服务（不改动）"]
        AMS["AbilityManagerService"]
        APPMGR["appmgr"]
        RSS["资源调度"]
        PWR["电源管理"]
    end
    T --> NAPI --> CORE
    T --> ANI --> CORE
    CORE -->|"IPC IAnsManager"| ENTRY
    ENTRY --> BIZ
    BIZ -->|"AppOperationRequest"| RUNNER
    RUNNER --> BLOCKS
    RUNNER --> STUB
    RUNNER --> CALL
    RUNNER --> PROC
    RUNNER --> RS
    RUNNER --> AWAKE
    CALL -->|"StartAbilityByCall / ReleaseCall"| AMS
    AMS -->|"连接与断连回调"| CALL
    CALL -->|"方法名、按钮的 Want、proxy"| CALLEE
    CALLEE -->|"proxy 回传"| STUB
    PROC -->|"GetRunningProcessInformation"| APPMGR
    RS -->|"开始使用、使用完毕"| RSS
    AWAKE -->|"创建、加锁、解锁"| PWR
    AMS -->|"系统服务拉起应用事件"| RSS
```

### 3.3 线程模型

**决策 ARCH-DEC-024**：对 AMS/appmgr 的同步 IPC、对应用的异步下发、对触发方的完成回调，全部不在引擎队列与 Binder 线程上执行；引擎队列保持无阻塞，Binder 线程只投递事件。

| 线程 | 执行内容 |
|---|---|
| IPC 线程 | 入口校验；同步提交到主服务队列取记录快照；返回后在 IPC 线程解析 Want（对元能力的同步 IPC）；再 `Submit` 到 runner 队列并同步等待受理结果。目标进程的 pid 不在这里查，由引擎在连接建立后解析 |
| 主服务队列 | `notificationSvrQueue_`，`notificationList_` 的归属者；查通知、选按钮、拷贝目标身份字段只在这里 |
| runner 串行队列 | 全部状态变迁：受理登记、阶段迁移、闹钟唤醒处理、租约计数。内部不加锁，不执行跨进程调用 |
| AMS 回调线程（Binder） | `OnAbilityConnectDone`、`OnAbilityDisconnectDone` 只把事件投递到 runner 队列 |
| proxy 回调线程（Binder） | 校验调用方 uid、应答，把结果事件投递到 runner 队列 |
| 闹钟唤醒 | 只是信号，投递到 runner 队列；引擎查表，把所有已到期截止时刻一次处理完 |
| IO 线程（单线程串行） | 全部跨进程调用：拉取/释放连接、查 pid、资源调度上报、电源管理调用、租约落盘。都应短时返回 |
| 回调队列 | 只调用触发方的完成回调（ARCH-DEC-034）；与 IO 队列分离，使一次慢的保障性措施不拖慢另一个操作的结果 |

所有状态变迁在同一条串行队列上，避免分阶段超时与乱序事件的竞态；文中各处的"竞争"只是事件到达先后，没有真正的并发。

唤醒锁的创建、加锁、确认、解锁由唤醒锁适配器自己保证串行（ARCH-DEC-037）：`RunningLock` 的加锁/解锁是同步 IPC 且内部无互斥（电源管理仓 `frameworks/native/running_lock.cpp`）。IO 队列已单线程（OPEN-028），适配器再串行作为防御。

重试的等待不占用线程：全部走截止时刻表（OPEN-028 选定单线程 IO + 延迟任务）。

### 3.4 操作状态机

```mermaid
stateDiagram-v2
    state "待连接" as CONNECTING
    state "待回传" as WAIT_RESULT
    state "成功" as SUCCESS
    state "失败" as FAILED
    [*] --> CONNECTING
    CONNECTING --> WAIT_RESULT : 连接完成且已下发
    CONNECTING --> CONNECTING : 未下发前连接死亡 / 发送 REMOTE_DEAD，重连一次
    CONNECTING --> FAILED : 连接失败、连接超时、下发失败且不再重试
    CONNECTING --> FAILED : 总时限到期（TIMEOUT）
    WAIT_RESULT --> SUCCESS : proxy 回传 0
    WAIT_RESULT --> FAILED : proxy 回传非 0、处理超时、总时限到期
    SUCCESS --> [*]
    FAILED --> [*]
```

贯穿规则：

- 未到终态时，**已下发**的操作遇到连接死亡或应用终止立即失败；**尚未下发**的操作在剩余重试次数内重连一次（6.2、5.11）。
- 总时限可以从任一未终态直接到失败（TIMEOUT），不要求先经过 WAIT_RESULT。
- 到达终态后到达的事件（迟到的回传、断连）一律丢弃并打日志（ARCH-DEC-010）：避免重复回调触发方，避免应用在触发方已知结果后仍执行操作。
- 唯一例外：迟到的连接成功回调带着一条已建立的连接，必须立即释放（ARCH-DEC-033，5.12）。

### 3.5 一次操作的全程与三类租约

| 阶段 | 起点 | 终点 | 执行位置 | 时限 | 章节 |
|---|---|---|---|---|---|
| 一 受理 | 收到 IPC 请求 | 登记完成并同步返回 | IPC 线程，依次同步提交到主服务队列与 runner 队列 | 无单独时限，预期 < 100 ms | 4 |
| 二 准备 | 引擎开始处理 | 运行保障租约已取到或已降级 | runner 队列驱动，IO 线程执行跨进程调用 | 新建连接 12 s（从条目创建起算）；加锁/查 pid/上报计入总时限 | 5 |
| 三 下发 | 组装消息 | 发送调用返回 | runner 队列组装，IO 线程发送 | 计入总时限 | 6 |
| 四 回传与终态 | 发送成功 | 操作到终态并通知触发方 | runner 队列；Binder 投递事件；回调队列回调 | 处理 10 s，总时限 14 s | 7 |
| 五 收尾 | 三类资源引用计数各自归零 | 各自释放完毕 | runner 队列计时，IO 线程执行 | 空闲保留：连接 30 s、运行保障 30 s、唤醒锁 0（终态即释放，暂定） | 8 |

```mermaid
sequenceDiagram
    participant T as 触发方
    participant S as 通知服务
    participant R as 执行引擎
    participant P as 电源管理
    participant A as 元能力
    participant C as 应用
    participant RS as 资源调度
    rect rgb(232, 240, 254)
    Note over T,R: 阶段一 受理（同步）
    T->>S: TriggerUserReply(operationName, operationInfo, callback)
    S->>R: 校验通过后登记操作与总时限
    R-->>S: 已登记
    S-->>T: ERR_OK，只表示已接下请求
    end
    rect rgb(232, 250, 235)
    Note over R,RS: 阶段二 准备（异步）
    R->>P: 加后台唤醒锁
    R->>A: StartAbilityByCall（promotePriority，已有连接则跳过）
    A->>C: 后台启动应用
    A-->>R: OnAbilityConnectDone
    opt 尚无该进程的运行保障租约
        R->>RS: SA_START_APP，先落盘再上报
    end
    end
    rect rgb(255, 248, 225)
    Note over R,C: 阶段三 下发
    R->>C: 异步发送方法名、按钮的 Want、结果 proxy，不等回包
    end
    rect rgb(255, 240, 240)
    Note over T,C: 阶段四 回传与终态
    C->>R: 经 proxy 回传结果码
    R->>T: OnOperationCallback(result)
    end
    rect rgb(240, 240, 240)
    Note over R,P: 阶段五 收尾（各自空闲到期）
    R->>A: ReleaseCall
    R->>RS: SA_STOP_APP
    R->>P: UnLock
    end
```

**三类租约**都按"引用计数 + 空闲过期"复用，空闲保留时长见下表，复用到期时刻顺延：

| 时刻 | 防休眠租约（后台唤醒锁） | 连接租约（Call 连接） | 运行保障租约（"开始使用"） |
|---|---|---|---|
| 受理 | 加锁，拉起之前 | 取引用，没有可用连接则新建条目 | 未持有 |
| 连接完成 | 持有 | 已连接 | 取租约，先落盘再上报 |
| 下发到终态 | 持有 | 持有 | 持有 |
| 终态 | 引用计数 -1 | 引用计数 -1 | 引用计数 -1 |
| 归零 | 开始计空闲 | 开始计空闲 | 开始计空闲 |
| 空闲期内复用 | 引用计数 +1，重新加锁重挂超时 | 引用计数 +1，取消回收 | 引用计数 +1，不上报 |
| 空闲到期 | `UnLock` | `ReleaseCall` | 提交"使用完毕"后立即删记录（ARCH-DEC-045） |

```mermaid
gantt
    title 一次操作全程与三类租约的持有区间（相对时刻，不代表真实时长）
    dateFormat X
    axisFormat %s
    section 操作
    连接 :done, 0, 3000
    等待回传 :active, 3000, 3000
    终态后的空闲保留 :done, 6000, 3000
    section 防休眠
    唤醒锁（在途持有） :crit, 0, 6000
    空闲计时 :done, 6000, 3000
    section 连接
    建立中 :done, 0, 3000
    已连接（在途持有） :active, 3000, 3000
    空闲计时 :done, 6000, 3000
    section 运行保障
    开始使用（在途持有） :active, 3000, 3000
    空闲计时 :done, 6000, 3000
```

防休眠覆盖面最宽（从受理到全部操作结束后的空闲到期）；运行保障必须等连接完成、拿到 pid 才能取。**租约复用时必须更新定时器超时事件**——单闹钟下只需更新时间戳并重算最近截止时刻。

### 3.6 读图前必须知道的四个事实

1. **同步返回不等于完成。** IPC 返回值只表示通知服务接下了请求，最终结果经回调异步返回。同步段能返回参数、权限、通知不存在一类错误；异步段只有失败 1600010 与超时 1600021。
2. **下发是异步的，结果经 proxy 回传。** Call 通道单向，应用拿不到指向调用方的对象；本机同步 IPC 又没有单次调用超时。代价是应用未注册方法或回调抛异常时，通知服务无法立即感知，只能等处理超时。
3. **by-call 路径不会主动解冻目标进程，而后台冻结是常态。** by-call 路径不区分前台后台，只区分目标记录已就绪、加载中、不存在；进程被冻结时 `onCallRequest` 会一直排队。ARCH-DEC-045 起本特性不再上报解冻事件，拉起前也不查 pid；被冻结的进程依赖元能力启动与系统自身策略，最坏情况由总时限兜底。目标在建立连接阶段死亡、终止或加载超时，元能力不回调，只能靠连接时限兜底。
4. **三类资源里只有"开始使用"标记会因通知服务死亡而泄漏。** 唤醒锁与 Call 连接在出租方侧有死亡回调，资源调度没有（9.1），因此需要落盘 + 对账。

### 3.7 引擎处理流程

1. **校验与登记**：业务完成鉴权、参数校验、目标解析，向引擎提交请求（目标、方法名、消息体、策略、完成回调）。
2. **取租约**：先取防休眠租约（加唤醒锁），再从连接池取连接，引用计数 +1 并重挂空闲计时。
3. **连接**：没有可用连接则拉起，可重试错误码重试一次；已有连接或正在建立则等待。拉起前不查 pid、不上报解冻事件（ARCH-DEC-045）。连接完成后按需查询 pid 并取运行保障租约：有缓存 pid 直接复用，否则经 appmgr 查询，查不到则降级继续。
4. **下发**：以异步 IPC 发送方法名、消息体与结果 proxy，不等待回包。发送返回 `REMOTE_DEAD`（消息确定未进入应用）时允许重连一次后重发；一旦发送成功，不再重试任何步骤。
5. **结果**：等待 proxy 回传，受处理时限与总时限约束。
6. **完成**：释放租约引用、回调、打点。终态后的事件丢弃；各类租约在引用计数归零且空闲到期后才真正释放。

---

## 4. 阶段一：受理（同步）

**什么时候发生**：用户点击回复按钮，触发方调用 `triggerUserReply`。本章到 IPC 同步返回为止；加锁、拉起、下发都在返回之后异步进行。

### 4.1 流程

```mermaid
sequenceDiagram
    participant T as 触发方
    participant K as 客户端 SDK
    participant I as IPC 线程
    participant M as 主服务队列
    participant R as runner 队列
    T->>K: triggerUserReply(operationName, hashcode, operationInfo)
    Note over K: 入口参数校验（含长度），不通过同步抛 401。把 hashcode 填进 operationInfo
    Note over K: 只取 actionName、userInput、buttonIndex，不读 operationType
    K->>I: IAnsManager::TriggerUserReply(operationName, operationInfo, callback)
    Note over I: 参数与权限校验，不通过返回 401 / 202 / 201
    I->>M: 同步提交。四步在主服务队列的一个任务里顺序执行，任一步失败立即返回
    M->>M: 一 按 hashcode 查通知并确认可回复
    M-->>I: 查不到 1600007；不是实况/无按钮/协同/分享 1600010
    M->>M: 二 取 replyButtons[buttonIndex]，越界 401
    M->>M: 三 拷贝目标身份字段（bundle/appIndex/userId/uid）及 ability、模块名
    M-->>I: 成功时返回普通数据快照（不含记录指针）
    I->>I: 解析按钮 Want（同步 IPC，不在主服务队列上）
    I->>R: Submit：AllocateRequestId、组装请求、同步等待受理结果
    R-->>I: 已登记；提交失败或闹钟启动失败 → 1600001，不重试
    Note over R: 登记成功后投递异步任务，开始准备
    I-->>K: ERR_OK 或同步错误码
    K-->>T: ERR_OK 时 Promise 继续等待，否则 reject
```

要点：

- `ERR_OK` 只表示已接下请求。
- 两条队列互不等待：IPC 线程先等主服务队列返回，再单独向 runner 队列提交；主服务队列不等 runner 队列，反之亦然。
- 查通知在主服务队列上做，查完把引擎后面要用的信息抄进普通数据对象，之后不再碰通知记录（见 4.5）。

**权限校验**与 `DistributeOperationParamCheck` 相同（`services/ans/src/distributed_manager/advanced_notification_distributed_manager_service.cpp`）：`VerifyNativeToken` 或 `IsSystemApp`，再 `CheckPermission(NOTIFICATION_CONTROLLER)`。失败返回 `ERR_ANS_INNER_NON_SYSTEM_APP`（202）或 `ERR_ANS_INNER_PERMISSION_DENIED`（201）。

### 4.2 主服务队列的四步与两个线程外查询

| 步骤 | 做什么 | 失败时 |
|---|---|---|
| 一 查通知 | 按 `hashcode` 在内存通知列表中找到记录，确认三点：是实况通知且带 `replyButtons`；`GetDistributedCollaborate()` 为 false；`IsSharedThirdpartyLiveView()` 为 false | 查不到 1600007；其余 1600010 |
| 二 匹配按钮 | 取 `replyButtons[buttonIndex]`；不在 `[0, 按钮数)` 内返回 401（OPEN-008） | 401 |
| 三 拷贝身份 | `bundleName` 与 `uid` 都取记录 owner（`NotificationRecord::bundleOption`）、`appIndex` 取 `GetAppIndex()`、`userId` 取 `GetReceiverUserId()`；owner uid 非法直接 1600010（结果通道要靠它鉴权）。不用 `request->GetOwnerUid()`：代理发布方可能把它设成别的应用，而回复目标和结果通道的身份都是记录 owner | 1600010 |
| 四 组装 | 填入 IPC 线程已分配的 `requestId`，组装 `AppOperationRequest` | 不失败 |

队列返回后，IPC 线程在提交前做两次同步跨进程查询，都不占主服务队列：

- **按钮 Want**：`PendingWant::GetWant` 是对元能力的同步 IPC，原先在主服务队列内执行，现移到 IPC 线程（经入口注入 `WantResolver` 端口隔离）。主队列只把按钮的 WantAgent 句柄带出来。
- **目标进程**（OPEN-023）：受理时不推导进程名，也不查 BMS。`AbilityInfo.process` 对绝大多数应用是空的（stage 模型的 ability 通常不声明 `process`），声明了也只是运行时进程名的后缀，无法用来在 appmgr 的列表里精确匹配。目标进程的 pid 由 `ProcessRunGuard` 在连接建立后解析：优先按 `ElementName + uid + appIndex` 向元能力查询目标 Ability 的进程；元能力查不到时才在 appmgr 列表中取该 uid 恰好唯一的进程（仅一个候选才采用，多候选不猜），扩展进程查询放在最后兜底。每次取租约都重新解析，避免复用过期 pid；查不到只是不保活，操作不受影响。

### 4.3 目标 Ability 的来源与安全校验

**来源（OPEN-001，仍待与 SE 确认）**：暂按 A1——被点击的 `replyButtons[i].wantAgent`，与现有跨端回复取按钮 WantAgent 的做法一致，发布方不需新增字段。备选：通知正文的 `NotificationRequest.wantAgent`（一个通知只能一个目标）、实况的 `extensionWantAgent`（语义是辅助区域跳转）。三种候选都收敛在 `UserReplyService::ResolveTarget` 一处，改结论只改这一处；按钮匹配步骤只在选 A1 时必要。

**按钮匹配（OPEN-008）**：`buttonIndex` 在范围内就取该按钮，否则返回 401，不再按 `actionName` 回退匹配。`buttonIndex` 因此是事实必填参数：未传时 SDK 内部填 -1，服务端同样返回 401；SDK 只校验类型，范围校验在服务端。

**安全校验**：拉起是通知服务以自己的身份做的，元能力校验的是调用方的权限（`ABILITY_BACKGROUND_COMMUNICATION`；目标未导出时 `START_INVISIBLE_ABILITY`；后台拉起时 `START_ABILITIES_FROM_BACKGROUND`）。通知内容却是发布应用写的——不加限制，发布应用可以在按钮里塞一个指向别的应用的 Want，等用户点击，通知服务就替它把别的应用在后台拉起来。

| 检查 | 防什么 |
|---|---|
| `abilityName` 非空 | 必须是显式 Want；隐式 Want 交给系统匹配，目标不可控 |
| `deviceId` 为空 | 只在本机拉起；填了别的设备就是跨设备，本特性不支持 |
| 不带 `Want::PARAM_RESV_CALL_TO_FOREGROUND` | 带这个标志元能力会把目标页面切到前台；本特性只做后台 |

**身份字段一律取自通知记录，不取 wantAgent**（OPEN-006/009/027）：

| Want 字段 | 取值来源 |
|---|---|
| `bundleName` | `record->GetBundleOption()->GetBundleName()`，即通知 owner；不接受 creator |
| `appIndex` | `record->GetAppIndex()`，分身应用的通知拉起分身实例 |
| `userId` | `record->GetReceiverUserId()`，经 `StartAbilityByCall` 的 `accountId` 传入 |
| `abilityName`、`moduleName` | 唯一由 wantAgent 提供的字段 |

于是"发布应用塞一个指向别的应用的 Want"由构造方式直接消除：服务端根本不用它的 bundleName。校验失败返回 `ERR_ANS_INNER_DISTRIBUTED_OPERATION_FAILED`（对外 1600010），打错误日志与打点。

**多实例**（OPEN-027）：服务端不拦截 `launchType`，允许拉起不同实例，`appIndex` 取记录。连接池的键相应含 `appIndex`。应用侧约定使用单实例（2.4）。

### 4.4 实况协同与实况分享的处理

按周边模块对齐结果，ANS 不针对 `replyButtons` 做协同/分享判断：

- **协同**：由闭源统一处理；
- **分享**：由 SystemUI 负责；
- **ANS 只保留回复受理侧的兜底**：`UserReplyService::PrepareRecord` 对 `GetDistributedCollaborate()` 或 `IsSharedThirdpartyLiveView()` 的记录返回 1600010，避免历史残留记录被回复到错误设备。

发布侧不再因为 `replyButtons` 覆盖 `LIVE_VIEW_SHARE_FUNC_SWITCH_KEY`，也不再修改 `SmartReminderCenter::IsCollaborationAllowed` 的协同判定。`replyButtons` 只按实况内容的更新规则合并，不参与协同/分享决策。

### 4.5 快照边界：`AppOperationRequest`

**ARCH-DEC-031**：查通知与解析目标在主服务队列上执行，结果以一份不可变快照交给引擎，引擎此后不再访问通知记录；同步提交只有"主服务队列 → runner 队列"一个方向。

原因有两个：通知记录归主服务队列所有，只能在主服务队列上读，而操作最长 14 s 跑在另一条队列上；引擎是通用模块，不认识通知的数据类型。

`requestId` 是这次操作的唯一编号：在 IPC 线程调用 `AppOperationRunner::AllocateRequestId()` 生成（由 runner 统一发号，多个业务共享时不会冲突），用途有两——串起全程日志与打点、让在途表区分同一条通知在同一毫秒内的多次触发。它不下发给应用。现有 `DistributedOperationService::AddOperation` 遇同 key 会覆盖，前一次的回调无人处理，本特性不重蹈。

| 快照内容 | 后面谁用 | 为什么现在抄 |
|---|---|---|
| `requestId` | 日志、打点、在途表 | 同上 |
| 目标 bundle/appIndex/userId/uid 与目标用户 | 阶段二 `StartAbilityByCall`；连接池键；proxy 鉴权 | 等待期间通知可能被更新或删除 |
| 目标 ability、模块名 | 查 pid 时由 ability 管理器定位目标 ability 所在的进程；连接池键 | 不需要预先知道进程名 |
| `method`，固定 `com.ohos.liveview.receiveUserReply` | 阶段三下发 | 常量，不随请求变化 |
| 消息体：被点击按钮解析出的 Want | 阶段三下发，原样写入 | Want 在 IPC 线程解析一次，引擎不认识通知记录 |
| 超时策略、保活策略、拉起选项 | 引擎各阶段 | 由业务一并给出 |

触发方的回调对象不进快照，由入口在提交时直接交给引擎。

**日志**：记录 `hashcode`、`requestId`、匹配到的按钮下标与目标 bundle/ability/uid。`userInput` 不写入日志。

### 4.6 同步返回点与总时限

**ARCH-DEC-030**：IPC 返回前只完成校验、查通知、登记操作与总时限截止时刻；加锁与拉起都在返回之后异步进行。截止时刻在 `AppOperationRunner::Submit` 内部经 `SyncSubmit(RegisterOperation)` 在 runner 队列登记，IPC 线程同步等待受理结果。引擎此前空闲时在这一步启动唯一的闹钟，启动失败则不登记、直接返回 1600001（这个错误只在同步段产生，来源是"登记没有建成"）。现有 `DistributeOperation` 也是先登记再提交队列。

**单闹钟 + 截止时刻表**（OPEN-020）：所有时间驱动的事都进一张表——连接、处理、总时限三个截止时刻，重试间隔，建立中补发间隔，三类租约的空闲回收。闹钟始终设在表里最近的一条上，每次表变动都重算。

1. 闹钟只是叫醒引擎看表的信号，表才是真相。唤醒后把所有已到期项一次处理完，同一瞬间到期的按登记先后，每处理完一条重新查表，不拿过期快照遍历。
2. 多余唤醒无害。截止时刻被提前移除后，旧闹钟唤醒到达时表里无到期项，什么都不做，不需要精确取消旧闹钟。
3. 超时与结果同一瞬间到达，按事件在串行队列上的先后处理。
4. 失败分支：闹钟只在引擎从空闲变为有截止时刻时启动，首次发生在同步段，失败返回 1600001；之后加截止时刻只是往表里放时间戳。重算后重设闹钟失败时打日志，之后任何事件到达时顺手重设；SDK 本地超时是最后一道保护。截止时刻使用单调时钟。

代价：1600001 的来源简化为"引擎队列提交失败"与"闹钟启动失败"两种；文中"启动某时限"统一理解为"登记某截止时刻"。

**SDK 本地超时**（OPEN-022）：15 s = 服务端总时限 14 s + 1 s 余量，编译期用 `static_assert` 保证 SDK 超时长于服务端总时限。SDK 本地超时只影响触发方看到的 Promise；服务端操作照常走到终态，迟到的回调由 SDK 丢弃。NAPI 用 `uv_timer`；ANI 用共享 ffrt 定时器队列 `StsTimeoutScheduler`（每次调用一个延迟任务，不是一个线程）+ `AttachCurrentThread`，settle 时取消。

---

## 5. 阶段二：准备（异步）

受理成功后引擎开始处理。本章按"新建连接"的五步展开，然后逐一展开连接池、保活、超时与重试；已有条目时走复用路径（5.3）。

**总的原则**：同一目标的并发请求只拉起一次，等待者挂在条目上；**保障性措施**（加锁、查 pid、上报开始使用、释放连接）失败后降级，**关键措施**（拉起）失败后操作失败。普通冷启动超时元能力不做任何回调，引擎的连接时限是唯一保障。连接回调中的 `resultCode` 是 `launchMode`，不是错误码，判断成败只看应用对象是否为空。

### 5.1 新建连接的五步

| 步骤 | 做什么 | 失败怎么办 |
|---|---|---|
| 一 取防休眠租约 | 让通知服务进程那把后台唤醒锁处于加锁状态，首次先创建。每次 `Lock` 带超时，再用 `IsUsed()` 确认确实持有（电源管理重启后锁会丢） | 最多重试 3 次、间隔 100 ms；耗尽后降级继续，系统可能休眠（5.5） |
| 二 新建条目 + 登记连接截止时刻 | 以目标 Ability（bundle、appIndex、module、ability）+ userId 为键新建条目，状态"建立中"。之后同目标请求挂在这条条目上等。连接截止时刻 12 s 登记进表，与各操作总时限先到者生效；截止时刻属于条目，搭车的操作共用（OPEN-021） | 不失败；到期见 5.12 |
| 三 拉起应用 | `StartAbilityByCall`，带 `promotePriority` 重载。`callToken` 空，`accountId` 取记录 userId，`silent=true`（被拦截时静默失败返回错误码，由触发方提示，OPEN-029），`promotePriority=true`，`visible=false`。拉起前不查 pid、不上报资源调度事件（ARCH-DEC-045） | 可重试错误码：等 100 ms 重试一次；仍失败或不可重试：移除条目，等待的操作全部失败 1600010（含后来挂上的） |
| 四 等连接回调 | 先等应用加载（系统上限 10 s，仅冷启动），再等应用主线程执行 `onCallRequest` 交回桩对象（系统 2.5 s 告警、5 s 上报无响应，但不杀进程、不主动解冻）。完成后 AMS 回调 `OnAbilityConnectDone` | 应用对象为空是防御性分支：调一次 `ReleaseCall` 兜底，移除条目，1600010。两段超时都不通知调用方，由第二步时限兜底 |
| 五 取运行保障租约 | 连接成功后，该进程没有租约也没有"获取中"时取：先把记录落盘，再异步上报"开始使用"（`ResSchedClient::ReportData`，单向无结果），新建租约、引用计数 1。需要时才经 appmgr 查 pid，有缓存 pid 则直接复用。每次建连只做一次，挂在条目上；后来的操作只加引用 | 落盘失败不取租约；查询失败不取租约；上报尽力而为，记录保留到归还或启动对账（9.3） |

说明：

- 第五步完成后，挂在条目上的每个操作各取一个连接引用和一个租约引用，进入下发；后来的操作发现已有租约就不再查（ARCH-DEC-036/039）。
- ARCH-DEC-045 起拉起前不查 pid、不上报解冻；pid 与租约只在连接成功后按需处理。
- 五步之间总时限到期，操作失败 1600021；已发出的拉起迟到回调按 5.12 处理。
- 冷启动受系统 10 s 上限约束，它触发时元能力不回调，第二步的时限是唯一保障（ARCH-DEC-032）。
- 拉起失败时条目上全部等待者一起失败，包括后来挂上的——后到的本可自己再试一次，这里选择不做，保持简单。
- 目标在建立中阶段死亡、终止中或加载超时，元能力不回调，等到连接时限后 1600021；已连接阶段断连才是 1600010。
- 多实例模式下每次新建连接会新起后台实例，`ReleaseCall` 不终止它，补发会一次起多个；服务端不拦截，靠应用侧约定单实例。

### 5.2 连接池

**ARCH-DEC-021**：引用计数 + 空闲过期；连接失效自动重连一次；操作到终态前持有连接（持有连接使断连可达在途操作）。

| 项 | 规则 |
|---|---|
| 键 | bundle、appIndex、module、ability + userId |
| 复用 | 键相同且连接可用时直接复用，引用计数 +1，重挂空闲计时 |
| 建立中 | 后来的请求挂到同一次拉起上等待，不重复拉起；拉起返回可重试错误码时由连接池重试一次，等待者继续等 |
| 持有 | 操作在终态前一直持有引用 |
| 释放 | 引用计数 -1；归零后开始计空闲，到期才 `ReleaseCall` 并移除；期间有新请求则取消回收。`ReleaseCall` 失败重试，耗尽后照常移除 |
| 失效 | 下发失败且判定连接已死：移除条目并自动重连一次后重发；收到非预期断连：移除条目并使在途操作失败 |
| 容量 | 软上限 32（`AppOperationTuning::maxPoolEntries`）。新建条目前若不在回收中的条目数已达上限，淘汰最久未用的空闲条目（引用计数 0 且可用）；全部条目都被持有时允许超限并打日志，不让操作失败 |

**在途请求合并不做**（ARCH-DEC-016）：短时间内重复到达的相同请求各自是独立操作，各自下发、各自拿结果，只通过连接池与租约复用资源。连点保护不在本范围。

**获取连接**

```mermaid
flowchart TD
    A["操作请求连接"] --> B{"池中有该目标的条目"}
    B -- "没有，或正在回收" --> C["新建条目，状态建立中"]
    C --> D["IO 线程 StartAbilityByCall"]
    D --> E["登记连接截止时刻"]
    E --> W["等待连接回调"]
    B -- "有，可用" --> F["引用计数 +1，重挂空闲计时"]
    F --> R["返回应用对象"]
    B -- "有，建立中" --> W
    W -- "成功" --> H["保存应用对象，状态可用"]
    H --> R
    W -- "失败或超时" --> X["移除条目，等待的操作失败"]
```

**释放与失效**

```mermaid
flowchart TD
    A["操作到终态"] --> B["引用计数 -1"]
    B --> C{"是否为 0"}
    C -- "否" --> Z["结束"]
    C -- "是" --> D["启动空闲计时"]
    D -- "有新请求" --> E["取消计时，引用计数 +1"]
    D -- "空闲到期" --> F["标记正在回收"]
    F --> G["IO 线程 ReleaseCall"]
    G --> H["移除条目，忽略随之而来的断连回调"]
    I["发送失败且连接已死，或收到非预期断连"] --> J["移除条目"]
    J --> K{"是否有在途操作"}
    K -- "有" --> L["已下发立即失败；未下发重连一次"]
    K -- "没有" --> Z
```

**ARCH-DEC-038**：每次 Call 用独立的连接回调对象；连接与断连回调都按该对象匹配，不按 element。是该条目当前持有的连接，断连才视为远端死亡或应用终止；已作为多余连接释放的、条目正在回收的，断连直接忽略。连接回调可能先于拉起结果事件到达队列，状态机要容忍这个顺序。

依据：两个回调都由 AMS 经 ffrt 异步投递，只带 element 与原因码，不带连接身份（元能力仓 `services/abilitymgr/src/call_record.cpp`）。采纳补发方案（5.9）后同一条目会有多个连接对象，被释放的多余连接各来一个原因码 0 的断连，按 element 匹配会误杀主连接。

**实现参照**：`NtfRdbStoreWrapper`（`ReleaseIfIdle` 用 `try_to_lock`、一次性定时、未释放则重挂）、`ReminderStore`（每次使用取消并重挂空闲任务、用代数计数丢弃陈旧回调）、`ExtensionServiceConnection`（按需连接、远端死亡即关闭）。`LRUCache` 位于 `services/ans`，领域层不能反向依赖，连接池自带小实现或把 `LRUCache` 下沉到基础库。

### 5.3 复用路径与并发

操作 B 到达时，操作 A 已在同一条连接上等待回传：

1. 取防休眠租约：重新 `Lock`，重挂超时。这是复用路径上唯一必然发生的跨进程调用，不依赖连接也不看条目状态。
2. 按连接池条目的状态分支：
   - **可用**：引用计数 +1、取消空闲回收，同步完成，没有等待。
   - **建立中**：挂到同一次拉起上等，截止时刻沿用条目的；查 pid 与取租约由 `ProcessRunGuard` 在连接就绪后做，本操作只加引用。
   - **正在回收**：视为没有条目，走 5.1 的新建路径。
3. 连接就绪后检查运行保障租约：
   - **已存在**：引用计数 +1、重挂空闲计时，不上报。
   - **不存在**：可能是建连时降级、或空闲到期被回收，应用可能已被冻结。调用 `ProcessRunGuard::Hold`：缓存有 pid 直接取租约；没有才查 appmgr，查询失败则不取租约、操作继续。**不再上报无状态解冻事件**（ARCH-DEC-045）。
4. 进入下发。

**ARCH-DEC-036**：已有运行保障租约时不重复查 pid；没有租约时缓存有 pid 就直接重新上报，不查 appmgr；缓存没有才查。连接死亡时 `ProcessRunGuard::Invalidate` 清除该进程缓存，连接条目正常空闲释放不清除。理由：连接还在说明进程还在，pid 仍有效，再查一次是多余的跨进程调用；只有建连时查 pid 失败或进程确实不在的条目才需要查。

**时间预算归属**（OPEN-021）：一次拉起只设一个连接时限，截止时刻属于连接池条目，搭车的操作共用、到点一起失败；每个操作的总时限独立兜底。复用已有连接是同步完成的，不设阶段时限。重连后重发只受总时限约束，不重开连接时限。理由：拉起失败时条目上的等待者一起失败，按请求各计时限结果与按条目计完全相同，只是每个操作多一个定时器。

**空闲保留时长**（OPEN-015）：

| 编号 | 资源 | 到期动作 | 多持有的代价 | 收益 | 仓内参照 | 取值 |
|---|---|---|---|---|---|---|
| T1 | Call 连接 | `ReleaseCall`，移除条目 | 低：只是元能力里一条连接记录与一个 binder 引用，不阻止应用被冻结或回收 | 省一次拉起：冷启动 1~3 s，已运行也要一次主线程往返 | 手表扩展订阅 30 分钟 | 30 s |
| T2 | 运行保障（开始使用标记） | 上报"使用完毕"，删落盘记录 | 中：这段时间应用不被冻结；系统仍可休眠，代价取决于应用自身在做什么 | 用户读完通知再决策的窗口：这期间的回复不用重新上报，也不会出现"已连接但已冻结"的中间态 | 手表扩展订阅 10 s | 30 s |
| T3 | 唤醒锁 | `UnLock` | 高：系统不能休眠 | 无：复用本来就会重新 `Lock` 重挂超时，只省下一次解锁 IPC | 无 | 0（立即） |

T3 取 0：空闲窗口内复用会重新 `Lock` 重挂超时，保留唤醒锁只省下一次 `UnLock` IPC，却让系统在每次回复后多醒一段时间，完全不划算，因此终态即释放。T1 与 T2 都取 30 s：T2 是"用户读完通知再决策"的窗口，T1 与之取等，保证**能复用的连接一定带着运行保障**，不会出现"连接还在但应用已被冻结"的中间态——那正是复用最坏会变成等满处理时限的形式。代价是目标进程在最后一次回复后最多 30 s 不被冻结（系统仍可休眠），以及泄漏窗口变成"一次操作 + 30 s"（见 9.1）。不按设备分档：手表与手机共用同一组值，避免两套时序与测试矩阵。

复用某类租约时把到期时刻顺延（30 s 租约在第 15 s 复用，新到期时刻为第 45 s），三类各自适用、互不牵制。

### 5.4 保活总览：三类挂起与对应手段

| 挂起的类型 | 现象 | 手段 | 覆盖阶段 |
|---|---|---|---|
| 系统休眠 | 灭屏后内核冻结所有用户态进程线程，应用主线程也在内 | 通知服务持有后台唤醒锁（5.5） | 受理到全部操作结束后的空闲到期 |
| 应用被单独冻结 | 目标进程被 cgroup 冻结，`CallRequest` 排队，主线程不执行 | 连接阶段没有主动解冻手段（ARCH-DEC-045）；连接后取运行保障租约上报"开始使用"（5.6） | 租约覆盖处理阶段；拉起阶段依赖元能力与系统策略 |
| 冷拉起阶段 | 进程尚不存在 | 元能力自身的后台启动；`promotePriority` 让元能力向资源调度上报"系统服务拉起了这个应用"（5.7） | 拉起到连接完成 |

**ARCH-DEC-015/029**：两种保活手段并用——拉起时带 `promotePriority`，并沿用三方手表扩展订阅的做法向资源调度上报"开始使用/使用完毕"，由资源租约管理；同时由通知服务持有一把 `RUNNINGLOCK_BACKGROUND` 唤醒锁，拉起前加锁、全部在途操作结束后释放。由系统服务代持可避开待机服务对应用唤醒锁的代理。

三类资源的获取顺序固定：防休眠 → 连接 → 运行保障。三类各自独立计时，到期先后不构成约束。所有保障性措施失败后降级继续，只有拉起失败使操作失败。

### 5.5 防系统休眠：唤醒锁

**依据**

| 事实 | 依据 |
|---|---|
| 通知服务可创建并持有唤醒锁；创建/加锁/解锁校验 `RUNNING_LOCK`，native token 调用方直接放行 | 电源管理仓 `services/native/src/power_mgr_service.cpp`、`utils/permission/src/permission.cpp` |
| 非 HAP 调用方可用 `RUNNINGLOCK_BACKGROUND` 及其子类型；服务端创建时把通用类型映射为 `RUNNINGLOCK_BACKGROUND_TASK` | 同仓 `power_mgr_service.cpp`、`running_lock_info.h` |
| 有效的后台唤醒锁阻止系统进入休眠：加锁向内核登记唤醒源，自动休眠循环在存在唤醒源时不写休眠状态 | 驱动仓 `power_interface_impl.cpp` |
| 休眠时内核冻结所有用户态进程的线程，不只是后台应用 | 内核 `kernel/power/process.c` |
| 超时规则：负数永久持有，0 被改为 3000 ms，正数到期自动解锁，无最长上限。带超时加锁登记一次性定时器；再次加锁先注销旧定时器 | 电源管理仓 `frameworks/native/running_lock.cpp`、`power_mgr_service.cpp`、`running_lock_timer_handler.cpp` |
| 待机深层时待机服务代理非豁免应用的唤醒锁，但不代理 native 进程的 | `device_standby/plugins/strategy/src/running_lock_strategy.cpp` |
| 唤醒锁创建时给客户端对象挂死亡回调，持有方进程死亡即强制解锁 | `services/native/src/runninglock/running_lock_mgr.cpp` |
| 电源管理服务重启后客户端只重建记录，不重新加锁 | `frameworks/native/power_mgr_client.cpp`、`running_lock.cpp` |

**用法**

| 项 | 设计 |
|---|---|
| 粒度 | 通知服务进程持有一把，所有在途操作共用 |
| 类型 | `RUNNINGLOCK_BACKGROUND`，与周边模块一致 |
| 加锁时机 | 拉起应用之前（冷启动与等待回传期间都需要应用主线程运行） |
| 解锁时机 | 所有操作到终态、引用计数归零后立即释放（空闲保留为 0；空闲窗口内的复用会重新加锁重挂超时） |
| 超时兜底 | 加锁带超时 30 s（大于总时限 14 s，OPEN-019）。有新操作时重新加锁，以最后一次为准 |
| 确认生效 | 加锁后用 `IsUsed()` 确认（服务端在重复加锁等情况下也会返回成功） |
| 线程 | 由唤醒锁适配器保证串行（ARCH-DEC-037） |
| 失败 | 重试 3 次后降级继续并打点 |

**限制**

- **框架层仍会进入休眠状态**：唤醒锁只阻止内核休眠，不阻止电源管理的状态迁移与休眠回调（`power_state_machine.cpp`）。
- **不要调用 `UpdateWorkSource` 填入目标应用 uid**，否则待机深层时这把锁可能被代理而失效。
- **电源管理服务重启后锁会丢失**，每次加锁前用 `IsUsed()` 确认。
- **持锁进程死亡即释放**；通知服务重启后锁不存在，下一次操作重新加锁。
- **不覆盖 S4 休眠与"忽略唤醒锁强制休眠"**。
- **应用不应自己持有唤醒锁**：应用持有的锁在待机深层会被静默代理，由通知服务代持更可靠。

**为什么在拉起前就取**：唤醒锁不依赖 pid 与连接，它防的是整个系统休眠，而休眠时拉起阶段同样需要应用主线程运行（冷启动的 `onCreate` 与 `onCallRequest` 都在主线程）。元能力与 appmgr 在拉起期间自己不持有唤醒锁（`unlock_screen_manager.cpp`；`ability_runtime/services` 下搜 RunningLock 无命中）。

仓内三种做法的目的不同：跨端跳转在拉起前检查屏幕并点亮（要把页面放前台，必须先亮屏）；跨端回复没有任何电源处理（同步发送，调用线程一直阻塞，没有独立等待阶段）；手表扩展订阅是"推送前上报开始、10 s 后上报完毕"，防的是进程被单独冻结，不是系统休眠。

提前加锁的意义：操作开始时屏幕已灭，或拉起期间熄屏超时（手表类设备熄屏等待可能只有几秒，冷启动最长 10 s 多）。成功路径无额外代价（`Lock` 次数不变，亮屏时持锁不增加功耗）；失败路径上拉起即失败时锁随即释放，不会白持有。

**何时释放**

| 方式 | 触发条件 | 时刻 |
|---|---|---|
| 显式解锁（正常） | 所有在途操作到终态，引用计数归零 | 最后一个操作结束时立即 |
| 超时自动解锁（兜底） | 加锁时带的超时到期，由电源管理执行 | 最后一次 `Lock` + 30 s；再次 `Lock` 会注销旧定时器重新计时 |
| 锁丢失（异常） | 通知服务进程死亡，或电源管理服务重启 | 随时；后者不会自动恢复，下次加锁前用 `IsUsed()` 确认 |

还有操作在途时不会释放；超时不会误伤在途操作（任何操作总时限 14 s，早于它那次 `Lock` 的 30 s 超时）。显式 `UnLock` 的错误要忽略，因为锁可能已被自动解锁。

### 5.6 防应用冻结：运行保障租约

**结论**：通知服务自己没有冻结/解冻进程的接口，但仓内有一条已在三方手表扩展订阅中使用、并向输入法复用的通道：向资源调度上报"开始使用某个进程"与"使用完毕"，由资源调度让该进程在使用期间保持运行、用完后允许冻结。它不是常驻保活，而是"用时申请、用后释放"，正好对应"操作在途期间保活、完成后释放"。本特性用资源租约承载：引用计数对应在途操作数，空闲过期对应用后宽限期。

**参照：手表扩展订阅**（`services/distributed/src/extension/extension_service_connection.cpp`）

| 环节 | 做法 |
|---|---|
| 拉起 | 该订阅方第一条通知到达时才 `ConnectAbility`；通知先缓存（上限 1024），连接完成后回放 |
| 取 pid | 连接完成后经 appmgr 按 bundle、userId、uid 与进程类型查扩展进程 pid |
| 用时上报 | 每次推送前上报 `SA_START_APP`，同时停掉两个定时器 |
| 用后上报 | 同步 IPC 返回后 10 s 上报 `SA_STOP_APP`，每次推送重挂 |
| 断连 | 最后一次推送后 30 分钟断连（可配置） |
| 进程死亡 | 收到远端死亡回调后置为断开，下一条通知重新建连，无主动重连 |
| 没有做的 | 不调用长短时任务接口、不用保活开关、无心跳、不订阅冻结状态 |

需要如实说明两点：通知服务并不知道进程是否真的被冻结，上报完全由自己的定时器驱动，没有系统回调或确认；资源调度收到事件后做什么在工作区看不到——开源的 `cgroup_sched_plugin` 只注册了事件类型，处理在闭源扩展库，从函数名 `Freeze`/`Unfreeze` 与输入法的同事件用法推断其语义是冻结/解冻指定 pid。

**上报内容**

| 字段 | 手表扩展 | 输入法 | 本特性 |
|---|---|---|---|
| 事件类型 | `RES_TYPE_SA_CONTROL_APP_EVENT` | 同左 | 同左 |
| 状态 | `SA_START_APP` / `SA_STOP_APP` | 同左 | 同左 |
| `saId`、`saName` | 通知服务的 SA | 输入法自己的 | 通知服务的 |
| `pid` | 扩展进程 pid | 目标进程 pid | 目标应用进程 pid |
| `bundleName` | 不带 | 不带 | 不带（包名由 RSS 侧白名单管控，本服务不上报） |
| `processType` | 不带 | 不带 | `AppExecFwk::ProcessType` 数值字符串，普通 UIAbility 为 `0`（normal） |
| `extensionType` | `NOTIFICATION_SUBSCRIBER` | `INPUTMETHOD` | 待与资源调度确认（OPEN-016） |
| `uid` | 不带 | 目标 uid | 目标应用 uid |
| `resourceFlags`、`isApply` | `BLUETOOTH`、`"1"` | 不带 | 暂不带（OPEN-016） |

**为什么不再使用"拉起前解冻"（ARCH-DEC-045）**

早期方案曾在拉起前查 pid 并上报 `SYNC_RES_TYPE_THAW_ONE_APP`，让资源调度先解冻已存在的进程。该事件的同步投递依赖闭源扩展 `libcgroup_sched_ext.z.so` 注册同步表，产品形态不一定具备，因此整条机制已删除（`QueryPid(PRE_START_THAW)`、`ReportThaw`、连接池 `beforeStart` 钩子、`ProcessRunGuard::BeforeStart/Thaw` 均不存在）。当前策略是：拉起前不查 pid、不上报任何资源调度事件；连接成功后按需查 pid 并取"开始使用"租约。目标进程若被冻结，`onCallRequest` 可能延迟到系统自然解冻，最终由总时限与 SDK 本地超时兜底。

**本特性的用法**

| 时机 | 动作 |
|---|---|
| 连接完成（需要时） | 该 ability 没有缓存 pid 时查目标进程：appmgr 列出该包该用户的进程，该 uid 只有一个就直接取（分身有自己的 uid，同样适用）；同 uid 有多个进程时由 ability 管理器按 `ElementName + uid` 给出目标 ability 所在的进程，仍找不到再查同名扩展；有缓存 pid 则直接复用 |
| 连接后、下发前 | 没有租约时先落盘、再异步提交 `SA_START_APP` 并新建（不等待送达结果）；已有租约只加引用、重挂空闲计时，不重复上报。落盘失败或查询失败时降级继续 |
| 操作在途 | 不上报 `SA_STOP_APP` |
| 操作到终态 | 引用计数 -1；归零后开始计空闲，到期才提交 `SA_STOP_APP`，随后移除租约并删落盘记录；期间有新操作则取消 |
| 进程死亡 | 移除租约，**并且也上报 `SA_STOP_APP`**（ARCH-DEC-040 修订，原为不上报） |

手表扩展的"用后 10 s"是同一类空闲保留；本特性取 30 s，因为一次触发对应一个正在等结果的用户，第二次点击可能是"读完通知再决定"，10 s 不够。区别之二是本特性要等应用回传，所以在途期间一直持有。

**ARCH-DEC-039**：租约除"持有"外增加"获取中"状态，与连接池的"建立中"对称。查 pid 与取运行保障租约挂在连接池条目上，每次建连只做一次，操作在条目可用后才继续。租约键是**进程**而非 Ability，同一进程里不同 Ability 的条目共享引用计数。理由：早期设计没有"获取中"，两个操作同时恢复时都看不到租约，会查两次 pid、上报两次；手表与输入法都是单进程单租约，没有这个问题。

**资源租约抽象**：资源提供者接口（为目标获取、释放资源）；同一目标同一资源的租约引用计数 +1，归零后计空闲，到期才真正释放——这就是"较短时间内的相同请求复用此前申请的资源"。本期提供者：运行保障（调度控制上报）与防休眠（唤醒锁）。预留：临时 URI 授权；若长短时任务管理将来提供代申请接口，可在此接入。

**与系统既有处理的衔接**

| 阶段 | 由谁保障 | 说明 |
|---|---|---|
| 冷拉起到连接完成 | 元能力 | 被系统服务经 Call 拉起到后台的应用，appmgr 不把这次进入后台通知资源调度；拉起时带 `promotePriority`，元能力另上报"系统服务拉起应用"事件 |
| 连接完成到终态 | 通知服务 | 上报 `SA_START_APP`，终态后空闲到期上报 `SA_STOP_APP` |
| 系统尝试休眠 | 通知服务 | 持有后台唤醒锁，内核不进入休眠 |
| 终态之后 | 系统 | 与普通后台应用相同 |

**仍成立的限制**

- 代申请短时任务、能效资源、长时任务不可行：能效资源只作用于调用方自身且调用方须为系统应用或 ServiceExtension；长时任务代申请是一张写死的 uid 白名单。
- 元能力没有临时保活接口，现有的是常驻进程/企业保活/仅 foundation uid 可用的开关。
- `deadline` 不再下发给应用（消息里只有 Want，见 6.2），应用只能按固定的处理时限（10 s）把握；应用需要更长后台时间可自行申请短时任务（正常 3 分钟，须在进入后台 5 s 内申请）。
- 网络：`ohos.permission.INTERNET` 是普通权限，后台网络策略没有临时放行接口。

### 5.7 `promotePriority` 的作用

带与不带，元能力自身的启动流程、返回码、超时、前后台处理完全相同。区别只有一件事：带的时候，元能力在拿到目标进程 pid 后向资源调度上报"系统服务拉起了这个应用"（`RES_TYPE_SA_PULL_APP_IDENTIFIER`），带调用系统服务的 uid/pid 与目标的 bundle/uid/pid。资源调度收到后做什么（解冻、提优先级、防查杀）在闭源扩展库，归入 OPEN-014 上板验证。

| 目标状态 | 上报时机 | 意义 |
|---|---|---|
| 已运行（前台或后台） | `CallAbilityLocked` 里立即上报，早于要求应用处理 Call | 如果资源调度因此解冻，主线程才有机会执行 `onCallRequest`；这是当前连接阶段唯一可能带来解冻的外部动作（本特性不再主动上报解冻事件） |
| 冷启动 | Ability 加载完成时才上报（那时才有 pid） | 对缩短拉起耗时无帮助，只影响进程起来后的待遇 |

三点说明：只对系统服务调用方生效（按调用方 token 类型判断，非系统服务传 `true` 会被静默忽略）；标记挂在 Ability 记录上，后到的"不带"的 Call 会清掉先前标记；不要与 ServiceExtension 的 `PARAM_PROMOTE_BACKGROUND_PROCESS_PRIORITY` 混淆（另一套机制，靠两项权限把关）。

### 5.8 目标处于不同状态时的表现

by-call 的分发在 `CallAbilityLocked`（元能力仓 `services/abilitymgr/src/scene_board/ui_ability_lifecycle_manager.cpp`），只区分"记录已就绪 / 加载中 / 不存在"，不看前台后台；真正决定结果的是目标进程有没有被冻结。

| 目标状态 | 元能力做什么 | 何时收到连接回调 | 意义 |
|---|---|---|---|
| 前台，或后台未冻结 | 记录已就绪，只新增一条 CallRecord，让主线程执行 `onCallRequest` 交回桩对象，无生命周期变化 | 一次到应用主线程的往返 | 无 |
| 后台，实例在但被冻结 | 路径同上，但 `CallRequest` 是 oneway，事务在应用进程排队，解冻后才执行 | 没有别的机制解冻就不会来 | 无主动解冻；依赖 `promotePriority` 或系统自然解冻（5.6/5.7） |
| 后台，进程已回收 | 等同冷启动 | 等同冷启动 | 无 |
| 冷启动 | 新建记录、后台启动、不前置窗口、不进最近任务；加载上限 10 s；attach 后先移到后台再 `CallRequest` | 进程拉起、`onCreate`、交回桩对象，典型 1~3 s | 无 |
| 冷启动失败（fork 失败或加载 > 10 s） | 清理记录、丢弃缓存请求、无回调 | 不会来 | 连接时限后 1600021；届时应用仍可能已被拉起到后台 |
| 正被别的服务拉起，对方是 Call | 请求缓存到那次启动上并立即返回成功，对方交回桩对象后回放 | 对方剩余启动耗时 | 无 |
| 正被别的服务拉起，对方是普通启动 | 同样被缓存，但永不回放 | 不会来 | 有，见 5.9 |
| 对方启动失败或记录被移除 | 缓存一并丢弃 | 不会来 | 连接时限后 1600021 |
| 终止中，或进程死亡时还在建立中 | 只通知已连接的记录，请求中的被静默丢弃 | 不会来 | 1600021，不是 1600010 |
| 被系统预拉起的实例 | 记录已就绪，同第一行；我们的 Call 不带预拉起标记，不会收到原因码 2 | 同第一行 | 无 |

三点说明：

- 目标在前台被 Call 时，元能力会改记录的 `launchReason` 为 Call、最近调用方改为通知服务；对用户可见行为无影响，应用若读取启动原因会看到变化。
- 目标被冻结时，元能力在 2.5 s / 5 s 各走一次 `LifecycleTimeoutHandle`，向应用上报 `LIFECYCLE_TIMEOUT_WARNING`：不杀进程、不主动解冻、不通知调用方，但可能计入目标应用的冻屏指标，需上板确认（OPEN-014）。
- 元能力允许冷启动总时长可到 15 s（10 s 加载 + 5 s 交桩），大于 12 s。我们的时限先到期时操作已失败，应用随后仍被拉起，迟到回调按 5.12 释放。

### 5.9 目标正被别的应用拉起时：引擎侧补发

这是一个真实缺陷。我们调 `StartAbilityByCall` 时，目标正被别人启动着，元能力把请求挂到那次启动上并立即返回成功。那次启动是 Call 类型时正常；是普通拉起时（用户点图标、别的应用 `startAbility`、系统预启动），请求永远不会被处理，也没有任何回调——触发方要等满 12 s 得到 1600021，而应用其实一两秒后就起来了。现有跨端回复更糟：它把拉起返回成功直接当回复成功，消息丢了连错误都没有。

根因在元能力：请求被缓存到非 Call 类型的启动上之后，那条路径没有任何环节回放（`ui_ability_lifecycle_manager.cpp`、`call_container.cpp`）。ARCH-DEC-005 决定不改元能力，所以只能在本侧应对。

**方案 B（OPEN-025）**：条目处于"建立中"且拉起已发出后，每隔 3 s 再发一次 `StartAbilityByCall`，用新的连接对象，直到连接时限。对方启动完成后，补发走"已运行"路径，元能力让主线程执行 `onCallRequest`，交回桩对象后连上，不区分当初怎么启动。对方未完成时补发同样被缓存，无害。同一条目先后收到多个连接回调时，第一个用于下发，其余立即 `ReleaseCall`。恢复时间约为"对方启动耗时 + 3 s"。

流程：

1. 条目"建立中"且首次拉起返回成功，登记补发截止时刻（3 s）。
2. 连接回调先到：移除补发截止时刻，照常继续。
3. 闹钟先到且条目仍"建立中"：用新连接对象再发一次，重新登记补发截止时刻，如此重复直到条目的连接截止时刻。
4. 同一条目多个连接回调：第一个用于下发，其余立即 `ReleaseCall`。
5. 连接时限到期：条目移除，之后到达的回调一律释放（5.12）。

四条细节：补发必须用新连接对象（元能力以连接对象为键建 CallRecord，复用旧对象会立即返回重复回调）；补发返回不可重试错误时让条目直接失败，可重试的等下一拍；首拍可短于 3 s；缓存回放路径上 `promotePriority` 事件的 callerUid 取自 ffrt 线程而非通知服务，上板要看这个字段。

发生概率：窗口是同一 Ability 正在启动中的一两秒，需要恰好在这时触发；但系统预启动、用户点开应用同时点回复都可能撞上，一旦撞上体验很差。备选方案 A（接受现状等 12 s）与 C（推动元能力修复根因，范围外）已否决。

### 5.10 分阶段超时

依据：元能力对冷启动有 10 s 上限；应用在前台/后台/未启动三种情况下连接耗时差别很大。

**OPEN-007**：连接 12 s、处理 10 s、总时限 14 s，标注暂定，上板按三种情况校准。不做运行时配置：三个值在 `AppOperationTimeoutPolicy` 里，改数值是改一处常量。

| 阶段 | 含义 | 阈值 | 说明 |
|---|---|---|---|
| 连接（新建） | 发起拉起到拿到应用对象 | 12 s | 截止时刻属于连接池条目，搭车操作共用（OPEN-021） |
| 处理 | 下发完成到 proxy 回传 | 10 s | 同时覆盖应用回调执行与网络等异步处理 |
| 总时限 | 触发到最终结果 | 14 s | 用户等待上限，兜底 |

任一阶段超时都回 1600021。`deadline` 取"处理时限剩余与总时限剩余的较小者"。加唤醒锁、查 pid、上报"开始使用"都在下发之前，没有单独阶段时限，耗时计入总时限。注意 12 + 10 = 22 > 14：连接花 11 s 时应用只剩 3 s，`deadline` 如实写 3 s；总时限是用户能等多久的天花板，属有意设计。

"分阶段"是逻辑划分，不是三个独立定时器：三个时限在截止时刻表里各是一条记录（连接截止时刻随条目登记/移除，处理与总时限随操作登记/移除），闹钟始终设在最近一条上。

12 s 不能指望"让系统先返回失败"：系统的 10 s 冷启动超时只对预拉起的 Ability 通知调用方，普通 Call 冷启动超时没有任何回调，只能靠引擎自己的时限。元能力自身还有"加载 10 s"与"交回桩对象 5 s 告警"两段超时，系统允许的总时长可到 15 s，大于 12 s，迟到回调的释放必须可靠。

### 5.11 重试与降级

**ARCH-DEC-027**：只对幂等、且不会让应用重复处理的措施做有界重试；下发之后不重发；保障性措施重试耗尽后降级，关键措施重试耗尽后操作失败。

1. 只重试幂等、且不会让应用重复处理的措施。下发之前的措施、与请求无关的措施都可重试。
2. 请求一旦下发不再重发，除非发送调用本身返回错误、确认请求没有进入应用进程。
3. 只重试可能由瞬时故障引起的失败。拉起按错误码白名单判断，其余措施默认可重试。
4. 重试有次数上限，两次之间固定间隔；重试计入所在阶段时限，不另外延长。
5. 耗尽后关键措施使操作失败，保障性措施降级继续。

**失败策略**

| 失败场景 | 处理方式 | 触发方得到 |
|---|---|---|
| 同步阶段失败（参数、权限、通知不存在、目标无效） | IPC 返回错误码 | 401/201/202/1600007/1600010 |
| 引擎队列提交或闹钟启动失败 | 不重试，直接清理在途表；两种原因用不同内部码 | 1600001 |
| 拉起失败 | 可重试错误码重试一次；仍失败或不可重试则回收租约 | 1600010 |
| 连接/处理阶段超时，或总时限到期 | 回收租约 | 1600021 |
| 复用连接已死且请求确认未送达 | 自动重连一次后重发；仍失败回收租约 | 1600010 |
| 应用进程死亡或自行终止 | 在途操作立即失败，回收租约，也上报"使用完毕" | 1600010 |
| 应用经 proxy 回传非 0 | 回收租约 | 1600010 |
| 保障性措施失败（加锁、查 pid、上报、释放连接） | 重试耗尽后降级 | 不受影响 |
| 非目标应用调用 proxy | 拒绝并打日志 | 不受影响 |
| 终态后到达的事件 | 丢弃并打日志 | 不受影响 |

**重试参数**（OPEN-017）

| 措施 | 是否重试 | 次数与间隔 | 耗尽后 |
|---|---|---|---|
| 拉起应用 | 仅可重试错误码 | 1 次，100 ms | 操作失败 1600010 |
| 加唤醒锁 | 是 | 最多 3 次，100 ms | 降级：操作继续，系统可能休眠 |
| 复用连接已死 | 是（请求尚未送达） | 重连一次后重发 | 操作失败 1600010 |
| 查目标进程 pid | 是 | 最多 3 次，100 ms | 降级：不取运行保障租约 |
| 上报"开始使用" | 否（异步单向） | 不重试 | 记录保留到归还或启动对账 |
| 上报"使用完毕" | 否（异步单向） | 不重试 | 提交后删记录；停服保留记录交给对账 |
| 释放连接 | 是 | 最多 3 次，100 ms | 放弃，条目照常移除 |
| 建中补发拉起 | 是 | 每 3 s 一次，直到连接时限 | 1600021 |
| 等待连接回调 / 等待回传 | 否 | — | 1600021 |
| 应用回传 | 应用侧重试 | 在 `deadline` 内 | 应用自行处理 |

**可重试错误码白名单**：`ERR_APP_MGR_SERVICE_NOT_READY`（appmgr 未就绪）、`ABILITY_SERVICE_NOT_CONNECTED`（AMS 代理不可用）。权限、参数、Ability 类型、拦截器一类错误码不重试。`ERR_UI_ABILITY_IS_STARTING` 曾列入，但它只出现在 `StartSelf` 路径，Call 路径直接返回成功并缓存请求，已去掉。

**为什么等待类失败不重试**：连接回调或回传超时说明拉起或处理太慢，或应用未按约定实现；重新发起不会更快，只会让用户多等一个周期。通知服务如实返回 1600021，由触发方决定是否重新触发。

**与手表扩展订阅的对比**：那套机制没有显式重试——拉起失败回到初始状态等下一条通知，上报返回值不检查，查不到 pid 也不上报但照常推送。它能这样是因为总有下一条通知兜底；本特性一次触发对应一个正在等待的触发方，没有后续事件可依靠，所以需要显式的有界重试。相同点是保障性措施失败不阻断主流程。

**通用重试工具**：`Retrier` 放进 `domain/common`，按策略执行有界重试（次数上限、固定间隔、判断是否可重试的谓词）。仓内原本没有公共重试工具，各处手写循环（如代理提醒拉起扩展失败后固定间隔重试 3 次）。

### 5.12 连接超时与迟到的连接回调

拉起一旦发出就撤不回，公开接口里没有撤销方法，只能等它结束。

```mermaid
sequenceDiagram
    participant X as 闹钟
    participant R as runner 队列
    participant O as IO 线程
    participant A as 元能力
    X->>R: 连接时限到期，操作仍待连接
    R->>R: 操作失败 1600021，移除条目，防休眠租约引用 -1
    R->>O: 完成通知
    Note over A: 拉起已在途，无法撤销，只能等
    A-->>R: 迟到的 OnAbilityConnectDone(element, calleeStub)
    R->>R: 没有对应条目，但连接已建立，不能只丢弃
    R->>O: 立即 ReleaseCall
    O->>A: ReleaseCall
    A-->>R: OnAbilityDisconnectDone，原因码 0（忽略）
```

**ARCH-DEC-033**：迟到的连接成功回调不能只丢弃，连接已建立必须立即 `ReleaseCall`。连接回调里应用对象为空时也调用一次 `ReleaseCall` 兜底，返回错误忽略。回调的 `resultCode` 是 `launchMode`，不能用它判断成败。这是 ARCH-DEC-010"终态后事件一律丢弃"的唯一例外。

**ARCH-DEC-032**：待连接阶段的断连回调，原因码 2 按连接超时处理（1600021，只出现在预拉起场景，本特性不用预拉起）；原因码 0 或 1 按连接失败处理（1600010）。普通冷启动超时元能力不回调，引擎的连接时限是唯一保障。

要点：

- 超时后操作失败 1600021；此时没有取运行保障租约，只需给防休眠租约减引用。
- 时限到期后应用仍可能被拉起到后台并留在后台，属预期。
- 断连原因码：0 为释放连接或应用对象死亡，1 为应用自行终止，2 仅预拉起场景。`ReleaseCall` 之后 AMS 会异步回一个原因码 0 的断连回调，所以引擎自己发起的释放所引起的断连必须忽略。
- 建立中阶段的断连按原因码立即失败/超时，不等满连接时限（R1 修复项）。

---

## 6. 阶段三：下发

**什么时候发生**：拿到连接与运行保障租约后，把用户的选择发给应用。

### 6.1 为什么用异步 IPC

**事实一：Call 通道是单向的。** 元能力以零参数调用应用的 `onCallRequest`（元能力仓 `frameworks/native/ability/native/ability_runtime/js_ui_ability.cpp`），应用拿不到指向调用方的 Caller 对象，回传数据的唯一同步途径是回调返回值。

**事实二：同步发送会让调用方线程一直阻塞到应用回调返回**，而本机 IPC 没有单次调用超时（`MessageOption` 的等待时间只被跨设备调用使用）。应用主线程繁忙或被冻结时，这个等待没有上限。

**ARCH-DEC-025**：下发采用异步 IPC（`MessageOption::TF_ASYNC`），发送后立即返回，不读取回包；结果一律经随请求下发的 proxy 回传。本期不新增对外接口（ARCH-DEC-017/018）。

| 结果来源 | 本期 | 说明 |
|---|---|---|
| proxy 回传 | 实现，唯一结果来源 | 应用主动回传；等待期间不占用任何线程 |
| 同步回包 | 保留，不实现 | 需要同步发送并等待，正是要避免的用法 |
| 新增上报接口 | 保留，不实现 | 将来若允许新增，按"结果事件"接入，引擎不变 |
| 通知服务轮询 | 保留，不实现 | 处理期间占用连接并多次同步 IPC，每次唤醒应用主线程 |

引擎的"等待结果"阶段只认统一结果事件，不关心来源。代价：不读回包后，"应用没有处理这条消息"和"处理时出错"无法立即感知，只能等处理超时（1600021），属应用侧集成问题，靠联调发现。

### 6.2 流程与消息布局

```mermaid
sequenceDiagram
    participant R as runner 队列
    participant X as 闹钟
    participant O as IO 线程
    participant A as 元能力
    participant C as 应用
    R->>R: 组装方法名、按钮的 Want、结果 proxy
    R->>O: 异步发送，不等待回包
    O->>C: SendRequest(1, data, TF_ASYNC)
    C-->>O: 发送调用返回值
    O-->>R: 结果
    alt 发送成功
        R->>X: 登记处理截止时刻 10 s
        R->>R: 置为待回传，此后不再重试任何步骤
    else 发送失败且判定连接已死
        R->>R: 条目失效，该连接上的在途操作立即 1600010
        R->>O: 重新拉起一次，成功后重发（受总时限约束）
    else 发送失败且不可重试
        R->>R: 操作失败 1600010
    end
```

```
消息码 1                  Callee 只接受 1
String16  method          固定 com.ohos.liveview.receiveUserReply
int32     1               WriteParcelable 写入的有效标志
Want      …               被点击按钮的 Want，按 Want 自带的 Marshalling 写入
RemoteObject resultProxy  结果回传通道，每个操作一个
```

```cpp
MessageParcel data;
data.WriteString16(method);             // 第一段：方法名，callee.on 按它找到回调
data.WriteParcelable(want.get());       // 第二段：按钮的 Want（int32 有效标志 + Want::Marshalling）
data.WriteRemoteObject(resultProxy);    // 第三段：我们自己的桩对象引用
MessageParcel reply;
MessageOption option(MessageOption::TF_ASYNC);
remoteObject->SendRequest(1, data, reply, option);   // 1 是唯一的接口标识
```

方法名和消息体都由业务给定，引擎不做任何加工：方法名原样写成第一个字段，`AppOperationRequest::body` 是什么 Parcelable，就按 `WriteParcelable` 原样写什么。方法名为空或消息体为空的请求在受理时被拒绝，避免发出应用永远收不到的消息。

`MessageParcel` 是一段用户态缓冲区加一个 binder 对象列表。普通数据经 `/dev/binder` 一次拷贝到应用进程；第三段的 binder 对象不拷贝，在应用进程里变成指向我们 proxy 桩的代理——这就是 D6 能反向调回来的原因。

**载体与四跳**：这一跳没有 IDL、没有接口令牌、没有生成的代理和桩，"接口"是约定的消息码 1。`OnAbilityConnectDone` 交给我们的是对方 `CalleeImpl` 的 Binder 引用（`sptr<IRemoteObject>`），ArkTS 的 `Caller` 只是包了一层。引用经四跳到手，传的都是引用不是拷贝：

| 跳 | 方向 | 接口 | 数据 |
|---|---|---|---|
| 1 | AMS → 应用 | `IAbilityScheduler::CallRequest`，oneway | 无 |
| 2 | 应用主线程 | 零参数 `onCallRequest()`，返回 `this.callee` | 桩 |
| 3 | 应用 → AMS | `AbilityManagerClient::CallRequestDone(token, callStub)` | 桩引用 |
| 4 | AMS → 通知服务 | `IAbilityConnection::OnAbilityConnectDone(element, remoteObject, resultCode)` | 同一引用 |

**消息体格式**（OPEN-002，已与应用方确定）：方法名之后只有被点击按钮的 Want。它与 4.3 中确定目标 Ability 用的是同一个 Want（`PendingWant::GetWant` 解析所得），原样下发，不增删字段。

初版方案是 JSON 字符串，随应用侧对齐取消。以下字段均不再下发：`hashcode`、`operationName`、`actionName`、`userInput`、`buttonIndex`、`requestId`、`deadline`。

**应用如何识别操作**：靠发布按钮时写进 Want 的参数。例如发布按钮时给 Want 设置参数 `operation = "accept"`，应用收到后读取 Want 的同名参数。`operationName` 参数不再承担这个作用。

**约束**

- 方法名为空或消息体为空的请求在引擎受理时被拒绝（`AppOperationSubmitStatus::INVALID_REQUEST`）。
- 触发方传入的 `userInput` 不在消息里，需要用户输入的按钮无法把输入交给应用（14.1）。
- `operationType` 不下发（ARCH-DEC-013）。

### 6.3 接收：Callee 的处理顺序

事务到达应用进程后，框架调用 `CalleeImpl.onRemoteMessageRequest`，在应用主线程执行——这也是进程被冻结时卡住的位置。

| 顺序 | Callee 做什么 | 对服务端的要求 |
|---|---|---|
| 1 | 消息码不是 1，丢弃 | 固定用 1 |
| 2 | 没有注册任何回调，丢弃 | 应用未注册时服务端感知不到，表现为处理超时 |
| 3 | `method = data.readString()`，按 method 查表，查不到丢弃 | 固定下发 `com.ohos.liveview.receiveUserReply` |
| 4 | `result = callback(data)`，把方法名之后的数据交给回调 | 回调从第二段开始读，顺序与写入一致 |
| 5 | 写回包：`writeInt(0)`、`writeString(typeof result)`、`writeParcelable(result)` | 我们异步发送，不读 |

前三种"丢弃"对异步调用方不可见：服务端只会一直等不到回传，直到处理超时。这就是"应用未注册方法只能等超时"的来源。

应用侧的写法见 2.4；`readRemoteObject` 直接对应原生 `ReadRemoteObject`，没有额外前缀。

**与 `Caller.call` 的对照**：消息码、方法名、载体相同；不同在于第二段是按钮的 Want（原生序列化的 Parcelable）而不是应用自定义的对象、多了 proxy（`WriteRemoteObject`）、异步不等回包。`WriteParcelable` 与 ArkTS 的 `writeParcelable` 一样，固定先写入一个 `int32` 有效标志。

**回调返回值不使用**（ARCH-DEC-023）：异步下发没有回包，应用回调的返回值对通知服务没有意义；无论受理、拒绝还是处理完成，都经 proxy 回传结果码，只有这一条结果路径。

**上板确认项**："重连后重发"安全的前提是能凭发送返回码判断请求没有进入应用进程。需在 `kill` 应用后立刻触发，观察发送返回码（见 12.3 上板验证项）。

---

## 7. 阶段四：回传与终态

**什么时候发生**：请求已下发，等待应用经 proxy 回传。回传先到是正常路径；处理超时、总时限到期、断连也走同样的终态步骤，只是结果码不同。

### 7.1 结果 proxy

**ARCH-DEC-022**：proxy 粒度为每个操作一个。操作结束即失效，泄露影响面最小，应用不必回传请求标识。

| 项 | 设计 |
|---|---|
| 实现 | 通知服务侧的原生 IPC 对象桩（`AppOperationResultStub`）；回传到达 Binder 线程后投递到 runner 队列 |
| 校验 | 调用方 uid 必须等于该操作的目标应用 uid，否则拒绝（应答非 0） |
| 生命周期 | 操作到终态后失效；之后到达的回传返回非 0 并丢弃 |
| 可行性 | `MessageSequence.writeRemoteObject/readRemoteObject` 是公开接口；原生读取无额外前缀 |

**回传消息布局（D6）**

```
消息码 1
int32   resultCode    0 成功，非 0 失败
```

应答写入一个 `int32`：0 表示已接收并采纳；非 0 表示该操作已到终态或不存在，应用不必重试。

约定：

- 调用方 uid 必须等于该操作的目标应用 uid，否则拒绝，在途操作不受影响。非目标应用拿到 proxy 也冒报不了。
- 通知服务以第一次收到的结果为准，重复回传丢弃。
- 应答非 0 或没有应答时，应用应在 `deadline` 内重试；遇到服务已死亡一类错误立即放弃。
- "成功"的含义由应用决定（2.4）。

### 7.2 流程

```mermaid
sequenceDiagram
    participant C as 应用
    participant B as Binder 线程
    participant R as runner 队列
    participant T as 触发方
    C->>B: resultProxy.sendMessageRequest(1, 结果码)
    Note over B: 校验调用方 uid；不是目标应用则拒绝，在途操作不受影响
    B->>B: 未到终态：应答 0 并投递事件；已到终态：应答非 0，丢弃
    B-->>C: 应答
    B->>R: 结果事件
    R->>R: 移除处理与总时限截止时刻，使 proxy 失效，三类租约引用 -1，移出在途表，打点
    R->>T: OnOperationCallback(result)（经回调队列）
```

**ARCH-DEC-035**：Binder 线程按"操作是否已到终态"应答。未到终态应答 0（表示回传被接收，是否采纳由引擎随后按到达顺序决定），已到终态应答非 0。理由：Binder 线程不能等引擎处理完再应答，否则违背 ARCH-DEC-024；应答 0 之后仍被丢弃只可能发生在超时事件已排在前面的时候，此时触发方已拿到 1600021。

### 7.3 三种竞争，先到者生效

所有事件都投递到 runner 串行队列后按到达顺序处理，不存在真正的并发。

| 谁先到 | 结果 |
|---|---|
| 应用的回传 | 结果码 0 成功；非 0 失败 1600010 |
| 处理时限或总时限到期 | 失败 1600021，之后的回传丢弃 |
| 应用进程死亡（断连） | 待回传阶段立即失败 1600010 |

### 7.4 终态处理

不论从哪条路径到终态，引擎按同一顺序做五件事；各路径差别只在结果码，以及第 3 步中连接是否还有效。

1. 从截止时刻表移除该操作的全部截止时刻；表空则停闹钟。
2. 已下发时使结果 proxy 失效，之后到达的回传拿到非 0 应答并被丢弃。
3. 按实际持有的三类租约各减一个引用。连接已死或没建成时移除条目；运行保障租约若曾取到也移除并上报"使用完毕"，不因 pid 已失效而跳过（ARCH-DEC-040）。
4. 移出在途表，打点。
5. 把完成通知交给**独立的回调队列**，由它调用触发方的回调。

**ARCH-DEC-034**：回调走独立队列 `ans_user_reply_cb`，与 IO 队列隔离，使一次慢的上报/落盘/加锁不会拖慢另一个操作回给触发方的结果。触发方进程已死时只打日志，操作照常走到终态。停服顺序：引擎 `Shutdown` → 排空回调队列 → 排空 IO 队列。

### 7.5 结果回调到触发方

沿用现有 `IAnsOperationCallback`，传内部结果码，映射见 2.5。客户端回调类要把内部码原样交给错误构造函数（ARCH-DEC-009），否则 `GetInnerErrMessage` 查不到行，消息为空。

---

## 8. 阶段五：收尾

**什么时候发生**：最后一个操作到终态，三类资源的引用计数都归零，各自开始计空闲时间。

```mermaid
sequenceDiagram
    participant X as 闹钟
    participant R as runner 队列
    participant O as IO 线程
    participant A as 元能力
    participant RS as 资源调度
    participant P as 电源管理
    X->>R: 连接空闲到期
    R->>R: 标记正在回收
    R->>O: ReleaseCall（失败最多重试 3 次，耗尽放弃）
    O->>A: ReleaseCall
    R->>R: 移除条目
    A-->>R: OnAbilityDisconnectDone 原因码 0（无条目，忽略）
    X->>R: 运行保障租约空闲到期
    R->>O: 异步提交使用完毕
    O->>RS: SA_STOP_APP
    R->>R: 提交后移除租约并删落盘记录（无送达确认，ARCH-DEC-045）
    X->>R: 防休眠租约空闲到期
    R->>O: UnLock
    O->>P: UnLock
```

三条规则：

- **三类资源各自独立计时**，到期先后不构成约束；空闲期内有新操作就取消回收。连接释放失败重试 3 次后放弃，条目照常移除，随之而来的断连回调没有对应条目，忽略。只有引擎自己发起的释放所引起的断连会被忽略，其余断连一律视为远端死亡或应用终止（ARCH-DEC-038）。
- **运行保障租约按"尽力上报"归还**（ARCH-DEC-045）：释放时先单向提交"使用完毕"，随后删落盘记录；提交丢失而服务仍在时最多残留一个标记，由下次启动对账补报。目标进程死亡时同样归还。
- **唤醒锁另有一条兜底**：加锁时带的超时到期自动解锁。服务停止时不等空闲到期，由 `OnStop` 同步清理（9.6）。

---

## 9. 服务进程停止或崩溃后的资源清理

### 9.1 三类资源的归宿

出租方在持有方进程死亡后的处理各不相同：

| 资源 | 出租方 | 持有方死亡后 | 是否泄漏 |
|---|---|---|---|
| 后台唤醒锁 | 电源管理 | 创建时给客户端对象挂了死亡回调，死亡即强制解锁；另有超时兜底 | 不泄漏 |
| Call 连接 | 元能力 | 连接回调对象上挂死亡回调，收到后经 `OnCallConnectDied` 移除 CallRecord；被拉起的应用留在后台属正常 | 不泄漏 |
| "开始使用"标记 | 资源调度 | 开源侧没有处理：`cgroup_sched_plugin` 只登记事件类型，分发表与 `DispatchOtherResource` 都没有它，事件只进闭源扩展库；服务端对普通上报没有按调用方的状态与死亡回调（只把调用方 uid/pid 放进 payload） | **可能泄漏** |

泄漏后果：目标进程在资源调度视角一直是"使用中"，不会被冻结，直到它自己退出，或者同一进程的下一次回复完整走完一轮"开始使用 → 使用完毕"。手表扩展订阅有同样暴露（窗口 10 s，返回值也不检查）；本特性若不做保护，窗口是一次操作加租约空闲保留，约 44 s（14 s 总时限 + 30 s 保留）。

### 9.2 三项措施

1. **优雅退出时归还**：`OnStop` 调 `Domain::StopAppOperationRunner()`，由共享 runner 同步完成（顺序见 9.6）。
2. **"开始使用"租约按安全协议使用**（9.3）。
3. **应用侧放弃**：经 proxy 回传时遇到服务已死亡应立即放弃重试，不等 `deadline`。

> ARCH-DEC-045 起"拉起前解冻"已移除：本特性不再使用 `SYNC_RES_TYPE_THAW_ONE_APP`，连接阶段不做任何资源调度上报；"开始使用"只在连接成功后上报。

### 9.3 "开始使用"租约的安全协议

**ARCH-DEC-040 / ARCH-DEC-045**：唤醒锁与 Call 连接由出租方的死亡回调清理，本特性不额外处理。运行保障租约按安全协议使用：先记后借、所有出口都还、启动对账；上报是尽力而为的单向提交，没有送达确认。

泄漏的本质是：资源调度上有我们的标记，而我们死了，没人去还。协议只保证一件事：

> 任何时刻，资源调度上可能有我们标记的进程，一定都在落盘记录里。

只要这条成立，重启后读一遍记录逐个去还就不会漏。靠的是**先记后借**与**启动对账**。每个崩溃点要么没事，要么"多还一次"：

| 崩溃发生在 | 落盘记录 | 资源调度标记 | 重启后对账 | 结果 |
|---|---|---|---|---|
| 落盘之前 | 无 | 无 | 无事 | 无泄漏 |
| 落盘之后、上报之前 | 有 | 无 | 多还一次 | 无泄漏 |
| 上报之后、操作进行中 | 有 | 有 | 还上 | 无泄漏 |
| 还了之后、删记录之前 | 有 | 无 | 多还一次 | 无泄漏 |

整个协议只依赖一条外部假设：**对一个没有标记的进程上报"使用完毕"是无害的，重复上报同理**。这条要向资源调度确认（OPEN-016）。

| 规则 | 做法 | 为什么 |
|---|---|---|
| 一 先记后借 | 记录写入持久化存储并确认成功后才上报"开始使用"；写入失败就不取这次租约，操作照常继续，只是没有保活 | 绝不能"没记下来就借"，否则崩溃后无人知道要去还 |
| 二 尽力上报 | "开始使用"用 `ResSchedClient::ReportData` 异步单向提交，不等结果；记录一直保留到释放或启动对账 | 与剪贴板、输入法、软总线一致；同步接口依赖闭源扩展注册同步表，产品形态可能不具备 |
| 三 提交后删记录 | 释放时先提交"使用完毕"，随后删记录；停服时提交后**保留**记录，交给下次启动对账 | 提交丢失而服务仍在时最多残留一个标记，由对账补还；反过来只是多还一次 |
| 四 所有出口都还 | 正常空闲到期、`OnStop`、目标进程死亡、启动对账，四条路都上报 | 扩展库按什么键存标记未知：按 pid 存则发给死 pid 无害，按 uid 存则不还就泄漏 |
| 五 启动后对账 | 读记录，经 appmgr 查进程，uid 与 pid 都匹配才上报"使用完毕"并删；进程不在直接删；该进程已有新的在途租约则跳过（不上报也不删），交给新租约自己的归还路径 | 兜住规则二、三里"提交丢失"的残留；跳过是为了不把新租约正在依赖的标记还掉 |

代价：上报是异步单向提交，成功与否不可知，只能依靠落盘记录与启动对账兜底；每轮措施仍多一次落盘 I/O。

挡不住的：资源调度扩展库自身的问题（pid 复用、不按进程死亡清理），与本协议无关；落盘记录本身损坏，极端情况，接受。

如果资源调度确认它会按调用方 pid 清理标记，规则一、五可以去掉，规则二到四仍值得保留（对优雅退出与启动对账有用）。前提是 OPEN-024 的异步上报确实被资源调度接受。

### 9.4 持久化（D9）

| 数据 | 位置 | 格式 | 变更 |
|---|---|---|---|
| 通知 | 通知 RDB | `NotificationRequest::ToJson` 的 JSON，新增 `replyButtons` 键，仅非空时写入 | 无 schema 变更 |
| 租约落盘记录 | 通知 RDB 键值表 | JSON 数组，键 `liveview_reply_lease`，经 `NotificationPreferences::SetKvToDb/GetKvFromDb` | 无 schema 变更，旧版本不认识该键，不受影响 |

```json
[{ "uid": 20020123, "pid": 4321, "bundleName": "com.example.app", "userId": 100 }]
```

只在租约从无到有时写入，归还后删除。落盘挂在服务启动完成且 appmgr 可用之后：`OnStart` 调 `Domain::StartAppOperationRunner(ports, std::make_shared<PreferencesLeaseStore>(USER_REPLY_LEASE_STORE_KEY))`，key 由入口定义，store 只做通用键值读写并注入 `services/domain/common`。

**读取失败必须与"键不存在"区分**：读失败保留记录、留给下次启动对账；store 未成功加载时，新租约保存要么先重读合并、要么拒绝覆盖，`RunAssuranceLease` 读失败时禁止新租约写入与停服保存（R1 LOGIC-005 / R2 LOGIC-008 的修复）。

### 9.5 启动对账

服务启动完成且 appmgr 可用后做一次，把崩溃前没来得及还的还掉。

```mermaid
sequenceDiagram
    participant S as 服务启动
    participant R as runner 队列
    participant O as IO 线程
    participant D as 通知 RDB
    participant G as appmgr
    participant RS as 资源调度
    S->>R: 投递对账任务，只做一次
    R->>O: 读落盘记录
    O->>D: 读取键值
    D-->>R: 记录列表（可能为空）
    loop 只处理这次读到的记录
        alt 该进程已有新的在途租约
            Note over R: 跳过，不上报也不删，由新租约的归还路径处理
        else 没有
            R->>O: 按 bundleName 与 userId 查进程
            alt uid 与 pid 都匹配
                R->>O: 异步提交 SA_STOP_APP，随后删记录
            else 进程不在或 uid/pid 不匹配
                Note over R: pid 可能已被复用，不上报，直接删记录
            else 查询失败
                Note over R: 保留记录，先按 5 s 间隔重试查询三次，仍失败则整轮 30 s 后再来
            end
        end
    end
    R->>R: 打点：对账条数、归还条数、丢弃条数、跳过条数
```

两点说明：

- 对账与新操作并行。服务重启后用户可能立刻再点回复，新操作会为同一进程重新取租约。对账只处理启动时读到的记录，并先查内存里有没有该进程的新租约，有就跳过，否则会把新租约正在依赖的标记还掉。两者都在 runner 串行队列上，检查不需加锁。
- 首轮对账只做一次；读盘失败或有记录查询失败时，按 30 s 间隔最多再重试 3 轮，仍不行的留给下一次启动。uid 与 pid 都匹配才上报，是防止 pid 已被别的进程复用。

### 9.6 优雅退出

`AdvancedNotificationServiceAbility::OnStop` 同步做完，顺序：

1. 在途操作以 FAILED 回调触发方；
2. 归还全部运行保障租约——一个 IO 任务逐个提交"使用完毕"，**记录全部保留给下次启动对账**（提交是单向的，没有确认，见 ARCH-DEC-045）；
3. 解锁唤醒锁；
4. 释放全部 Call 连接；
5. 取消重试、停止闹钟、清空截止时刻表。

提交"使用完毕"后再删记录的顺序与安全协议一致（提交是单向的，没有送达确认）。崩溃时来不及做：唤醒锁与 Call 连接由出租方死亡回调清理，运行保障租约靠落盘记录与启动对账。

闹钟若用时间服务的定时器实现，服务被杀后是否在时间服务里残留，工作区没有时间服务源码，列入上板检查；若用进程内延迟任务实现，进程死亡即消失。崩溃时触发方的 Promise 不会有结果，由 SDK 本地超时兜底。

---

## 10. 横切设计

### 10.1 权限

| 权限 | 类型 | 作用方 | 场景 |
|---|---|---|---|
| `ohos.permission.NOTIFICATION_CONTROLLER` | 系统权限 | 触发方 | 调用 `triggerUserReply`（OPEN-004） |
| `ohos.permission.ABILITY_BACKGROUND_COMMUNICATION` | 系统权限 | 通知服务进程 | AMS 校验 `StartAbilityByCall` 调用方 |
| `START_INVISIBLE_ABILITY`、`START_ABILITIES_FROM_BACKGROUND` | 系统权限 | 通知服务进程 | 目标未导出、从后台拉起时的检查 |
| `ohos.permission.REPORT_RESOURCE_SCHEDULE_EVENT` | 系统权限 | 通知服务进程 | 向资源调度上报"开始使用"、"使用完毕"（OPEN-031） |
| `ohos.permission.RUNNING_LOCK` | 普通权限 | 通知服务进程 | 创建并持有唤醒锁（native token 调用方直接放行） |
| `ohos.permission.INTERNET` | 普通权限 | 应用 | 应用自行声明，通知服务不代为申请 |
| 发布实况通知的既有权限 | 既有 | 发布应用 | 沿用现有校验，无新增 |

**校验**：时机在服务端入口，不依赖客户端；方式与 `DistributeOperationParamCheck` 相同（`VerifyNativeToken` 或 `IsSystemApp`，再 `CheckPermission`）；失败返回 202 或 201。数据面另有两道：目标 bundle 取自记录（4.3），proxy 回传的调用方 uid 必须等于目标应用 uid（7.1）。

**接口可见性**：`triggerUserReply` 与 `replyButtons` 沿用实况通知与订阅接口的惯例，属系统接口；对外声明在 SDK 仓标注，本仓不涉及。

**待核实**：`subfoundation_permission_desc.json` 把 `START_INVISIBLE_ABILITY`、`START_ABILITIES_FROM_BACKGROUND`、`REPORT_RESOURCE_SCHEDULE_EVENT` 登记在 3203 名下，把 `ABILITY_BACKGROUND_COMMUNICATION` 登记在同进程的 403 名下，本仓 `sa_profile/3203.json` 没有 `permission` 字段。通知服务依赖共享进程的权限并集，建议在 3203 名下补登记 `ABILITY_BACKGROUND_COMMUNICATION`；上板用 `hidumper` 核对 native token 实际包含的权限（OPEN-012、OPEN-031）。后台拉起另有"名单内 uid 的系统服务跳过后台拉起检查"的规则，通知服务 uid 是否在名单内也未核实。

### 10.2 参数校验与防御

| 参数 | 规则 | 失败 |
|---|---|---|
| `operationName` | 操作场景标识，非空且 ≤ 203 字节；服务端只接受受支持场景（当前 `com.ohos.liveview.userReply`）；不再下发给应用 | 401 |
| `hashcode` | 非空字符串，≤ 203 字节 | 401 |
| `operationInfo` | 必填对象；`actionName`、`userInput` 为可选字符串；`buttonIndex` 为整数、事实必填、越界或未传 401；`operationType` 不读取 | 401 |
| `replyButtons` | 见 2.2 | 401 |

引擎侧防御：proxy 回传消息长度不足或读取失败时按失败处理，不让异常外扩；策略给出的时限非正值或总时限小于各阶段之和时，按总时限截断。

### 10.3 日志与打点

| 节点 | 级别 | 内容 |
|---|---|---|
| 收到触发 | I | `hashcode`；解析成功后记录 `requestId`、按钮下标与目标 bundle/ability/uid（`operationName` 当前不落日志，避免与 `actionName` 一起放大日志量） |
| 复用 | I | 是否复用已有连接、是否复用已有租约 |
| 解析目标 | I/E | 匹配到的按钮下标；校验失败时打印原因 |
| 拉起 | I | 返回码 |
| 各阶段完成 | I | 阶段名、耗时、结果码 |
| 断连 | I | 原因码、当时是否有在途操作 |
| 超时与丢弃 | I | 在哪阶段超时；丢弃的是什么事件 |
| 重试 | I/W | 哪项措施、第几次、错误码；耗尽后是失败还是降级 |
| 调度控制上报 | I/W | 状态、目标 pid、引用计数 |
| 唤醒锁 | I/W | 加锁/解锁、是否确认持有、引用计数 |
| 终态 | I | `user reply hashcode ... finished with <code>` |

`userInput` 是用户内容，不写入日志。

**打点**：通道为 `NotificationAnalyticsUtil::ReportModifyEvent`（带流控的公共事件，不是 hisysevent）。新增分支 `EventBranchId::BRANCH_32`，场景沿用 `SCENE_8`（ARCH-DEC-012）；每次触发在得到最终结果时上报一次，同步失败由入口上报一次、终态由结果回调上报一次，`UserReplyService::Trigger` 同步失败时不调用结果回调，因此不会重复。协同/分享由闭源和 SystemUI 各自处理，ANS 不再上报拦截打点。API 调用直方图不新增（订阅侧现有接口都未接入）。

### 10.4 兼容性

| 通道 | 变更 | 兼容性 |
|---|---|---|
| Parcel：`NotificationLiveViewContent` | 尾部追加 `replyButtons` 与 `hasReplyButtons` | 不兼容旧版本发送方/接收方，见下 |
| Parcel：`NotificationOperationInfo` | 不变 | 兼容 |
| IPC：`IAnsManager` | 末尾追加方法 | 既有方法 transaction code 不变 |
| IPC：`IAnsOperationCallback` | 复用 | 不变 |
| JSON：`ToJson`/`FromJson` | 新增 `replyButtons` 键；未携带时不写，显式空数组写 `[]`，非空写数组 | 双向兼容 |
| Caller→Callee 消息 | 新约定 | 与现有跨端回复的三段字符串格式互不兼容，方法名不同，不会混用 |
| 数据库 | 新增一个键值表的键，无 schema 变更 | 旧版本不认识该键，不受影响；无迁移 |
| 构建依赖 | `ans_base` 新增 `ability_manager`、`app_manager`、`powermgr_client`、资源调度客户端依赖，并在 `libans_base.map` 登记适配器符号；领域层以源文件编进服务 so，不新建 so（OPEN-036） | 电源部件已在 `bundle.json`；分布式模块已在用；服务 so 已依赖 `ability_manager`、`app_manager` |

尾部追加字段不兼容旧版本发送方是本仓既有行为：实况内容嵌套在外层对象内部，读到尾部时后面还有外层字段，无法用剩余字节数判断版本（现有 `removeState`/`createPid` 同样如此）；SDK 与服务在同一次镜像升级中更新，不存在跨版本互通。

**回滚**：纯新增代码，在途表只在内存，租约另有一份落盘记录，回退版本即可；旧代码读取新版本写入的 JSON 不受影响，也不认识落盘记录的键。

### 10.5 性能

数值为估计值，非实测。

| 项 | 要求 |
|---|---|
| 并发 | 用户手动触发，并发极低；不设上限，不做限流 |
| 接口同步响应 | 不含拉起耗时，预期 < 100 ms |
| 端到端 | 应用已启动且回调立即回传 < 1 s；冷启动 1~3 s；异步处理取决于应用 |
| 资源占用 | 连接池与租约都有上限和空闲过期，不长期占用 |
| 数据量 | 下发数据为几个短字符串，长度沿用既有缓冲区上限 |

### 10.6 构建与可测性

- **基础库符号**：`libans_base.map` 是精确 mangled 白名单，新增适配器导出符号必须登记（vtable/typeinfo/VTT 已有通配）；领域层编进服务 so，不涉及符号表。
- **桩的缺口**：`MockAbilityManagerClient` 只替换了 `GetInstance`/`GetTopAbility`/`GetKioskStatus`，需补 `StartAbilityByCall` 与 `ReleaseCall`；定时器桩不会真正触发且恒返回 id 1（引擎改用假时钟"拨到 t"驱动，绕开限制）；appmgr 进程查询、资源调度上报、电源管理客户端用可注入接口的假实现覆盖。
- **手写桩**：改 IDL 后以编译错误兜底（2.3）。
- **模糊测试**：现有 fuzzer 已覆盖 `DistributeOperation`，新接口按同样方式补入口。
- **测试形态**：领域层只编自身源文件（不拖入整个服务层），用共享假实现 + 可拨动时钟，无 `sleep`。

---

## 11. 实现落点

### 11.1 目录与文件

```text
services/infrastructure/                              # 基础库 ans_base
  interfaces/{call,process_query,schedule_report,wake_lock}_adapter.h
  external_adapter/{ability,appmgr,ressched,powermgr}/src/*_impl.cpp

services/domain/common/
  include/{deadline_table,retrier,lease_manager,wake_lock_lease,
           run_assurance_lease,process_run_guard,call_connection_pool,
           domain_ports,json_dump}.h
  include/app_operation/{app_operation_types,app_operation_runner,
           app_operation_result_proxy,app_operation_ffrt_ports,
           app_operation_runner_holder}.h
  src/…（对应 .cpp）
  test/src/*_test.cpp                    # domain_common_test
  test/app_operation/src/app_operation_runner_test.cpp

services/domain/user_reply/
  include/{user_reply_service,user_reply_constants}.h
  src/user_reply_service.cpp
  test/user_reply_service_test.cpp

services/ans/
  src/live_view_user_reply/advanced_notification_service_user_reply.cpp   # 门面
  src/live_view_user_reply/live_view_user_reply_utils.cpp                 # 按钮数量读取
  include/lease_store/preferences_lease_store.h
  src/lease_store/preferences_lease_store.cpp
  src/advanced_notification_manager/advanced_notification_publish.cpp     # 分享开关透传/按钮上限兜底

frameworks/
  interfaces/inner_api/notification_live_view_content.h
  frameworks/ans/src/notification_live_view_content.cpp                   # Parcel/JSON
  frameworks/ans/IAnsManager.idl                                          # TriggerUserReply
  frameworks/ans/src/{notification_helper,notification_request}.cpp       # 转发 / 增量继承
  frameworks/core/src/ans_notification.cpp                                # IPC 客户端
  frameworks/core/common/src/ans_service_errors.cpp                       # 两个内部码
  frameworks/js/napi/src/{subscribe,user_reply_callback,common_convert_liveview}.cpp
  frameworks/ets/ani/src/{sts_subscribe,subscribe/ani_subscribe,
                           sts_notification_content,sts_timeout_scheduler}.cpp
  frameworks/ets/ets/{@ohos.notificationSubscribe.ets,notification/notificationContent.ets}
```

### 11.2 设计决策 → 代码落点

| 决策 | 落点 |
|---|---|
| ARCH-DEC-001 固定方法名（再次修订） | `UserReply::METHOD = "com.ohos.liveview.receiveUserReply"`（`user_reply_constants.h`）；消息为方法名 + 按钮 Want + 结果 proxy（`AppOperationRunner::DispatchMessage`），应用按自己 Want 的参数区分操作 |
| ARCH-DEC-008 按下标严格匹配 | `UserReplyService::PrepareRecord`，越界返回 401 |
| ARCH-DEC-006/009/027 身份字段取记录 | `PrepareRecord`：bundle/uid 来自 `NotificationRecord::bundleOption`，appIndex/userId 来自 `NotificationRequest`，wantAgent 只提供 ability/module |
| OPEN-023 目标进程 pid 的确定方式 | `ProcessRunGuard::QueryProcess`：连接建立后，appmgr 按 uid 唯一候选，否则 ability 管理器按 `ElementName + uid` |
| ARCH-DEC-020 单闹钟 + 截止时刻表 | `DeadlineTable`；引擎首个截止时刻启动失败返回 `ERR_ANS_INNER_REPLY_TIMER_FAILED` |
| ARCH-DEC-030 同步返回点 | `AdvancedNotificationService::TriggerUserReply` 在 IPC 返回前只做校验、主队列查记录与解析 Want、`Submit` 登记 |
| ARCH-DEC-021/036/038/039 连接池与租约 | `CallConnectionPool`（条目按目标键、引用计数、空闲 30 s、软上限 32 + LRU 淘汰）、`LeaseManager`（运行保障键为 uid+进程名，含"获取中/归还中"） |
| ARCH-DEC-026 拉起前解冻（已被 ARCH-DEC-045 取代） | 原 `StartConnectionFlow` → `QueryPid(PRE_START_THAW)` → `ReportThaw` 已删除；连接后 `EnsureRunLease` 仍在 |
| ARCH-DEC-040 安全协议 | `RunAssuranceLease::Acquire/Release/ForceRelease/Reconcile/Shutdown` |
| ARCH-DEC-032 建立中断连 | `OnDisconnectDone` 在 CONNECTING 态按原因码立即 FAILED / TIMEOUT |
| ARCH-DEC-025 异步下发 | 引擎 `SendToApp` 组消息，`CallAdapterImpl::SendToCallee`（`TF_ASYNC`，不读回包）只负责投递 |
| ARCH-DEC-033 迟到连接必须释放 | `OnConnectDone` 对无条目的连接调用 `ReleaseCall` |
| OPEN-025 建立中补发 | `ScheduleResend` 每 3 s 用新连接对象重发，直到连接时限 |
| ARCH-DEC-027 有界重试 | `Retrier`：等待走截止时刻表，不占线程 |
| ARCH-DEC-035 proxy 应答 | `AppOperationResultStub::OnRemoteRequest` 按是否终态应答，Binder 线程只投递 |
| ARCH-DEC-034 完成回调 | 独立回调队列（runner 的 `callbackQueue`），停服时先排空 |
| OPEN-022 SDK 本地超时 | NAPI `user_reply_callback.cpp` 的 `uv_timer`；ANI `StsTimeoutScheduler` + `AttachCurrentThread`，settle 时取消 |
| ARCH-DEC-009 内部码原样交给错误构造 | 两套绑定都不把结果改写成 1600001 |
| ARCH-DEC-028 1600001 两种内部码 | `ERR_ANS_INNER_REPLY_SCHEDULE_FAILED` / `ERR_ANS_INNER_REPLY_TIMER_FAILED`，映射表各一行 |
| ARCH-DEC-012 打点 | `BRANCH_32`，`SCENE_8`，每次触发在终态上报一次 |

### 11.3 与设计文档的主要差异

**分层与归属**

1. 执行引擎从 `services/domain/user_operation` 下沉到 `services/domain/common/app_operation`，由 `AppOperationRunnerHolder` 提供进程级共享实例；`Coordinator`/`Scenario`/`Runtime`/`Codec` 抽象不再保留。
2. 领域层拆成"可复用块 + 业务流程"：初版引擎 1800 行里只有约 450 行是用户操作业务，其余是连接池、租约、重试、定时这些与场景无关的机制，既不能单独测也难复用。抽成 `domain/common` 七个块共享一个 `DeadlineTable` 与一个 `Retrier`，`AppOperationRunner` 保持 600 行左右的执行流程。三条边界是抽象成立的关键：连接池只认识"条目/持有者"，用条目级事件通知流程，pid 查询在连接成功后由流程主动触发；租约管理器只管计数与等待，`ILeaseResource` 只管外部协议；借还协议（`RunAssuranceLease`）与"何时查 pid/持租约"（`ProcessRunGuard`）分开。
3. 拆开后修掉三处只有分开才看得清的问题：`REMOTE_DEAD` 时连接池先把死条目从键上摘下再通知发送者（否则重连会复用死条目）；租约请求绑定到发起它的条目（等租约期间连接死亡，结果不会发到未就绪的新条目上）；`ForceRelease` 不再丢弃排队中的获取者。行为上有意调整两处：尚未下发就遇连接死亡的操作统一重连一次（原为失败）；补发与连接超时竞争时被拒绝的补发连接对象立即释放。
4. 结果回传桩与共享入口归属 `domain/common/app_operation`，不在 `domain/user_reply`（设计 3.1 原写为后者）。

**线程与队列**

5. 总时限登记位置：`AppOperationRunner::Submit` 内部 `SyncSubmit(RegisterOperation)` 在 runner 队列登记，IPC 线程同步等待受理结果（非"IPC 线程自己登记"）。
6. `PendingWant::GetWant` 挪到 IPC 线程（`WantResolver` 端口），一次同步跨进程调用不占用服务所有通知操作的主队列。`OPEN-023` 原先在受理时向 BMS 查 `AbilityInfo.process` 推导进程名，该查询已删除，原因见第 9 条。
7. 完成回调从"交给 IO 线程"改为独立回调队列；停服顺序：引擎 `Shutdown` → 排空回调队列 → 排空 IO 队列。

**租约与持久化**

8. 租约落盘用 `NotificationPreferences::SetKvToDb/GetKvFromDb`，键 `liveview_reply_lease`，值为 JSON 数组，无 schema 变更；`PreferencesLeaseStore` 由服务入口创建并注入 `AppOperationRunnerHolder`，store 本身不含业务 key。
9. 目标进程不再靠进程名推导：stage 模型的 `AbilityInfo.process` 通常为空，声明了也只是运行时进程名的后缀，按 `(uid, 进程名)` 在 appmgr 列表里精确匹配会失败，多进程应用的保活因此静默降级。现在每次取运行保障租约都重新解析 pid：优先由元能力按 `ElementName + uid + appIndex` 返回目标 Ability 的进程；元能力无记录时才回退到 appmgr 列表中唯一的同 uid/同 appIndex 进程，多候选不猜测；扩展进程查询仅作最后兜底。pid 缓存（`ProcessRunGuard::known_`，key 含 appIndex）只用于内存记录与失效清理，不再直接决定上报 pid；解析到不同 pid 时经 `AcquireLease` 的 `ForceRelease` 归还旧 pid 标记并重新上报 `SA_START_APP`。
10. 停服时提交归还：`RunAssuranceLease::Shutdown` 在一个 IO 任务里逐个提交 `SA_STOP_APP`，记录**全部保留**给下次启动对账（异步提交没有送达确认，ARCH-DEC-045）。

**策略与接口精简**

11. `TimeoutPolicy::connectReuseMs`（OPEN-021 已取消）与 `OperationRequest::requiredResources`（由 `keepRunning`/`preventSuspend` 隐含）两个引擎从不读取的字段已删除；业务终态只返回 `AppOperationResult`，由 `UserReplyService` 映射为 `ErrCode`；不再复制整份请求快照，不再为取 hashcode 重新解析 JSON。
12. `promotePriority` 从 `KeepAlivePolicy` 挪到 `OperationRequest.call`（`Infra::CallOptions`，与 `silent`、`visible` 并列）：它是"怎么拉起"的场景决策，由场景填、引擎转交、适配器原样执行，适配器不内置默认策略。
13. 连接池容量定为软上限 32，全被持有时允许超限并打日志。适配器去业务化：接口提平到 `interfaces/`，实现按外部模块分目录，四个 `.cpp` 结构一致；Call 适配器补三处生命周期处理（未建连即释放的连接不再悬挂 record、AMS 调用移出互斥锁、适配器销毁后迟到回调自行 `ReleaseCall`，不再 use-after-free）。

**接口与 SDK**

14. `operationType` 暂不透传（ARCH-DEC-013 修订）：JS 的 `operationType` 是点击类型，C++ 同名字段是操作种类枚举，且两套绑定转换规则不一致；新接口单独写转换，只取 `actionName`、`userInput`、`buttonIndex`。若将来确有需求，借用 `jumpType_` 承载或新增字段（两条 IPC 接口线上格式一起变）。
15. 长度上限：两套绑定均改为超长返回 401，不再静默截断（`operationName`/`hashcode`/`actionName` 203 字节、`userInput` 1027 字节）；`operationName` 的受支持场景集合只在服务端维护（`SUPPORTED_OPERATIONS`），SDK 与两套绑定仅校验形状，便于后续复用接口按 `operationName` 区分场景。
16. ANI 本地超时从"每次调用一个 `std::thread` 睡 15 s"改为 header-only 的 `StsTimeoutScheduler`（进程级一个 ffrt 串行队列，每次调用一个延迟任务），`notification_ani_common` 显式加 `ffrt:libffrt` 依赖（此前经 `ability_runtime:runtime` 传递），无新增依赖。
17. 符号登记：四个适配器以 `extern "C"` 工厂导出（`CreateAnsCallAdapter` 等 4 个符号），避免手算 mangled 名；`libnotification_ani_common.map` 与 `libnotification_napi_common.map` 新增符号取自 `llvm-nm` 实际输出。
18. `AppOperationResultStub::OnOperationResult` 进程内直接调用等价于目标应用回传（远程一律经 `OnRemoteRequest` 校验 uid），单测借此驱动回传路径。

**行为细节**

19. 1600001 不重试：设计原写"引擎队列提交失败或闹钟启动失败各重试一次"，实现直接返回，经确认是有意取舍（这两类失败在当前进程状态下重试不会成功），设计已同步。
20. 实况在回复流程中结束：回复由用户点击触发，流程中实况变为 END 时继续完成这次回复，服务端不按实况状态拒绝，是否接受由应用决定（`CheckRecordReplyable` 有注释）。
21. 建立中阶段断连按原因码立即失败/超时，不等满连接时限。

### 11.4 服务侧边界

| 代码 | 职责 | 不做什么 |
|---|---|---|
| `AdvancedNotificationService::TriggerUserReply` | 参数/权限校验、注入 `RecordSource`/`WantResolver`/`RecordQueueRunner`/`ResultCallback`、同步失败 DFX | 不解析记录、不组消息体、不碰引擎/资源 |
| `PreferencesLeaseStore` | 服务层持久化，key `liveview_reply_lease`，JSON 数组 | 不持有 runner，不做业务判断 |
| `AdvancedNotificationServiceAbility` | `StartAppOperationRunner`/`StopAppOperationRunner` 生命周期 | 不知道业务类型 |
| `UserReplyService` | 业务组装、策略数值、结果映射 | 不持有引擎、队列、连接池、租约 |

校验顺序：

```text
CheckUserReplyParameters
  -> CheckUserReplyPermission
  -> UserReplyService::Trigger
       -> recordSource 在主服务队列上执行（查记录、选按钮、拷贝身份字段）
       -> wantResolver 在 IPC 线程执行
       -> runner->Submit（内部同步提交到 runner 队列）
```

### 11.5 新增同类业务的做法

不需要新增 engine、Coordinator、Scenario、Runtime 或 Codec：

```cpp
auto runner = GetAppOperationRunner();
AppOperationRequest request;
request.requestId = runner->AllocateRequestId();
request.target = ...;
request.method = ...;      // 方法名，应用的 callee.on 按它分发
request.body = ...;         // Parcelable，原样下发给应用（本特性是被点击按钮的 Want）
request.timeout = ...;      // AppOperationTimeoutPolicy
request.keepAlive = ...;    // AppOperationKeepAlivePolicy
request.call = ...;         // Infra::CallOptions
runner->Submit(request, [](int64_t, AppOperationResult r) {
    // 映射成该业务自己的错误码
});
```

业务只负责：记录解析、参数与目标校验、准备消息体、策略数值、结果映射。

---

## 12. 测试与验证

**分工**：单元测试覆盖内部状态机（连接池、租约、对账、重试与降级在端上不可见）；端到端只观察链路各端可见的现象，不要求开发新增 dump。

### 12.1 测试分层与当前用例

| 层 | Target / 文件 | 用例数（按 `HWTEST` 统计） | 覆盖 |
|---|---|---|---|
| 领域机制块 | `domain_common_test`（`services/domain/common/test/src/`） | 84（连接池 25、截止时刻表 10、租约 15、进程守护 8、重试 8、运行保障 13、唤醒锁 5） | 全部用共享假实现与可拨动时钟驱动，无 sleep |
| 执行引擎 | `app_operation_runner_test`（`.../test/app_operation/src/`） | 33 | 正常闭环、应用拒绝、处理超时、连接超时与迟到连接释放、总时限约束等待阶段、拉起失败重试/耗尽、连接复用、租约过期重新标记、下发后断连、未下发前断连重连、发送失败重连、唤醒锁降级/丢失重取、查 pid 失败不取租约、进程筛选、冷启动前后进程列表变化、调用选项透传、落盘失败不取租约、闹钟首次失败/后续恢复、重复回传、proxy 拒绝非目标 uid、停服清理/记录保留、对账跳过活租约、同一瞬间到期、空消息体或空方法名被拒绝 |
| 业务组装 | `user_reply_service_test`（`services/domain/user_reply/test/`） | 6 | 记录/按钮/Want 校验、下发的消息体、结果映射、提交错误码映射 |
| 数据模型 | `frameworks/ans/test/unittest/notification_live_view_content_test.cpp`、`notification_request_test.cpp` | — | 写入侧上限、Parcel 往返、JSON 往返与缺省、增量继承与替换 |
| 服务入口 | `advanced_notification_user_reply_test.cpp` | 13 | 401（`operationName` 空/未知/超长、空 `hashcode`、空 callback、null info、三类超长）、202、201、1600007、1600010；Want 解析不在记录队列上执行 |
| 模糊测试 | `ansmanagerstub*`、`notificationhelper` fuzzer | — | 新增 `TriggerUserReply` 入口 |

**关键覆盖点（节选）**

- 正常：1/3 个按钮的发布与订阅一致；立即回传与异步回传；`operationName` 为空或未知 401 且不拉起；增量更新不带按钮仍能读到原按钮；连续触发第二次复用连接；两个相同在途请求各自独立、复用同一连接；连接空闲到期 `ReleaseCall`；运行保障与连接同到期后再次触发时重新标记并重新建连；租约复用到期时刻顺延；灭屏触发不休眠；在途期间再次触发不重复上报；目标进程死亡移除租约并上报；`OnStop` 全量清理并保留记录；同一瞬间多个截止时刻一次处理；多余唤醒无害；闹钟重设失败由下一个事件恢复。
- 异常：202/201/401；1600007/1600010 且不拉起；目标 Want 不合规 1600010；连接时限到期（冷启动失败/建立中死亡/被缓存不回放）1600021；应用对象为空兜底释放；迟到连接立即释放；异步下发遇连接已死重连后重发；应用未注册/回调异常等处理超时；回传非 0 1600010；拉起可重试失败重试后成功/仍失败/不可重试；查 pid 连续失败降级；落盘失败；释放连接连续失败；唤醒锁连续失败；重复回传只采纳第一次；非目标应用调用 proxy 被拒；多个连接回调只用一个；对账的匹配/不匹配/跳过。
- 边界：4 个按钮被拒/被截断；`buttonIndex` 越界或未传 401；总时限小于各阶段之和；终态后事件丢弃；电源管理重启后重新加锁；Parcel 超 3 个截断；JSON 往返与缺键。

### 12.2 验证方法

- 单测 target 定义在 `services/domain/common/test/BUILD.gn`、`services/domain/user_reply/test/BUILD.gn`、`services/ans/test/unittest/BUILD.gn`，由 `services/domain:unittest` 与 `test/BUILD.gn` 的 group 汇总。
- 领域层用适配器接口的假实现测试，不依赖链接期替换的桩。
- 下发数据用测试内的 `IRemoteObject` 桩截获 `MessageParcel`；proxy 回传用假的调用方身份验证 uid 校验。
- ARM 二进制无法在 x86 主机运行，需部署到设备经 hdc 执行。

**编译验证**（在 OpenHarmony 根目录执行）

```bash
./build.sh --product-name <product> --build-target distributed_notification_service
./build.sh --product-name <product> --build-target distributed_notification_service_unit_test
./build.sh --product-name <product> --build-target distributed_notification_service_fuzz_test
```

**兼容验证**：既有单测全部通过，重点 `notification_live_view_content_test.cpp`、`notification_operation_info_test.cpp` 与 `distributeOperation` 相关用例；旧版本读取新版本 JSON 的行为用单测模拟。

### 12.3 上板验证项

| 项 | 目的 | 来源 |
|---|---|---|
| 已冻结的普通应用进程，收到"系统服务拉起"事件后是否解冻 | 构造冻结后触发，观察连接耗时与冻结状态（本特性不再上报解冻事件，ARCH-DEC-045） | OPEN-014 |
| "开始使用"对普通应用进程是否生效、是否阻止被冻结 | 触发后让应用 14 s 不回传，观察期间是否被冻结 | OPEN-014 |
| 交回桩对象的超时告警是否计入应用冻屏指标 | 构造冻结后触发，查看冻屏事件 | OPEN-014 |
| 灭屏后唤醒锁是否阻止系统休眠 | 确认应用主线程能在灭屏后完成处理并回传 | 5.5 |
| 冷启动/前台/后台三种情况的连接耗时 | 校准各阶段阈值 | OPEN-007 |
| proxy 回传端到端通路 | 确认应用按约定能读到 proxy 并回传成功 | 7.1 |
| 异步发送在应用对象已死时的返回值 | "重连后重发"安全的前提 | 6.3 |
| 通知服务 native token 是否含所需权限 | `hidumper` 核对 | OPEN-012、031 |
| 异步提交"开始使用/使用完毕"是否被资源调度接受 | 触发后看资源调度日志与应答（接口无返回值，只能观察对端行为） | OPEN-024 |
| 对没有标记的进程上报"使用完毕"是否无害、多余上报是否影响其他系统服务 | 手动多报一次，观察目标进程状态 | OPEN-016（上线前必须确认） |
| 通知服务在 `SA_START_APP` 与 `SA_STOP_APP` 之间崩溃，资源调度是否按调用方 pid 清理 | 向资源调度确认或故障注入 | OPEN-016 |
| 闹钟若基于时间服务实现，服务被杀后是否残留定时器 | `kill` 后 dump 时间服务 | 9.6 |

### 12.4 端到端观察

回答一个问题：从链路各端看，这个特性工作时能看到什么、不工作时能看到什么。不设计用例，不观察通知服务内部状态。

**观察点**

| 端 | 能看见什么 |
|---|---|
| 触发方（SystemUI） | `onConsume` 里的 `replyButtons`；`triggerUserReply` 是同步抛错还是返回 Promise；Promise 最终 resolve/reject、`error.code`；从调用到出结果的耗时 |
| 发布应用 | 是否被拉起、是否被切到前台；是否收到回调、Want 的参数是否与被点击的按钮一致；回传是否成功 |
| 系统端 | 应用窗口是否被前置；灭屏后设备是否休眠；hilog 能否找到本次操作日志、日志中是否出现 `userInput` 内容 |

**环境**：ARM 设备，镜像含本仓最新代码，后台冻结策略为产品默认；发布应用为 Stage 模型、单实例、`onCreate` 注册回调，可切换"立即回传/延时回传/不回传/回传失败/不注册"；触发方为具备 `NOTIFICATION_CONTROLLER` 的系统应用，记录 Promise 结果、`error.code` 与耗时；另备一个普通应用用于验证"按钮指向其他应用"；测试前用 `hidumper` 核对通知服务进程权限。

| # | 场景 | 发布应用端 | 触发方端 | 系统端 |
|---|---|---|---|---|
| 1 | **基本闭环**：两个按钮，分别在前台/后台/未启动时点击 | 收到回调，Want 的参数与被点击的按钮一致；界面不被前置；回传成功；未启动时 `onCreate` 先于回调 | `onConsume` 读到两个按钮；三次都 resolve；未启动明显更慢 | 应用留在后台；hilog 能找到日志且不含 `userInput` |
| 2 | **异步处理**：延时数秒回传 | 回调立即返回，稍后回传 | resolve 发生在回传之后 | — |
| 3 | **应用已冻结** | 回调是否执行、何时执行 | 连接时限内 resolve，否则 1600021 | 是否被系统自然解冻（本特性不主动解冻） |
| 4 | **灭屏后触发** | 回调执行并回传 | resolve | 设备没有休眠；操作结束后恢复休眠 |
| 5 | **应用不配合**：a 不注册 / b 不回传 / c 回传失败 / d 中途结束进程 | — | a、b 约处理时限后 1600021；c 1600010；d 很快 1600010 | — |
| 6 | **请求被拒绝**：参数错误、非系统应用、无权限、通知不存在、无按钮、协同/分享通知、按钮指向别的应用 | 没有被拉起；其他应用也没有 | 同步 reject：401/202/201/1600007/1600010/1600010/1600010 | 没有前台切换 |
| 7 | **连续触发** | 收到两次回调，只被拉起一次 | 两个 Promise 各自 resolve | — |
| 8 | **服务重启** | 新操作正常收到回调 | 在途 Promise 一直挂起（已知现状），新操作 resolve | — |

场景 1、5、6 用动态与静态绑定各跑一遍，结果应一致，尤其错误码不能被改写成 1600001。

**不在这里观察**：连接池、租约、对账、重试降级、proxy 的 uid 校验（单测覆盖）；杀电源管理/资源调度、磁盘满、待机深层（单测用假实现模拟）；连续 100 次的 fd/线程/内存（压力测试）；按钮 JSON 往返与 Parcel 截断（单测）。

### 12.5 已执行与未执行的验证

| 项 | 结果 |
|---|---|
| 子系统编译 | 历史记录通过（x86 主机，产品 wukong100，0 warning）；2026-12-04 协议调整后 `distributed_notification_service`（`libans.z.so`）重新编译通过，0 warning |
| 单元测试编译 | 历史记录通过。2026-12-04 协议调整后，`app_operation_runner_test`、`domain_common_test`、`user_reply_service_test`、`advanced_notification_service_unit_test` 编译通过，0 warning；`distributed_notification_service_unit_test` 全量 target 本次未重新编译 |
| 模糊测试编译 | 历史记录通过；本次协议调整未改动 fuzzer 入口，未重新编译 |
| 设备运行（历史） | `app_operation_runner_test` 31/31、服务入口 `*UserReply*` 10/10、`notification_extension_test` 26/26、`ans_test` 198/200（2 个失败为既有 `SetPriorityDistributedFlagBit_*`，与本特性无关） |
| 当前单测运行 | **未执行**：ARM 二进制无法在 x86 主机运行，且无 hdc 设备 |
| 端到端联调（12.4）与上板专项（12.3） | **未执行**：需联调应用 |

上板历史过程中修复过 1 处真实回归（`Dump()` 对无按钮实况的输出被改变）和 4 处测试夹具/用例问题；引擎测试构建改为自包含（只编领域层源文件），不再拖入整个服务层。

> 历史设备用例对应领域层拆分前/迁移期的版本；当前 `domain_common_test` 已扩到 98 例、`app_operation_runner_test` 35 例、新增 `user_reply_service_test` 6 例，均未重新上板，不能据此认为当前工作区"全部场景已通过"。

---

## 13. 检视结论与修复记录

服务侧检视（`services/`）维度为功能/逻辑/架构；安全/性能/兼容性/DFX/规范/测试未纳入该轮结论。报告与修复记录见 `.codecheck/`。

### 13.1 R1/R2/R3 发现与闭环

| ID | 级别 | 问题 | 修复 |
|---|---|---|---|
| LOGIC-001 | P0 | 连接池 READY 复用预置 `ready=true`，`onReady` 永不回调，30 s 内第二次回复必超时 | 删除预置循环，统一由 `DeliverReady` 置位并回调 |
| LOGIC-002 | P1 | 重连时重复 `Hold` 运行保障租约并覆盖旧句柄，引用计数泄漏 | 已持有有效租约时直接下发，不再第二次 `Hold` |
| LOGIC-003 | P1 | `OnSendResult` 同步回调后销毁旧条目，误删新条目的键映射 | 新增 `EraseKeyMapping`，只在键表仍指向该条目时删除 |
| LOGIC-004 | P1 | 冷启动不清缓存 pid，`Hold` 用过期 pid 上报"开始使用" | `Invalidate` 在该进程无活租约时清空缓存；`Hold` 查不到 pid 时直接降级，不再使用旧 pid |
| LOGIC-005 | P1 | 租约记录读失败被当空，启动对账写空覆盖落盘记录 | `Load` 读失败/内容损坏返回 false，不再被当空；字段增加类型检查 |
| LOGIC-008 | P1 | 读失败后新租约保存仍会覆盖旧记录 | `GetKvFromDb` 区分缺失键与读失败；store 未成功加载时先重读合并或拒绝覆盖；`RunAssuranceLease` 读失败时禁止新租约写入与停服保存 |
| LOGIC-007 | P2 | 连接死亡按进程键 `ForceRelease` 误伤同进程其它操作 | `LeaseManager::ReleaseNow` + `ProcessRunGuard::Invalidate(process, handle)`，只释放本操作引用 |
| LOGIC-006 | P2 | JSON `dump()` 遇非法 UTF-8 抛出/中止 | 统一走 `error_handler_t::replace` |
| FUNC-002 | P2 | 服务入口单测缺失 | 新增 `advanced_notification_user_reply_test.cpp` |
| LOGIC-009/010 | P2 | 租约/runner 细节问题 | 已按报告建议修复 |
| FUNC-105 | — | 实况在回复流程中结束是否拒绝 | 确认预期行为：继续完成回复，不按实况状态拒绝，已写入边界场景 |
| FUNC-102 | — | 1600001 原设计"重试一次" | 确认有意取消，设计四处已同步 |
| ARCH-102 | — | 目标 Want 在主服务队列内同步 IPC | 改到 IPC 线程，经 `WantResolver` 端口隔离 |

**验证状态**：修复后 `domain_common_test`、`distributed_notification_service_unit_test` 与子系统曾编译通过；单测运行与设备验证因环境限制未执行。R2 复检结论 `conditional`（69/100），残留项已修，待编译上板后做 Round 3 复检。

### 13.2 复检确认未破坏的边界

`services/domain/*` 不引用 `services/ans`；服务层只通过 `UserReplyService`/`AppOperationRunnerHolder` 使用领域能力；执行机制内部的问题集中在 `services/domain/common` 与租约持久化，不是分层问题。

---

## 14. 风险与待办

### 14.1 技术风险

| 风险 | 等级 | 说明 | 应对 |
|---|---|---|---|
| 运行保障效果不确定 | 高 | 资源调度对"开始使用"的处理在闭源扩展库；该通道已有手表扩展、输入法等使用方，但都是扩展或系统进程，对普通应用进程没有先例；连接后上报能否阻止普通应用被冻结同样未知 | 上板验证（OPEN-014）；参数与资源调度对齐（OPEN-016） |
| 应用侧注册时序 | 高 | 冷启动时若 `callee.on` 晚于首条消息，本次失败 | 下发后不重发；约定在 `onCreate` 注册（2.4） |
| 目标正被别的应用拉起 | 中 | 请求被缓存到非 Call 启动上后永不回放，触发方要等满 12 s | 引擎侧补发（OPEN-025）；可另报元能力修复 |
| "开始使用"标记泄漏 | 中 | 三类资源里唯一没有出租方死亡回调的 | 安全协议与启动对账（9.3）；依赖"多余的使用完毕无害"（OPEN-016） |
| 应用未回传时无法区分原因 | 中 | 未注册方法、回调异常、未按约定回传，在服务端看来都是超时 | 联调覆盖；日志记录下发结果与断连事件 |
| 协议被误用 | 中 | 第二段不是 `Caller.call` 惯例中的应用自定义对象，而是原生序列化的 Want；结果完全依赖应用经 proxy 回传 | 示例代码、联调覆盖、与应用方对齐（OPEN-013） |
| ArkTS 侧读取 Want 需要原生代码 | 中 | 消息体按 `AAFwk::Want::Marshalling` 写入，本版本 ArkTS 没有对应的反序列化接口；应用若只在 ArkTS 回调里处理，读不出 Want，也就取不到其后的 proxy | 与应用方确认读取方式（OPEN-013） |
| 用户输入无法到达应用 | 中 | 消息里只有按钮的 Want，触发方传入的 `userInput` 不下发；需要用户输入的按钮（`replyButtons[i].userInput`）无法把输入交给应用 | 与应用方、SE 确认方案后再决定是否补充下发 |
| 唤醒锁副作用与丢失 | 中 | 持锁期间增加功耗；电源管理重启后锁丢失；框架层状态迁移仍发生 | 引用计数归零且空闲到期即释放；加锁带超时兜底；每次加锁前 `IsUsed()` 确认 |
| 通知服务进程权限 | 中 | AMS 要求 `ABILITY_BACKGROUND_COMMUNICATION`，配置登记在同进程 403 名下而非 3203 名下 | 现有跨端回复已走同一路径；上板核对（OPEN-012） |
| 基础库新增依赖与符号 | 低 | 四个适配器进 `ans_base`，新增依赖并需登记符号；领域层不能引用 `services/ans` 头文件 | 符号清单与依赖增量；OPEN-036 |
| 多用户与分身 | 低 | 目标 userId/appIndex 取自记录，连接池键含两者，与现有跨端回复不同 | OPEN-009/027 |
| 数量上限落点 | 低 | 读侧钳制不是保护手段，写入侧不截断会导致 Parcel 错位 | OPEN-035 |
| 协同/分享残留 | 低 | 协同由闭源统一处理，分享由 SystemUI 负责；ANS 不再做发布侧拦截 | 受理兜底：协同/分享副本拒绝回复 |

### 14.2 待决策与待外部输入

| 编号 | 事项 | 状态 | 当前实现 |
|---|---|---|---|
| OPEN-001 | 目标 callee Ability 的来源 | 待与 SE 确认 | 暂按按钮 wantAgent（A1），收敛在 `ResolveTarget` 一处 |
| OPEN-002 | 下发给应用的数据格式 | 已与应用方确定 | 方法名 `com.ohos.liveview.receiveUserReply`，之后是被点击按钮的 Want（自带序列化）和结果 proxy（ARCH-DEC-001 再次修订） |
| OPEN-013 | 应用侧协议对齐（proxy 回传、`deadline` 用法、"成功"含义） | 待外部输入 | 见 2.4 |
| OPEN-033 | C++ 对象未由 JS 提供的字段取值 | 待与 SE 对齐 | `operationType_` 设为 REPLY、`jumpType_` 为 -1，服务端不读 |
| OPEN-011 | 联调应用 | 待外部输入 | 未执行端到端联调 |
| OPEN-014 | 保活效果验证 | 待上板 | 见 12.3 |
| OPEN-016 | 调度控制上报参数对齐 + 安全协议依赖的两项确认 | 待资源调度确认 | 上报带 `processType`，不带 `bundleName`（包名白名单由 RSS 侧管控）；RSS 侧需在 `suspend_manager_config.json` 的 `control_process_type` 中放行 `normal`/`extension`；`extensionType`/`resourceFlags` 暂不带；"多余上报无害"未确认 |
| OPEN-015/007/017/019 | 各时限、重试参数、空闲保留时长 | 已决，数值待上板调优与 SE 确认 | 见 3.5、5.3、5.10、5.11 |
| OPEN-031/012 | 通知服务进程权限 | 按既有经验视为具备，上板核对保留 | 见 10.1 |

**已关闭的遗留问题**：`operationType` 透传（改"暂不透传"）；两套绑定 `operationInfo` 转换不一致（新接口不复用旧转换，缺陷单独上报）；取目标 Want 的位置（随 OPEN-001 收敛到一处）；payload 格式（已定为只下发按钮的 Want，OPEN-002 关闭）；唤醒锁空闲保留与超时的关系（OPEN-015 取 0，终态即释放）。

---

## 附录 A. 关键事实与代码依据

路径未注明仓的相对本仓根目录。

**本仓**

| 事实 | 依据 |
|---|---|
| 实况内容 Parcel 尾部是 `removeState` 与 `createPid` | `frameworks/ans/src/notification_live_view_content.cpp` |
| `IAnsManager.idl` 的 `TriggerUserReply` 追加在末尾 | `frameworks/ans/IAnsManager.idl` |
| 现有 `DistributeOperation` 在提交主队列前于 IPC 线程登记；`DistributeOperationParamCheck` 校验顺序是 hashCode、operationType、系统应用、权限 | `services/ans/src/distributed_manager/advanced_notification_distributed_manager_service.cpp`、`services/ans/src/notification_extension/notification_operation_service.cpp` |
| 通知记录查询在主服务队列上执行 | `services/ans/src/advanced_notification_manager/advanced_notification_query.cpp` |
| 现有跨端回复每次连接后立即释放，应用对象为空也先释放；回调不看 `resultCode`，只判断应用对象是否为空；下发同步发送三个字符串后立即释放连接 | `services/distributed/src/helper/distributed_operation_connection.cpp` |
| 现有跨端回复从按钮 WantAgent 取 Want 并在拉起前检查前台标志；无任何电源处理 | `services/distributed/src/soft_bus/distributed_operation_service.cpp` |
| 协同由本机 `IsCollaborationAllowed` 决定，已有"分享实况不允许协同"；返回不允许时不设置同步设备 | `services/ans/src/notification_smart_reminder/smart_reminder_center.cpp` |
| 实况分享标识是普通实况且 `extendInfo.isShared == 1`；发布入口把分享开关写进 `extendInfo` | `frameworks/ans/src/notification_request.cpp`、`services/ans/src/advanced_notification_manager/advanced_notification_publish.cpp`、`frameworks/core/common/src/ans_const_define.cpp` |
| 现有代码创建定时器后不检查启动结果 | `services/ans/src/advanced_notification_utils.cpp` |
| 错误消息按内部码从映射表取行，同一对外码可对应多行；NAPI 现有回调在构造错误对象前先把内部码转成对外码 | `frameworks/core/common/src/ans_service_errors.cpp`、`frameworks/js/napi/src/common_utils.cpp`、`frameworks/js/napi/src/distributed_operation_callback.cpp` |
| ArkTS 静态包装把 `distributeOperation` 的非零结果一律改写为 1600001 | `frameworks/ets/ets/@ohos.notificationSubscribe.ets` |
| JS 的 `OperationInfo` 有 4 个字段，C++ 的 `NotificationOperationInfo` 有 8 个；JS 的 `operationType` 在 C++ 对象里存放在 `jumpType_` | `interfaces/inner_api/notification_operation_info.h`、`frameworks/js/napi/src/subscribe/napi_subscribe.cpp`、`frameworks/ets/ani/src/sts_subscribe.cpp` |
| SDK 文档对 `operationType` 只列 0、1、32、33，未写哨兵 -1 | SDK 仓 `api/@ohos.notificationSubscribe.d.ts` |
| `NotificationActionButton::ToJson` 只有 icon、title、wantAgent、extras | `frameworks/ans/src/notification_action_button.cpp` |
| `AddActionButton` 在第 4 个拒绝；`ReadFromParcel` 读侧钳到 3 后只读 3 个 | `frameworks/ans/src/notification_request.cpp` |
| 基础库符号是精确白名单；`ans_base` 当前无元能力/电源/资源调度/appmgr 依赖；服务 so 已依赖 `ability_manager`、`app_manager`；`rdb_mgr_repo` 源文件已列入服务 so | `services/infrastructure/libans_base.map`、`services/infrastructure/BUILD.gn`、`services/ans/BUILD.gn` |
| 手表扩展订阅是"用时上报开始、用后延时上报结束"，无重试、不检查上报返回值 | `services/distributed/src/extension/extension_service_connection.cpp` |
| `OnStart` 创建共享 runner，`OnStop` 调 `StopAppOperationRunner` 同步清理 | `services/ans/src/advanced_notification_service_ability.cpp` |
| 通知服务字符串上限 204/1028，SDK 本地超时 15 s | `frameworks/core/common/include/ans_const_define.h` |

**元能力仓 `ability_runtime`**

| 事实 | 依据 |
|---|---|
| Call 通道单向，应用回传数据的唯一同步途径是回调返回值 | `frameworks/native/ability/native/ability_runtime/js_ui_ability.cpp` |
| `CalleeImpl` 以方法名为键存回调并重写 `onRemoteMessageRequest`；`Caller.call` 第二段写 Parcelable 并同步等回包 | `frameworks/ets/ets/application/Callee.ets`、`Caller.ets` |
| 释放连接不停掉应用；`ReleaseCall` 后 AMS 异步回原因码 0 的断连；对未建立的记录无效 | `services/abilitymgr/src/call_container.cpp`、`call_record.cpp` |
| 断连原因码：0 释放连接或应用对象死亡，1 应用自行终止 | 同上 |
| 应用被用户切到前台时没有回调 | `services/abilitymgr/include/ability_connect_callback_proxy.h` |
| 公开接口没有撤销拉起的方法；`GetPidByCallStub` 只允许资源调度调用 | `interfaces/inner_api/ability_manager/include/ability_manager_client.h` |
| 冷启动系统上限 10 s；AMS 冷启动超时只对预拉起的 Ability 通知调用方（断连、原因码 2）；普通 Call 冷启动无回调 | `services/abilitymgr/src/scene_board/ui_ability_lifecycle_manager.cpp`、`ui_ability_record.cpp`、`call_container.cpp` |
| Call 两段超时：加载 10 s；交回桩对象 2.5 s 告警、5 s 全超时，走应用冻结管理告警路径，不杀进程、不解冻、不通知调用方 | 同上、`services/appdfr/src/appfreeze_manager.cpp` |
| `StartAbilityByCall` 只区分记录已就绪/加载中/不存在，不看前后台；就绪时新增 CallRecord 并让主线程执行 `onCallRequest` | `ui_ability_lifecycle_manager.cpp`、`ability_record.cpp` |
| `CallRequest` 以 oneway 发送，进程冻结时事务排队 | `services/abilitymgr/src/ability_scheduler_proxy.cpp` |
| 目标启动中时新 Call 被缓存到那次启动并立即返回成功；非 Call 启动不回放、不通知 | `ui_ability_lifecycle_manager.cpp`、`call_container.cpp` |
| 终止或进程死亡时只通知已连接的 CallRecord | `call_container.cpp` |
| 冷启动后台启动、不进最近任务；10 s 超时只做清理 | `ui_ability_lifecycle_manager.cpp`、`call_container.cpp` |
| 多实例模式每次 Call 新建实例，单实例复用 | `ui_ability_lifecycle_manager.cpp` |
| 带 `PARAM_RESV_CALL_TO_FOREGROUND` 会切前台 | `ui_ability_lifecycle_manager.cpp` |
| 连接回调由 AMS 发起，`resultCode` 是 `launchMode`；桩/回调/记录为空时不回调；两个回调经 ffrt 异步投递，只带 element 与原因码 | `call_record.cpp` |
| 以连接对象为键取或建 CallRecord；同一对象已连接时再次 Call 立即回调，不再执行 `onCallRequest` | `ability_record.cpp` |
| 回放路径上 `promotePriority` 的 callerUid 是元能力自己的；标记挂在记录上，后到的"不带"的 Call 会清掉 | `ui_ability_lifecycle_manager.cpp`、`ability_record.cpp` |
| Call 的连接回调对象有死亡回调，经 `OnCallConnectDied` 清理 CallRecord | `call_container.cpp`、`ability_manager_service.cpp` |
| Call 要求 `ABILITY_BACKGROUND_COMMUNICATION`；名单内 uid 跳过后台拉起检查；不可见拉起检查只在目标不可见时需要权限 | `services/common/src/permission_verification.cpp`、`ability_manager_service.cpp` |
| `isSilent` 只影响管控与众测两个拦截器；锁屏拦截器只管首次解锁前 | `services/abilitymgr/src/interceptor/*` |
| by-call 目标校验：`type` 为 `page`，`launchType` 不为 `specified` | `ability_manager_service.cpp` |
| by-call 路径不解冻目标进程；普通 `StartAbility` 会同步上报 `SYNC_RES_TYPE_THAW_ONE_APP`（本特性不使用该事件） | `ability_manager_service.cpp`、`services/common/src/res_sched_util.cpp` |
| 被系统服务经 Call 拉起到后台，appmgr 不把这次进入后台通知资源调度；appmgr 查进程列表无权限校验 | `services/appmgr/src/app_state_observer_manager.cpp`、`app_mgr_service.cpp` |
| 元能力与 appmgr 在拉起期间不持有唤醒锁 | `services/abilitymgr/src/screen_lock/unlock_screen_manager.cpp` |
| 元能力没有临时保活接口 | `ability_manager_client.h`、`ability_manager_interface.h`、`app_mgr_client.h` |

**电源管理仓 `power_manager`**

| 事实 | 依据 |
|---|---|
| native token 调用方持锁不受权限限制；非 HAP 可用后台类型及其子类型；通用后台类型创建时映射为任务子类型 | `utils/permission/src/permission.cpp`、`services/native/src/power_mgr_service.cpp` |
| 超时规则：负数永久，0 改为 3000 ms，正数到期自动解锁，无最长上限 | `frameworks/native/running_lock.cpp`、`power_mgr_service.cpp` |
| 后台唤醒锁阻止内核休眠，但不阻止电源管理状态迁移 | `power_interface_impl.cpp`（驱动仓）、`power_state_machine.cpp` |
| 休眠时内核冻结所有用户态进程线程 | `kernel/linux/linux-6.6/kernel/power/process.c` |
| 待机深层时代理非豁免应用的唤醒锁，不代理 native 进程的 | `device_standby/plugins/strategy/src/running_lock_strategy.cpp` |
| 电源管理重启后客户端只重建记录，不重新加锁 | `frameworks/native/power_mgr_client.cpp`、`running_lock.cpp` |
| `RunningLock` 加解锁是同步 IPC，文件内无互斥 | `frameworks/native/running_lock.cpp` |
| 带超时加锁登记一次性定时器；再次加锁先注销旧定时器；显式解锁注销定时器 | `power_mgr_service.cpp`、`running_lock_timer_handler.cpp` |
| 创建时给客户端对象挂死亡回调，持有方死亡即强制解锁 | `services/native/src/runninglock/running_lock_mgr.cpp` |

**资源调度服务仓**

| 事实 | 依据 |
|---|---|
| 输入法用同一事件做冻结/解冻，只带 saId、saName、extensionType、pid、uid | `base/inputmethod/imf/services/src/freeze_manager.cpp` |
| 开源 `cgroup_sched_plugin` 只登记 `RES_TYPE_SA_CONTROL_APP_EVENT`，分发表与 `DispatchOtherResource` 都没有它，事件只进闭源扩展库 | `ressched/plugins/cgroup_sched_plugin/framework/sched_controller/sched_controller.cpp` |
| `SA_CONTROL_APP_EVENT` 与 `SYNC_RES_TYPE_THAW_ONE_APP` 都在 `SA_RES` 名单，native 调用方须持 `REPORT_RESOURCE_SCHEDULE_EVENT` | `ressched/services/resschedservice/src/res_sched_service.cpp` |
| 服务端对普通上报没有按调用方的状态与死亡回调，只把调用方 uid/pid 放进 payload | 同上 |
| 同步上报接口不限事件类型：同样的权限检查、同步投递给插件、返回结果值与应答（本特性改用异步 `ReportData`，不再使用同步上报） | 同上 |
| 异步 `ReportData` 返回 `void`，连不上/代理为空/未订阅时内部直接返回，IPC 结果不检查 | `ressched/interfaces/innerkits/ressched_client/src/res_sched_client.cpp` |
| 同步上报客户端接口是 `ResSchedJsonClient::ReportSyncEvent`；本特性使用异步的 `ResSchedClient::ReportData` | `ressched/interfaces/innerkits/ressched_client/include/res_sched_json_client.h` |
| 工作区没有处理 `RES_TYPE_SA_PULL_APP_IDENTIFIER` 的开源插件，只有事件类型定义与分发 | `res_type.h`、`res_sched_service.cpp` |

**其他**

| 事实 | 依据 |
|---|---|
| IPC 支持异步发送；本机同步 IPC 无单次调用超时，等待只被跨设备调用使用 | IPC 仓 `message_option.h`、`dbinder_base_invoker_interface.h` |
| `MessageParcel::WriteRemoteObject` 写的是 binder 句柄 | IPC 仓 `message_parcel.cpp` |
| `MessageSequence` 读写远端对象是公开接口，原生读取无前缀；`writeString/readString` 对应 `WriteString16/ReadString16`；`writeParcelable` 固定写一个 `int32` 有效标志 | SDK `api/@ohos.rpc.d.ts`、IPC 仓 `napi_message_sequence_{read,write}.cpp` |
| `ohos.permission.INTERNET` 是普通权限；后台网络策略无临时放行接口 | `permission_definitions.json`、`i_net_policy_service.h` |
| 能效资源只作用于调用方自身且须系统应用或 ServiceExtension；长时任务代申请是 uid 白名单；短时任务须进入后台 5 s 内申请、正常 3 分钟 | `bg_efficiency_resources_mgr.cpp`、`bg_continuous_task_mgr.cpp`、`bgtask_common.cpp` |
| `subfoundation` 权限描述把三项权限登记在 3203 名下、`ABILITY_BACKGROUND_COMMUNICATION` 登记在 403 名下；本仓 `sa_profile/3203.json` 无 `permission` 字段 | `subfoundation_permission_desc.json`、`sa_profile/3203.json` |

## 附录 B. 决策索引

**已定决策（ARCH-DEC）**

| 编号 | 决策 | 状态 | 章节 |
|---|---|---|---|
| 001 | 固定方法名 `com.ohos.liveview.receiveUserReply`，消息为方法名 + 按钮 Want + 结果 proxy，应用按自己 Want 的参数区分操作（再次修订） | 已确认 | 2.3 |
| 002 | `Promise<void>`，复用 `IAnsOperationCallback(int)` | 已确认 | 2.3 |
| 003 | 失败复用 1600010 与 1600021 | 已确认 | 2.3 |
| 004 | 不加特性开关 | 已确认 | 1.4 |
| 005 | 元能力仓不改 | 已确认 | 1.4 |
| 006 | sdk-js 声明不改 | 已确认 | 1.4 |
| 007 | 三层划分（基础库/领域/服务），领域再分机制与业务（修订） | 已确认 | 3.1 |
| 008 | `operationName` 作为单独 IDL 参数（修订） | 已确认 | 2.3 |
| 009 | 复用客户端回调类，内部码原样交给错误构造函数 | 自主闭环 | 2.3 |
| 010 | 终态后事件一律丢弃 | 自主闭环 | 3.4 |
| 011 | 实况更新时 `replyButtons` 继承旧值 | 自主闭环 | 2.2 |
| 012 | 打点新增 `BRANCH_32`，不新增 hisysevent | 自主闭环 | 10.3 |
| 013 | 不新增 `OperationType` 枚举值，`operationType` 暂不透传（修订） | 自主闭环 | 2.3 |
| 014 | IPC 形态为场景专用 `TriggerUserReply` | 已确认 | 2.3 |
| 015 | 保活手段：`promotePriority` + "开始使用"上报 | 已确认 | 5.4 |
| 016 | 在途相同请求不合并 | 已确认 | 5.2 |
| 017 | 结果经随请求下发的 proxy 回传，不新增对外接口 | 已确认 | 6.1 |
| 018 | 本期只实现 proxy 回传 | 自主闭环 | 6.1 |
| 019 | "成功"含义由应用回传时机决定 | 自主闭环 | 2.4 |
| 020 | 可注入接口 + 串行状态机，单闹钟 + 截止时刻表 | 自主闭环 | 4.6 |
| 021 | 连接池与资源租约：引用计数 + 空闲过期 | 自主闭环 | 5.2 |
| 022 | proxy 粒度每操作一个 | 自主闭环 | 7.1 |
| 023 | 应用回调返回值不使用 | 自主闭环 | 6.3 |
| 024 | IPC 在 IO 线程执行，引擎与 Binder 线程不执行 | 自主闭环 | 3.3 |
| 025 | 下发采用异步 IPC | 已确认 | 6.1 |
| 026 | 运行保障租约连接后取，拉起前用无状态解冻事件（已被 045 取代） | 已废弃 | 5.6 |
| 027 | 重试原则与分类 | 自主闭环 | 5.11 |
| 028 | 1600001 的两种原因各用一个内部码 | 自主闭环 | 2.3 |
| 029 | 通知服务持有一把后台唤醒锁 | 已确认 | 5.5 |
| 030 | 同步返回点：IPC 返回前只做登记 | 自主闭环 | 4.6 |
| 031 | 查通知在主服务队列，结果以快照交给引擎 | 自主闭环 | 4.5 |
| 032 | 待连接阶段断连按原因码区分 | 自主闭环 | 5.12 |
| 033 | 迟到的连接成功回调必须释放连接 | 自主闭环 | 5.12 |
| 034 | 完成通知走独立回调队列（修订） | 自主闭环 | 7.4 |
| 035 | proxy 应答按"是否已到终态" | 自主闭环 | 7.2 |
| 036 | 复用连接时直接用 `ProcessRunGuard` 缓存的 pid（修订） | 自主闭环 | 5.3 |
| 037 | 唤醒锁适配器保证串行 | 自主闭环 | 3.3 |
| 038 | 连接与断连回调按连接对象匹配 | 自主闭环 | 5.2 |
| 039 | 资源租约增加"获取中"状态，键是进程 | 自主闭环 | 5.6 |
| 040 | 服务进程死亡时的资源清理与租约安全协议 | 自主闭环 | 9.3 |
| 045 | 移除拉起前解冻（`SYNC_RES_TYPE_THAW_ONE_APP`），"开始使用"改为异步单向上报 | 自主闭环 | 9.3 |

**待决策（OPEN）**

| 编号 | 事项 | 状态 | 章节 |
|---|---|---|---|
| 001 | 目标 callee Ability 的来源 | 待 SE | 4.3 |
| 002 | 下发给 Callee 的数据格式 | 待应用方 | 6.2 |
| 003 | `operationName` 取值 | 已决：非空且 ≤ 203 字节；受支持场景由服务端维护（当前 `com.ohos.liveview.userReply`），SDK 与绑定只校验形状，未知值 401 | 2.3 |
| 004 | 触发方权限 | 已决：系统应用 + `NOTIFICATION_CONTROLLER` | 10.1 |
| 005 | 作用范围 | 已决：仅本机、仅后台 | 4.3 |
| 006 | 目标 bundle 安全校验 | 已决：bundle 取记录 owner | 4.3 |
| 007 | 分阶段超时阈值 | 已决：12/10/14 s，上板校准 | 5.10 |
| 008 | 按钮匹配顺序 | 已决：越界 401 | 4.3 |
| 009 | 多用户与分身的目标用户 | 已决：userId 取记录 | 4.3 |
| 010 | 业务场景 | 已决：SystemUI 实况卡片 | 1.3 |
| 011 | 联调应用 | 待外部输入 | 14.2 |
| 012 | 通知服务进程权限 | 已决：按既有经验，上板核对保留 | 10.1 |
| 013 | 应用侧协议对齐 | 待外部输入 | 2.4 |
| 014 | 保活效果验证 | 待上板 | 12.3 |
| 015 | 空闲保留时长 | 已决：30/30/0，复用顺延，待调优 | 5.3 |
| 016 | 调度控制上报参数对齐 | 待资源调度 | 5.6 |
| 017 | 重试参数与白名单 | 已决，待上板校准 | 5.11 |
| 018 | SDK 错误码描述方式 | 已决：方案 A | 2.3 |
| 019 | 唤醒锁超时 | 已决：30 s | 5.5 |
| 020 | 阶段定时器失败处理 | 已决：单闹钟 + 截止时刻表 | 4.6 |
| 021 | 时间预算归属 | 已决：截止时刻属连接池条目 | 5.3 |
| 022 | 进程死亡时触发方兜底 | 已决：SDK 本地超时 15 s | 4.6 |
| 023 | 目标进程 pid 确定方式 | 已决：连接建立后按 ability 查 pid（appmgr 按 uid，再由 ability 管理器按 ElementName） | 4.2、5.3 |
| 024 | 上报如何感知失败 | 已决：异步单向提交，不感知送达（ARCH-DEC-045） | 9.3 |
| 025 | 目标正被别的应用拉起 | 已决：方案 B，引擎侧补发 | 5.9 |
| 027 | 多实例目标是否拦截 | 已决：不拦截，appIndex 取记录 | 4.3 |
| 028 | IO 执行器形态与重试等待 | 已决：单线程串行队列 + 延迟任务 | 3.3 |
| 029 | 被拦截时是否弹框 | 已决：`isSilent=true` | 5.1 |
| 030 | 运行保障租约崩溃保护 | 已决：完整安全协议 | 9.3 |
| 031 | 是否持有 `REPORT_RESOURCE_SCHEDULE_EVENT` | 已决：按三方手表经验视为持有，上板核对 | 5.6 |
| 032 | 按钮 `userInput` 是否持久化 | 已决：接受现状 | 2.2 |
| 033 | C++ 对象未由 JS 提供的字段取值 | 待 SE | 2.3 |
| 034 | SDK 字符串长度上限 | 已决：沿用，超长 401 | 2.3 |
| 035 | `replyButtons` 数量上限由哪侧保证 | 已决：写入侧，静默处理 | 2.2 |
| 036 | 通用核心与外部模块封装的分层 | 已决：三层 | 3.1 |

## 附录 C. 相关模块清单

| 模块 | 路径 | 相关性 |
|---|---|---|
| 实况内容模型 | `interfaces/inner_api/notification_live_view_content.h`、`frameworks/ans/src/notification_live_view_content.cpp` | 新增 `replyButtons` |
| 实况更新合并 | `frameworks/ans/src/notification_request.cpp`（`IncrementalUpdateLiveview`） | 继承按钮 |
| 操作信息 | `interfaces/inner_api/notification_operation_info.h`、`frameworks/ans/src/notification_operation_info.cpp` | 不改动，`hashcode` 经它传递 |
| IPC 定义 | `frameworks/ans/IAnsManager.idl`、`IAnsOperationCallback.idl` | 新增方法；回调复用 |
| 客户端 | `frameworks/core/src/ans_notification.cpp`、`frameworks/ans/src/notification_helper.cpp` | 新增转发 |
| ArkTS 动态绑定 | `frameworks/js/napi/src/subscribe/`、`subscribe.cpp`、`user_reply_callback.cpp`、`common_convert_liveview.cpp`、`init_module.cpp` | 新增接口、字段读写、本地超时 |
| ArkTS 静态绑定 | `frameworks/ets/ets/notification/notificationContent.ets`、`frameworks/ets/ets/@ohos.notificationSubscribe.ets`、`frameworks/ets/ani/src/{sts_subscribe,subscribe/ani_subscribe,sts_notification_content,sts_timeout_scheduler}.cpp` | 同上 |
| ANI 符号表 | `frameworks/ets/ani/libnotification_ani_common.map` | 新增 STS 辅助函数符号 |
| 基础设施 | `services/infrastructure`（`ans_base`）、`BUILD.gn`、`libans_base.map` | 四个适配器、依赖与符号登记 |
| 领域机制 | `services/domain/common` | 七个块 + `app_operation` |
| 领域业务 | `services/domain/user_reply` | 业务组装与常量 |
| 服务端入口 | `services/ans/src/live_view_user_reply/`、`advanced_notification_service.h` | 门面与拦截工具 |
| 租约持久化 | `services/ans/include/lease_store/`、`src/lease_store/` | 通用键值 store |
| 按钮上限兜底 / 分享开关透传 | `services/ans/src/advanced_notification_manager/advanced_notification_publish.cpp` | `CheckNotificationRequest`、`LIVE_VIEW_SHARE_FUNC_SWITCH_KEY` |
| 打点 | `services/ans/include/notification_analytics_util.h` | 新增分支 |
| 保活参照 | `services/distributed/src/extension/extension_service_connection.cpp` | 手表扩展订阅做法 |
| 现有 Native Call 用法 | `services/distributed/src/helper/ability_manager_helper.cpp`、`distributed_operation_connection.cpp` | 连接池参照 |
| 重试先例 | `services/reminder/src/reminder_data_manager_inner.cpp` | 固定间隔重试 |
| 唤醒锁接口 | 电源管理仓 `interfaces/inner_api/native/include/{power_mgr_client,running_lock}.h` | 防休眠租约 |
| 错误码映射 | `frameworks/core/common/include/ans_service_errors.h`、`src/ans_service_errors.cpp` | 两个内部码 + 两行映射 |
| 手写桩 | `tools/test/mock/mock_ans_manager_stub.h`、`frameworks/core/test/unittest/mock/mock_ans_manager_proxy.h`、`ans_notification_branch_test.cpp` | 需补新方法 |
| 元能力：SA 重载 / Callee 协议 / 连接回调接口 | 元能力仓 `ability_manager_client.h`、`frameworks/ets/ets/application/Callee.ets`、`ability_connect_callback_interface.h` | 调用的接口与协议 |
