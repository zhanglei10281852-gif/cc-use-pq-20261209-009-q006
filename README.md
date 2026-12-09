# Venue Trace 演出慢帧取证

Venue Trace 从场馆自有播放器的本地轨迹还原慢帧。分析时只读取轨迹及其构件符号清单。原生验收使用自建彩排播放器，在实际执行时发出相同格式的记录。

## 运行环境

使用 Node.js 22.23.4 和 npm 10.9.9。运行和 JavaScript 测试只使用 Node 内置模块。原生验收在 Linux 上使用支持 C17 的 GCC 和 GNU binutils。

```sh
npm test
npm run build
npm run acceptance
node bin/venue-trace.mjs --help
```

## 调查播放停顿

向 `analyze` 提供轨迹和清单，默认输出 JSON。使用 `--out` 可以封存报告。同一个目标路径再次收到相同证据时返回 `unchanged`，遇到不同证据时报冲突。封存应使用支持硬链接的本地文件系统。

用 `show` 筛选与半开纳秒区间相交的帧，可同时按逻辑进程、线程和裁定筛选。查询保留完整帧。不同运行的时钟各自独立。对照要求场景、工况和逻辑进程、线程、帧标识可匹配。新增、缺失、未完结和预算变动分别呈现。有未知时间的匹配帧提供时长变化和覆盖变化，证据完整时也提供符号耗时和空闲时间的变化。

用 `timeline` 按记录顺序分页检查原始轨迹，函数地址以事件当时的映射解析。按线程筛选时仍可看到相应进程的映射和全局丢失。用 `verify` 将报告与原始轨迹及清单一起重放核验。用 `explain` 指定帧时，可以回查真实开闭边界和支撑归因的装载记录。报告用 SHA-256 保护可重放内容的完整性，记录器与符号清单由运营方验证来源。

## 对外取证包与受限对照

面向外部插件维护商的材料走独立的对外子系统：馆内保留原始轨迹、清单、绝对地址、构件名与清单标识；维护商只收到**对外取证包**（`venue-external/1`）和预先线下持有的**核验凭据**（`venue-credential/1`，32 字节随机密钥），在离线环境中用 Node 内置模块完成 `verify` 与 `compare`。

### 馆内签发授权并导出

```sh
# 1) 生成核验凭据；该文件经带外渠道交给维护商，内容不得进入对外包
node bin/venue-trace.mjs mint-credential vendor.cred.json
# 2) 生成馆内授权范围（grant，venue-grant/1）；--all 表示放行报告内全部帧与符号，
#    但对外标识仍然是按本授权派生的匿名句柄
node bin/venue-trace.mjs mint-grant scope.json --credential vendor.cred.json \
  --label acme-review --all
# 3) 既有内部封存报告 + 授权 -> 对外包
node bin/venue-trace.mjs analyze capture.vtr manifest.json --out case.bundle.json
node bin/venue-trace.mjs export case.bundle.json scope.json --out case.external.json
```

授权文件是馆内工件，策略字段为：

- `grantId`：授权范围标识（`grnt_<hex>`），写入对外包；不同授权范围使用不同命名空间。
- `credential` / `credentialId`：与维护商凭据同一密钥及其公开编号。
- `policy.frames`：允许披露的帧坐标 `[{pid, thread, id}]` 显式清单，或 `"*"` 放行全部。
- `policy.symbols`：允许对照的符号身份 `[{buildId, offset}]`（即内部符号键 `buildId:offset` 的两半）、`"*"` 或省略（放行已放行帧中的全部符号）；`[]` 表示只给帧级耗时、不给符号句柄。
- `policy.revealNames`：默认 `false`，对外包只含 `vf_<32hex>` 帧句柄与 `vs_<32hex>` 符号句柄，`routineName/componentName` 为 `null`；设为 `true` 时才把授权构件/例程的真实名称作为标签放入包中。

导出是纯函数式确定性投影：相同内部报告与同一 grant 重复导出得到逐字节相同的包与标签。包体用凭据派生的 HMAC-SHA256 密钥对规范化签名；公开句柄由 `HMAC(凭据派生密钥, grantId + 内部坐标/符号键)` 截断生成，因此同一馆内帧/符号在同一授权内跨运行获得稳定句柄，而在两个不同授权范围（即使共用同一凭据）下得到互不相同、无法直接关联的句柄。包内只含相对耗时结论（时长、预算、空闲、未知及原因桶、已授权符号纳秒与 `withheldSymbolNs` 未授权符号合计），不含绝对地址、装载范围、偏移、buildId、构件名、映像 ID、运行 ID 或清单哈希。

### 维护商离线核验与对照

```sh
node bin/venue-trace.mjs verify case.external.json vendor.cred.json
node bin/venue-trace.mjs show case.external.json --verdict attributed \
  --credential vendor.cred.json
# 同一授权范围下的两份包（如彩排正常段与慢帧段）
node bin/venue-trace.mjs compare normal.external.json slow.external.json \
  vendor.cred.json
```

`verify` 先用凭据校验 HMAC 标签（错误凭据或篡改返回 `EXTERNAL_AUTH_FAILED`），再复核披露帧的时间桶守恒与裁定一致性。`compare` 仅在同一 `grantId` 内按公开句柄匹配：

- 双方都披露的帧给出可证实的 `durationDeltaNs` 与 `idle/unknown` 差；双方都披露的符号给出 `observed` 的 `deltaNs`。
- 仅一方披露的帧/符号标记为 `unverifiable`，原因为 `frame-not-disclosed` 或 `symbol-not-disclosed`，差值为 `null`；这表示“未披露/证据不全，无法查证”，绝不会被写成 `added`/`missing`、相同或无变化。
- 证据不完整（未完结或存在未知时间）的匹配帧为 `partial-evidence`/`incomplete`：帧级耗时差仍作为已观察差异给出，符号层逐项标注可否查证；`symbolCoverage` 为 `full` 或 `policy-partial`，后者配合 `withheldSymbolDeltaNs` 表示授权策略保留了未放行符号的合计时间。
- 两个不同授权范围的包并排对照时 `scope.sameGrant=false`，所有并集句柄返回 `unverifiable/cross-scope` 且不产生任何差值；跨范围对照可分别提供两份凭据：

```sh
node bin/venue-trace.mjs compare a.external.json b.external.json \
  cred-a.json cred-b.json
```

`verify`、`compare`、`show`、`explain` 四个通用子命令会自动识别 `venue-external/1` 包；也可使用显式别名 `verify-external`（`xverify`）、`compare-external`（`xcompare`）、`explain-external`（`xexplain`）、`export-external`、`issue-credential`。

### 馆内用原始轨迹回查对外包

```sh
node bin/venue-trace.mjs explain-external case.external.json capture.vtr \
  manifest.json --grant scope.json
# 等价的自动识别写法：
node bin/venue-trace.mjs explain case.external.json capture.vtr manifest.json \
  --grant scope.json
```

该馆内命令用 grant 凭据验签交付包，再用原始轨迹与清单重新回放并按同一 grant 重建投影，逐字节比对后才输出每个公开结论的对应证词：公开帧句柄 → 内部 `pid/thread/frame id`、开/闭边界记录、相交缺口；公开符号句柄 → 完整内部符号键、映像 `id/name/buildId`、相对偏移与大小、累计纳秒、支撑它的装载记录（记录序号、当时时间、进程、映像、**绝对基址与长度**、对应卸载记录）以及清单中的符号定义。同名例程来自不同构件时，因其 HMAC 输入包含各自 `buildId:offset`，对外句柄不同，馆内回查会分别列出各自的真实装卸与符号证词。包与维护商可见输出中不出现这些馆内标识；馆内 `explain-external` 输出按设计保留它们。

## 轨迹格式

二进制整数均为无符号小端序。32 字节头依次为 ASCII `VTR1`、uint16 版本（1）、uint16 头长度（32）、uint64 正整数运行 ID、uint32 声明的物理记录数、12 个保留零字节。截断前的完整记录可以读出，超出声明的内容和不合法的完整记录会报错。

每条记录 48 字节，依次为 uint8 事件类型、3 个保留零字节、uint32 序号、uint64 单调纳秒、uint32 进程、uint32 线程和 3 个 uint64 载荷。

| 事件 | 类型值 | 范围 | 载荷 a、b、c |
| --- | --- | --- | --- |
| 装载映像 | 1 | 进程，线程填 0 | 映像 ID、基址、长度 |
| 卸载映像 | 2 | 进程，线程填 0 | 映像 ID、基址、0 |
| 进入函数 | 3 | 线程 | 绝对指令地址、0、0 |
| 返回函数 | 4 | 线程 | 当时的入口地址、0、0 |
| 打开帧 | 5 | 线程 | 帧 ID、纳秒预算、0 |
| 关闭帧 | 6 | 线程 | 帧 ID、0、0 |
| 栈重置 | 7 | 线程 | 0、0、0 |

序号从 1 起严格递增，允许缺号。时间单调不减。同一进程和线程下帧 ID 严格递增。两个打开事件重叠时，较早的帧以未完结状态收录。地址使用半开区间，活动调用保留它在进入时观察到的归属。记录缺口使当前地址视图和线程栈失去可信度。记录器可以在重新提供装载事件并确认空栈后恢复可信观察。恢复以前的未知时间仍在原帧中保留。无缺口的捕获从空的被观测调用栈开始。

UTF-8 清单包含 `format`（`venue-manifest/1`）、`run`（十进制字符串）、`scenario`、`profile`、`captureSha256`（小写十六进制）和 `images`。映像提供 `id`、`name`、`buildId`（64 位小写十六进制文本）和 `symbols`。符号有 `offset`、`size` 和 `name`，地址和长度使用不带前缀的规范小写十六进制编码。符号范围相对于装载基址。对照以构件身份和偏移区分符号。

帧时长由栈顶时间、空闲时间和未知时间组成。帧超过预算且首位符号即使考虑全部未知时间仍领先其他符号和空闲时间时，可以给出确定归因。无法确定时在报告中保留各项已观察时间。未完结的帧报告截至最近可用边界的观察。正负纳秒差在 JSON 中均使用十进制字符串。
