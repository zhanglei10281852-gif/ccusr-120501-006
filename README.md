# 临时分发点交接

站内库管、车载交换点和现场手持设备记录分发承诺与实物交付。

设备与场地参数见 `fixtures/`，通信报文及时间、容量单位见 `protocol.md`。内容、地点和分发记录均为本地合成资料。

运行环境为 Python 3.11（`relayops` 仅用标准库；既有 `compat/` 读端通过 `openssl` 校验 Ed25519，包内另含纯 Python 实现，二者已交叉验证）。

本地校验记录和数据格式，运行 `python -m unittest discover -s tests -v`。

## 多端打通实现 `relayops/`

在既有夹具与四个独立读端（`compat/`）之上，新增了一套可运行的 Python 中继作业系统，把**车载短程中继、站端库房、现场手持端、箱体设备**接到同一条可核验业务链上。它不是重放清单：外勤提交的是可申请、可变更、可核验实收的业务，所有结论都带证据链并落盘到 `state/`（gitignore）。

### 运行

```bash
# 端到端联调（约 2-4 秒，含真实 loopback HTTP 会合与 compat 子进程）
python run_drill.py            # 等价于 python -m relayops drill
python -m relayops drill --quiet
python -m relayops verify      # 只校验夹具/签名/既有读端
python -m unittest discover -s tests -v
```

联调通过时输出 `92/92 通过`，并写出：

- `state/drill-report.md` / `drill-report.json`：9 幕、92 项检查及证据；
- `state/next-route-plan.json`：从合法来件安排的下一趟路径、各柜台可兑现份额、容量核算与需现场核查箱体；
- `state/box-reconciliation.json`：光电门/近场/RFID/换箱核对快照；
- `state/onboard-offline-receipt.json(.sig)`：车载只读端回单（含原包摘要与签件证据，独立设备可复验）；
- `state/clinic-followup.srl`、`state/ridge-delivery.srl`、`state/tent4-receipt-before-change.*`、`state/tent4-receipt-after-change.*`：新写的 CRC 介质与批号变更前后两张柜台回单，均能被 `compat/warehouse_receipt.py` 等既有读端读取/验签；
- `state/new-route/`：新车 `truck-9` 新线路的签名票、两跳 HTTP 接收介质、柜台交付/保管凭证；
- `state/trust-anchors.json`：本轮运行时设备公钥（夹具签发方仍为 `fixtures/field-issuer.pub`）。

### 模块地图

| 需求事实 | 模块 |
| --- | --- |
| 手持端 `0x5945` 独立 CRC 分片帧、乱序/重复/坏帧、启动号与报文号复用、完整报文持久化 | `relayops/codecs/frames.py` |
| 近场 `counter/boot/scan/tag/crate_index/mode` 15B+CRC 记录（入箱/拆出/取走） | `relayops/codecs/platen.py` |
| 旧中继 `0x4489` 冷恢复介质、代次匹配与范围过滤 | `relayops/codecs/coldmedia.py` |
| 库房旧 `.srl`（R/X/B/T + 行尾 CRC32）读写 | `relayops/codecs/srl.py` |
| Ed25519 纯标准库签/验（RFC 8032），与 OpenSSL 双向互通 | `relayops/crypto_ed25519.py` |
| 版本化签名签件、原件 SHA-256、带原件摘要的保管凭据 | `relayops/envelope.py` |
| 车辆相遇 HTTP 版本标记 + 半开区间范围 + 范围回执；接收介质写入回读、暂停/续传、两接收端独立 | `relayops/http_link.py` |
| 设备时钟基准映射（本地秒↔服务器秒，按启动代次） | `relayops/clock.py` |
| 目录版本、`(boot,短码)` 与 raw-tag→`批号:序号` 两套身份、同名异配件替代政策 | `relayops/domain.py` `CatalogRegistry` |
| 光电计数（不知品名）/封签/逐件 RFID/箱报/扫改的独立时序与换箱后旧版本不重复收货 | `relayops/domain.py` `BoxLedger` |
| 柜台资格窗口、批次范围、持有人、名册三态、授权单次领取 | `relayops/domain.py` `CounterService` / `AuthorizationPool` |
| 库房批号行、独立派出凭据、X 更正冲销错录 R、B 实退回库、三类凭证各自时间 | `relayops/domain.py` `Warehouse` |
| 中继介质容量/槽位、段占用回执与发送方释放 | `relayops/domain.py` `NodeStorage` |
| 会合窗口/好put/ custody 容量核算、改线归属、份额与核查箱计划 | `relayops/domain.py` `FleetPlanner` / `CaseStatus` / `RouteLeg` |
| 全量夹具装载并实际执行四个 `compat/` 读端 | `relayops/world.py` |
| 九幕联调编排与检查账本、报告/计划落盘 | `relayops/drill.py`、`relayops/cli.py` |

### 联调覆盖的关键判定

- 三个原签件（`clinic-record`/`field-edition`/`hill-receipt`）签名与 `envelope-index`（SHA-256 针对 `.bin`，`size_bytes` 为 bin+sig 整包）全部核验通过；四个既有读端实际运行且输出被业务采用。
- `frames.bin` 三个终端各 5 片（part 0 重复）乱序重组为真实申请；新提交经 11 片乱序+重复到达后重组并 fsync 持久化，重复提交幂等；坏 CRC 帧被拒。
- HTTP 范围会合按夹具证据边界 `[0,109]/[109,529]/[529,876]` 传输，首段后暂停、从持久介质重启续传，回读 CRC 全通过；32B 小分片旧接收机独立重建；缺段接收方不能验整包——范围不跨接收端臆测归并。冷介质 gen4 范围 `[[0,109],[260,437]]` 与对端范围拼满原包；gen3 换盘记录 CRC 合法但按代次剔除。
- `T5-98:16` 从 `box-v4`（旧 `packing-15` 事件）经光电门（计 2 件、近场只点名 16）换入 `box-relay-4`（入门计 1 件），887 后权威容器为新箱；`check-8` 把 `R5-12` 报给 `d4-light`（批准仅 `T5-98`，配件为“适配线”而非 R5-12 的“配套底座”）判为错配并标现场核查，T5-98 合格段继续办理。
- tent-4 旧名册：`(boot7,152)→T5-98:16` 三事件在资格窗 `[930,1010]` 内合法；`(boot8,152)→R5-12:72` 不能借用 T5-98 资格；检查≠交接；授权只能由登记设备认领一次，旧端/重复认领被拒；epoch5 签收变更与只读目录显示构成第二种合法办理方式。
- 诊所：整签件 1024 齐备后 1025 起办理；`R5-12:72` 已交付、`R5-12:73` 凭近场在箱证据 + desk-c 授权做 X 撤销误扫并以 trigger-150 真实 R 接货、`R5-12:74` 病区预约至 1140 留原单、`R5-12:75` 旧票退件经 driver-revisit 1045 实际接手（1044 自报持有不算确认）并在 1054 二次接触后入 `stock-w`；新 SRL 五行被旧库房核验端读出。
- 计划给出可兑现余量 tent-4=5（17–21，16 退回入独立回池待检）、clinic=3（73 已补实，74 预留、75 回库、76 待扫）、hill=0（9 件在截止前兑现）、ridge-2=1（新车新线实交 2/3），并列出 7 项现场核查。
- 新车 `truck-9`/新终端 `node-91`/新接替点 `ridge-2` 参加一条从未出现的线路：运行时签发 `ridge-new-ticket`，经两跳真实 HTTP 范围传输（含暂停续传与 24B 旧分片接收）验签，再用 CRC 分片帧提交 `sub-ridge-001`、独立 CRC 近场记录与光电计数完成 2 件真实部分交付，生成柜台回单与带原件摘要的保管凭据，写新 SRL 与旧格式领取名册；新票可被既有 `compat/check_delivery.py`（配运行时 SPKI 公钥）验读，新名册可被 `compat/legacy_pickup.py` 导入，新 SRL 可被 `compat/warehouse_receipt.py` 读出，全部可由 `state/trust-anchors.json` 独立复验。
