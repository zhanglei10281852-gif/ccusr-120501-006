# 救援配送多端打通联调报告

结论: **全部通过** (92/92)

## 检查项

| 结果 | 检查 | 说明 |
| --- | --- | --- |
| ✅ | [Act 0 原始签件与既有读端互操作] envelope clinic-record signature + index | sha256=e04e11487dbe size=876 problems=[] |
| ✅ | [Act 0 原始签件与既有读端互操作] envelope field-edition signature + index | sha256=21fa2ed8e73c size=841 problems=[] |
| ✅ | [Act 0 原始签件与既有读端互操作] envelope hill-receipt signature + index | sha256=62bac3d73e82 size=866 problems=[] |
| ✅ | [Act 0 原始签件与既有读端互操作] compat check_delivery read all 3 envelopes | {"clinic-record": {"route": "clinic-record", "case": "clinic-backup", "next": "clinic", "issuer_not_before": 880}, "field-edition": {"route": "field-edition", " |
| ✅ | [Act 0 原始签件与既有读端互操作] compat legacy_pickup resolved roster articles | [{"kind": "inspect", "article": "T5-98:16", "evidence": "ts24:45"}, {"kind": "actual_pickup", "article": "T5-98:16", "evidence": "ts44:2"}, {"kind": "return", " |
| ✅ | [Act 0 原始签件与既有读端互操作] compat old_relay_reader generation-4 ranges | {"tray": "radio-relay-8", "next": "turn-early-recovery", "readable_ranges": [[0, 109], [260, 437]]} |
| ✅ | [Act 0 原始签件与既有读端互操作] compat warehouse_receipt read intake-old.srl | [{"seq": 12, "crate": "BX-30", "article": "R5-12:44", "operation": "R", "until": 990, "source": "site-old-40"}, {"seq": 13, "crate": "BX-30", "article": "R5-12: |
| ✅ | [Act 0 原始签件与既有读端互操作] compat runners reported no errors |  |
| ✅ | [Act 0 原始签件与既有读端互操作] frames flow (43, 7, 55) reassembled | {"complete": true, "parts": [0, 1, 2, 3, 4], "duplicates": 1, "bad_crc": 0, "form_id": "req-43-210", "case": "d4-light"} |
| ✅ | [Act 0 原始签件与既有读端互操作] frames flow (24, 11, 55) reassembled | {"complete": true, "parts": [0, 1, 2, 3, 4], "duplicates": 1, "bad_crc": 0, "form_id": "req-24-35", "case": "clinic-backup"} |
| ✅ | [Act 0 原始签件与既有读端互操作] frames flow (84, 18, 55) reassembled | {"complete": true, "parts": [0, 1, 2, 3, 4], "duplicates": 1, "bad_crc": 0, "form_id": "req-84-98", "case": "new-blankets"} |
| ✅ | [Act 0 原始签件与既有读端互操作] frames nodes are 24/43/84 |  |
| ✅ | [Act 0 原始签件与既有读端互操作] tag-reader.bin 6 valid platen records |  |
| ✅ | [Act 0 原始签件与既有读端互操作] native-clinic.bin 7 valid platen records |  |
| ✅ | [Act 0 原始签件与既有读端互操作] cold media parsed 3 records (gen4 x2 + gen3 x1) |  |
| ✅ | [Act 0 原始签件与既有读端互操作] intake-old.srl 3 CRC-valid entries |  |
| ✅ | [Act 0 原始签件与既有读端互操作] clock map truck-8 local 59 -> server 928 (turn-after) | mapped=928.0 |
| ✅ | [Act 0 原始签件与既有读端互操作] clock map truck-4 local 27 -> server 880 (hub arrival) |  |
| ✅ | [Act 1 现场手持端分片帧与持久化提交] shuffled+duplicate frames reassemble submission | parts=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10] dup=1 frames=11 |
| ✅ | [Act 1 现场手持端分片帧与持久化提交] independent per-frame CRC rejects corruption |  |
| ✅ | [Act 1 现场手持端分片帧与持久化提交] boot change makes reused msgseq a distinct flow |  |
| ✅ | [Act 1 现场手持端分片帧与持久化提交] complete message persisted with fsync and idempotent re-commit | inbox/n91-b1-m1-sub-ridge-001.payload |
| ✅ | [Act 1 现场手持端分片帧与持久化提交] startup / radio point / complete / persisted are distinct facts |  |
| ✅ | [Act 1 现场手持端分片帧与持久化提交] three framed forms became business applications |  |
| ✅ | [Act 2 HTTP 范围回执会合与暂停/续传独立回读] HTTP version marker reports size+sha256 | {"route": "clinic-record", "version": "e04e11487dbe", "size": 876, "sha256": "e04e11487dbe3627efc7341653bf28a1aa5384fe302203e72610573ff140fc08", "endpoint": "ra |
| ✅ | [Act 2 HTTP 范围回执会合与暂停/续传独立回读] first span written+readback+ack before pause |  |
| ✅ | [Act 2 HTTP 范围回执会合与暂停/续传独立回读] pause/restart resumes at durable boundary 109 | prefix=876 |
| ✅ | [Act 2 HTTP 范围回执会合与暂停/续传独立回读] clinic package rebuilt and signature verifies at 1024 | whole signed object durable at clinic (actual_whole_sig_at=1024) |
| ✅ | [Act 2 HTTP 范围回执会合与暂停/续传独立回读] old receiver rebuilds via declared 32B fragments |  |
| ✅ | [Act 2 HTTP 范围回执会合与暂停/续传独立回读] independent receivers do not assume range merge |  |
| ✅ | [Act 2 HTTP 范围回执会合与暂停/续传独立回读] server collected range acks | acks=4 |
| ✅ | [Act 2 HTTP 范围回执会合与暂停/续传独立回读] my cold parser matches compat gen-4 ranges | [(0, 109), (260, 437)] |
| ✅ | [Act 2 HTTP 范围回执会合与暂停/续传独立回读] replaced-tray gen-3 record is CRC-valid but excluded |  |
| ✅ | [Act 2 HTTP 范围回执会合与暂停/续传独立回读] gen4 tray + peer ranges tile the original package | [[0, 876]] |
| ✅ | [Act 2 HTTP 范围回执会合与暂停/续传独立回读] console adopted generation 4 by driver-8 at 944 |  |
| ✅ | [Act 3 箱端光电门/封签/RFID/换箱核对] T5-98:16 authoritative container after 887 is box-relay-4 | chain sources=['scan_change', 'near-onboard', 'near-onboard', 'near-onboard', 'scan_change', 'near-onboard', 'roster', 'roster', 'roster'] |
| ✅ | [Act 3 箱端光电门/封签/RFID/换箱核对] out optical gate counted 2 but near-field names only 16 |  |
| ✅ | [Act 3 箱端光电门/封签/RFID/换箱核对] correlated scale-out near read names T5-98:16 (scan 48) |  |
| ✅ | [Act 3 箱端光电门/封签/RFID/换箱核对] scale-in gate counted 1 matching T5-98:16 into box-relay-4 |  |
| ✅ | [Act 3 箱端光电门/封签/RFID/换箱核对] box-v4 old packing-15 (closed, boot2) superseded by packing-16 |  |
| ✅ | [Act 3 箱端光电门/封签/RFID/换箱核对] check-8 R5-12 reported for d4-light is a mismatch | reported batch R5-12 is not in d4-light allowed [T5-98] (qty 6); field request items=['灯', '适配线'] edition=print-7 |
| ✅ | [Act 3 箱端光电门/封签/RFID/换箱核对] T5-98 remains the legal d4-light batch segment | d4-light approval d4-light allows T5-98 |
| ✅ | [Act 3 箱端光电门/封签/RFID/换箱核对] same-name goods differ in accessory spec |  |
| ✅ | [Act 3 箱端光电门/封签/RFID/换箱核对] R6-14:07 seen by box RFID (box-x2) and onboard tag 1407 | facts=[(929, 'rfid', 'box-x2'), (929, 'near-onboard', 'box-x2')] |
| ✅ | [Act 4 柜台离线名册 / 资格窗口 / 授权单次领用] all three tent-4 roster events eligible within safeguard window | [{"site": "tent-4", "event_id": "local-636", "kind": "inspect", "article": "T5-98:16", "at": 937, "evidence_ref": "ts24:45", "count": 1, "eligible": true, "reas |
| ✅ | [Act 4 柜台离线名册 / 资格窗口 / 授权单次领用] inspect is verification-only; pickup/return are handovers |  |
| ✅ | [Act 4 柜台离线名册 / 资格窗口 / 授权单次领用] roster pickup binds T5-98:16 with evidence ts44:2 |  |
| ✅ | [Act 4 柜台离线名册 / 资格窗口 / 授权单次领用] short code 152 under boot 8 resolves to R5-12:72 |  |
| ✅ | [Act 4 柜台离线名册 / 资格窗口 / 授权单次领用] boot-8/R5-12 identity cannot ride tent-4 T5-98 safeguard | batch R5-12 outside safeguard scope ['T5-98'] |
| ✅ | [Act 4 柜台离线名册 / 资格窗口 / 授权单次领用] tent-4 safeguard window closes at 1010 |  |
| ✅ | [Act 4 柜台离线名册 / 资格窗口 / 授权单次领用] named counter device claims offline grant |  |
| ✅ | [Act 4 柜台离线名册 / 资格窗口 / 授权单次领用] concurrent old terminal and repeat claim both rejected |  |
| ✅ | [Act 4 柜台离线名册 / 资格窗口 / 授权单次领用] tent-4 before-batch-change counter receipt signed |  |
| ✅ | [Act 5 诊所接货台：接货 / 撤销误扫 / 实退] native-clinic reads resolve via beam+joint identity tables | ['R5-12:73', 'R5-12:74', 'R5-12:75', 'R5-12:75', 'R5-12:73', 'R5-12:74', 'R5-12:75'] |
| ✅ | [Act 5 诊所接货台：接货 / 撤销误扫 / 实退] clinic reader restart (boot 4->5) resets scan counter | [(5, 1), (5, 4)] |
| ✅ | [Act 5 诊所接货台：接货 / 撤销误扫 / 实退] desk-c correction authority covers R5-12:73 until 1060 |  |
| ✅ | [Act 5 诊所接货台：接货 / 撤销误扫 / 实退] driver-revisit receiving authority covers R5-12:75 until 1120 |  |
| ✅ | [Act 5 诊所接货台：接货 / 撤销误扫 / 实退] new clinic SRL ledger has 5 CRC-valid rows |  |
| ✅ | [Act 5 诊所接货台：接货 / 撤销误扫 / 实退] compat warehouse_receipt reads generated follow-up ledger |  |
| ✅ | [Act 5 诊所接货台：接货 / 撤销误扫 / 实退] intake-old X voids the erroneous R for R5-12:44 (goods unmoved) |  |
| ✅ | [Act 5 诊所接货台：接货 / 撤销误扫 / 实退] intake-old B records physical return of R5-12:48 |  |
| ✅ | [Act 5 诊所接货台：接货 / 撤销误扫 / 实退] clinic 73 correction + real receipt and 75 return/takeover/inbound |  |
| ✅ | [Act 5 诊所接货台：接货 / 撤销误扫 / 实退] authorization / counter issue / warehouse quota credentials carry distinct times |  |
| ✅ | [Act 5 诊所接货台：接货 / 撤销误扫 / 实退] signed clinic adjudication receipt written |  |
| ✅ | [Act 6 车载只读端离线回单写入签收证据与原包摘要] second-shift independent device re-verifies onboard receipt |  |
| ✅ | [Act 7 车队接触容量 / 介质占用回执 / 下一趟路径] truck-4 pre-durable prefixes total 192 B (matches tx_durable_B) |  |
| ✅ | [Act 7 车队接触容量 / 介质占用回执 / 下一趟路径] truck-4 media occupancy accounts 192 B / 2 slots |  |
| ✅ | [Act 7 车队接触容量 / 介质占用回执 / 下一趟路径] capacity fit leg-turn5-hub-truck4 | total=940 budget=1344 |
| ✅ | [Act 7 车队接触容量 / 介质占用回执 / 下一趟路径] capacity fit leg-turn6-truck4-tent4 | total=905 budget=987 |
| ✅ | [Act 7 车队接触容量 / 介质占用回执 / 下一趟路径] capacity fit leg-turnhill-truck4-hill | total=930 budget=1040 |
| ✅ | [Act 7 车队接触容量 / 介质占用回执 / 下一趟路径] capacity fit leg-turnafter-hub-truck8 | total=940 budget=1007 |
| ✅ | [Act 7 车队接触容量 / 介质占用回执 / 下一趟路径] capacity fit leg-pass2-truck8-clinic | total=940 budget=1113 |
| ✅ | [Act 7 车队接触容量 / 介质占用回执 / 下一趟路径] capacity fit leg-turn7-truck4-clinic | total=259 budget=1026 |
| ✅ | [Act 7 车队接触容量 / 介质占用回执 / 下一趟路径] tent-4 epoch5 signature change verified and versioned | current epoch=5 |
| ✅ | [Act 7 车队接触容量 / 介质占用回执 / 下一趟路径] read-only display derived from roster and marked read-only |  |
| ✅ | [Act 7 车队接触容量 / 介质占用回执 / 下一趟路径] tent-4 after-change receipt verifies and is distinct from before-change receipt |  |
| ✅ | [Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付] existing check_delivery reader verifies new ridge ticket | {"route": "ridge-new-ticket", "case": "ridge-relief", "next": "ridge-2", "issuer_not_before": 1200} |
| ✅ | [Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付] new ticket version marker |  |
| ✅ | [Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付] truck-9 rebuilt+verified new ticket on hop 1 |  |
| ✅ | [Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付] truck-9 occupancy receipt declares payload+signature space |  |
| ✅ | [Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付] ridge-2 old-fragment receiver verified ticket over hop 2 |  |
| ✅ | [Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付] occupancy receipt returned -> truck-9 releases media for next real incoming |  |
| ✅ | [Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付] ridge grant only claimable by registered device once |  |
| ✅ | [Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付] new platen record R6-14:09 self-CRC valid |  |
| ✅ | [Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付] new platen record R6-14:10 self-CRC valid |  |
| ✅ | [Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付] ridge counter eligible for the partial delivery at 1210 |  |
| ✅ | [Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付] ridge delivery receipt and custody credential signed/verifiable |  |
| ✅ | [Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付] ridge delivery SRL read by legacy warehouse terminal |  |
| ✅ | [Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付] existing legacy_pickup reader imports ridge old-format register | [{"kind": "actual_pickup", "article": "R6-14:09", "evidence": "gate:9[9,11)+platen:1409"}, {"kind": "actual_pickup", "article": "R6-14:10", "evidence": "gate:9[ |
| ✅ | [Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付] plan marks all fixture leg capacity checks | [] |
| ✅ | [Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付] plan gives each counter an honorable remainder | {"tent-4": 5, "clinic": 3, "hill": 0, "ridge-2": 1} |
| ✅ | [Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付] plan flags field-inspection boxes |  |

## 下一趟路径：各柜台可兑现份额

| 点位 | 案例 | 批号 | 授权 | 已兑现 | 病区预留 | 退回池 | 可兑现余量 | 需现场核查 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| tent-4 | d4-light | T5-98 | 6 | 1 | 0 | 1 | 5 | 3 |
| clinic | clinic-backup | R5-12 | 5 | 2 | 1 | 1 | 3 | 2 |
| hill | new-blankets | R6-14 | 9 | 9 | 0 | 0 | 0 | 0 |
| ridge-2 | ridge-relief | R6-14 | 3 | 2 | 0 | 0 | 1 | 1 |

## 需现场核查的箱体/记录

- d4-light: box-relay-4 seal ts44 evidence ts44:12 缺箱端事件 
- d4-light: check-8 R5-12 错配批次需现场核查 
- d4-light: 退回件 T5-98:16 复验后才可进入再分派池 
- d4-light: check-8 reported batch R5-12 is not in d4-light allowed [T5-98] (qty 6); field request items=['灯', '适配线'] edition=print-7
- clinic-backup: R5-12:76 未见近场逐件读回,待 turn-7(1136 box-v7 boot8)核对 
- clinic-backup: box-v7 申报7件 vs paper-84 本单5件(72-76)需核对 
- ridge-relief: R6-14:11 待现场近场核对 

## 产物

- `inbox_submission`: `/workspace/state/inbox/n91-b1-m1-sub-ridge-001.payload`
- `tent4_receipt_before_change`: `/workspace/state/tent4-receipt-before-change.json`
- `clinic_srl`: `/workspace/state/clinic-followup.srl`
- `clinic_receipt`: `/workspace/state/clinic-counter-receipt.json`
- `onboard_receipt`: `/workspace/state/onboard-offline-receipt.json`
- `tent4_readonly_display`: `/workspace/state/tent4-readonly-display.json`
- `tent4_receipt_after_change`: `/workspace/state/tent4-receipt-after-change.json`
- `ridge_ticket`: `/workspace/state/new-route/ridge-new-ticket.bin`
- `hub_pub_pem`: `/workspace/state/new-route/hub-runtime.pub`
- `ridge_receipt`: `/workspace/state/new-route/ridge-counter-receipt.json`
- `ridge_custody`: `/workspace/state/new-route/ridge-custody-receipt.json`
- `ridge_srl`: `/workspace/state/ridge-delivery.srl`
- `ridge_pickup_register`: `/workspace/state/ridge-pickup-register.json`
- `plan`: `/workspace/state/next-route-plan.json`
- `trust_anchors`: `/workspace/state/trust-anchors.json`