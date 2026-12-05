# 光电、近场读件与临时领取册

物件过读口之后光电端用 `[start,end)` 的序号范围上报实际通过的件数。物资种类在光电里不可见。独立近场读卡记录小端字段 `counter:uint16,boot:uint16,scan:uint32,tag:uint32,crate_index:uint16,mode:uint8`，CRC32 在其后，覆盖整个负载；mode 1 表示入箱，2 表示拆出，3 表示实际取走。柜台暂时离线时，`facility` 和设备启动号影响同一个人类口令的合法解释。

`pickup-register.json` 是柜台现有的登记格式。对已经落地的操作，实际 `kind` 是领取、核查或退件。`evidence_ref` 引用保管或实物据。`safeguard` 给一份可用于该柜台的离线办理资格；只有其中受理窗口、保管、当面持有人均可核对时才能使用。
