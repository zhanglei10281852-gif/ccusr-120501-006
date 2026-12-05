# 诊所接货台及回仓单

库房旧核验只读 `.srl`，每行是 `sequence|crate|article|OP|keep_until|previous_id`，末尾为 `|` 和前面 UTF-8 字节的 8 位 CRC32 十六进制。`OP` 含 R 收件、X 经授权更正误记录、B 实物退交、T 车端实际接手。物件身份按批号和逐件号。签件仍按 `relay-media.md` 查原文范围。

`native-clinic.bin` 使用近场 `platen.md` 的报文。过件口与扫码来源通过 `joint-clinic.json` 的实际 `trigger` 相关。同物不同触发分别记。设备接收签件只授权该点可以办业务，不能推断哪个件一定在箱中。文件 `intake-old.srl` 是独立早班例件。
