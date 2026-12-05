"""旧接替车可读取上次保存的帧，并交给下一站。"""
import json
from pathlib import Path
import struct
import sys
import zlib


source=Path(sys.argv[1]); catalogue=json.loads(source.with_suffix('.json').read_text(encoding='utf-8'))
data=source.read_bytes(); kept=[]
while data:
    marker,generation,offset,length=struct.unpack_from('<HHII',data)
    end=12+length
    crc,=struct.unpack_from('<I',data,end)
    if marker!=0x4489 or zlib.crc32(data[:end])!=crc:
        raise ValueError('卷内数据不能通过 CRC32')
    if generation==catalogue['generation']:
        kept.append([offset,offset+length])
    data=data[end+4:]
print(json.dumps({'tray':catalogue['tray'],'next':catalogue['next_contact'],'readable_ranges':kept},ensure_ascii=False))
