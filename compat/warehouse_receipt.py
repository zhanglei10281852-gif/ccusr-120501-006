"""旧收货台读现有库房核验介质。"""
import json
from pathlib import Path
import sys
import zlib


entries=[]
for line in Path(sys.argv[1]).read_text(encoding='utf-8').splitlines():
    body,digest=line.rsplit('|',1)
    if zlib.crc32(body.encode())!=int(digest,16):
        raise ValueError('收货单来件已损坏')
    seq,crate,article,operation,until,source=body.split('|')
    entries.append({'seq':int(seq),'crate':crate,'article':article,'operation':operation,'until':int(until),'source':source})
print(json.dumps(entries,ensure_ascii=False))
