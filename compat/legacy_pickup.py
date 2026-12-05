"""柜台读入本地旧版领取册。"""
import json
from pathlib import Path
import sys


doc=json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
lookup={(r['device_boot'],r['short_code']):r['article'] for r in doc['lookup']}
print(json.dumps([{'kind':r['kind'],'article':lookup[(r['device_boot'],r['short_code'])],
                   'evidence':r['evidence_ref']} for r in doc['events']],ensure_ascii=False))
