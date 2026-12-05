"""现场柜台读取原份签件的入口。"""
import json
from pathlib import Path
import subprocess
import sys


path = Path(sys.argv[1])
signer = Path(sys.argv[2])
subprocess.run(['openssl','pkeyutl','-verify','-rawin','-pubin','-inkey',str(signer),
                '-in',str(path),'-sigfile',str(path.with_suffix('.sig'))],check=True,stdout=subprocess.DEVNULL)
object_ = json.loads(path.read_text(encoding='utf-8'))
print(json.dumps({'route':object_['route'], 'case':object_['case'], 'next':object_['next'],
                  'issuer_not_before':object_['issue_seconds']},ensure_ascii=False))
