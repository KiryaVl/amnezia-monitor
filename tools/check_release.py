"""Conservative release checks; synthetic fixtures use documentation IP ranges."""
import ast
from pathlib import Path
import re

root = Path(__file__).resolve().parents[1]
issues = []
for path in root.rglob('*'):
    if not path.is_file() or any(p in ('.git','__pycache__') for p in path.parts):
        continue
    name = path.relative_to(root).as_posix()
    if path.name in ('config.env','domains.txt','clientsTable') or path.suffix in ('.pcap','.pcapng','.pem','.key','.log'):
        issues.append(name + ': forbidden runtime data')
        continue
    text = path.read_text(encoding='utf-8')
    if re.search(r'\b\d{6,}:[A-Za-z0-9_-]{25,}',text):
        issues.append(name + ': potential Telegram token')
    if re.search(r'(?im)^\s*(PrivateKey|PresharedKey)\s*=\s*\S+',text):
        issues.append(name + ': potential VPN secret')
    if path.suffix == '.py':
        ast.parse(text,filename=name)
    if path.suffix == '.sh' and '\r' in path.read_bytes().decode():
        issues.append(name + ': shell script has CRLF')
if issues:
    raise SystemExit('\n'.join(issues))
print('Release checks OK: Python syntax, line endings, runtime files, common secrets.')
