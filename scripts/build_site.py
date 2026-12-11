#!/usr/bin/env python3
"""Build publishable static site; never expose the RSS review queue or scripts."""
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / '_site'
if DEST.exists():
    shutil.rmtree(DEST)
(DEST / 'data').mkdir(parents=True)
shutil.copy2(ROOT / 'index.html', DEST / 'index.html')
shutil.copy2(ROOT / 'data' / 'incidents.json', DEST / 'data' / 'incidents.json')
status = json.loads((ROOT / 'data' / 'collection_status.json').read_text(encoding='utf-8'))
# Share only operational timestamps, not source URLs or raw exceptions.
public_status = {
    'last_attempt': status.get('last_attempt'),
    'last_success': status.get('last_success'),
    'successes': status.get('successes', 0),
    'feed_error_count': len(status.get('failures', [])),
    'candidates_added': status.get('candidates_added', 0),
}
(DEST / 'data' / 'collection_status.json').write_text(
    json.dumps(public_status, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
(DEST / '.nojekyll').write_text('', encoding='utf-8')
print(f'Public site built at {DEST}; no review queue included')
