#!/usr/bin/env python3
"""Validate manually curated public incident JSON before deploying."""
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit
from datetime import date
ROOT=Path(__file__).resolve().parents[1]
p=ROOT/'data/incidents.json'
d=json.loads(p.read_text(encoding='utf-8'))
errors=[];ids=set()
for i,x in enumerate(d.get('incidents',[])):
    label=f'incidents[{i}] {x.get("name","unnamed")}'
    for field in ('id','name','sector','group','disclosed','size','cause','summary','status','articles'):
        if not x.get(field):errors.append(f'{label}: required {field}')
    if x.get('id') in ids:errors.append(f'{label}: duplicate id')
    ids.add(x.get('id'))
    for field in ('occurred','disclosed','updated'):
        if x.get(field):
            try:date.fromisoformat(x[field])
            except ValueError:errors.append(f'{label}: invalid {field}')
    if x.get('group') not in ('finance','insurance','public','business'):errors.append(f'{label}: invalid group')
    for a in x.get('articles',[]):
        url=urlsplit(a.get('url',''))
        if url.scheme!='https' or not url.hostname:errors.append(f'{label}: article needs HTTPS URL')
        if not a.get('publisher') or not a.get('title'):errors.append(f'{label}: incomplete article')
print('Validated',len(ids),'incidents:', 'OK' if not errors else 'FAILED')
for e in errors:print(' -',e)
sys.exit(bool(errors))
