#!/usr/bin/env python3
"""RSS headers-only intake: collects article candidates, never publishes unverified incidents.

Requires only Python stdlib. Run from project root: python scripts/collect.py
"""
import datetime as dt
import email.utils
import hashlib
import html
import json
from pathlib import Path
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data'
KEYWORDS = ('해킹','유출','침해','랜섬웨어','사이버 공격','개인정보','탈취','불법접근','비인가 접근')
FINANCE = ('보험','생명','손해','GA','설계사','손해사정','은행','증권','카드','캐피탈','저축은행','금융','핀테크','페이','PG','전자금융','온투','P2P')
START = dt.date(2026, 10, 1)

def read_json(name, default):
    p = DATA / name
    return json.loads(p.read_text(encoding='utf-8')) if p.exists() else default

def write_json_atomic(name, obj):
    p = DATA / name
    tmp = p.with_suffix('.tmp')
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    tmp.replace(p)

def txt(elem, name):
    node = elem.find(name)
    return ''.join(node.itertext()).strip() if node is not None else ''

def parse_date(value):
    if not value: return ''
    try:
        parsed = email.utils.parsedate_to_datetime(value)
        return parsed.date().isoformat()
    except Exception:
        try: return value[:10]
        except Exception: return ''

def clean(value):
    return re.sub(r'\s+', ' ', html.unescape(re.sub('<[^>]+>', ' ', value or ''))).strip()

def parse(xml_bytes, publisher):
    root = ET.fromstring(xml_bytes)
    rows = []
    items = root.findall('.//item')
    for item in items:
        title = clean(txt(item, 'title'))
        link = txt(item, 'link').strip()
        published = parse_date(txt(item, 'pubDate'))
        summary = clean(txt(item, 'description'))[:500]
        if not title or not link or not link.startswith(('http://','https://')): continue
        if published and published < START.isoformat(): continue
        score = sum(w in (title + ' ' + summary) for w in KEYWORDS)
        if not score: continue
        priority = '보험관련' if any(w in title for w in FINANCE[:6]) else ('금융관련' if any(w in title for w in FINANCE) else '기타')
        rows.append({'id':hashlib.sha256(link.encode()).hexdigest()[:16], 'publisher':publisher, 'title':title,'url':link,'published':published,'priority':priority,'excerpt':summary,'review_status':'검토 대기'})
    return rows

def main():
    config = read_json('feeds.json', {'feeds':[]})
    existing = read_json('candidates.json', {'candidates':[]})
    by_id = {r['id']:r for r in existing.get('candidates', [])}
    successes, failures, added = 0, [], 0
    for feed in config['feeds']:
        if not feed.get('enabled') or not feed.get('url'): continue
        try:
            req = urllib.request.Request(feed['url'], headers={'User-Agent':'CyberIncidentWatch/0.1 (RSS metadata monitoring)'})
            with urllib.request.urlopen(req, timeout=20) as resp:
                body = resp.read(3_000_000)
            for r in parse(body, feed['publisher']):
                if r['id'] not in by_id:
                    by_id[r['id']] = r
                    added += 1
            successes += 1
        except Exception as exc:
            failures.append({'publisher':feed['publisher'],'message':str(exc)[:200]})
    now = dt.datetime.now(dt.timezone(dt.timedelta(hours=9))).isoformat(timespec='minutes')
    result = {'metadata':{'last_attempt':now,'successful_feeds':successes,'failed_feeds':failures,'new_candidates':added,'note':'후보 기사 목록. 검증된 사고로 자동 게시하지 않습니다.'},'candidates':sorted(by_id.values(),key=lambda r:r.get('published',''),reverse=True)[:2500]}
    write_json_atomic('candidates.json', result)
    status = read_json('collection_status.json', {})
    status.update({'last_attempt':now,'last_success':now if successes else status.get('last_success'),'successes':successes,'failures':failures,'candidates_added':added})
    write_json_atomic('collection_status.json',status)
    print(f'{now}: fetched {successes} feeds, +{added} candidates, {len(failures)} failures')
    return 0 if successes else 1

if __name__ == '__main__': sys.exit(main())
