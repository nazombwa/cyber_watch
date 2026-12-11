#!/usr/bin/env python3
"""Collect article *candidates* from date-scoped Google News RSS searches.

No article bodies are copied, no incidents are automatically verified/published.
This is a supplementary discovery source, not an official feed or exhaustive archive.
Run:
  python scripts/search_collect.py            # recent 3 days, 2 publications
  python scripts/search_collect.py --backfill # weekly slices from 2026-10-01
"""
import argparse
import datetime as dt
import email.utils
import hashlib
import html
import json
from pathlib import Path
import re
import time
from urllib.parse import urlencode, urlparse
import urllib.request
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data'
START = dt.date(2026, 10, 1)
KST = dt.timezone(dt.timedelta(hours=9))
SOURCES = {'보안뉴스':'boannews.com', '데일리시큐':'dailysecu.com'}
SEARCHES = ['해킹 OR 침해 OR 랜섬웨어', '개인정보유출 OR 정보유출 OR 고객정보유출']
SIGNALS = ('해킹', '침해', '랜섬웨어', '정보유출', '정보 유출', '개인정보', '유출', '공격', '탈취', '비정상 접근')
FINANCE = ('보험','생명','손해','GA','설계사','손해사정','은행','증권','카드','캐피탈','저축은행','금융','핀테크','페이','PG','전자금융','온투','P2P')


def load_json(name, default):
    p = DATA/name
    return json.loads(p.read_text(encoding='utf-8')) if p.exists() else default


def save_json(name, data):
    p = DATA/name
    tmp = p.with_suffix('.tmp')
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    tmp.replace(p)


def clean(text):
    return re.sub(r'\s+', ' ', html.unescape(re.sub(r'<[^>]*>', ' ', text or ''))).strip()


def windows(begin, end, backfill):
    if not backfill:
        yield max(begin, end-dt.timedelta(days=3)), end
        return
    cur = begin
    while cur < end:
        stop = min(cur+dt.timedelta(days=7), end)
        yield cur, stop
        cur = stop


def make_url(domain, query, begin, end):
    q = f'site:{domain} ({query}) after:{begin.isoformat()} before:{end.isoformat()}'
    return 'https://news.google.com/rss/search?' + urlencode({'q':q,'hl':'ko','gl':'KR','ceid':'KR:ko'})


def parse_rss(payload, publisher, begin, end):
    root = ET.fromstring(payload)
    result = []
    for item in root.findall('.//item'):
        title = clean(item.findtext('title', ''))
        link = (item.findtext('link') or '').strip()
        description = clean(item.findtext('description',''))[:350]
        raw_date = item.findtext('pubDate','')
        try:
            pub = email.utils.parsedate_to_datetime(raw_date).astimezone(KST).date()
        except (TypeError, ValueError, OverflowError):
            continue
        if not (begin <= pub < end) or pub < START:
            continue
        # RSS search can return results from loosely associated sources.
        source = item.find('source')
        source_url = source.get('url','') if source is not None else ''
        source_title = (source.text or '').strip() if source is not None else ''
        if source_url:
            host = urlparse(source_url).hostname or ''
            expected = SOURCES[publisher]
            if host != expected and not host.endswith('.'+expected):
                continue
        elif source_title and publisher not in source_title:
            continue
        if not title or not link.startswith('https://'):
            continue
        if not any(s in title+' '+description for s in SIGNALS):
            continue
        # Prefer title and source fingerprint across search terms/windows to deduplicate.
        normalized = re.sub(r'[^가-힣a-zA-Z0-9]', '', title).lower()
        unique = f'{publisher}:{normalized}'
        row = {
            'id':hashlib.sha256(unique.encode()).hexdigest()[:16],
            'publisher':publisher,'title':title,'url':link,'published':pub.isoformat(),
            'priority':'보험관련' if any(w in title for w in FINANCE[:6]) else ('금융관련' if any(w in title for w in FINANCE) else '기타'),
            'excerpt':description,'review_status':'검토 대기',
            'discovery_method':'Google News RSS 검색 (비공식·누락 가능)',
            'source_verified': bool(source_url),
        }
        result.append(row)
    return result


def fetch(url):
    req = urllib.request.Request(url,headers={
        'User-Agent':'Mozilla/5.0 (compatible; CyberIncidentWatch/1.0; article-title discovery)',
        'Accept':'application/rss+xml,application/xml,text/xml;q=0.9,*/*;q=0.5',
    })
    with urllib.request.urlopen(req,timeout=15) as response:
        return response.read(2_000_000)


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--backfill',action='store_true')
    args=ap.parse_args()
    today = dt.datetime.now(KST).date()
    stop = today+dt.timedelta(days=1)
    prev = load_json('candidates.json', {'candidates':[]})
    by_id = {r['id']:r for r in prev.get('candidates',[]) if r.get('id')}
    title_keys = {(r.get('publisher',''), re.sub(r'[^가-힣a-zA-Z0-9]','',r.get('title','')).lower()) for r in by_id.values()}
    requests_ok = 0
    errors = []
    added = 0
    for publisher,domain in SOURCES.items():
        for a,b in windows(START,stop,args.backfill):
            for query in SEARCHES:
                url=make_url(domain,query,a,b)
                try:
                    rows=parse_rss(fetch(url),publisher,a,b)
                    requests_ok += 1
                    for row in rows:
                        if row['id'] not in by_id:
                            # Existing candidate from official RSS might use URL-based ID.
                            key = (publisher, re.sub(r'[^가-힣a-zA-Z0-9]','',row['title']).lower())
                            if key not in title_keys:
                                by_id[row['id']]=row
                                title_keys.add(key)
                                added+=1
                except Exception as exc:
                    errors.append({'publisher':publisher,'period':f'{a}..{b}','error':str(exc)[:160]})
                # Gentle pacing for a one-off historical search.
                if args.backfill: time.sleep(0.2)
    now=dt.datetime.now(KST).isoformat(timespec='minutes')
    prev['candidates']=sorted(by_id.values(),key=lambda r:r.get('published',''),reverse=True)[:2500]
    prev.setdefault('metadata',{})['search_last_attempt']=now
    prev['metadata']['search_requests_succeeded']=requests_ok
    prev['metadata']['search_errors']=errors[:30]
    prev['metadata']['search_added']=added
    prev['metadata']['historical_search_attempted']=bool(args.backfill)
    prev['metadata']['search_note']='검색 결과는 전수조사/사고확인이 아니며 사고 공개 데이터와 분리됩니다.'
    save_json('candidates.json',prev)
    status=load_json('collection_status.json',{})
    status.update({'news_search_last_attempt':now,'news_search_succeeded':requests_ok,'news_search_failed':len(errors),'news_search_added':added})
    save_json('collection_status.json',status)
    print(f'NEWS_SEARCH mode={"backfill" if args.backfill else "recent"} success={requests_ok} errors={len(errors)} added={added} stored={len(prev["candidates"])}')
    for err in errors[:5]: print('WARN',err)
    return 0 if requests_ok else 1

if __name__=='__main__':
    raise SystemExit(main())
