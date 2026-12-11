#!/usr/bin/env python3
"""Classify RSS review candidates using title/excerpt only.

This script does NOT edit data/incidents.json and does NOT confirm incidents.
"""
import datetime as dt
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data'
SIGNALS = ('해킹','유출','침해','랜섬웨어','계정 탈취','개인정보','사이버공격','사이버 공격','비정상 접근','정보 노출','공격 정황','정보유출')
INSURANCE = ('보험사','생명보험','손해보험','보험협회','보험대리점','법인보험대리점','손해사정','보험설계사','GA업계')
FINANCE = ('은행','증권','저축은행','카드사','카드','캐피탈','전자금융','PG사','결제대행','간편결제','핀테크','온투업','온라인투자연계','금융회사','금융기관','금융권','페이코','예탁결제원','증권사')
PUBLIC = ('정부','공공기관','공공기관','행정안전부','지자체','교육청','한국전력','국민건강보험','공단','공사')


def load(name, default):
    file = DATA / name
    return json.loads(file.read_text(encoding='utf-8')) if file.exists() else default


def normalized(s):
    return re.sub(r'[^0-9a-z가-힣]', '', str(s).casefold())


def match_known(text, incidents):
    """Only exact organization name matching, never claim an incident match as fact."""
    t = normalized(text)
    found = []
    for incident in incidents:
        name = incident.get('name') or ''
        alias = [name] + incident.get('aliases', [])
        if any(len(normalized(a)) >= 3 and normalized(a) in t for a in alias):
            found.append({'incident_id':incident['id'], 'name':name})
    return found


def classify(row, incidents):
    title = str(row.get('title') or '')
    excerpt = str(row.get('excerpt') or '')
    text = title + ' ' + excerpt
    names = match_known(text, incidents)
    # Scope based on article text; a keyword match does not verify the article's subject.
    if any(v in text for v in INSURANCE):
        scope = '보험업권 검토'
    elif any(v in text for v in FINANCE) or names and any(x['incident_id'] in [i['id'] for i in incidents if i.get('group') in ('finance','insurance')] for x in names):
        scope = '금융권 검토'
    elif any(v in text for v in PUBLIC):
        scope = '공공기관 검토'
    else:
        scope = '기타 검토'
    signal = [s for s in SIGNALS if s in text]
    follow = bool(names)
    return {
        'candidate_id':row.get('id'),
        'published':row.get('published'),
        'publisher':row.get('publisher'),
        'title':title,
        'url':row.get('url'),
        'scope':scope,
        'suggested_action':'기존 사고 후속 여부 검토' if follow else '신규 사고 여부 검토',
        'possible_existing_incidents':names,
        'keyword_evidence':signal,
        'verification':'미검증',
    }


def main():
    source = load('candidates.json', {'candidates':[]})
    incidents = load('incidents.json', {'incidents':[]}).get('incidents', [])
    candidates = source.get('candidates', [])
    rows = [classify(r, incidents) for r in candidates if r.get('id')]
    order = {'보험업권 검토':0,'금융권 검토':1,'공공기관 검토':2,'기타 검토':3}
    rows.sort(key=lambda r:(order.get(r['scope'],9), -(int((r['published'] or '0000-00-00').replace('-','')[:8]) if (r['published'] or '').replace('-','')[:8].isdigit() else 0), r['candidate_id']))
    counts = {name:sum(r['scope']==name for r in rows) for name in order}
    result = {
        'meta':{
            'generated_at':dt.datetime.now(dt.timezone(dt.timedelta(hours=9))).isoformat(timespec='minutes'),
            'candidate_count':len(rows),
            'counts':counts,
            'notice':'제목·RSS 요약 기반 검토 목록. 실제 사고 여부·회사명·원인·피해규모는 확인되지 않았습니다. 공개 JSON에 자동 반영하지 않습니다.'
        },
        'reviews':rows,
    }
    dst = DATA/'review_queue.json'
    temp = dst.with_suffix('.tmp')
    temp.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    temp.replace(dst)
    print(f'Triage complete: {len(rows)} candidates; '+', '.join(f'{k}={v}' for k,v in counts.items()))

if __name__ == '__main__':
    main()
