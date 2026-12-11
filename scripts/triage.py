#!/usr/bin/env python3
"""Review-only news triage. Never alters approved public incidents.

Inputs: data/candidates.json, data/incidents.json, data/organizations.json
Output: data/review_queue.json
Rules are discovery heuristics, NOT verification of victim, cause or data loss.
"""
import datetime as dt
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data'

SIGNALS = ('해킹','유출','침해','랜섬웨어','계정 탈취','개인정보','사이버공격','사이버 공격','비정상 접근','정보 노출','공격 정황','정보유출','취약점 악용','무단 접속')
INSURANCE = ('보험사','생명보험','손해보험','보험협회','보험대리점','법인보험대리점','손해사정','보험설계사','GA업계','GA업체','보험업무 수탁')
FINANCE = ('은행','증권','저축은행','카드사','캐피탈','전자금융','PG사','결제대행','간편결제','핀테크','온투업','온라인투자연계','금융회사','금융기관','금융권','예탁결제원','증권사')
PUBLIC = ('정부','공공기관','행정안전부','지자체','교육청','한국전력','국민건강보험','공단','공사')
# Categories describe article language, not confirmed incident circumstances.
EXPOSURE = ('개인정보 유출','개인정보유출','고객정보 유출','고객정보유출','정보유출','정보 유출','자료 유출','데이터 유출','유출 확인','유출됐다','유출돼','유출 사고')
ATTACK = ('해킹','침해사고','침해 사고','랜섬웨어','비정상 접근','무단 접근','사이버공격','사이버 공격','서버 침입','시스템 침입','침입 정황','침해 정황')
NEGATIVE = ('유출 없음','유출은 없','유출 없','유출되지 않','유출 사실 없','유출 확인되지 않','정보유출 없','정보 유출 없')
INVESTIGATING = ('유출 여부 조사','유출 여부 확인','유출 가능성','유출 의혹','유출 정황','유출 조사 중','유출 여부는','유출 여부를')


def load(name, default):
    p = DATA / name
    return json.loads(p.read_text(encoding='utf-8')) if p.exists() else default


def normalized(value):
    return re.sub(r'[^0-9a-z가-힣]', '', str(value).casefold())


def organizations(text, catalog):
    norm = normalized(text)
    found = []
    for record in catalog:
        aliases = record.get('aliases') or [record.get('name', '')]
        if any(len(normalized(a)) >= 3 and normalized(a) in norm for a in aliases if a):
            found.append({'name': record['name'], 'category': record.get('category', '미분류')})
    return found


def match_known(text, incidents):
    norm = normalized(text)
    found = []
    for incident in incidents:
        aliases = [incident.get('name', '')] + (incident.get('aliases') or [])
        if any(len(normalized(a)) >= 3 and normalized(a) in norm for a in aliases if a):
            found.append({'incident_id': incident['id'], 'name': incident.get('name', '')})
    return found


def incident_language(text):
    # Negative or uncertain terms must never imply confirmed data loss.
    if any(s in text for s in NEGATIVE):
        return '유출 없음 표현 포함 · 원문 확인 필요'
    if any(s in text for s in INVESTIGATING):
        return '유출 여부 조사/의혹 · 원문 확인 필요'
    if any(s in text for s in EXPOSURE) or re.search(r'(?:개인정보|고객정보|보험계약정보|가입자정보|고객\s*\d+[만천백]?\s*명|\d+[만천백]?\s*명)\s*(?:\d+[만천백]?\s*명\s*)?(?:가\s*)?유출', text):
        return '정보유출 언급 · 사실관계 확인 필요'
    if any(s in text for s in ATTACK):
        return '침해/공격 언급 · 정보유출 여부 미확인'
    return '일반 보안 기사 또는 사고 여부 미확인'


def classify(row, incidents, catalog):
    title = str(row.get('title') or '')
    excerpt = str(row.get('excerpt') or '')
    text = title + ' ' + excerpt
    orgs = organizations(text, catalog)
    matches = match_known(text, incidents)
    has_insurance_name = any(o['category'] in ('보험회사', '보험업무 수탁사 후보') for o in orgs)
    has_finance_name = any(o['category'] in ('은행','카드','증권','전자금융업 관련','금융유관기관') for o in orgs)
    if has_insurance_name or any(s in text for s in INSURANCE):
        scope = '보험업권 검토'
    elif has_finance_name or any(s in text for s in FINANCE):
        scope = '금융권 검토'
    elif any(s in text for s in PUBLIC):
        scope = '공공기관 검토'
    else:
        scope = '기타 검토'
    signals = [s for s in SIGNALS if s in text]
    return {
        'candidate_id':row.get('id'), 'published':row.get('published'),
        'publisher':row.get('publisher'), 'title':title, 'url':row.get('url'),
        'scope':scope,
        'incident_language':incident_language(text),
        'mentioned_organizations':orgs,
        'suggested_action':'기존 사고 후속 여부 검토' if matches else '신규 사고 여부 검토',
        'possible_existing_incidents':matches,
        'keyword_evidence':signals,
        'verification':'미검증',
        'review_note':'언급된 회사는 사고 당사자일 수도, 단순 관련기관일 수도 있습니다. 본문 및 공식자료 확인 전 공개 금지.'
    }


def main():
    source = load('candidates.json', {'candidates': []})
    incidents = load('incidents.json', {'incidents': []}).get('incidents', [])
    catalog = load('organizations.json', {'organizations': []}).get('organizations', [])
    rows = [classify(r, incidents, catalog) for r in source.get('candidates', []) if r.get('id')]
    order = {'보험업권 검토':0,'금융권 검토':1,'공공기관 검토':2,'기타 검토':3}
    rows.sort(key=lambda r:(order.get(r['scope'],9), -(int((r['published'] or '0000-00-00').replace('-','')[:8]) if (r['published'] or '').replace('-','')[:8].isdigit() else 0),r['candidate_id']))
    counts = {name:sum(r['scope']==name for r in rows) for name in order}
    result = {'meta':{
        'generated_at':dt.datetime.now(dt.timezone(dt.timedelta(hours=9))).isoformat(timespec='minutes'),
        'candidate_count':len(rows),'counts':counts,
        'notice':'회사명과 사고유형은 제목·RSS 요약 기반 검색 힌트입니다. 사고 여부·당사자·유출규모·원인은 확인되지 않았으며 공개 JSON을 변경하지 않습니다.'
    }, 'reviews':rows}
    DATA.mkdir(parents=True,exist_ok=True)
    dst = DATA / 'review_queue.json'
    tmp = dst.with_suffix('.tmp')
    tmp.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    tmp.replace(dst)
    print(f'Triage complete: {len(rows)} candidates; '+', '.join(f'{k}={v}' for k,v in counts.items()))


if __name__ == '__main__':
    main()
