
#!/usr/bin/env python3
"""Triage unverified article candidates; never auto-publish incidents."""
import datetime as dt
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data'
KST = dt.timezone(dt.timedelta(hours=9))

SIGNALS = (
    '해킹', '유출', '침해', '랜섬웨어', '계정 탈취',
    '개인정보', '사이버공격', '사이버 공격',
    '비정상 접근', '정보 노출', '공격 정황',
    '취약점 악용', '무단 접속', '고객정보'
)

INSURANCE = (
    '보험사', '생명보험', '손해보험', '보험협회',
    '보험대리점', '법인보험대리점', '손해사정',
    '보험설계사', 'GA업계', 'GA업체',
    '보험업무 수탁', '글로벌금융판매'
)

FINANCE = (
    '은행', '증권', '저축은행', '카드사', '캐피탈',
    '전자금융', 'PG사', '결제대행', '간편결제',
    '핀테크', '온투업', '온라인투자연계',
    '금융회사', '금융기관', '금융권',
    '예탁결제원', '증권사', '자산운용',
    '가상자산', '거래소'
)

PUBLIC = (
    '정부', '공공기관', '행정안전부', '지자체',
    '교육청', '한국전력', '국민건강보험',
    '공단', '공사', '국립대학교', '국립병원'
)

EXPOSURE = (
    '개인정보 유출', '개인정보유출',
    '고객정보 유출', '고객정보유출',
    '정보유출', '정보 유출', '자료 유출',
    '데이터 유출', '유출 확인', '유출됐다', '유출돼'
)

ATTACK = (
    '해킹', '침해사고', '침해 사고', '랜섬웨어',
    '비정상 접근', '무단 접근', '사이버공격',
    '사이버 공격', '서버 침입', '침해 정황'
)

NEGATIVE = (
    '유출 없음', '유출은 없', '유출 없',
    '유출되지 않', '유출 사실 없',
    '유출 확인되지 않', '정보유출 없', '정보 유출 없'
)

INVESTIGATING = (
    '유출 여부 조사', '유출 여부 확인',
    '유출 가능성', '유출 의혹', '유출 정황',
    '유출 조사 중', '유출 여부는', '유출 여부를'
)


def load(name, default):
    p = DATA / name
    return json.loads(
        p.read_text(encoding='utf-8')
    ) if p.exists() else default


def norm(text):
    return re.sub(r'[^0-9a-z가-힣]', '', str(text).casefold())


def mentioned(text, catalog):
    normalized = norm(text)
    output = []

    for record in catalog:
        aliases = record.get('aliases') or [record.get('name', '')]

        if any(
            len(norm(a)) >= 3 and norm(a) in normalized
            for a in aliases if a
        ):
            output.append({
                'name': record.get('name', ''),
                'category': record.get('category', '미분류')
            })

    return output


def known(text, incidents):
    normalized = norm(text)
    output = []

    for x in incidents:
        aliases = [x.get('name', '')] + (x.get('aliases') or [])

        if any(
            len(norm(a)) >= 3 and norm(a) in normalized
            for a in aliases if a
        ):
            output.append({
                'incident_id': x.get('id', ''),
                'name': x.get('name', '')
            })

    return output


def language(text):
    if any(s in text for s in NEGATIVE):
        return '유출 없음 표현 포함 · 원문 확인 필요'

    if any(s in text for s in INVESTIGATING):
        return '유출 여부 조사/의혹 · 원문 확인 필요'

    if any(s in text for s in EXPOSURE):
        return '정보유출 언급 · 사실관계 확인 필요'

    if any(s in text for s in ATTACK):
        return '침해/공격 언급 · 정보유출 여부 미확인'

    return '일반 보안 기사 또는 사고 여부 미확인'


def classify(row, incidents, catalog):
    title = str(row.get('title') or '')
    excerpt = str(row.get('excerpt') or '')
    text = title + ' ' + excerpt

    orgs = mentioned(text, catalog)
    matches = known(text, incidents)

    insurance_name = any(
        o['category'] in (
            '보험회사', '보험업무 수탁사 후보',
            '보험', '보험대리점', 'GA'
        )
        for o in orgs
    )

    finance_name = any(
        o['category'] in (
            '은행', '카드', '증권', '자산운용',
            '캐피탈', '전자금융업 관련', '금융유관기관'
        )
        for o in orgs
    )

    if (
        insurance_name
        or any(s in text for s in INSURANCE)
        or re.search(r'(?<![a-zA-Z])GA(?![a-zA-Z])', text)
    ):
        scope = '보험업권 검토'

    elif finance_name or any(s in text for s in FINANCE):
        scope = '금융권 검토'

    elif any(s in text for s in PUBLIC):
        scope = '공공기관 검토'

    else:
        scope = '기타 검토'

    return {
        'candidate_id': row.get('id'),
        'published': row.get('published'),
        'publisher': row.get('publisher'),
        'title': title,
        'url': row.get('url'),
        'scope': scope,
        'incident_language': language(text),
        'mentioned_organizations': orgs,
        'suggested_action': (
            '기존 사고 후속 여부 검토'
            if matches else '신규 사고 여부 검토'
        ),
        'possible_existing_incidents': matches,
        'keyword_evidence': [
            s for s in SIGNALS if s in text
        ],
        'verification': '미검증',
        'review_note':
            '제목·요약만으로 사고 당사자, 피해규모, 유출 사실을 확정하지 않음.'
    }


def main():
    source = load('candidates.json', {'candidates': []})
    incidents = []

    for name in (
        'incidents.json',
        'historical_incidents.json',
        'verified_additions.json'
    ):
        doc = load(name, {'incidents': []})
        incidents.extend(
            doc.get('incidents', [])
            if isinstance(doc, dict) else []
        )

    catalog = load(
        'organizations.json', {'organizations': []}
    ).get('organizations', [])

    rows = [
        classify(r, incidents, catalog)
        for r in source.get('candidates', [])
        if r.get('id')
    ]

    order = {
        '보험업권 검토': 0,
        '금융권 검토': 1,
        '공공기관 검토': 2,
        '기타 검토': 3
    }

    rows.sort(
        key=lambda r: r.get('published') or '',
        reverse=True
    )
    rows.sort(key=lambda r: order.get(r['scope'], 9))

    counts = {
        name: sum(r['scope'] == name for r in rows)
        for name in order
    }

    result = {
        'meta': {
            'generated_at': dt.datetime.now(KST).isoformat(
                timespec='minutes'
            ),
            'candidate_count': len(rows),
            'counts': counts,
            'notice':
                '검토 후보 기사이며 사고 확정·자동 게시 자료가 아닙니다.'
        },
        'reviews': rows
    }

    DATA.mkdir(parents=True, exist_ok=True)
    tmp = (DATA / 'review_queue.json').with_suffix('.tmp')
    tmp.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + '\n',
        encoding='utf-8'
    )
    tmp.replace(DATA / 'review_queue.json')

    print('TRIAGE ' + str(len(rows)) + ' ' + str(counts))


if __name__ == '__main__':
    main()
