
#!/usr/bin/env python3
"""Build finance/public incident dashboard and auto-register clear news reports."""
import hashlib
import json
import re
import shutil
import urllib.request
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data'
DEST = ROOT / '_site'
START = '2026-10-01'
KST = ZoneInfo('Asia/Seoul')
OLD_URL = 'https://nazombwa.github.io/cyber_watch/data/incident_state.json'
TRACK = ('size', 'cause', 'affected', 'impact')

# 사고 발생을 명확히 언급한 기사만 자동 등록
EVENT = re.compile(
    r'개인정보.{0,6}유출|'
    r'고객정보.{0,6}유출|'
    r'회원정보.{0,6}유출|'
    r'정보.{0,25}유출|'
    r'데이터.{0,25}유출|'
    r'해킹.{0,16}(?:피해|사고|당해|당했다|발생|확인)|'
    r'(?:해킹|랜섬웨어|사이버공격|사이버 공격|'
    r'침해사고|침해 사고|정보 탈취|자료 탈취|'
    r'무단 접근|비인가 접근).{0,16}'
    r'(?:발생|확인|피해|공격|당해|당했다)|'
    r'(?:피해|발생|확인).{0,16}'
    r'(?:해킹|랜섬웨어|침해|유출)'
)

# 사고로 확정할 수 없는 기사 제외
UNCERTAIN = re.compile(
    r'가능성|의혹|우려|추정|조사\s*중|'
    r'확인\s*중|여부\s*조사|예상|경고|'
    r'대비|모의훈련|모의해킹|훈련|'
    r'취약점\s*발견|취약점\s*공개|'
    r'유출\s*없|유출되지\s*않|'
    r'통계|백서|가이드|예방법|세미나|'
    r'컨퍼런스|전망|칼럼|사례\s*분석|'
    r'보안\s*강화'
)

OVERSEAS = re.compile(
    r'싱가포르|창이공항|일본|미국|영국|'
    r'프랑스|독일|중국|인도|베트남|'
    r'태국|호주|유럽|홍콩|대만|'
    r'바이낸스|라쿠텐|하버드'
)

FINANCE = re.compile(
    r'은행|저축은행|증권|자산운용|'
    r'투자자문|생명보험|손해보험|보험|'
    r'손보|생보|캐피탈|카드사|신용카드|'
    r'금융투자협회|금융보안원|금융결제원|'
    r'예탁결제원|금융판매|보험대리점|'
    r'손해사정|페이먼츠|간편결제|'
    r'전자금융|결제대행|가상자산|'
    r'거래소|핀테크|온투업'
)

PUBLIC = re.compile(
    r'교육청|시청|구청|도청|군청|'
    r'공단|공사|국립|대학교|정부|'
    r'행정안전부|보건소|공공기관|'
    r'공공병원|건강보험|한국전력'
)

ALIASES = {
    '롯데온': '롯데on',
    '롯데ON': '롯데on',
    'LOTTE ON': '롯데on',
    '금투협': '금융투자협회'
}


def load(name):
    path = DATA / name

    if not path.exists():
        return {}

    value = json.loads(
        path.read_text(encoding='utf-8-sig')
    )

    if not isinstance(value, dict):
        raise ValueError(
            'Expected JSON object: ' + str(path)
        )

    return value


def norm(value):
    name = str(value or '').strip()

    for source, target in ALIASES.items():
        if name.casefold() == source.casefold():
            name = target
            break

    return re.sub(
        r'[^0-9a-z가-힣]',
        '',
        name.casefold()
    )


def is_allowed(item):
    group = str(
        item.get('group') or ''
    ).lower()

    if group in ('finance', 'public'):
        return True

    if group != 'business':
        return False

    text = str(
        item.get('sector') or ''
    )
    name = str(
        item.get('name') or ''
    )

    return bool(
        re.search(
            r'가상자산|암호화폐',
            text
        )
        or re.search(
            r'대학교|국립|교육청',
            name
        )
    )


def canonical(item):
    row = dict(item)

    if row.get('group') == 'business':
        if re.search(
            r'가상자산|암호화폐',
            str(row.get('sector') or '')
        ):
            row['group'] = 'finance'
            row['sector'] = '기타금융(가상자산)'
        else:
            row['group'] = 'public'
            row['sector'] = '교육기관'

    return row


def known_organization(review):
    """Identify an explicitly named financial or public organization."""

    title = str(
        review.get('title') or ''
    )
    scope = str(
        review.get('scope') or ''
    )

    if scope not in (
        '보험업권 검토',
        '금융권 검토',
        '공공기관 검토'
    ):
        return None

    # 우선 기존 기관명 사전에서 찾은 명칭 활용
    for org in review.get(
        'mentioned_organizations'
    ) or []:

        if not isinstance(org, dict):
            continue

        name = str(
            org.get('name') or ''
        ).strip()

        category = str(
            org.get('category') or ''
        )

        if (
            len(norm(name)) < 3
            or norm(name) not in norm(title)
        ):
            continue

        if re.search(
            r'보험|손보|생보|GA|은행|증권|'
            r'자산운용|캐피탈|카드|전자금융|'
            r'금융|공공|공단|공사|교육|'
            r'대학|병원|가상자산',
            category
        ):

            group = (
                'public'
                if scope == '공공기관 검토'
                else 'finance'
            )

            sector = (
                '공공기관'
                if group == 'public'
                else (
                    '보험'
                    if scope == '보험업권 검토'
                    else '기타금융'
                )
            )

            return name, group, sector

    # 사전에서 못 찾았으면 기사 제목에
    # 구체적인 기관명이 있는 경우만 허용
    pattern = re.compile(
        r'([가-힣A-Za-z0-9·]{2,24}'
        r'(?:저축은행|은행|증권|'
        r'생명보험|손해보험|보험|'
        r'손보|생보|캐피탈|카드|'
        r'금융판매|금융투자협회|'
        r'금융보안원|금융결제원|'
        r'예탁결제원|페이먼츠|'
        r'거래소|대학교|교육청|'
        r'시청|구청|공단|공사))'
    )

    names = [
        m.group(1)
        for m in pattern.finditer(title)
    ]

    if not names:
        return None

    name = names[0]

    # 불특정 기관을 실제 기관명으로 오인하지 않음
    if name.startswith((
        '국내', '해외', '여러', '주요',
        '일부', '전체', '복수', '대형',
        '금융', '일반', '전국', '한국의'
    )):
        if not name.startswith((
            '한국전력',
            '한국도로',
            '한국수자원',
            '한국관광',
            '한국가스',
            '한국교육',
            '한국금융'
        )):
            return None

    if norm(name) in {
        norm(x)
        for x in (
            '금융회사',
            '보험회사',
            '카드사',
            '은행',
            '증권사',
            '국립대학교'
        )
    }:
        return None

    public = bool(
        PUBLIC.search(name)
        and not FINANCE.search(name)
    )

    group = (
        'public'
        if public
        else 'finance'
    )

    if (
        scope == '공공기관 검토'
        and not public
    ):
        return None

    if (
        scope != '공공기관 검토'
        and public
    ):
        return None

    if public:
        sector = '공공기관'
    elif re.search(
        r'보험|손보|생보|금융판매',
        name
    ):
        sector = '보험'
    elif '증권' in name:
        sector = '증권'
    elif '은행' in name:
        sector = '은행'
    elif re.search(
        r'카드|캐피탈',
        name
    ):
        sector = '카드'
    else:
        sector = '기타금융'

    return name, group, sector


def article_date(value):
    day = str(value or '')[:10]

    if not re.fullmatch(
        r'20\d\d-\d\d-\d\d',
        day
    ):
        return ''

    try:
        datetime.strptime(
            day,
            '%Y-%m-%d'
        )
    except ValueError:
        return ''

    today = datetime.now(
        KST
    ).date().isoformat()

    if START <= day <= today:
        return day

    return ''


def matches_existing(
    name,
    published,
    incidents
):
    # 같은 기관이어도 별도 사고일 수 있으므로
    # 최초 공개일 기준 21일 이내만 후속 후보로 판단
    for row in incidents:
        candidates = [
            row.get('name', '')
        ] + list(
            row.get('aliases') or []
        )

        if not any(
            norm(name) == norm(x)
            for x in candidates
        ):
            continue

        when = article_date(
            row.get('disclosed')
            or row.get('occurred')
        )

        if not when:
            continue

        gap = abs((
            datetime.strptime(
                published,
                '%Y-%m-%d'
            )
            - datetime.strptime(
                when,
                '%Y-%m-%d'
            )
        ).days)

        if gap <= 21:
            return row

    return None


def add_news(incidents):
    reviews = load(
        'review_queue.json'
    ).get('reviews') or []

    known_urls = {
        a.get('url')
        for item in incidents
        for a in (
            item.get('articles') or []
        )
        if isinstance(a, dict)
    }

    created = 0
    linked = 0
    skipped = 0

    reviews = sorted(
        (
            r for r in reviews
            if isinstance(r, dict)
        ),
        key=lambda r: str(
            r.get('published') or ''
        )
    )

    for review in reviews:
        title = str(
            review.get('title') or ''
        ).strip()

        url = str(
            review.get('url') or ''
        ).strip()

        day = article_date(
            review.get('published')
        )

        if (
            not day
            or not url.startswith((
                'https://',
                'http://'
            ))
            or url in known_urls
        ):
            continue

        # 실제 사고를 표현한 기사인지 확인
        if (
            not EVENT.search(title)
            or UNCERTAIN.search(title)
        ):
            skipped += 1
            continue

        org = known_organization(review)

        if not org:
            skipped += 1
            continue

        name, group, sector = org

        # 명확한 해외 사고 제외
        if (
            OVERSEAS.search(title)
            and not re.search(
                r'국내|한국|우리나라',
                title
            )
        ):
            skipped += 1
            continue

        previous = matches_existing(
            name,
            day,
            incidents
        )

        article = {
            'publisher': str(
                review.get('publisher')
                or '언론'
            ),
            'title': title,
            'date': day,
            'url': url
        }

        if previous:
            previous.setdefault(
                'articles', []
            ).append(article)

            linked += 1

        else:
            # 회사명 + 최초 공개일로 고유 ID 생성
            identifier = hashlib.sha256(
                (
                    norm(name)
                    + '|'
                    + day
                ).encode('utf-8')
            ).hexdigest()[:14]

            incidents.append({
                'id': (
                    'news-auto-'
                    + identifier
                ),
                'name': name,
                'sector': sector,
                'group': group,
                'occurred': None,
                'disclosed': day,
                'updated': day,
                'size': '알 수 없음',
                'cause': '알 수 없음',
                'summary': (
                    '관련 언론기사 제목에서 사고 발생을 '
                    '탐지하여 자동 등록. '
                    '피해 규모 및 경위는 원문 확인 필요.'
                ),
                'status': (
                    '기사 제목 기반 자동 등록 '
                    '· 상세 미검증'
                ),
                'articles': [article],
                'auto_registered': True
            })

            created += 1

        known_urls.add(url)

    print(
        'Automatic registration: '
        f'new={created}, '
        f'follow-up articles={linked}, '
        f'excluded={skipped}'
    )


def state_previous():
    try:
        request = urllib.request.Request(
            OLD_URL,
            headers={
                'User-Agent': (
                    'CyberWatch/1.0'
                ),
                'Cache-Control': (
                    'no-cache'
                )
            }
        )

        with urllib.request.urlopen(
            request,
            timeout=8
        ) as response:
            obj = json.load(response)

        if isinstance(obj, dict):
            return obj.get(
                'incidents', {}
            )

    except Exception as exc:
        print(
            'UPDATE comparison not available:',
            exc
        )

    return {}


def write_state(incidents):
    before = state_previous()

    snapshot = {}

    now = datetime.now(
        KST
    ).isoformat(
        timespec='seconds'
    )

    for row in incidents:
        key = str(row['id'])

        fields = {
            k: str(
                row.get(k) or ''
            ).strip()
            for k in TRACK
        }

        old = before.get(
            key, {}
        )

        old_fields = (
            old.get('fields')
            if isinstance(old, dict)
            else None
        )

        change_at = (
            old.get('change_at')
            if isinstance(old, dict)
            else None
        )

        change_fields = (
            old.get(
                'change_fields', []
            )
            if isinstance(old, dict)
            else []
        )

        if isinstance(
            old_fields,
            dict
        ):
            diff = [
                k
                for k in TRACK
                if str(
                    old_fields.get(k)
                    or ''
                ).strip() != fields[k]
            ]

            if diff:
                candidate_day = article_date(
                    row.get('updated')
                )

                change_at = (
                    candidate_day
                    + 'T00:00:00+09:00'
                    if candidate_day
                    else None
                )

                change_fields = diff

        row['change_at'] = change_at
        row['change_fields'] = change_fields

        snapshot[key] = {
            'fields': fields,
            'change_at': change_at,
            'change_fields': change_fields
        }

    state = {
        'version': 1,
        'built_at': now,
        'incidents': snapshot
    }

    output_path = (
        DEST
        / 'data'
        / 'incident_state.json'
    )

    output_path.write_text(
        json.dumps(
            state,
            ensure_ascii=False,
            indent=2
        ) + '\n',
        encoding='utf-8'
    )

    return now


def main():
    primary = load(
        'incidents.json'
    )

    if not isinstance(
        primary.get('incidents'),
        list
    ):
        raise ValueError(
            'data/incidents.json must '
            'contain incidents array'
        )

    # 기존 사고 유실을 막기 위한 안전장치
    history = load(
        'historical_incidents.json'
    ).get('incidents')

    if (
        not isinstance(history, list)
        or not history
    ):
        raise ValueError(
            'data/historical_incidents.json '
            'missing or empty; abort to '
            'prevent published incident loss'
        )

    rows = []
    ids = set()

    # 기존 승인 사고 데이터 병합
    for filename in (
        'incidents.json',
        'historical_incidents.json',
        'verified_additions.json'
    ):
        source = load(
            filename
        )

        for item in (
            source.get('incidents')
            or []
        ):
            if (
                not isinstance(
                    item, dict
                )
                or not item.get('id')
                or not is_allowed(item)
            ):
                continue

            when = article_date(
                item.get('disclosed')
                or item.get('occurred')
            )

            identifier = str(
                item['id']
            )

            if (
                not when
                or identifier in ids
            ):
                continue

            ids.add(identifier)
            rows.append(
                canonical(item)
            )

    # 신규 금융/공공 사고 자동 등록
    add_news(rows)

    # 최초 공개일 최신순
    rows.sort(
        key=lambda r: (
            str(
                r.get('disclosed')
                or r.get('occurred')
                or ''
            ),
            str(
                r.get('updated')
                or ''
            )
        ),
        reverse=True
    )

    # 공개 사이트 생성
    if DEST.exists():
        shutil.rmtree(DEST)

    (
        DEST / 'data'
    ).mkdir(
        parents=True
    )

    shutil.copy2(
        ROOT / 'index.html',
        DEST / 'index.html'
    )

    # UPDATE 상태와 마지막 빌드 시간
    built_at = write_state(
        rows
    )

    result = dict(primary)
    result['incidents'] = rows

    result.setdefault(
        'meta', {}
    )['built_at'] = built_at

    result['meta'][
        'last_build_note'
    ] = (
        '금융·공공 사고와 명확한 '
        '신규 금융·공공 사고 자동 등록. '
        '일반기업 제외.'
    )

    output_path = (
        DEST
        / 'data'
        / 'incidents.json'
    )

    output_path.write_text(
        json.dumps(
            result,
            ensure_ascii=False,
            indent=2
        ) + '\n',
        encoding='utf-8'
    )

    (
        DEST / '.nojekyll'
    ).write_text(
        '',
        encoding='utf-8'
    )

    print(
        f'Published {len(rows)} incidents; '
        f'built_at={built_at}'
    )


if __name__ == '__main__':
    main()
