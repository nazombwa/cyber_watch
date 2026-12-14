
#!/usr/bin/env python3
"""Cyber Watch: preserve registered finance/public incidents across builds."""

import copy
import hashlib
import json
import re
import shutil
import subprocess
import urllib.request

from datetime import date, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data'
SITE = ROOT / '_site'
REGISTRY = DATA / 'registered_incidents.json'

SINCE = '2026-10-01'
KST = ZoneInfo('Asia/Seoul')

BASE = (
    'https://nazombwa.github.io/'
    'cyber_watch/data/'
)

SOURCES = (
    'registered_incidents.json',
    'incidents.json',
    'historical_incidents.json',
    'verified_additions.json'
)

TRACKED = (
    'size',
    'cause',
    'affected',
    'impact'
)

EMPTY = {
    '',
    '알 수 없음',
    '미확인',
    '불명',
    '확인 중',
    '조사 중',
    '해당 없음'
}

EXCLUDE = {
    '메타엠',
    'metam',
    '롯데온',
    '롯데on',
    'lotteon',
    'soop',
    '숲',
    'stop',
    '웅진프리드라이프',
    '풀무원',
    '기아샵',
    '강남언니'
}

CRYPTO = {
    '빗썸',
    '업비트',
    '코인원',
    '코빗',
    '고팍스'
}

INSURANCE = {
    '삼성화재',
    '현대해상',
    '한화생명',
    '교보생명',
    '미래에셋생명',
    '메트라이프',
    '메트라이프생명',
    'aia생명',
    'abl생명',
    '흥국화재',
    '흥국생명',
    'db손해보험',
    'kb손해보험',
    '롯데손해보험',
    '신한라이프',
    '동양생명',
    '라이나생명',
    '푸본현대생명',
    '농협생명',
    'nh농협생명',
    'nh농협손해보험',
    '에이엠씨손해보험중개'
}

PUBLIC_NAMES = re.compile(
    r'교육청|국립|공립|대학교|시청|구청|'
    r'군청|도청|한국전력|한국조폐공사|'
    r'한국인터넷진흥원|정부|공단|공사|'
    r'정보공개포털'
)

FINANCE_NAMES = re.compile(
    r'은행|증권|보험|손보|생보|카드|'
    r'캐피탈|금융판매|손해사정|자산운용|'
    r'투자자문|페이먼츠|금융투자협회|'
    r'금융보안원|금융결제원|예탁결제원|'
    r'가상자산|금융위원회|금융감독원|거래소'
)

EVENT = re.compile(
    r'개인정보.{0,12}(?:유출|탈취)|'
    r'고객정보.{0,12}(?:유출|탈취)|'
    r'회원정보.{0,12}(?:유출|탈취)|'
    r'정보.{0,12}(?:유출|탈취)|'
    r'(?:해킹|랜섬웨어|침해사고)'
    r'.{0,16}(?:피해|확인|발생|당해)|'
    r'(?:해킹|랜섬웨어|침해사고)로'
)

NON_EVENT = re.compile(
    r'가능성|의혹|우려|추정|예방|'
    r'모의해킹|훈련|취약점|경고|주의보|'
    r'가이드|세미나|칼럼|통계|백서|'
    r'유출\s*없'
)

FOREIGN = re.compile(
    r'^(?:\[[^]]+\]\s*)?'
    r'(?:싱가포르|창이공항|일본|미국|영국|'
    r'중국|프랑스|독일|홍콩|대만|'
    r'베트남|태국|호주)'
)

COUNT = re.compile(
    r'(?<!\d)(\d[\d,]*(?:\.\d+)?)'
    r'\s*(억|만|천)?'
    r'\s*(?:여|가량)?'
    r'\s*(명|건|계정)'
)


def now():
    return datetime.now(KST).isoformat(
        timespec='seconds'
    )


def norm(value):
    value = re.sub(
        r'[^0-9a-z가-힣]',
        '',
        str(value or '').casefold()
    )

    aliases = {
        '에이엠씨손해보험':
            '에이엠씨손해보험중개',
        'lotteon': '롯데온',
        '롯데on': '롯데온',
        'metam': '메타엠'
    }

    return aliases.get(value, value)


def valid_day(value):
    text = str(value or '')[:10]

    try:
        date.fromisoformat(text)
    except ValueError:
        return ''

    today = datetime.now(
        KST
    ).date().isoformat()

    return text if SINCE <= text <= today else ''


def load(path):
    if not path.exists():
        return None

    obj = json.loads(
        path.read_text(
            encoding='utf-8-sig'
        )
    )

    if (
        not isinstance(obj, dict)
        or not isinstance(
            obj.get('incidents'), list
        )
    ):
        raise ValueError(
            'Invalid incidents file: ' + str(path)
        )

    return obj


def save(path, data):
    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    path.write_text(
        json.dumps(
            data,
            ensure_ascii=False,
            indent=2
        ) + '\n',
        encoding='utf-8'
    )


def remote(filename):
    try:
        request = urllib.request.Request(
            BASE + filename,
            headers={
                'User-Agent': 'CyberWatch/5.0',
                'Cache-Control': 'no-cache'
            }
        )

        with urllib.request.urlopen(
            request, timeout=10
        ) as response:
            return json.load(response)

    except Exception as exc:
        print(
            'Remote unavailable:',
            filename,
            str(exc)[:100]
        )

        return None


def category(name):
    insurance_names = {
        norm(x) for x in INSURANCE
    }

    if (
        norm(name) in insurance_names
        or re.search(
            r'보험|손보|생보|금융판매|손해사정',
            name
        )
    ):
        return '보험'

    if re.search(
        r'카드|캐피탈', name
    ):
        return '카드'

    if re.search(
        r'증권|자산운용|투자자문',
        name
    ):
        return '증권'

    if '은행' in name:
        return '은행'

    return '기타금융'


def normalize(record):
    """Preserve existing financial sectors, reject general companies."""

    if not isinstance(record, dict):
        return None

    item = copy.deepcopy(record)

    name = str(
        item.get('name') or ''
    ).strip()

    who = norm(name)

    excluded = {
        norm(x) for x in EXCLUDE
    }

    if not who or who in excluded:
        return None

    group = str(
        item.get('group') or ''
    ).lower()

    sector = str(
        item.get('sector') or ''
    )

    if who == '에이엠씨손해보험중개':
        item.update(
            name='에이엠씨손해보험중개',
            group='finance',
            sector='보험'
        )

    elif group == 'business':
        crypto_names = {
            norm(x) for x in CRYPTO
        }

        if (
            who in crypto_names
            or re.search(
                r'가상자산|암호화폐',
                sector
            )
        ):
            item.update(
                group='finance',
                sector='기타금융'
            )

        elif (
            PUBLIC_NAMES.search(name)
            and re.search(
                r'교육기관|대학교|국립|공립|공공',
                sector + ' ' + name
            )
        ):
            item.update(
                group='public',
                sector='공공기관'
            )

        else:
            return None

    elif group == 'finance':
        insurance_names = {
            norm(x) for x in INSURANCE
        }

        # Preserve the original sector.
        if (
            re.search(
                r'보험|손보|생보',
                sector
            )
            or who in insurance_names
        ):
            item['sector'] = '보험'

        elif (
            re.search(
                r'카드|캐피탈',
                sector
            )
            or name.endswith(
                ('카드', '캐피탈')
            )
        ):
            item['sector'] = '카드'

        elif re.search(
            r'증권|운용',
            sector
        ):
            item['sector'] = '증권'

        elif re.search(
            r'은행',
            sector
        ):
            item['sector'] = '은행'

        else:
            detected = category(name)
            item['sector'] = (
                detected
                if detected != '기타금융'
                else '기타금융'
            )

    elif group == 'public':
        # Prevent mislabelled private businesses
        # from appearing as public institutions.
        if not PUBLIC_NAMES.search(name):
            return None

        item['sector'] = '공공기관'

    else:
        insurance_names = {
            norm(x) for x in INSURANCE
        }

        if (
            who in insurance_names
            or FINANCE_NAMES.search(name)
        ):
            item.update(
                group='finance',
                sector=category(name)
            )

        elif PUBLIC_NAMES.search(name):
            item.update(
                group='public',
                sector='공공기관'
            )

        else:
            return None

    return item


def article_urls(item):
    return {
        a.get('url')
        for a in (
            item.get('articles', []) or []
        )
        if (
            isinstance(a, dict)
            and a.get('url')
        )
    }


def same_incident(first, second):
    if str(first.get('id')) == str(
        second.get('id')
    ):
        return True

    if norm(
        first.get('name')
    ) != norm(
        second.get('name')
    ):
        return False

    if article_urls(first) & article_urls(second):
        return True

    a = valid_day(
        first.get('disclosed')
        or first.get('occurred')
    )

    b = valid_day(
        second.get('disclosed')
        or second.get('occurred')
    )

    if not a or not b:
        return False

    distance = abs(
        (
            date.fromisoformat(a)
            - date.fromisoformat(b)
        ).days
    )

    if distance > 21:
        return False

    return bool(
        first.get('auto_registered')
        or second.get('auto_registered')
        or norm(first.get('name'))
            == '에이엠씨손해보험중개'
    )


def merge(target, other):
    target.setdefault(
        'articles', []
    )

    urls = article_urls(target)

    for article in (
        other.get('articles') or []
    ):
        if not isinstance(article, dict):
            continue

        url = article.get('url')

        if url and url not in urls:
            target['articles'].append(
                article
            )
            urls.add(url)

    for field in (
        'size',
        'cause',
        'affected',
        'impact',
        'summary'
    ):
        old = str(
            target.get(field) or ''
        ).strip()

        new = str(
            other.get(field) or ''
        ).strip()

        if old in EMPTY and new not in EMPTY:
            target[field] = other[field]

    for field in (
        'change_at',
        'size_confirmed_at',
        'size_source_url'
    ):
        if (
            not target.get(field)
            and other.get(field)
        ):
            target[field] = other[field]

    if (
        not target.get('change_fields')
        and other.get('change_fields')
    ):
        target['change_fields'] = (
            other['change_fields']
        )


def add(rows, item):
    if (
        not isinstance(item, dict)
        or not item.get('id')
        or not valid_day(
            item.get('disclosed')
            or item.get('occurred')
        )
    ):
        return False

    item = normalize(item)

    if item is None:
        return False

    for old in rows:
        if same_incident(old, item):
            merge(old, item)
            return False

    rows.append(item)
    return True


def recover_history(rows):
    """Recover previously committed incidents."""

    try:
        commits = subprocess.check_output(
            [
                'git',
                'log',
                '-n',
                '80',
                '--format=%H',
                '--',
                'data'
            ],
            cwd=ROOT,
            text=True
        ).splitlines()

    except Exception as exc:
        print(
            'Git recovery unavailable:',
            exc
        )
        return

    restored = 0

    for commit in commits:
        for filename in SOURCES:
            try:
                blob = subprocess.check_output(
                    [
                        'git',
                        'show',
                        f'{commit}:data/{filename}'
                    ],
                    cwd=ROOT,
                    stderr=subprocess.DEVNULL,
                    timeout=4
                )

                obj = json.loads(
                    blob.decode('utf-8-sig')
                )

                for item in obj.get(
                    'incidents', []
                ):
                    if add(rows, item):
                        restored += 1

            except (
                subprocess.CalledProcessError,
                UnicodeError,
                ValueError,
                TimeoutError,
                AttributeError
            ):
                continue

    print(
        'Recovered from history:',
        restored
    )


def ensure_hyundai(rows):
    """Restore Hyundai Card from verified December 8 news."""

    exists = any(
        norm(x.get('name')) == '현대카드'
        and valid_day(
            x.get('disclosed')
        ) >= '2026-12-06'
        for x in rows
    )

    if exists:
        return

    record = {
        'id': 'verified-hyundaicard-20261208',
        'name': '현대카드',
        'group': 'finance',
        'sector': '카드',
        'occurred': '2026-12-06',
        'disclosed': '2026-12-08',
        'updated': '2026-12-08',
        'size': (
            '약 80만 건'
            '(가맹점주 개인정보 유출 정황)'
        ),
        'numeric_count': 800000,
        'cause': (
            '가맹점별 적립률 조회 페이지에서 '
            '대량 정보 조회'
        ),
        'summary': (
            '2026년 12월 8일 보도: '
            '현대카드가 가맹점주 개인정보 '
            '약 80만 건의 외부 유출 정황을 '
            '확인하고 금융당국에 신고.'
        ),
        'status': '언론 보도 확인',
        'articles': [
            {
                'publisher': '연합뉴스',
                'title': (
                    '현대카드, 해킹으로 가맹점주 '
                    '개인정보 80여만건 유출'
                ),
                'date': '2026-12-08',
                'url': (
                    'https://www.yna.co.kr/view/'
                    'AKR20261208178900002?input=1195m'
                )
            }
        ]
    }

    add(rows, record)

    print(
        'Hyundai Card restored from verified news'
    )


def count(text):
    factors = {
        '억': 100000000,
        '만': 10000,
        '천': 1000,
        None: 1
    }

    values = []

    for match in COUNT.finditer(
        str(text or '')
    ):
        number = int(
            float(
                match.group(1).replace(
                    ',', ''
                )
            ) * factors[match.group(2)]
        )

        values.append(number)

    return max(values) if values else None


def article_count(title):
    positions = [
        m.start()
        for m in re.finditer(
            r'유출|탈취',
            title
        )
    ]

    factors = {
        '억': 100000000,
        '만': 10000,
        '천': 1000,
        None: 1
    }

    values = []

    for match in COUNT.finditer(title):
        nearby = any(
            abs(match.start() - pos) <= 30
            for pos in positions
        )

        if not nearby:
            continue

        number = int(
            float(
                match.group(1).replace(
                    ',', ''
                )
            ) * factors[match.group(2)]
        )

        values.append(number)

    return max(values) if values else None


def organization(review):
    title = str(
        review.get('title') or ''
    )

    # Do not register excluded contractor news.
    if re.search(
        r'메타엠|(?<![a-z])metam(?![a-z])',
        title,
        re.I
    ):
        return None

    if '에이엠씨손해보험' in title:
        return '에이엠씨손해보험중개'

    if '현대카드' in title:
        return '현대카드'

    names = [
        str(org.get('name') or '')
        for org in (
            review.get(
                'mentioned_organizations'
            ) or []
        )
        if isinstance(org, dict)
    ]

    valid_special = {
        norm(x)
        for x in (INSURANCE | CRYPTO)
    }

    for name in sorted(
        names,
        key=len,
        reverse=True
    ):
        matched = bool(
            name
            and norm(name) in norm(title)
        )

        recognized = bool(
            norm(name) in valid_special
            or FINANCE_NAMES.search(name)
            or PUBLIC_NAMES.search(name)
        )

        if matched and recognized:
            return name

    # Conservative fallback for named institutions.
    pattern = re.compile(
        r'^(?:\[[^]]+\]\s*)?'
        r'([가-힣A-Za-z0-9·]{2,30}?'
        r'(?:저축은행|은행|증권|보험중개|'
        r'손해보험|생명보험|보험|카드|'
        r'캐피탈|금융판매|대학교|교육청|'
        r'시청|구청|공단|공사))'
    )

    match = pattern.match(title)

    if not match:
        return None

    name = match.group(1)

    if name.startswith(
        (
            '국내',
            '해외',
            '여러',
            '주요',
            '일부',
            '전체',
            '복수',
            '대형'
        )
    ):
        return None

    return name


def ingest(rows):
    """Add confirmed news candidates to the persistent register."""

    path = DATA / 'review_queue.json'

    if not path.is_file():
        return

    reviews = json.loads(
        path.read_text(
            encoding='utf-8-sig'
        )
    ).get('reviews', [])

    seen_urls = (
        set().union(
            *(
                article_urls(item)
                for item in rows
            )
        )
        if rows else set()
    )

    created = 0
    linked = 0
    updated = 0

    ordered = sorted(
        (
            r for r in reviews
            if isinstance(r, dict)
        ),
        key=lambda r: str(
            r.get('published') or ''
        )
    )

    for review in ordered:
        title = str(
            review.get('title') or ''
        ).strip()

        url = str(
            review.get('url') or ''
        ).strip()

        published = valid_day(
            review.get('published')
        )

        if (
            not published
            or not url.startswith(
                ('https://', 'http://')
            )
            or url in seen_urls
            or FOREIGN.search(title)
            or NON_EVENT.search(title)
            or not EVENT.search(title)
        ):
            continue

        name = organization(review)

        if not name:
            continue

        if (
            PUBLIC_NAMES.search(name)
            and not FINANCE_NAMES.search(name)
        ):
            group = 'public'
            sector = '공공기관'
        else:
            group = 'finance'
            sector = category(name)

        identifier = hashlib.sha256(
            (
                norm(name)
                + '|'
                + published
            ).encode('utf-8')
        ).hexdigest()[:14]

        incident = {
            'id': 'news-auto-' + identifier,
            'name': name,
            'group': group,
            'sector': sector,
            'disclosed': published,
            'updated': published,
            'occurred': None,
            'size': '알 수 없음',
            'cause': '알 수 없음',
            'summary': (
                '기사 제목 기반 자동 등록. '
                '원문 상세 검증 전.'
            ),
            'status': (
                '자동 등록 · 상세 미검증'
            ),
            'auto_registered': True,
            'articles': [
                {
                    'publisher': (
                        review.get('publisher')
                        or '언론'
                    ),
                    'title': title,
                    'date': published,
                    'url': url
                }
            ]
        }

        target = next(
            (
                x for x in rows
                if same_incident(
                    x, incident
                )
            ),
            None
        )

        if target:
            merge(target, incident)
            linked += 1

        elif add(rows, incident):
            target = next(
                (
                    x for x in rows
                    if x.get('id')
                    == incident['id']
                ),
                None
            )

            created += 1

        if target:
            value = article_count(title)

            previous = (
                target.get('numeric_count')
                if isinstance(
                    target.get(
                        'numeric_count'
                    ),
                    (int, float)
                )
                else count(
                    target.get('size')
                )
            )

            old_day = valid_day(
                target.get(
                    'size_confirmed_at'
                )
                or target.get('updated')
                or target.get('disclosed')
            )

            correction = bool(
                re.search(
                    r'정정|재산정|최종 확정',
                    title
                )
            )

            newer = (
                not old_day
                or published >= old_day
            )

            size_changed = (
                value is not None
                and value != previous
                and newer
                and (
                    previous is None
                    or value > previous
                    or correction
                )
            )

            if size_changed:
                target.update(
                    size=(
                        f'보도 기준 {value:,}건'
                    ),
                    numeric_count=value,
                    size_confirmed_at=published,
                    size_source_url=url,
                    updated=published,
                    change_at=(
                        published
                        + 'T00:00:00+09:00'
                    ),
                    change_fields=['size']
                )

                updated += 1

        seen_urls.add(url)

    print(
        f'News: new={created}, '
        f'followups={linked}, '
        f'size_updates={updated}'
    )


def main():
    rows = []

    # 1. Restore current and persistent records.
    for filename in SOURCES:
        source = load(
            DATA / filename
        )

        if source:
            for item in source['incidents']:
                add(rows, item)

    # 2. Restore previously published records.
    old = remote('incidents.json')

    if isinstance(old, dict):
        for item in old.get(
            'incidents', []
        ):
            add(rows, item)

    # 3. Restore past Git-committed incidents.
    recover_history(rows)

    # 4. Restore verified Hyundai Card report.
    ensure_hyundai(rows)

    baseline_ids = {
        str(x['id'])
        for x in rows
    }

    # 5. Add new incidents and update leak counts.
    ingest(rows)

    # 6. Apply exclusions before publication.
    cleaned = []

    for item in rows:
        result = normalize(item)

        if result is not None:
            cleaned.append(result)

    rows = cleaned

    # Stop if a previously accepted record vanished.
    current_ids = {
        str(x['id'])
        for x in rows
    }

    if not baseline_ids.issubset(
        current_ids
    ):
        raise RuntimeError(
            'Previously accepted finance/public '
            'incidents were lost. '
            'Stopping deployment.'
        )

    rows.sort(
        key=lambda x: (
            str(
                x.get('disclosed')
                or x.get('occurred')
                or ''
            ),
            str(
                x.get('updated') or ''
            )
        ),
        reverse=True
    )

    built_at = now()

    # 7. Preserve existing UPDATE metadata.
    previous = remote(
        'incident_state.json'
    )

    old_states = (
        previous.get(
            'incidents', {}
        )
        if isinstance(previous, dict)
        else {}
    )

    states = {}

    for item in rows:
        ident = str(
            item['id']
        )

        past = (
            old_states.get(
                ident, {}
            )
            if isinstance(
                old_states, dict
            )
            else {}
        )

        if (
            not item.get('change_at')
            and isinstance(past, dict)
        ):
            item['change_at'] = (
                past.get('change_at')
            )

            item['change_fields'] = (
                past.get(
                    'change_fields', []
                )
            )

        states[ident] = {
            'fields': {
                field: str(
                    item.get(field) or ''
                )
                for field in TRACKED
            },
            'change_at': (
                item.get('change_at')
            ),
            'change_fields': (
                item.get(
                    'change_fields', []
                )
            )
        }

    # 8. Build public website.
    if SITE.exists():
        shutil.rmtree(SITE)

    (
        SITE / 'data'
    ).mkdir(
        parents=True
    )

    shutil.copy2(
        ROOT / 'index.html',
        SITE / 'index.html'
    )

    source = load(
        DATA / 'incidents.json'
    )

    meta = (
        copy.deepcopy(
            source.get('meta', {})
        )
        if source
        else {}
    )

    meta['built_at'] = built_at

    meta['last_build_note'] = (
        '등록 사고 누적 보존. '
        '일반기업 제외. '
        '금융·공공 사고만 공개.'
    )

    save(
        SITE / 'data/incidents.json',
        {
            'meta': meta,
            'incidents': rows
        }
    )

    save(
        SITE / 'data/incident_state.json',
        {
            'version': 5,
            'built_at': built_at,
            'incidents': states
        }
    )

    (
        SITE / '.nojekyll'
    ).write_text(
        '',
        encoding='utf-8'
    )

    # 9. Persist all accepted incidents.
    save(
        REGISTRY,
        {
            'version': 5,
            'built_at': built_at,
            'incidents': rows
        }
    )

    from collections import Counter

    counts = Counter(
        x.get('sector')
        for x in rows
    )

    has_hyundai = any(
        norm(x.get('name')) == '현대카드'
        for x in rows
    )

    print(
        f'Published {len(rows)} '
        f'finance/public incidents; '
        f'categories={dict(counts)}; '
        f'Hyundai Card={has_hyundai}; '
        f'built_at={built_at}'
    )


if __name__ == '__main__':
    main()
