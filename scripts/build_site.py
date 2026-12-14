
#!/usr/bin/env python3
"""Persistent cyber-watch registry: finance/public only."""

import json
import re
import hashlib
import shutil
import subprocess
import urllib.request

from datetime import datetime, date
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data'
SITE = ROOT / '_site'
REG = DATA / 'registered_incidents.json'

SOURCES = [
    'incidents.json',
    'historical_incidents.json',
    'verified_additions.json',
    'registered_incidents.json'
]

START = '2026-10-01'
NOW = lambda: datetime.now(
    ZoneInfo('Asia/Seoul')
).isoformat(timespec='seconds')

URL = 'https://nazombwa.github.io/cyber_watch/data/'

PUBLIC = re.compile(
    r'대학교|교육청|국립|공립|공사|공단|'
    r'정부|시청|구청|군청|도청|한국전력'
)

FINANCE = re.compile(
    r'은행|증권|보험|손보|생보|카드|캐피탈|'
    r'금융판매|금융투자협회|금융보안원|'
    r'페이먼츠|결제원|예탁결제원|'
    r'자산운용|가상자산|보험중개'
)

EVENT = re.compile(
    r'정보.{0,15}(유출|탈취)|'
    r'해킹.{0,15}(발생|피해|확인|당해)|'
    r'랜섬웨어.{0,15}(발생|피해)|침해사고'
)

BAD = re.compile(
    r'가능성|의혹|우려|추정|조사\s*중|'
    r'확인\s*중|예방|훈련|취약점|경고|'
    r'주의보|가이드|세미나|컨퍼런스|'
    r'칼럼|통계|백서|유출\s*없'
)

FOREIGN = re.compile(
    r'^(?:\[[^]]+\]\s*)?'
    r'(싱가포르|창이공항|일본|미국|영국|'
    r'중국|프랑스|독일|홍콩|대만|'
    r'태국|베트남|인도|호주)'
)

COUNT = re.compile(
    r'(\d[\d,]*(?:\.\d+)?)\s*'
    r'(억|만|천)?\s*(명|건|계정)'
)

EXCLUDE = {
    '롯데온', '롯데on', 'lotteon',
    'soop', '숲',
    '풀무원', '기아샵', '강남언니',
    '메타엠', 'metam'
}


def read(path):
    if not path.exists():
        return None

    obj = json.loads(
        path.read_text(encoding='utf-8-sig')
    )

    if (
        not isinstance(obj, dict)
        or not isinstance(obj.get('incidents'), list)
    ):
        raise ValueError(
            'Invalid incidents JSON: ' + str(path)
        )

    return obj


def norm(text):
    s = re.sub(
        r'[^0-9a-z가-힣]',
        '',
        str(text or '').casefold()
    )

    return {
        '에이엠씨손해보험': '에이엠씨손해보험중개',
        '롯데on': '롯데온',
        'lotteon': '롯데온'
    }.get(s, s)


def valid(value):
    s = str(value or '')[:10]

    try:
        date.fromisoformat(s)
    except ValueError:
        return ''

    today = datetime.now(
        ZoneInfo('Asia/Seoul')
    ).date().isoformat()

    return s if START <= s <= today else ''


def normalize(item):
    x = dict(item)
    name = str(x.get('name') or '')
    group = str(x.get('group') or '').lower()

    # Never publish excluded general businesses.
    if norm(name) in EXCLUDE:
        return None

    if norm(name) == '에이엠씨손해보험중개':
        x.update(
            name='에이엠씨손해보험중개',
            group='finance',
            sector='보험'
        )

    elif group == 'business':
        sector = str(x.get('sector') or '')

        if (
            re.search(r'가상자산|암호화폐', sector)
            or name in (
                '빗썸', '업비트', '코인원',
                '코빗', '고팍스'
            )
        ):
            x.update(
                group='finance',
                sector='기타금융'
            )

        elif PUBLIC.search(name):
            x.update(
                group='public',
                sector='공공기관'
            )

        else:
            return None

    elif group not in ('finance', 'public'):
        return None

    # Existing frontend recognizes "카드사".
    if (
        x['group'] == 'finance'
        and (
            x.get('sector') == '카드'
            or name.endswith('카드')
        )
    ):
        x['sector'] = '카드사'

    return x


def urls(x):
    return [
        a for a in (x.get('articles') or [])
        if isinstance(a, dict) and a.get('url')
    ]


def related(a, b):
    if str(a.get('id')) == str(b.get('id')):
        return True

    if norm(a.get('name')) != norm(b.get('name')):
        return False

    old_urls = {x['url'] for x in urls(a)}
    new_urls = {x['url'] for x in urls(b)}

    if old_urls & new_urls:
        return True

    da = valid(
        a.get('disclosed') or a.get('occurred')
    )
    db = valid(
        b.get('disclosed') or b.get('occurred')
    )

    if not da or not db:
        return False

    gap = abs(
        (
            date.fromisoformat(da)
            - date.fromisoformat(db)
        ).days
    )

    if gap > 21:
        return False

    return bool(
        a.get('auto_registered')
        or b.get('auto_registered')
        or norm(a.get('name'))
        == '에이엠씨손해보험중개'
    )


def add(rows, raw):
    if (
        not isinstance(raw, dict)
        or not raw.get('id')
        or not valid(
            raw.get('disclosed') or raw.get('occurred')
        )
    ):
        return False

    item = normalize(raw)

    if item is None:
        return False

    for old in rows:
        if not related(old, item):
            continue

        seen = {a['url'] for a in urls(old)}
        old.setdefault('articles', [])

        for article in urls(item):
            if article['url'] not in seen:
                old['articles'].append(article)
                seen.add(article['url'])

        for field in (
            'size', 'cause', 'affected',
            'impact', 'summary'
        ):
            unknown = (
                '', '알 수 없음',
                '미확인', '불명'
            )

            if (
                str(old.get(field) or '') in unknown
                and item.get(field)
            ):
                old[field] = item[field]

        return False

    rows.append(item)
    return True


def remote(filename):
    try:
        req = urllib.request.Request(
            URL + filename,
            headers={
                'User-Agent': 'CyberWatch/2',
                'Cache-Control': 'no-cache'
            }
        )

        with urllib.request.urlopen(
            req, timeout=10
        ) as f:
            return json.load(f)

    except Exception as e:
        print('Remote history unavailable:', e)
        return None


def history(rows):
    try:
        commits = subprocess.check_output(
            [
                'git', 'log', '-n', '80',
                '--format=%H', '--', 'data'
            ],
            cwd=ROOT,
            text=True
        ).splitlines()

    except Exception as e:
        print('Git history unavailable:', e)
        return

    restored = 0

    for commit in commits:
        for filename in SOURCES:
            try:
                blob = subprocess.check_output(
                    [
                        'git', 'show',
                        f'{commit}:data/{filename}'
                    ],
                    cwd=ROOT,
                    stderr=subprocess.DEVNULL,
                    timeout=4
                )

                obj = json.loads(
                    blob.decode('utf-8-sig')
                )

                for item in obj.get('incidents', []):
                    if add(rows, item):
                        restored += 1

            except (
                subprocess.CalledProcessError,
                UnicodeError,
                ValueError,
                TimeoutError
            ):
                pass

    print(
        'Restored from git history:',
        restored
    )


def restore_hyundai(rows):
    if any(
        norm(x.get('name')) == '현대카드'
        for x in rows
    ):
        return

    # Verified Yonhap report, December 8, 2026.
    add(rows, {
        'id': 'verified-hyundaicard-20261208',
        'name': '현대카드',
        'group': 'finance',
        'sector': '카드사',
        'occurred': '2026-12-06',
        'disclosed': '2026-12-08',
        'updated': '2026-12-08',
        'size': '가맹점주 개인정보 약 80만 건(유출 정황)',
        'numeric_count': 800000,
        'cause': (
            '가맹점별 적립률 조회 페이지에서 '
            '대량 정보 조회'
        ),
        'summary': (
            '2026-12-08 현대카드가 약 80만 건의 '
            '가맹점주 개인정보 유출 정황을 확인하고 '
            '당국에 신고했다고 보도됨.'
        ),
        'articles': [{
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
        }]
    })

    print('Verified Hyundai Card incident restored')


def classify(name):
    if re.search(
        r'보험|손보|생보|금융판매|손해사정',
        name
    ):
        return '보험'

    if re.search(r'카드|캐피탈', name):
        return '카드사'

    if re.search(r'증권|자산운용', name):
        return '증권'

    if '은행' in name:
        return '은행'

    return '기타금융'


def ingest(rows):
    path = DATA / 'review_queue.json'

    if not path.exists():
        return

    reviews = json.loads(
        path.read_text(encoding='utf-8-sig')
    ).get('reviews', [])

    seen = {
        a['url']
        for row in rows
        for a in urls(row)
    }

    added = 0

    reviews = sorted(
        (
            r for r in reviews
            if isinstance(r, dict)
        ),
        key=lambda r: str(
            r.get('published') or ''
        )
    )

    for r in reviews:
        title = str(r.get('title') or '')
        link = str(r.get('url') or '')
        day = valid(r.get('published'))

        if (
            not day
            or not link.startswith(
                ('http://', 'https://')
            )
            or link in seen
            or BAD.search(title)
            or FOREIGN.search(title)
            or not EVENT.search(title)
        ):
            continue

        names = [
            str(o.get('name') or '')
            for o in (
                r.get('mentioned_organizations') or []
            )
            if isinstance(o, dict)
        ]

        if '현대카드' in title:
            names.insert(0, '현대카드')

        if '에이엠씨손해보험' in title:
            names.insert(
                0, '에이엠씨손해보험중개'
            )

        if any(
            word in title
            for word in (
                '메타엠', 'MetaM',
                '롯데온', '롯데ON', 'SOOP'
            )
        ):
            continue

        names.sort(key=len, reverse=True)

        org = next(
            (
                n for n in names
                if (
                    norm(n) not in EXCLUDE
                    and norm(n) in norm(title)
                    and (
                        FINANCE.search(n)
                        or PUBLIC.search(n)
                    )
                )
            ),
            None
        )

        if not org:
            continue

        group = (
            'finance'
            if FINANCE.search(org)
            else 'public'
        )

        article = {
            'publisher': r.get('publisher') or '언론',
            'title': title,
            'url': link,
            'date': day
        }

        record = {
            'id': 'news-' + hashlib.sha256(
                (norm(org) + day).encode()
            ).hexdigest()[:14],
            'name': org,
            'group': group,
            'sector': (
                classify(org)
                if group == 'finance'
                else '공공기관'
            ),
            'disclosed': day,
            'updated': day,
            'size': '알 수 없음',
            'cause': '알 수 없음',
            'summary': (
                '기사 제목 기반 자동 등록 · '
                '세부 내용 미검증'
            ),
            'status': (
                '자동 등록 · 원문 확인 필요'
            ),
            'articles': [article],
            'auto_registered': True
        }

        if add(rows, record):
            added += 1

        target = next(
            (
                x for x in rows
                if related(x, record)
            ),
            None
        )

        nums = []

        for m in COUNT.finditer(title):
            context = title[
                max(0, m.start() - 30):
                m.end() + 30
            ]

            if not re.search(
                r'유출|탈취',
                context
            ):
                continue

            factor = {
                '억': 100000000,
                '만': 10000,
                '천': 1000,
                None: 1
            }[m.group(2)]

            nums.append(
                int(
                    float(
                        m.group(1).replace(',', '')
                    ) * factor
                )
            )

        if target and nums:
            number = max(nums)
            old = target.get('numeric_count')

            if not isinstance(
                old, (int, float)
            ):
                oldmatch = COUNT.search(
                    str(
                        target.get('size') or ''
                    )
                )

                if oldmatch:
                    factor = {
                        '억': 100000000,
                        '만': 10000,
                        '천': 1000,
                        None: 1
                    }[oldmatch.group(2)]

                    old = int(
                        float(
                            oldmatch.group(1).replace(
                                ',', ''
                            )
                        ) * factor
                    )
                else:
                    old = None

            if (
                old is None
                or number > old
                or (
                    number < old
                    and re.search(
                        r'정정|최종|확정|재산정',
                        title
                    )
                )
            ):
                target.update(
                    size=f'보도 기준 {number:,}건',
                    numeric_count=number,
                    updated=day,
                    change_at=(
                        day + 'T00:00:00+09:00'
                    ),
                    change_fields=['size']
                )

        seen.add(link)

    print('New news incidents:', added)


def write(path, obj):
    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    path.write_text(
        json.dumps(
            obj,
            ensure_ascii=False,
            indent=2
        ) + '\n',
        encoding='utf-8'
    )


def main():
    rows = []

    # Load all saved and verified incidents.
    for filename in SOURCES:
        obj = read(DATA / filename)

        if obj:
            for item in obj['incidents']:
                add(rows, item)

    # Recover cases retained on the prior website.
    old = remote('incidents.json')

    if isinstance(old, dict):
        for item in old.get('incidents', []):
            add(rows, item)

    # Recover past committed records.
    history(rows)

    # Restore independently verified card incident.
    restore_hyundai(rows)

    before = len(rows)

    # New article reports may add or update cases.
    ingest(rows)

    rows.sort(
        key=lambda x: (
            str(
                x.get('disclosed')
                or x.get('occurred')
                or ''
            ),
            str(x.get('updated') or '')
        ),
        reverse=True
    )

    if len(rows) < before:
        raise RuntimeError(
            'Unexpected reduction of registered incidents'
        )

    built = NOW()

    write(REG, {
        'version': 3,
        'built_at': built,
        'incidents': rows
    })

    # Build public website.
    if SITE.exists():
        shutil.rmtree(SITE)

    (SITE / 'data').mkdir(
        parents=True
    )

    shutil.copy2(
        ROOT / 'index.html',
        SITE / 'index.html'
    )

    prev = remote('incident_state.json')

    oldstate = (
        prev.get('incidents', {})
        if isinstance(prev, dict)
        else {}
    )

    state = {}

    for x in rows:
        older = (
            oldstate.get(str(x['id']), {})
            if isinstance(oldstate, dict)
            else {}
        )

        if (
            not x.get('change_at')
            and isinstance(older, dict)
        ):
            x['change_at'] = older.get(
                'change_at'
            )
            x['change_fields'] = older.get(
                'change_fields', []
            )

        state[str(x['id'])] = {
            'fields': {
                k: str(x.get(k) or '')
                for k in (
                    'size', 'cause',
                    'affected', 'impact'
                )
            },
            'change_at': x.get('change_at'),
            'change_fields': x.get(
                'change_fields', []
            )
        }

    write(
        SITE / 'data/incident_state.json',
        {
            'version': 3,
            'built_at': built,
            'incidents': state
        }
    )

    source = read(
        DATA / 'incidents.json'
    ) or {'meta': {}}

    meta = source.get('meta') or {}
    meta['built_at'] = built

    write(
        SITE / 'data/incidents.json',
        {
            'meta': meta,
            'incidents': rows
        }
    )

    (SITE / '.nojekyll').write_text(
        '',
        encoding='utf-8'
    )

    print(
        'Published:', len(rows),
        'Hyundai Card:',
        any(
            norm(x.get('name')) == '현대카드'
            for x in rows
        )
    )


if __name__ == '__main__':
    main()
