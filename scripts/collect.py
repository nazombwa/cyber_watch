
#!/usr/bin/env python3
"""RSS + DailySecu recent index discovery. Review candidates only."""
import datetime as dt
import email.utils
import hashlib
import html
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from urllib.parse import urljoin, urlsplit, urlunsplit, parse_qsl

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data'
KST = dt.timezone(dt.timedelta(hours=9))
START = dt.date(2026, 10, 1)
SIGNALS = (
    '해킹', '유출', '침해', '랜섬웨어', '사이버 공격',
    '사이버공격', '개인정보', '정보 노출', '정보노출',
    '무단 접속', '무단접속', '비인가', '탈취',
    '공격 정황', '불법접근', '악성코드', '침입', '노출 정황'
)
INSURANCE = (
    '보험', '설계사', '손해사정', '법인보험대리점',
    'GA', '글로벌금융판매'
)
FINANCE = (
    '은행', '증권', '카드', '캐피탈', '금융',
    '핀테크', '페이', '결제', '온투'
)


def load(name, default):
    p = DATA / name
    return json.loads(p.read_text(encoding='utf-8')) if p.exists() else default


def save(name, value):
    DATA.mkdir(parents=True, exist_ok=True)
    p = DATA / name
    tmp = p.with_suffix('.tmp')
    tmp.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + '\n',
        encoding='utf-8'
    )
    tmp.replace(p)


def clean(value):
    return re.sub(
        r'\s+', ' ',
        html.unescape(re.sub(r'<[^>]+>', ' ', value or ''))
    ).strip()


def date_of(raw):
    if not raw:
        return ''
    try:
        return email.utils.parsedate_to_datetime(
            raw
        ).astimezone(KST).date().isoformat()
    except (TypeError, ValueError, OverflowError):
        return raw[:10] if re.match(
            r'^\d{4}-\d{2}-\d{2}', raw
        ) else ''


def canonical_url(url):
    parts = urlsplit(url.strip())
    if parts.hostname and parts.hostname.endswith('dailysecu.com'):
        params = dict(parse_qsl(parts.query))
        if 'idxno' in params:
            return (
                'https://www.dailysecu.com/news/articleView.html'
                f'?idxno={params["idxno"]}'
            )
    return urlunsplit((
        parts.scheme, parts.netloc.lower(),
        parts.path, parts.query, ''
    ))


def to_row(title, url, publisher, published='', summary='', method='RSS'):
    title = clean(title)
    summary = clean(summary)[:500]
    url = canonical_url(url)
    if not title or not url.startswith(('https://', 'http://')):
        return None
    if published and published < START.isoformat():
        return None
    text = (title + ' ' + summary).casefold()
    if not any(s.casefold() in text for s in SIGNALS):
        return None

    priority = (
        '보험관련'
        if any(s.casefold() in title.casefold() for s in INSURANCE)
        else '금융관련'
        if any(s in title for s in FINANCE)
        else '기타'
    )

    return {
        'id': hashlib.sha256(url.encode()).hexdigest()[:16],
        'publisher': publisher,
        'title': title,
        'url': url,
        'published': published,
        'priority': priority,
        'excerpt': summary,
        'review_status': '검토 대기',
        'discovery_method': method
    }


def fetch(url):
    req = urllib.request.Request(url, headers={
        'User-Agent':
            'Mozilla/5.0 (compatible; CyberIncidentWatch/1.1; metadata-only)',
        'Accept':
            'application/rss+xml,application/xml,text/html;q=0.9,*/*;q=0.8'
    })
    with urllib.request.urlopen(req, timeout=20) as resp:
        return resp.read(3_000_000)


def parse_rss(payload, publisher):
    root = ET.fromstring(payload)
    rows = []

    for item in root.findall('.//item'):
        def val(name):
            node = item.find(name)
            return ''.join(node.itertext()).strip() if node is not None else ''

        row = to_row(
            val('title'),
            val('link'),
            publisher,
            date_of(val('pubDate')),
            val('description')
        )
        if row:
            rows.append(row)
    return rows


class ArticleAnchors(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.current = None
        self.links = []

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if (
            tag == 'a'
            and 'articleView.html' in d.get('href', '')
            and 'idxno=' in d.get('href', '')
        ):
            self.current = [d['href'], []]

    def handle_data(self, data):
        if self.current:
            self.current[1].append(data)

    def handle_endtag(self, tag):
        if self.current and tag == 'a':
            self.links.append((
                self.current[0],
                ' '.join(self.current[1])
            ))
            self.current = None


def parse_dailysecu_index(payload, today=None):
    """Discover articles from recent listings without inventing dates."""
    today = today or dt.datetime.now(KST).date()
    body = payload.decode('utf-8', errors='replace')
    parser = ArticleAnchors()
    parser.feed(body)
    rows = []

    for href, title in parser.links:
        title = clean(title)
        url = urljoin(
            'https://www.dailysecu.com',
            html.unescape(href)
        )

        pos = body.find(href)
        vicinity = body[pos:pos + 1800] if pos >= 0 else ''
        m = re.search(
            r'(\d{2})-(\d{2})\s+(\d{2}):(\d{2})',
            clean(vicinity)
        )
        published = ''

        if m:
            month, day = int(m.group(1)), int(m.group(2))
            try:
                possible = dt.date(today.year, month, day)
                if possible > today + dt.timedelta(days=1):
                    possible = dt.date(today.year - 1, month, day)
                published = possible.isoformat()
            except ValueError:
                pass

        row = to_row(
            title, url, '데일리시큐', published,
            method='데일리시큐 최근 기사 목록'
        )
        if row:
            rows.append(row)

    return rows


def main():
    feeds = load('feeds.json', {'feeds': []}).get('feeds', [])
    prev = load('candidates.json', {'candidates': []})

    by_url = {
        canonical_url(r.get('url', '')): r
        for r in prev.get('candidates', [])
        if r.get('url')
    }

    stats = []
    errors = []
    added = 0
    rss_ok = 0
    index_ok = 0

    def absorb(rows):
        nonlocal added

        for row in rows:
            url = row['url']
            if url not in by_url:
                by_url[url] = row
                added += 1
            else:
                old = by_url[url]
                if not old.get('published') and row.get('published'):
                    old['published'] = row['published']

    for feed in feeds:
        if not feed.get('enabled') or not feed.get('url'):
            continue

        publisher = feed.get('publisher', '미상')
        try:
            rows = parse_rss(fetch(feed['url']), publisher)
            absorb(rows)
            rss_ok += 1
            stats.append({
                'source': feed['url'],
                'status': 'ok',
                'matching_articles': len(rows)
            })
        except Exception as exc:
            errors.append({
                'source': feed['url'],
                'error': str(exc)[:220]
            })

    for page in (1, 2):
        url = (
            'https://www.dailysecu.com/news/'
            f'articleList.html?page={page}&view_type=sm'
        )
        try:
            rows = parse_dailysecu_index(fetch(url))
            absorb(rows)
            index_ok += 1
            stats.append({
                'source': url,
                'status': 'ok',
                'matching_articles': len(rows)
            })
        except Exception as exc:
            errors.append({
                'source': url,
                'error': str(exc)[:220]
            })

    now = dt.datetime.now(KST).isoformat(timespec='minutes')

    output = {
        'metadata': {
            **prev.get('metadata', {}),
            'last_attempt': now,
            'successful_feeds': rss_ok,
            'successful_index_pages': index_ok,
            'failed_sources': errors,
            'source_stats': stats,
            'new_candidates': added,
            'note': '기사 후보. 사고 여부 검증 없이 공개 사고로 자동 게시하지 않음.'
        },
        'candidates': sorted(
            by_url.values(),
            key=lambda r: r.get('published') or '',
            reverse=True
        )[:2500]
    }

    save('candidates.json', output)

    status = load('collection_status.json', {})
    status.update({
        'last_attempt': now,
        'last_success':
            now if rss_ok or index_ok else status.get('last_success'),
        'successes': rss_ok,
        'index_successes': index_ok,
        'failures': errors,
        'source_stats': stats,
        'candidates_added': added
    })
    save('collection_status.json', status)

    print(
        f'COLLECT rss_ok={rss_ok} index_ok={index_ok} '
        f'added={added} total={len(output["candidates"])}'
    )

    for item in errors:
        print('WARN', item)

    return 0 if rss_ok or index_ok else 1


if __name__ == '__main__':
    sys.exit(main())
