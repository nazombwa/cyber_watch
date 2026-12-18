
#!/usr/bin/env python3
"""Cyber Watch: cumulative incident dashboard builder."""

import copy
import hashlib
import json
import re
import shutil
import urllib.parse
import urllib.request

from collections import Counter
from datetime import date, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
SITE = ROOT / "_site"
REGISTRY = DATA / "registered_incidents.json"

KST = ZoneInfo("Asia/Seoul")
START = date(2026, 10, 1)

SOURCES = (
    "manual_confirmed_incidents.json",
    "registered_incidents.json",
    "incidents.json",
    "historical_incidents.json",
    "verified_additions.json",
)

PUBLISHED = (
    "https://nazombwa.github.io/"
    "cyber_watch/data/"
)

FIELDS = (
    "size",
    "cause",
    "affected",
    "impact",
)

UNKNOWN = {
    "",
    "알 수 없음",
    "미확인",
    "불명",
    "확인 중",
    "조사 중",
    "해당 없음",
}

ALIASES = {
    "국민은행": "KB국민은행",
    "kb국민은행": "KB국민은행",
    "수협은행": "Sh수협은행",
    "sh수협은행": "Sh수협은행",
    "sc은행": "SC제일은행",
    "스탠다드차타드은행": "SC제일은행",
    "에이엠씨손해보험": "에이엠씨손해보험중개",
    "국민건강보험": "국민건강보험공단",
}

EXCLUDED = {
    "메타엠",
    "metam",
    "롯데온",
    "lotteon",
    "soop",
    "숲",
    "웅진프리드라이프",
    "풀무원",
    "기아샵",
    "강남언니",
    "은행증권",
}

GENERIC = {
    "저축은행",
    "은행",
    "보험사",
    "보험회사",
    "증권사",
    "카드사",
    "금융사",
    "금융회사",
    "금융권",
    "공공기관",
    "정부기관",
    "캐피탈사",
    "가상자산거래소",
    "거래소",
}

INSURERS = {
    "삼성화재",
    "현대해상",
    "한화생명",
    "교보생명",
    "미래에셋생명",
    "메트라이프",
    "AIA생명",
    "ABL생명",
    "신한라이프",
    "동양생명",
    "라이나생명",
    "흥국화재",
    "흥국생명",
    "푸본현대생명",
    "NH농협생명",
    "에이엠씨손해보험중개",
}

CARDS = {
    "현대카드",
    "신한카드",
    "삼성카드",
    "KB국민카드",
    "롯데카드",
    "하나카드",
    "우리카드",
    "BC카드",
    "비씨카드",
    "NH농협카드",
}

CRYPTO = {
    "빗썸",
    "업비트",
    "코인원",
    "코빗",
    "고팍스",
}

PUBLIC_NAMES = {
    "국민건강보험공단",
}

UNIVERSITY = re.compile(
    r"대학|대학교|대학병원|하버드|harvard",
    re.I,
)

FOREIGN = re.compile(
    r"^(싱가포르|일본|미국|영국|중국|"
    r"프랑스|독일|홍콩|대만|호주|"
    r"베트남|태국|인도)",
    re.I,
)

FINANCE = re.compile(
    r"은행|증권|보험|손보|생보|"
    r"카드|캐피탈|금융판매|손해사정|"
    r"자산운용|투자자문|금융보안원|"
    r"금융투자협회|금융결제원|"
    r"예탁결제원|금융감독원|"
    r"금융위원회|전자금융|"
    r"페이먼츠|결제대행",
)

PUBLIC = re.compile(
    r"교육청|시청|구청|군청|도청|"
    r"행정안전부|한국전력|"
    r"한국인터넷진흥원|한국조폐공사|"
    r"한국도로공사|한국가스공사|"
    r"한국수자원공사|국민연금공단|"
    r"국민건강보험공단|정보공개포털",
)

EVENT = re.compile(
    r"유출|탈취|해킹|랜섬웨어|"
    r"침해사고|비인가\s*접근|불법\s*접근",
)

NOT_EVENT = re.compile(
    r"모의해킹|훈련|취약점|"
    r"세미나|가이드|칼럼|백서|"
    r"예방수칙|주의보|"
    r"유출\s*없|유출되지",
)

RECAP = re.compile(
    r"과거|지난해|작년|재조명|재발|"
    r"반면교사|되짚|돌아보|비교|"
    r"타산지석|[①②③④⑤]|"
    r"1년\s*만|사태\s*1년",
)

# Multiple organization names joined together.
COMPOSITE_NAME = re.compile(
    r"[·ㆍ•/／＆&+]|"
    r"\s(?:및|와|과)\s"
)


def raw_key(value):
    return re.sub(
        r"[^0-9a-z가-힣]",
        "",
        str(value or "").casefold(),
    )


def org_name(name):
    name = str(name or "").strip()
    return ALIASES.get(raw_key(name), name)


def org_key(name):
    return raw_key(org_name(name))


def day(value):
    try:
        d = date.fromisoformat(
            str(value or "")[:10]
        )
    except ValueError:
        return ""

    today = datetime.now(KST).date()

    if START <= d <= today:
        return d.isoformat()

    return ""


def read_json(path):
    if not path.exists():
        return None

    obj = json.loads(
        path.read_text(
            encoding="utf-8-sig"
        )
    )

    if (
        not isinstance(obj, dict)
        or not isinstance(obj.get("incidents"), list)
    ):
        raise ValueError(
            f"Invalid incident file: {path}"
        )

    return obj


def write_json(path, obj):
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    path.write_text(
        json.dumps(
            obj,
            ensure_ascii=False,
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )


def remote(filename):
    try:
        request = urllib.request.Request(
            PUBLISHED + filename,
            headers={
                "User-Agent": "CyberWatch/14",
                "Cache-Control": "no-cache",
            },
        )

        with urllib.request.urlopen(
            request,
            timeout=7,
        ) as response:
            return json.load(response)

    except Exception as exc:
        print(
            "Prior publication unavailable:",
            filename,
            str(exc)[:90],
        )
        return None


# Article URL and headline deduplication.

def canonical_url(value):
    try:
        u = urllib.parse.urlsplit(
            str(value or "").strip()
        )

        if (
            u.scheme.lower() not in ("http", "https")
            or not u.hostname
        ):
            return ""

        host = (
            u.hostname.lower()
            .removeprefix("www.")
        )

        path = re.sub(
            r"/+",
            "/",
            urllib.parse.unquote(u.path),
        ).rstrip("/") or "/"

        keep = {
            "id",
            "no",
            "idx",
            "aid",
            "oid",
            "article_id",
            "articleid",
            "news_id",
        }

        query = urllib.parse.urlencode(
            sorted(
                (k.lower(), v)
                for k, v in urllib.parse.parse_qsl(
                    u.query
                )
                if k.lower() in keep
            )
        )

        return urllib.parse.urlunsplit(
            (
                "https",
                host,
                path,
                query,
                "",
            )
        )

    except ValueError:
        return ""


def dedup_articles(articles):
    output = []
    seen_urls = set()
    seen_titles = set()

    for article in articles or []:
        if not isinstance(article, dict):
            continue

        link = canonical_url(
            article.get("url")
        )

        publisher = raw_key(
            article.get("publisher")
            or article.get("source")
        )

        headline = raw_key(
            article.get("title")
        )

        identity = (
            (publisher, headline)
            if publisher and len(headline) >= 14
            else None
        )

        if (
            not link
            or link in seen_urls
            or (
                identity
                and identity in seen_titles
            )
        ):
            continue

        item = copy.deepcopy(article)
        item["url"] = link

        output.append(item)
        seen_urls.add(link)

        if identity:
            seen_titles.add(identity)

    return output


def links(row):
    return {
        canonical_url(a.get("url"))
        for a in row.get(
            "articles", []
        ) or []
        if isinstance(a, dict)
    } - {""}


# Financial/public classification.

def sector(name, previous=""):
    ident = org_key(name)

    if (
        ident in {
            org_key(x) for x in CARDS
        }
        or re.search(r"카드|캐피탈", name)
    ):
        return "카드"

    if (
        ident in {
            org_key(x) for x in INSURERS
        }
        or re.search(
            r"보험|손보|생보|금융판매|손해사정",
            name,
        )
    ):
        return "보험"

    if re.search(
        r"증권|자산운용|투자자문",
        name,
    ):
        return "증권"

    if "은행" in name:
        return "은행"

    for label, pattern in (
        ("카드", r"카드|캐피탈"),
        ("보험", r"보험|손보|생보"),
        ("증권", r"증권|운용"),
        ("은행", r"은행"),
    ):
        if re.search(pattern, previous):
            return label

    return "기타금융"


def classify(raw):
    if not isinstance(raw, dict):
        return None

    row = copy.deepcopy(raw)

    name = org_name(
        row.get("name")
    )

    ident = org_key(name)

    excluded = {
        org_key(x)
        for x in EXCLUDED | GENERIC
    }

    # Apply this to every source, including
    # previously registered incidents.
    if (
        not ident
        or COMPOSITE_NAME.search(name)
        or ident in excluded
        or UNIVERSITY.search(name)
        or FOREIGN.search(name)
    ):
        return None

    group = str(
        row.get("group") or ""
    ).lower()

    previous_sector = str(
        row.get("sector") or ""
    )

    public = (
        ident in {
            org_key(x)
            for x in PUBLIC_NAMES
        }
        or bool(PUBLIC.search(name))
    )

    finance = (
        ident in {
            org_key(x)
            for x in INSURERS | CARDS | CRYPTO
        }
        or bool(FINANCE.search(name))
    )

    if ident == org_key(
        "국민건강보험공단"
    ):
        group = "public"

    elif group == "business":
        if ident not in {
            org_key(x)
            for x in CRYPTO
        }:
            return None

        group = "finance"

    elif group == "public":
        if not public:
            return None

    elif group == "finance":
        # Retain existing accepted finance records.
        pass

    elif finance:
        group = "finance"

    elif public:
        group = "public"

    else:
        return None

    row["name"] = name
    row["group"] = group

    row["sector"] = (
        "공공기관"
        if group == "public"
        else sector(name, previous_sector)
    )

    row["articles"] = dedup_articles(
        row.get("articles")
    )

    return row


# Incident identification and merging.

def disclosed(row):
    return day(
        row.get("disclosed")
        or row.get("occurred")
    )


def wrong_auto(row):
    is_auto = (
        row.get("auto_registered")
        or str(
            row.get("id", "")
        ).startswith("news-")
    )

    if not is_auto:
        return False

    name = org_key(
        row.get("name")
    )

    d = disclosed(row)

    return (
        (
            name == org_key("롯데카드")
            and d in {
                "2026-12-15",
                "2026-12-16",
            }
        )
        or (
            name in {
                org_key("한투저축은행"),
                org_key("예가람저축은행"),
                org_key("한투·예가람저축은행"),
            }
            and d == "2026-12-17"
        )
    )


def same(a, b):
    if str(a.get("id")) == str(
        b.get("id")
    ):
        return True

    if org_key(
        a.get("name")
    ) != org_key(
        b.get("name")
    ):
        return False

    if (
        a.get("incident_key")
        and a.get("incident_key")
        == b.get("incident_key")
    ):
        return True

    if links(a) & links(b):
        return True

    da = disclosed(a)
    db = disclosed(b)

    if not da or not db:
        return False

    name = org_key(
        a.get("name")
    )

    if name == org_key("현대카드"):
        return (
            "2026-12-08" <= da <= "2026-12-17"
            and "2026-12-08" <= db <= "2026-12-17"
        )

    if name == org_key("빗썸"):
        if (
            "2026-10-01" <= da <= "2026-11-30"
            and "2026-10-01" <= db <= "2026-11-30"
        ):
            difference = abs(
                (
                    date.fromisoformat(da)
                    - date.fromisoformat(db)
                ).days
            )

            return difference <= 60

    if da != db:
        return False

    if (
        a.get("auto_registered")
        or b.get("auto_registered")
    ):
        return True

    cause_a = raw_key(
        a.get("cause")
    )

    cause_b = raw_key(
        b.get("cause")
    )

    return bool(
        cause_a
        and cause_a == cause_b
    )


def quality(row):
    result = (
        100
        if row.get("verified_seed")
        else 0
    )

    result += (
        40
        if not row.get("auto_registered")
        else 0
    )

    for field in (
        "summary",
        "cause",
        "size",
        "affected",
        "impact",
    ):
        value = str(
            row.get(field) or ""
        ).strip()

        if (
            value not in UNKNOWN
            and "자동 등록" not in value
            and "검증 전" not in value
        ):
            result += (
                min(len(value), 150) / 10
            )

    return result


def merge(target, incoming):
    target["articles"] = dedup_articles(
        (target.get("articles") or [])
        + (incoming.get("articles") or [])
    )

    dates = [
        d
        for d in (
            disclosed(target),
            disclosed(incoming),
        )
        if d
    ]

    if dates:
        target["disclosed"] = min(dates)

    for field in (
        "summary",
        "cause",
        "size",
        "affected",
        "impact",
        "status",
    ):
        old = str(
            target.get(field) or ""
        ).strip()

        new = str(
            incoming.get(field) or ""
        ).strip()

        if old in UNKNOWN and new not in UNKNOWN:
            target[field] = copy.deepcopy(
                incoming[field]
            )

    # An additional article alone is not UPDATE.
    if (
        not target.get("change_at")
        and incoming.get("change_at")
    ):
        target["change_at"] = (
            incoming["change_at"]
        )

        target["change_fields"] = copy.deepcopy(
            incoming.get("change_fields") or []
        )


def add(rows, raw):
    if (
        not isinstance(raw, dict)
        or not raw.get("id")
        or not disclosed(raw)
    ):
        return False

    item = classify(raw)

    if (
        item is None
        or wrong_auto(item)
    ):
        return False

    for index, current in enumerate(rows):
        if same(current, item):
            if (
                quality(item) > quality(current)
                and not current.get("verified_seed")
            ):
                merge(item, current)
                rows[index] = item

            else:
                merge(current, item)

            return False

    rows.append(item)
    return True


# Preserve three previously identified incidents.

def seeds():
    return [
        {
            "id": "manual-hyundaicard-20261208",
            "name": "현대카드",
            "group": "finance",
            "sector": "카드",
            "disclosed": "2026-12-08",
            "size": "가맹점주 개인정보 약 80만 건 유출 정황",
            "summary": "2026년 12월 8일 공개된 개인정보 유출 정황.",
            "verified_seed": True,
            "articles": [
                {
                    "publisher": "연합뉴스",
                    "date": "2026-12-08",
                    "title": "현대카드 가맹점주 개인정보 유출 정황",
                    "url": "https://www.yna.co.kr/view/AKR20261208178900002",
                }
            ],
        },
        {
            "id": "manual-wooribank-20261217",
            "name": "우리은행",
            "group": "finance",
            "sector": "은행",
            "disclosed": "2026-12-17",
            "size": "14,175건(기사 보도 기준, 재확인 필요)",
            "summary": "외부 제휴서비스 신청 시스템 관련 개인정보 유출 보도.",
            "verified_seed": True,
            "articles": [
                {
                    "publisher": "뉴스핌",
                    "date": "2026-12-17",
                    "title": "우리은행 개인정보 유출 보도",
                    "url": "https://www.newspim.com/news/view/20261217000836",
                }
            ],
        },
        {
            "id": "manual-scbank-20261217",
            "name": "SC제일은행",
            "group": "finance",
            "sector": "은행",
            "disclosed": "2026-12-17",
            "size": "고객 236명",
            "summary": "인터넷뱅킹 부가서비스 비정상적 조회에 따른 고객정보 유출 보도.",
            "verified_seed": True,
            "articles": [
                {
                    "publisher": "파이낸셜뉴스",
                    "date": "2026-12-17",
                    "title": "SC제일은행 고객 236명 정보유출",
                    "url": "https://www.fnnews.com/news/202612171313337653",
                }
            ],
        },
    ]


# Conservative new incident registration.

def subject(news):
    title = str(
        news.get("title") or ""
    ).strip()

    head = re.sub(
        r"^(?:\[[^]]+\]\s*)+",
        "",
        title,
    )

    if (
        not EVENT.search(head)
        or NOT_EVENT.search(head)
        or RECAP.search(head)
        or FOREIGN.search(head)
        or UNIVERSITY.search(head)
    ):
        return None

    initial = re.split(
        r"[.…!?]|\s[-—]\s",
        head,
        maxsplit=1,
    )[0].strip()

    if re.match(
        r"^(금융권|금융사|은행권|금융회사|"
        r"개인정보|해킹)",
        initial,
    ):
        return None

    # Reject multiple organizations in the subject.
    opening = re.split(
        r"\s(?:해킹|침해|유출|고객정보|"
        r"개인정보|정보유출|사고)",
        initial,
        maxsplit=1,
    )[0]

    if COMPOSITE_NAME.search(opening):
        return None

    known = sorted(
        INSURERS | CARDS | CRYPTO | {
            "글로벌금융판매",
            "KB국민은행",
            "국민은행",
            "Sh수협은행",
            "수협은행",
            "SC제일은행",
            "우리은행",
            "국민건강보험공단",
            "한양증권",
        },
        key=len,
        reverse=True,
    )

    for name in known:
        if initial.startswith(name):
            remaining = initial[len(name):]

            if (
                not remaining
                or not re.match(
                    r"[가-힣A-Za-z0-9]",
                    remaining,
                )
            ):
                return org_name(name)

    match = re.match(
        r"^([가-힣A-Za-z0-9]{2,32}?"
        r"(?:저축은행|은행|증권|"
        r"손해보험|생명보험|보험중개|"
        r"보험|카드|캐피탈|금융판매))"
        r"(?=\s|[,·…“\"'‘’]|$)",
        initial,
    )

    if match:
        return org_name(
            match.group(1)
        )

    return None


def ingest(rows):
    path = DATA / "review_queue.json"

    if not path.exists():
        return

    queue = json.loads(
        path.read_text(
            encoding="utf-8-sig"
        )
    )

    reviews = (
        queue.get("reviews", [])
        if isinstance(queue, dict)
        else []
    )

    added = 0

    for news in sorted(
        (
            x for x in reviews
            if isinstance(x, dict)
        ),
        key=lambda x: str(
            x.get("published") or ""
        ),
    ):
        when = day(
            news.get("published")
        )

        link = canonical_url(
            news.get("url")
        )

        name = subject(news)

        if not (
            when
            and link
            and name
        ):
            continue

        info = classify(
            {
                "name": name,
                "group": "unknown",
            }
        )

        if not info:
            continue

        uid = hashlib.sha256(
            (
                org_key(name)
                + "|"
                + link
            ).encode("utf-8")
        ).hexdigest()[:16]

        item = {
            "id": "news-" + uid,
            "name": name,
            "group": info["group"],
            "sector": info["sector"],
            "disclosed": when,
            "updated": when,
            "size": "알 수 없음",
            "cause": "알 수 없음",
            "summary": "기사 제목 기반 자동 등록. 세부 사실 확인 전.",
            "status": "자동 등록 · 상세 미검증",
            "auto_registered": True,
            "articles": [
                {
                    "publisher": (
                        news.get("publisher")
                        or "언론"
                    ),
                    "title": (
                        news.get("title")
                        or ""
                    ),
                    "date": when,
                    "url": link,
                }
            ],
        }

        existing = [
            r for r in rows
            if org_key(
                r.get("name")
            ) == org_key(name)
        ]

        # Avoid inventing another incident from a
        # later article about an existing institution.
        if existing and not any(
            same(r, item)
            for r in existing
        ):
            print(
                "Manual review required:",
                name,
                str(
                    news.get("title") or ""
                )[:80],
            )
            continue

        added += int(
            add(rows, item)
        )

    print(
        "New automatic incidents:",
        added,
    )


# Build and publish.

def main():
    if not (
        ROOT / "index.html"
    ).is_file():
        raise RuntimeError(
            "index.html is missing"
        )

    rows = []

    manual = read_json(
        DATA / SOURCES[0]
    )

    for item in (
        manual["incidents"]
        if manual
        else seeds()
    ):
        add(rows, item)

    # Preserve existing incident data.
    for filename in SOURCES[1:]:
        obj = read_json(
            DATA / filename
        )

        if obj:
            for item in obj["incidents"]:
                add(rows, item)

    # Recover previously published incidents.
    old = remote(
        "incidents.json"
    )

    if isinstance(old, dict):
        for item in old.get(
            "incidents", []
        ):
            add(rows, item)

    ingest(rows)

    # Deduplicate all sources once more.
    final = []

    for item in rows:
        add(final, item)

    final.sort(
        key=lambda r: (
            disclosed(r),
            str(
                r.get("updated") or ""
            ),
        ),
        reverse=True,
    )

    if any(
        COMPOSITE_NAME.search(
            str(item.get("name") or "")
        )
        for item in final
    ):
        raise RuntimeError(
            "Composite organization filtering failed"
        )

    built = datetime.now(
        KST
    ).isoformat(
        timespec="seconds"
    )

    past = remote(
        "incident_state.json"
    )

    old_states = (
        past.get("incidents", {})
        if isinstance(past, dict)
        else {}
    )

    states = {}

    for item in final:
        ident = str(
            item["id"]
        )

        previous = (
            old_states.get(ident, {})
            if isinstance(old_states, dict)
            else {}
        )

        if not isinstance(previous, dict):
            previous = {}

        if not item.get("change_at"):
            item["change_at"] = (
                previous.get("change_at")
            )

            item["change_fields"] = (
                previous.get(
                    "change_fields", []
                )
            )

        states[ident] = {
            "fields": {
                field: str(
                    item.get(field) or ""
                )
                for field in FIELDS
            },
            "change_at": (
                item.get("change_at")
            ),
            "change_fields": (
                item.get("change_fields", [])
            ),
        }

    # Save the corrected permanent registry.
    write_json(
        REGISTRY,
        {
            "version": 14,
            "built_at": built,
            "incidents": final,
        },
    )

    # Generate GitHub Pages files.
    if SITE.exists():
        shutil.rmtree(SITE)

    (
        SITE / "data"
    ).mkdir(
        parents=True,
        exist_ok=True,
    )

    shutil.copy2(
        ROOT / "index.html",
        SITE / "index.html",
    )

    (
        SITE / ".nojekyll"
    ).write_text(
        "",
        encoding="utf-8",
    )

    base = read_json(
        DATA / "incidents.json"
    ) or {}

    meta = copy.deepcopy(
        base.get("meta") or {}
    )

    meta["built_at"] = built

    write_json(
        SITE / "data/incidents.json",
        {
            "meta": meta,
            "incidents": final,
        },
    )

    write_json(
        SITE / "data/incident_state.json",
        {
            "version": 14,
            "built_at": built,
            "incidents": states,
        },
    )

    print(
        "Published:",
        len(final),
    )

    print(
        "Sectors:",
        dict(
            Counter(
                item["sector"]
                for item in final
            )
        ),
    )

    print(
        "Composite organization entries: 0"
    )

    print(
        "Articles:",
        sum(
            len(item.get("articles", []))
            for item in final
        ),
    )

    print(
        "Built:",
        built,
    )


if __name__ == "__main__":
    main()
