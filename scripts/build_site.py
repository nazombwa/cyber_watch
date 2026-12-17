
#!/usr/bin/env python3
"""Cyber Watch: preserve incidents, merge duplicates, publish Pages."""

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
KST = ZoneInfo("Asia/Seoul")
START = "2026-10-01"

SOURCES = (
    "manual_confirmed_incidents.json",
    "registered_incidents.json",
    "incidents.json",
    "historical_incidents.json",
    "verified_additions.json",
)

REMOTE_BASE = (
    "https://nazombwa.github.io/"
    "cyber_watch/data/"
)

TRACKED = (
    "size",
    "cause",
    "affected",
    "impact",
)

EMPTY = {
    "",
    "알 수 없음",
    "미확인",
    "불명",
    "확인 중",
    "조사 중",
    "해당 없음",
}

# Same institution, different names.
ALIASES = {
    "국민은행": "KB국민은행",
    "kb국민은행": "KB국민은행",
    "수협은행": "Sh수협은행",
    "sh수협은행": "Sh수협은행",
    "sc은행": "SC제일은행",
    "스탠다드차타드은행": "SC제일은행",
    "에이엠씨손해보험": "에이엠씨손해보험중개",
}

EXCLUDE = {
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
}

GENERIC = {
    "저축은행",
    "은행",
    "증권사",
    "보험사",
    "보험회사",
    "카드사",
    "금융회사",
    "금융사",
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
    "메트라이프생명",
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
    r"은행|증권|보험|손보|생보|카드|캐피탈|"
    r"금융판매|손해사정|자산운용|투자자문|"
    r"투자일임|금융보안원|금융투자협회|"
    r"금융결제원|예탁결제원|금융감독원|"
    r"금융위원회|전자금융|페이먼츠|결제대행"
)

PUBLIC = re.compile(
    r"교육청|시청|구청|군청|도청|행정안전부|"
    r"한국전력|한국인터넷진흥원|한국조폐공사|"
    r"한국도로공사|한국가스공사|한국수자원공사|"
    r"국민연금공단|국민건강보험공단|정보공개포털"
)

EVENT = re.compile(
    r"유출|탈취|해킹|랜섬웨어|침해사고|"
    r"비인가\s*접근|불법\s*접근"
)

NOT_EVENT = re.compile(
    r"모의해킹|훈련|취약점|세미나|가이드|"
    r"칼럼|백서|예방수칙|주의보|"
    r"유출\s*없|유출되지"
)


def raw_key(text):
    return re.sub(
        r"[^0-9a-z가-힣]",
        "",
        str(text or "").casefold(),
    )


def org_name(name):
    text = str(name or "").strip()
    return ALIASES.get(raw_key(text), text)


def org_key(name):
    return raw_key(org_name(name))


def day(value):
    value = str(value or "")[:10]

    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        return ""

    start = date.fromisoformat(START)
    today = datetime.now(KST).date()

    if start <= parsed <= today:
        return value

    return ""


def load(path):
    if not path.is_file():
        return None

    obj = json.loads(
        path.read_text(encoding="utf-8-sig")
    )

    if (
        not isinstance(obj, dict)
        or not isinstance(
            obj.get("incidents"), list
        )
    ):
        raise ValueError(
            f"Invalid incident file: {path}"
        )

    return obj


def save(path, obj):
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
            REMOTE_BASE + filename,
            headers={
                "User-Agent": "CyberWatch/11",
                "Cache-Control": "no-cache",
            },
        )

        with urllib.request.urlopen(
            request, timeout=8
        ) as response:
            return json.load(response)

    except Exception as exc:
        print(
            "Published source unavailable:",
            filename,
            str(exc)[:100],
        )

        return None


# ------------------------------------
# Article URL and title deduplication
# ------------------------------------

def canonical_url(url):
    try:
        p = urllib.parse.urlsplit(
            str(url or "").strip()
        )

        if (
            p.scheme.lower() not in ("http", "https")
            or not p.hostname
        ):
            return ""

        host = (
            p.hostname.lower()
            .removeprefix("www.")
        )

        path = re.sub(
            r"/+",
            "/",
            urllib.parse.unquote(p.path),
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

        query = sorted(
            (k.lower(), v)
            for k, v in urllib.parse.parse_qsl(
                p.query
            )
            if k.lower() in keep
        )

        return urllib.parse.urlunsplit(
            (
                "https",
                host,
                path,
                urllib.parse.urlencode(query),
                "",
            )
        )

    except ValueError:
        return ""


def dedup_articles(articles):
    result = []
    seen_urls = set()
    seen_titles = set()

    for article in articles or []:
        if not isinstance(
            article, dict
        ):
            continue

        url = canonical_url(
            article.get("url")
        )

        if not url:
            continue

        publisher = raw_key(
            article.get("publisher")
            or article.get("source")
        )

        title = raw_key(
            article.get("title")
        )

        title_key = (
            (publisher, title)
            if publisher and len(title) >= 14
            else None
        )

        if url in seen_urls:
            continue

        if (
            title_key
            and title_key in seen_titles
        ):
            continue

        item = dict(article)
        item["url"] = url

        result.append(item)
        seen_urls.add(url)

        if title_key:
            seen_titles.add(title_key)

    return result


def urls(row):
    return {
        canonical_url(
            a.get("url")
        )
        for a in row.get(
            "articles", []
        ) or []
        if isinstance(a, dict)
    } - {""}


# ------------------------------------
# Organization classification
# ------------------------------------

def sector(name, previous=""):
    key = org_key(name)

    if (
        key in {
            org_key(x) for x in CARDS
        }
        or re.search(
            r"카드|캐피탈", name
        )
    ):
        return "카드"

    if (
        key in {
            org_key(x) for x in INSURERS
        }
        or re.search(
            r"보험|손보|생보|금융판매|손해사정",
            name,
        )
    ):
        return "보험"

    if re.search(
        r"증권|자산운용|투자자문|투자일임",
        name,
    ):
        return "증권"

    if "은행" in name:
        return "은행"

    if re.search(
        r"카드|캐피탈", previous
    ):
        return "카드"

    if re.search(
        r"보험|손보|생보", previous
    ):
        return "보험"

    if re.search(
        r"증권|운용", previous
    ):
        return "증권"

    if "은행" in previous:
        return "은행"

    return "기타금융"


def classify(raw):
    if not isinstance(raw, dict):
        return None

    row = copy.deepcopy(raw)

    name = org_name(
        row.get("name")
    )

    key = org_key(name)

    excluded = {
        org_key(x)
        for x in EXCLUDE | GENERIC
    }

    if (
        not key
        or key in excluded
        or UNIVERSITY.search(name)
        or FOREIGN.search(name)
    ):
        return None

    group = str(
        row.get("group") or ""
    ).lower()

    old_sector = str(
        row.get("sector") or ""
    )

    named_finance = (
        key in {
            org_key(x)
            for x in INSURERS | CARDS | CRYPTO
        }
        or bool(FINANCE.search(name))
    )

    named_public = bool(
        PUBLIC.search(name)
    )

    if group == "business":
        if key not in {
            org_key(x)
            for x in CRYPTO
        }:
            return None

        group = "finance"

    elif group == "public":
        if not named_public:
            return None

    elif group == "finance":
        # Preserve already registered finance cases.
        pass

    elif named_finance:
        group = "finance"

    elif named_public:
        group = "public"

    else:
        return None

    row["name"] = name
    row["group"] = group

    row["sector"] = (
        "공공기관"
        if group == "public"
        else sector(name, old_sector)
    )

    row["articles"] = dedup_articles(
        row.get("articles")
    )

    return row


# ------------------------------------
# Incident identification and merging
# ------------------------------------

def disclosed(row):
    return day(
        row.get("disclosed")
        or row.get("occurred")
    )


def score(row):
    # Prefer reviewed incident details.
    quality = (
        10 if row.get("verified_seed")
        else 0
    )

    quality += (
        5 if not row.get("auto_registered")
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
            value not in EMPTY
            and "기사 제목 기반 자동 등록" not in value
            and "언론기사 제목 기반 자동 등록" not in value
        ):
            quality += (
                min(len(value), 120) / 30
            )

    return quality


def same_incident(a, b):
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

    if urls(a) & urls(b):
        return True

    da = disclosed(a)
    db = disclosed(b)

    if not da or not db:
        return False

    # Same organization and same disclosure date.
    # This merges existing duplicate reports,
    # including Global Finance Sales on Dec. 11.
    if da == db:
        return True

    gap = abs(
        (
            date.fromisoformat(da)
            - date.fromisoformat(db)
        ).days
    )

    # Known Hyundai Card follow-up incident.
    if (
        org_key(a.get("name"))
        == org_key("현대카드")
        and gap <= 30
    ):
        return (
            da >= "2026-12-08"
            and db >= "2026-12-08"
        )

    # Different dates remain separate unless
    # an article URL or incident_key matches.
    return False


def merge(target, incoming):
    # Preserve all different articles.
    target["articles"] = dedup_articles(
        (
            target.get("articles") or []
        ) + (
            incoming.get("articles") or []
        )
    )

    # Preserve earliest original disclosure.
    dates = [
        x
        for x in (
            disclosed(target),
            disclosed(incoming),
        )
        if x
    ]

    if dates:
        target["disclosed"] = min(dates)

    # Enrich missing fields with other sources.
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

        if (
            old in EMPTY
            and new not in EMPTY
        ):
            target[field] = copy.deepcopy(
                incoming[field]
            )

    # Adding an article alone is not UPDATE.
    if (
        not target.get("change_at")
        and incoming.get("change_at")
    ):
        target["change_at"] = incoming[
            "change_at"
        ]

        target["change_fields"] = (
            incoming.get("change_fields", [])
        )


def add(rows, raw):
    if (
        not isinstance(raw, dict)
        or not raw.get("id")
        or not disclosed(raw)
    ):
        return False

    item = classify(raw)

    if item is None:
        return False

    for pos, current in enumerate(rows):
        if not same_incident(
            current, item
        ):
            continue

        if (
            score(item) > score(current)
            and not current.get("verified_seed")
        ):
            # Keep the more informative record.
            merge(item, current)
            rows[pos] = item

        else:
            merge(current, item)

        return False

    rows.append(item)

    return True


# ------------------------------------
# Required manually verified incidents
# ------------------------------------

def seeds():
    # Used only if manual_confirmed_incidents.json
    # does not exist.
    return [
        {
            "id": "manual-hyundaicard-20261208",
            "incident_key": "hyundaicard-20261208",
            "name": "현대카드",
            "group": "finance",
            "sector": "카드",
            "disclosed": "2026-12-08",
            "updated": "2026-12-08",
            "size": "약 80만 건 유출 정황",
            "cause": "알 수 없음",
            "summary": (
                "2026년 12월 8일 가맹점주 "
                "개인정보 유출 정황 보도."
            ),
            "verified_seed": True,
            "articles": [
                {
                    "publisher": "연합뉴스",
                    "date": "2026-12-08",
                    "title": (
                        "현대카드 가맹점주 "
                        "개인정보 유출 정황"
                    ),
                    "url": (
                        "https://www.yna.co.kr/view/"
                        "AKR20261208178900002"
                    ),
                }
            ],
        },
        {
            "id": "manual-wooribank-20261217",
            "name": "우리은행",
            "group": "finance",
            "sector": "은행",
            "disclosed": "2026-12-17",
            "size": "14,175건(기사 보도 기준)",
            "cause": (
                "외부 제휴서비스 시스템 "
                "침해 보도"
            ),
            "summary": (
                "2026년 12월 17일 "
                "개인정보 유출 보도. "
                "세부 정보 확인 필요."
            ),
            "verified_seed": True,
            "articles": [
                {
                    "publisher": "뉴스핌",
                    "date": "2026-12-17",
                    "title": (
                        "우리은행 개인정보 유출 "
                        "관련 보도"
                    ),
                    "url": (
                        "https://www.newspim.com/"
                        "news/view/20261217000836"
                    ),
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
            "cause": (
                "인터넷뱅킹 부가서비스 "
                "비정상적 조회"
            ),
            "summary": (
                "2026년 12월 17일 "
                "고객정보 유출 보도."
            ),
            "verified_seed": True,
            "articles": [
                {
                    "publisher": "파이낸셜뉴스",
                    "date": "2026-12-17",
                    "title": (
                        "SC제일은행 고객 "
                        "236명 정보유출"
                    ),
                    "url": (
                        "https://www.fnnews.com/news/"
                        "202612171313337653"
                    ),
                }
            ],
        },
    ]


# ------------------------------------
# Automatic news registration
# ------------------------------------

def candidate_org(review):
    title = str(
        review.get("title") or ""
    )

    if (
        UNIVERSITY.search(title)
        or FOREIGN.search(title)
        or NOT_EVENT.search(title)
        or not EVENT.search(title)
    ):
        return None

    if any(
        raw_key(x) in raw_key(title)
        for x in EXCLUDE
        if len(raw_key(x)) >= 3
    ):
        return None

    names = list(
        INSURERS | CARDS | CRYPTO
    )

    names += [
        "글로벌금융판매",
        "KB국민은행",
        "국민은행",
        "Sh수협은행",
        "수협은행",
        "SC제일은행",
        "SC은행",
        "우리은행",
    ]

    for org in (
        review.get(
            "mentioned_organizations", []
        ) or []
    ):
        if (
            isinstance(org, dict)
            and org.get("name")
        ):
            names.append(
                org["name"]
            )

    names = sorted(
        names,
        key=lambda s: len(raw_key(s)),
        reverse=True,
    )

    for name in names:
        if (
            raw_key(name) in raw_key(title)
            and classify(
                {
                    "name": name,
                    "group": "unknown",
                }
            )
        ):
            return org_name(name)

    # Generic industry words alone do not qualify.
    return None


def ingest(rows):
    path = DATA / "review_queue.json"

    if not path.exists():
        return

    raw = json.loads(
        path.read_text(
            encoding="utf-8-sig"
        )
    )

    reviews = (
        raw.get("reviews", [])
        if isinstance(raw, dict)
        else []
    )

    added = 0

    ordered = sorted(
        (
            r for r in reviews
            if isinstance(r, dict)
        ),
        key=lambda r: str(
            r.get("published") or ""
        ),
    )

    for review in ordered:
        published = day(
            review.get("published")
        )

        url = canonical_url(
            review.get("url")
        )

        name = candidate_org(review)

        if not (
            published
            and url
            and name
        ):
            continue

        kind = classify(
            {
                "name": name,
                "group": "unknown",
            }
        )

        if not kind:
            continue

        uid = hashlib.sha256(
            (
                org_key(name)
                + "|"
                + url
            ).encode("utf-8")
        ).hexdigest()[:16]

        candidate = {
            "id": "news-" + uid,
            "name": name,
            "group": kind["group"],
            "sector": kind["sector"],
            "disclosed": published,
            "updated": published,
            "size": "알 수 없음",
            "cause": "알 수 없음",
            "summary": (
                "기사 제목 기반 자동 등록. "
                "세부 사실 확인 전."
            ),
            "status": (
                "자동 등록 · 상세 미검증"
            ),
            "auto_registered": True,
            "articles": [
                {
                    "publisher": (
                        review.get("publisher")
                        or "언론"
                    ),
                    "title": (
                        review.get("title")
                        or ""
                    ),
                    "date": published,
                    "url": url,
                }
            ],
        }

        added += int(
            add(rows, candidate)
        )

    print(
        "New incident records:",
        added,
    )


# ------------------------------------
# Main build process
# ------------------------------------

def main():
    if not (
        ROOT / "index.html"
    ).is_file():
        raise RuntimeError(
            "index.html missing"
        )

    rows = []

    manual = load(
        DATA / "manual_confirmed_incidents.json"
    )

    # Manual records take priority.
    for item in (
        manual["incidents"]
        if manual
        else seeds()
    ):
        add(rows, item)

    # Preserve current and older records.
    for name in SOURCES[1:]:
        obj = load(
            DATA / name
        )

        if obj:
            for item in obj["incidents"]:
                add(rows, item)

    # Recover previously published records.
    previous = remote(
        "incidents.json"
    )

    if isinstance(previous, dict):
        for item in previous.get(
            "incidents", []
        ):
            add(rows, item)

    # Add new collected news.
    ingest(rows)

    # Final duplicate removal and classification.
    cleaned = []

    for item in rows:
        add(cleaned, item)

    rows = sorted(
        cleaned,
        key=lambda r: (
            disclosed(r),
            str(
                r.get("updated") or ""
            ),
        ),
        reverse=True,
    )

    for name in (
        "글로벌금융판매",
        "현대카드",
        "우리은행",
        "SC제일은행",
    ):
        found = [
            r for r in rows
            if org_key(
                r.get("name")
            ) == org_key(name)
        ]

        print(
            f"{name}: {len(found)} incident(s)"
        )

    # Check the known duplicated case.
    global_cases = [
        r for r in rows
        if (
            org_key(r.get("name"))
            == org_key("글로벌금융판매")
            and disclosed(r) == "2026-12-11"
        )
    ]

    if len(global_cases) > 1:
        raise RuntimeError(
            "Global Finance Sales "
            "duplicate not resolved"
        )

    built_at = datetime.now(
        KST
    ).isoformat(
        timespec="seconds"
    )

    # Preserve UPDATE history.
    old_state = remote(
        "incident_state.json"
    )

    old_states = (
        old_state.get("incidents", {})
        if isinstance(old_state, dict)
        else {}
    )

    states = {}

    for row in rows:
        key = str(
            row["id"]
        )

        old = (
            old_states.get(key, {})
            if isinstance(old_states, dict)
            else {}
        )

        if (
            not row.get("change_at")
            and isinstance(old, dict)
        ):
            row["change_at"] = (
                old.get("change_at")
            )

            row["change_fields"] = (
                old.get("change_fields", [])
            )

        states[key] = {
            "fields": {
                field: str(
                    row.get(field) or ""
                )
                for field in TRACKED
            },
            "change_at": (
                row.get("change_at")
            ),
            "change_fields": (
                row.get(
                    "change_fields", []
                )
            ),
        }

    # Save permanent registered incidents.
    save(
        DATA / "registered_incidents.json",
        {
            "version": 11,
            "built_at": built_at,
            "incidents": rows,
        },
    )

    # Generate GitHub Pages files.
    if SITE.exists():
        shutil.rmtree(SITE)

    (SITE / "data").mkdir(
        parents=True,
        exist_ok=True,
    )

    shutil.copy2(
        ROOT / "index.html",
        SITE / "index.html",
    )

    (SITE / ".nojekyll").write_text(
        "",
        encoding="utf-8",
    )

    base = load(
        DATA / "incidents.json"
    ) or {}

    meta = copy.deepcopy(
        base.get("meta") or {}
    )

    meta["built_at"] = built_at

    save(
        SITE / "data/incidents.json",
        {
            "meta": meta,
            "incidents": rows,
        },
    )

    save(
        SITE / "data/incident_state.json",
        {
            "version": 11,
            "built_at": built_at,
            "incidents": states,
        },
    )

    print(
        "Total incidents:",
        len(rows),
    )

    print(
        "Sectors:",
        dict(
            Counter(
                x["sector"] for x in rows
            )
        ),
    )

    print(
        "Articles:",
        sum(
            len(
                x.get("articles", [])
            )
            for x in rows
        ),
    )

    print(
        "Built:",
        built_at,
    )


if __name__ == "__main__":
    main()
