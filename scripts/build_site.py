
#!/usr/bin/env python3
"""Cyber Watch: build a cumulative finance/public incident dashboard."""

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

REMOTE_BASE = (
    "https://nazombwa.github.io/"
    "cyber_watch/data/"
)

TRACKED = ("size", "cause", "affected", "impact")

EMPTY = {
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
    "은행증권",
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
    r"은행|증권|보험|손보|생보|"
    r"카드|캐피탈|금융판매|손해사정|"
    r"자산운용|투자자문|투자일임|"
    r"금융보안원|금융투자협회|"
    r"금융결제원|예탁결제원|"
    r"금융감독원|금융위원회|"
    r"전자금융|페이먼츠|결제대행",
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
    r"모의해킹|훈련|취약점|세미나|"
    r"가이드|칼럼|백서|예방수칙|"
    r"주의보|유출\s*없|유출되지",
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


def load(path):
    if not path.is_file():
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
            f"Invalid incident JSON: {path}"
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
                "User-Agent": "CyberWatch/13",
                "Cache-Control": "no-cache",
            },
        )

        with urllib.request.urlopen(
            request,
            timeout=8,
        ) as response:
            return json.load(response)

    except Exception as exc:
        print(
            "Previous publication unavailable:",
            filename,
            str(exc)[:120],
        )
        return None


# ---------------------------------
# Article deduplication
# ---------------------------------

def canonical_url(url):
    try:
        p = urllib.parse.urlsplit(
            str(url or "").strip()
        )

        if (
            p.scheme.lower() not in {"http", "https"}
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

        allowed = {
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
            if k.lower() in allowed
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
    urls = set()
    titles = set()

    for source in articles or []:
        if not isinstance(source, dict):
            continue

        url = canonical_url(
            source.get("url")
        )

        if not url:
            continue

        publisher = raw_key(
            source.get("publisher")
            or source.get("source")
        )

        headline = raw_key(
            source.get("title")
        )

        heading = (
            (publisher, headline)
            if publisher and len(headline) >= 14
            else None
        )

        if url in urls:
            continue

        if heading and heading in titles:
            continue

        item = copy.deepcopy(source)
        item["url"] = url

        result.append(item)
        urls.add(url)

        if heading:
            titles.add(heading)

    return result


def urls(row):
    return {
        canonical_url(a.get("url"))
        for a in row.get(
            "articles", []
        ) or []
        if isinstance(a, dict)
    } - {""}


# ---------------------------------
# Financial and public classification
# ---------------------------------

def sector(name, previous=""):
    ident = org_key(name)

    if (
        ident in {
            org_key(x) for x in CARDS
        }
        or re.search(
            r"카드|캐피탈",
            name,
        )
    ):
        return "카드"

    if (
        ident in {
            org_key(x) for x in INSURERS
        }
        or re.search(
            r"보험|손보|생보|"
            r"금융판매|손해사정",
            name,
        )
    ):
        return "보험"

    if re.search(
        r"증권|자산운용|"
        r"투자자문|투자일임",
        name,
    ):
        return "증권"

    if "은행" in name:
        return "은행"

    if re.search(
        r"카드|캐피탈",
        previous,
    ):
        return "카드"

    if re.search(
        r"보험|손보|생보",
        previous,
    ):
        return "보험"

    if re.search(
        r"증권|운용",
        previous,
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

    ident = org_key(name)

    blocked = {
        raw_key(x)
        for x in EXCLUDE | GENERIC
    }

    if (
        not ident
        or ident in blocked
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

    named_public = bool(
        PUBLIC.search(name)
    )

    named_finance = (
        bool(FINANCE.search(name))
        or ident in {
            org_key(x)
            for x in INSURERS | CARDS | CRYPTO
        }
    )

    # 국민건강보험은 금융보험사가 아니라 공공기관.
    if ident == org_key("국민건강보험공단"):
        group = "public"

    elif group == "business":
        if ident not in {
            org_key(x)
            for x in CRYPTO
        }:
            return None

        group = "finance"

    elif group == "public":
        if not named_public:
            return None

    elif group == "finance":
        # Preserve accepted financial incidents.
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


# ---------------------------------
# Incident identification
# ---------------------------------

def disclosed(row):
    return day(
        row.get("disclosed")
        or row.get("occurred")
    )


def quality(row):
    q = (
        100
        if row.get("verified_seed")
        else 0
    )

    q += (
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
        text = str(
            row.get(field) or ""
        ).strip()

        if (
            text not in EMPTY
            and "자동 등록" not in text
            and "검증 전" not in text
        ):
            q += min(
                len(text), 150
            ) / 10

    return q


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

    # Preserve existing same-day deduplication.
    if da == db:
        return True

    distance = abs(
        (
            date.fromisoformat(da)
            - date.fromisoformat(db)
        ).days
    )

    name = org_key(
        a.get("name")
    )

    # Existing Hyundai Card follow-up.
    if name == org_key("현대카드"):
        return (
            da >= "2026-12-08"
            and db >= "2026-12-08"
            and distance <= 30
        )

    # Bithumb Oct-Nov follow-up articles.
    # Later separate incidents are not merged.
    if name == org_key("빗썸"):
        return (
            "2026-10-01" <= da <= "2026-11-30"
            and "2026-10-01" <= db <= "2026-11-30"
            and distance <= 60
        )

    return False


# ---------------------------------
# Record merging
# ---------------------------------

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

        if (
            old in EMPTY
            and new not in EMPTY
        ):
            target[field] = copy.deepcopy(
                incoming[field]
            )

    # New articles alone do not trigger UPDATE.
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

    if item is None:
        return False

    for i, current in enumerate(rows):
        if same_incident(current, item):
            if (
                quality(item) > quality(current)
                and not current.get("verified_seed")
            ):
                merge(item, current)
                rows[i] = item

            else:
                merge(current, item)

            return False

    rows.append(item)
    return True


# ---------------------------------
# Existing confirmed records
# ---------------------------------

def seeds():
    return [
        {
            "id": "manual-hyundaicard-20261208",
            "name": "현대카드",
            "group": "finance",
            "sector": "카드",
            "disclosed": "2026-12-08",
            "size": (
                "가맹점주 개인정보 "
                "약 80만 건 유출 정황"
            ),
            "cause": "알 수 없음",
            "summary": (
                "2026년 12월 8일 "
                "가맹점주 개인정보 유출 정황 보도."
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
            "size": (
                "14,175건"
                "(보도 수치, 재확인 필요)"
            ),
            "summary": (
                "외부 제휴서비스 신청 시스템 "
                "관련 12월 17일 개인정보 유출 보도."
            ),
            "status": (
                "기사 기반 · 추가 확인 필요"
            ),
            "verified_seed": True,
            "articles": [
                {
                    "publisher": "뉴스핌",
                    "date": "2026-12-17",
                    "title": (
                        "우리은행 개인정보 "
                        "유출 관련 보도"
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


# ---------------------------------
# News registration
# ---------------------------------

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
    ) + [
        "글로벌금융판매",
        "현대카드",
        "우리은행",
        "SC제일은행",
        "KB국민은행",
        "국민은행",
        "Sh수협은행",
        "수협은행",
        "국민건강보험공단",
    ]

    for org in review.get(
        "mentioned_organizations", []
    ) or []:
        if (
            isinstance(org, dict)
            and org.get("name")
        ):
            names.append(
                org["name"]
            )

    for name in sorted(
        set(names),
        key=lambda n: len(raw_key(n)),
        reverse=True,
    ):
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

    return None


def ingest(rows):
    path = DATA / "review_queue.json"

    if not path.exists():
        return

    obj = json.loads(
        path.read_text(
            encoding="utf-8-sig"
        )
    )

    reviews = (
        obj.get("reviews", [])
        if isinstance(obj, dict)
        else []
    )

    added = 0

    for review in sorted(
        (
            r for r in reviews
            if isinstance(r, dict)
        ),
        key=lambda r: str(
            r.get("published") or ""
        ),
    ):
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

        org = classify(
            {
                "name": name,
                "group": "unknown",
            }
        )

        if not org:
            continue

        uid = hashlib.sha256(
            (
                org_key(name)
                + "|"
                + url
            ).encode()
        ).hexdigest()[:16]

        item = {
            "id": "news-" + uid,
            "name": name,
            "group": org["group"],
            "sector": org["sector"],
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

        # Existing organization, different incident:
        # require review instead of assuming
        # that an article mention is a new attack.
        organization_records = [
            r for r in rows
            if org_key(
                r["name"]
            ) == org_key(name)
        ]

        if (
            organization_records
            and not any(
                same_incident(r, item)
                for r in organization_records
            )
        ):
            print(
                "Needs manual review:",
                name,
                str(
                    review.get("title") or ""
                )[:90],
            )
            continue

        added += int(
            add(rows, item)
        )

    print(
        "New automatically registered incidents:",
        added,
    )


# ---------------------------------
# Build website and save registry
# ---------------------------------

def main():
    if not (
        ROOT / "index.html"
    ).is_file():
        raise RuntimeError(
            "Missing index.html"
        )

    rows = []

    manual = load(
        DATA / SOURCES[0]
    )

    for record in (
        manual["incidents"]
        if manual
        else seeds()
    ):
        add(rows, record)

    # Preserve previously saved data.
    for filename in SOURCES[1:]:
        source = load(
            DATA / filename
        )

        if source:
            for record in source["incidents"]:
                add(rows, record)

    # Preserve the last published snapshot.
    previous = remote(
        "incidents.json"
    )

    if isinstance(previous, dict):
        for record in previous.get(
            "incidents", []
        ):
            add(rows, record)

    ingest(rows)

    # Final duplicate removal.
    final = []

    for record in rows:
        add(final, record)

    rows = sorted(
        final,
        key=lambda r: (
            disclosed(r),
            str(r.get("updated") or ""),
        ),
        reverse=True,
    )

    # Validate requested changes.
    if any(
        org_key(r["name"]) == raw_key("은행증권")
        for r in rows
    ):
        raise RuntimeError(
            "Invalid institution 은행증권 remains"
        )

    for r in rows:
        if org_key(
            r["name"]
        ) == org_key("국민건강보험공단"):
            if (
                r["group"] != "public"
                or r["sector"] != "공공기관"
            ):
                raise RuntimeError(
                    "국민건강보험공단 incorrectly classified"
                )

    bithumb = [
        r for r in rows
        if (
            org_key(
                r["name"]
            ) == org_key("빗썸")
            and "2026-10-01"
            <= disclosed(r)
            <= "2026-11-30"
        )
    ]

    if len(bithumb) > 1:
        raise RuntimeError(
            "Oct-Nov Bithumb duplicates remain"
        )

    timestamp = datetime.now(
        KST
    ).isoformat(
        timespec="seconds"
    )

    # Preserve previously published UPDATE metadata.
    earlier = remote(
        "incident_state.json"
    )

    old_states = (
        earlier.get("incidents", {})
        if isinstance(earlier, dict)
        else {}
    )

    states = {}

    for row in rows:
        uid = str(
            row["id"]
        )

        past = (
            old_states.get(uid, {})
            if isinstance(old_states, dict)
            else {}
        )

        if not isinstance(past, dict):
            past = {}

        if not row.get("change_at"):
            row["change_at"] = (
                past.get("change_at")
            )

            row["change_fields"] = (
                past.get("change_fields", [])
            )

        states[uid] = {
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
                row.get("change_fields", [])
            ),
        }

    # Generate public website only after validation.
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

    base = load(
        DATA / "incidents.json"
    ) or {}

    meta = copy.deepcopy(
        base.get("meta") or {}
    )

    meta["built_at"] = timestamp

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
            "version": 13,
            "built_at": timestamp,
            "incidents": states,
        },
    )

    # Update persistent incident registry.
    save(
        REGISTRY,
        {
            "version": 13,
            "built_at": timestamp,
            "incidents": rows,
        },
    )

    print(
        "Published:",
        len(rows),
    )

    print(
        "Sectors:",
        dict(
            Counter(
                x["sector"]
                for x in rows
            )
        ),
    )

    print(
        "Bithumb Oct-Nov records:",
        len(bithumb),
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
        timestamp,
    )


if __name__ == "__main__":
    main()
