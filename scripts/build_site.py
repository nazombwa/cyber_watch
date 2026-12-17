
#!/usr/bin/env python3
"""Cyber Watch: conservative registration, deduplication, permanent registry."""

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

REMOTE = (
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

EVENT = re.compile(
    r"개인정보.{0,20}(유출|탈취)|"
    r"고객정보.{0,20}(유출|탈취)|"
    r"정보.{0,15}(유출|탈취)|"
    r"해킹|랜섬웨어|침해사고|"
    r"불법접근|비인가\s*접근"
)

NON_EVENT = re.compile(
    r"모의해킹|훈련|취약점|주의보|"
    r"예방수칙|세미나|가이드|칼럼|백서|"
    r"유출\s*없|유출되지"
)

# Recap and comparison articles must not create new incidents.
RECAP = re.compile(
    r"과거|지난해|작년|재조명|재발|"
    r"반면교사|되짚|돌아보|비교|"
    r"타산지석|[①②③④⑤]|"
    r"\([1-9]\)|\b[1-9]편\b|"
    r"1년\s*만|사태\s*1년|"
    r"영향은|이어"
)

ALIASES = {
    "국민은행": "KB국민은행",
    "kb국민은행": "KB국민은행",
    "수협은행": "Sh수협은행",
    "sh수협은행": "Sh수협은행",
    "sc은행": "SC제일은행",
    "스탠다드차타드은행": "SC제일은행",
    "에이엠씨손해보험": "에이엠씨손해보험중개",
}

BLOCK_NAMES = {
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
    "금융회사",
    "금융사",
    "금융권",
    "카드사",
    "공공기관",
    "정부기관",
    "캐피탈사",
    "가상자산거래소",
}

INSURERS = {
    "삼성화재",
    "현대해상",
    "한화생명",
    "교보생명",
    "미래에셋생명",
    "신한라이프",
    "메트라이프",
    "AIA생명",
    "ABL생명",
    "라이나생명",
    "동양생명",
    "흥국화재",
    "흥국생명",
    "푸본현대생명",
    "NH농협생명",
    "DB손해보험",
    "KB손해보험",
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

FINANCE = re.compile(
    r"은행|증권|보험|손보|생보|카드|"
    r"캐피탈|금융판매|손해사정|"
    r"자산운용|투자자문|금융보안원|"
    r"금융투자협회|금융결제원|"
    r"예탁결제원|금융감독원|"
    r"금융위원회|전자금융|"
    r"페이먼츠|결제대행"
)

PUBLIC = re.compile(
    r"교육청|시청|구청|군청|도청|"
    r"행정안전부|한국전력|"
    r"한국인터넷진흥원|한국조폐공사|"
    r"한국도로공사|한국가스공사|"
    r"한국수자원공사|국민연금공단|"
    r"국민건강보험공단|정보공개포털"
)


def key(s):
    return re.sub(
        r"[^0-9a-z가-힣]",
        "",
        str(s or "").casefold(),
    )


def org_name(name):
    value = str(name or "").strip()
    return ALIASES.get(key(value), value)


def org_key(name):
    return key(org_name(name))


def dated(value):
    try:
        d = date.fromisoformat(
            str(value or "")[:10]
        )
    except ValueError:
        return ""

    if START <= d <= datetime.now(KST).date():
        return d.isoformat()

    return ""


def read(path):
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
            f"Invalid incidents array: {path}"
        )

    return obj


def write(path, obj):
    path.parent.mkdir(
        parents=True, exist_ok=True
    )

    path.write_text(
        json.dumps(
            obj,
            ensure_ascii=False,
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )


def previous(filename):
    try:
        req = urllib.request.Request(
            REMOTE + filename,
            headers={
                "User-Agent": "CyberWatch/12",
                "Cache-Control": "no-cache",
            },
        )

        with urllib.request.urlopen(
            req, timeout=6
        ) as response:
            return json.load(response)

    except Exception as exc:
        print(
            "Previous published data unavailable:",
            filename,
            str(exc)[:90],
        )
        return None


# ------------------------------------
# Article deduplication
# ------------------------------------

def url_key(value):
    try:
        p = urllib.parse.urlsplit(
            str(value or "").strip()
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


def article_dedup(items):
    output = []
    seen_url = set()
    seen_headline = set()

    for item in items or []:
        if not isinstance(item, dict):
            continue

        url = url_key(item.get("url"))

        if not url:
            continue

        publisher = key(
            item.get("publisher")
            or item.get("source")
        )

        headline = key(
            item.get("title")
        )

        title_id = (
            (publisher, headline)
            if publisher and len(headline) >= 14
            else None
        )

        if url in seen_url:
            continue

        if (
            title_id
            and title_id in seen_headline
        ):
            continue

        record = copy.deepcopy(item)
        record["url"] = url

        output.append(record)
        seen_url.add(url)

        if title_id:
            seen_headline.add(title_id)

    return output


def links(row):
    return {
        url_key(a.get("url"))
        for a in row.get(
            "articles", []
        ) or []
        if isinstance(a, dict)
    } - {""}


# ------------------------------------
# Organization classification
# ------------------------------------

def classify(raw):
    if not isinstance(raw, dict):
        return None

    item = copy.deepcopy(raw)

    name = org_name(
        item.get("name")
    )

    ident = org_key(name)

    excluded = {
        key(x)
        for x in BLOCK_NAMES | GENERIC
    }

    if (
        not ident
        or ident in excluded
        or UNIVERSITY.search(name)
        or FOREIGN.search(name)
    ):
        return None

    original_group = str(
        item.get("group") or ""
    ).lower()

    original_sector = str(
        item.get("sector") or ""
    )

    known = {
        org_key(x)
        for x in INSURERS | CARDS | CRYPTO
    }

    if original_group == "business":
        if ident not in {
            org_key(x)
            for x in CRYPTO
        }:
            return None

        group = "finance"

    elif original_group == "public":
        if not PUBLIC.search(name):
            return None

        group = "public"

    elif original_group == "finance":
        # Preserve existing verified finance records.
        group = "finance"

    elif (
        ident in known
        or FINANCE.search(name)
    ):
        group = "finance"

    elif PUBLIC.search(name):
        group = "public"

    else:
        return None

    if group == "public":
        sector = "공공기관"

    elif (
        ident in {
            org_key(x)
            for x in CARDS
        }
        or re.search(
            r"카드|캐피탈", name
        )
    ):
        sector = "카드"

    elif (
        ident in {
            org_key(x)
            for x in INSURERS
        }
        or re.search(
            r"보험|손보|생보|손해사정|금융판매",
            name,
        )
    ):
        sector = "보험"

    elif re.search(
        r"증권|자산운용|투자자문",
        name,
    ):
        sector = "증권"

    elif "은행" in name:
        sector = "은행"

    elif re.search(
        r"카드|캐피탈",
        original_sector,
    ):
        sector = "카드"

    elif re.search(
        r"보험|손보|생보",
        original_sector,
    ):
        sector = "보험"

    elif re.search(
        r"증권|운용",
        original_sector,
    ):
        sector = "증권"

    elif "은행" in original_sector:
        sector = "은행"

    else:
        sector = "기타금융"

    item.update(
        name=name,
        group=group,
        sector=sector,
    )

    item["articles"] = article_dedup(
        item.get("articles")
    )

    return item


# ------------------------------------
# Incident matching
# ------------------------------------

def first_day(row):
    return dated(
        row.get("disclosed")
        or row.get("occurred")
    )


def is_known_false_auto(row):
    """
    Remove known mistaken automatic registrations.
    Preserve genuine historical incidents.
    """
    if (
        not row.get("auto_registered")
        and not str(
            row.get("id", "")
        ).startswith("news-")
    ):
        return False

    name = org_key(
        row.get("name")
    )

    disclosed = first_day(row)

    if (
        name == org_key("롯데카드")
        and disclosed in (
            "2026-12-15",
            "2026-12-16",
        )
    ):
        return True

    wrong_banks = {
        org_key("한투저축은행"),
        org_key("예가람저축은행"),
        org_key("한투·예가람저축은행"),
    }

    if (
        name in wrong_banks
        and disclosed == "2026-12-17"
    ):
        return True

    return False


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

    da = first_day(a)
    db = first_day(b)

    if not da or not db:
        return False

    # Confirmed Hyundai Card December event.
    if (
        org_key(a.get("name"))
        == org_key("현대카드")
    ):
        return (
            "2026-12-08" <= da <= "2026-12-17"
            and "2026-12-08" <= db <= "2026-12-17"
        )

    if da != db:
        return False

    # Same company, same disclosure date:
    # merge auto-created duplicates.
    if (
        a.get("auto_registered")
        or b.get("auto_registered")
    ):
        return True

    # Two reviewed incidents need stronger evidence.
    cause_a = key(
        a.get("cause")
    )

    cause_b = key(
        b.get("cause")
    )

    if (
        cause_a
        and cause_b
        and cause_a == cause_b
    ):
        return True

    return False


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
        v = str(
            row.get(field) or ""
        ).strip()

        if (
            v not in EMPTY
            and "자동 등록" not in v
            and "검증 전" not in v
        ):
            q += min(
                len(v), 150
            ) / 10

    return q


def merge(a, b):
    a["articles"] = article_dedup(
        (a.get("articles") or [])
        + (b.get("articles") or [])
    )

    dates = [
        d
        for d in (
            first_day(a),
            first_day(b),
        )
        if d
    ]

    if dates:
        a["disclosed"] = min(dates)

    for field in (
        "summary",
        "cause",
        "size",
        "affected",
        "impact",
        "status",
    ):
        av = str(
            a.get(field) or ""
        ).strip()

        bv = str(
            b.get(field) or ""
        ).strip()

        if av in EMPTY and bv not in EMPTY:
            a[field] = copy.deepcopy(
                b[field]
            )

    # An additional article alone is not an UPDATE.
    if (
        not a.get("change_at")
        and b.get("change_at")
    ):
        a["change_at"] = b["change_at"]

        a["change_fields"] = copy.deepcopy(
            b.get("change_fields") or []
        )


def add(rows, raw):
    if (
        not isinstance(raw, dict)
        or not raw.get("id")
        or not first_day(raw)
    ):
        return False

    item = classify(raw)

    if (
        item is None
        or is_known_false_auto(item)
    ):
        return False

    for i, current in enumerate(rows):
        if same(current, item):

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


# ------------------------------------
# Existing confirmed incidents
# ------------------------------------

def anchored():
    return [
        {
            "id": "manual-hyundaicard-20261208",
            "name": "현대카드",
            "group": "finance",
            "sector": "카드",
            "disclosed": "2026-12-08",
            "size": "가맹점주 개인정보 약 80만 건 유출 정황",
            "cause": "비정상적 대량 조회",
            "summary": "2026년 12월 8일 공개된 개인정보 유출 정황.",
            "verified_seed": True,
            "articles": [
                {
                    "publisher": "연합뉴스",
                    "date": "2026-12-08",
                    "title": "현대카드 가맹점주 정보 유출 정황",
                    "url": "https://www.yna.co.kr/view/AKR20261208178900002"
                }
            ]
        },
        {
            "id": "manual-wooribank-20261217",
            "name": "우리은행",
            "group": "finance",
            "sector": "은행",
            "disclosed": "2026-12-17",
            "size": "14,175건(보도 수치, 재확인 필요)",
            "summary": "외부 제휴서비스 신청 시스템의 개인정보 유출 관련 12월 17일 보도.",
            "status": "기사 기반 · 추가 확인 필요",
            "verified_seed": True,
            "articles": [
                {
                    "publisher": "뉴스핌",
                    "date": "2026-12-17",
                    "title": "우리은행 개인정보 유출 보도",
                    "url": "https://www.newspim.com/news/view/20261217000836"
                }
            ]
        },
        {
            "id": "manual-scbank-20261217",
            "name": "SC제일은행",
            "group": "finance",
            "sector": "은행",
            "disclosed": "2026-12-17",
            "size": "고객 236명",
            "cause": "인터넷뱅킹 부가서비스 비정상적 조회",
            "summary": "12월 17일 고객정보 유출 보도.",
            "verified_seed": True,
            "articles": [
                {
                    "publisher": "파이낸셜뉴스",
                    "date": "2026-12-17",
                    "title": "SC제일은행 고객 236명 정보 유출",
                    "url": "https://www.fnnews.com/news/202612171313337653"
                }
            ]
        }
    ]


# ------------------------------------
# Conservative news registration
# ------------------------------------

def direct_subject(title):
    """
    Register only articles directly reporting an incident.
    Recap/comparison articles are not new incidents.
    """
    head = re.sub(
        r"^(?:\[[^]]+\]\s*)+",
        "",
        str(title or ""),
    ).strip()

    if (
        RECAP.search(head)
        or NON_EVENT.search(head)
        or not EVENT.search(head)
    ):
        return None

    prefix = re.split(
        r"[.…!?]|\s[-—]\s",
        head,
        maxsplit=1,
    )[0]

    if re.match(
        r"^(금융권|금융사|은행권|해킹|"
        r"개인정보|금융사고)",
        prefix,
    ):
        return None

    exact = [
        "글로벌금융판매",
        "현대카드",
        "우리은행",
        "SC제일은행",
        "KB국민은행",
        "국민은행",
        "Sh수협은행",
        "수협은행",
    ]

    exact += list(
        INSURERS | CARDS | CRYPTO
    )

    for name in sorted(
        set(exact),
        key=len,
        reverse=True,
    ):
        pattern = (
            r"^"
            + re.escape(name)
            + r"(?:\b|\s|[,·…“""'‘’]|$)"
        )

        if re.match(pattern, prefix):
            return org_name(name)

    match = re.match(
        r"^([가-힣A-Za-z0-9·]{2,30}?"
        r"(?:저축은행|은행|증권|손해보험|"
        r"생명보험|보험중개|보험|"
        r"카드|캐피탈|금융판매))"
        r"(?=\s|[,·…“""'‘’]|$)",
        prefix,
    )

    if match:
        name = org_name(
            match.group(1)
        )

        if key(name) not in {
            key(x)
            for x in GENERIC
        }:
            return name

    return None


def register_news(rows):
    path = DATA / "review_queue.json"

    if not path.is_file():
        return

    source = json.loads(
        path.read_text(
            encoding="utf-8-sig"
        )
    )

    reviews = (
        source.get("reviews", [])
        if isinstance(source, dict)
        else []
    )

    created = 0

    for news in sorted(
        (
            x for x in reviews
            if isinstance(x, dict)
        ),
        key=lambda x: str(
            x.get("published") or ""
        ),
    ):
        when = dated(
            news.get("published")
        )

        title = str(
            news.get("title") or ""
        ).strip()

        url = url_key(
            news.get("url")
        )

        if (
            not when
            or not url
            or UNIVERSITY.search(title)
            or FOREIGN.search(title)
        ):
            continue

        if any(
            key(bad) in key(title)
            for bad in BLOCK_NAMES
            if len(key(bad)) >= 3
        ):
            continue

        name = direct_subject(title)

        if not name:
            continue

        org = classify(
            {
                "name": name,
                "group": "unknown",
            }
        )

        if org is None:
            continue

        uid = hashlib.sha256(
            (
                org_key(name)
                + "|"
                + url
            ).encode()
        ).hexdigest()[:16]

        candidate = {
            "id": "news-" + uid,
            "name": name,
            "group": org["group"],
            "sector": org["sector"],
            "disclosed": when,
            "updated": when,
            "size": "알 수 없음",
            "cause": "알 수 없음",
            "summary": "기사 제목 기반 자동 등록. 사실 검증 전.",
            "status": "자동 등록 · 상세 미검증",
            "auto_registered": True,
            "articles": [
                {
                    "publisher": (
                        news.get("publisher")
                        or "언론"
                    ),
                    "title": title,
                    "date": when,
                    "url": url,
                }
            ],
        }

        same_company = [
            r for r in rows
            if org_key(
                r.get("name")
            ) == org_key(name)
        ]

        # Do not create another new incident from a
        # follow-up or comparison article.
        if same_company and not any(
            same(r, candidate)
            for r in same_company
        ):
            print(
                "Manual review needed:",
                name,
                title[:90],
            )
            continue

        created += int(
            add(rows, candidate)
        )

    print(
        "Auto-registered headline candidates:",
        created,
    )


# ------------------------------------
# Main process
# ------------------------------------

def main():
    if not (
        ROOT / "index.html"
    ).is_file():
        raise RuntimeError(
            "index.html is missing"
        )

    rows = []

    manual = read(
        DATA / "manual_confirmed_incidents.json"
    )

    if manual:
        for item in manual["incidents"]:
            add(rows, item)

    # Preserve three known incident records.
    for item in anchored():
        add(rows, item)

    # Read existing registered and approved incidents.
    for filename in SOURCES[1:]:
        obj = read(
            DATA / filename
        )

        if obj:
            for item in obj["incidents"]:
                add(rows, item)

    # Recover currently published records.
    old = previous(
        "incidents.json"
    )

    if isinstance(old, dict):
        for item in old.get(
            "incidents", []
        ):
            add(rows, item)

    # Conservative new incident registration.
    register_news(rows)

    # Final deduplication.
    final = []

    for item in rows:
        add(final, item)

    rows = sorted(
        final,
        key=lambda r: (
            first_day(r),
            str(
                r.get("updated")
                or ""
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
        print(
            name,
            "records:",
            sum(
                org_key(x["name"])
                == org_key(name)
                for x in rows
            ),
        )

    global_1211 = [
        r for r in rows
        if (
            org_key(r["name"])
            == org_key("글로벌금융판매")
            and first_day(r)
            == "2026-12-11"
        )
    ]

    if len(global_1211) > 1:
        raise RuntimeError(
            "Global Finance Sales 12/11 duplicates remain"
        )

    built = datetime.now(
        KST
    ).isoformat(
        timespec="seconds"
    )

    state_obj = previous(
        "incident_state.json"
    ) or {}

    old_states = (
        state_obj.get(
            "incidents", {}
        )
        if isinstance(state_obj, dict)
        else {}
    )

    states = {}

    for row in rows:
        ident = str(
            row["id"]
        )

        old_state = (
            old_states.get(
                ident, {}
            )
            if isinstance(old_states, dict)
            else {}
        )

        if not isinstance(
            old_state, dict
        ):
            old_state = {}

        if not row.get(
            "change_at"
        ):
            row["change_at"] = (
                old_state.get("change_at")
            )

            row["change_fields"] = (
                old_state.get(
                    "change_fields", []
                )
            )

        states[ident] = {
            "fields": {
                k: str(
                    row.get(k) or ""
                )
                for k in TRACKED
            },
            "change_at": row.get(
                "change_at"
            ),
            "change_fields": row.get(
                "change_fields", []
            ),
        }

    # Permanent registry.
    write(
        REGISTRY,
        {
            "version": 12,
            "built_at": built,
            "incidents": rows,
        },
    )

    # Build GitHub Pages.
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

    base = read(
        DATA / "incidents.json"
    ) or {}

    meta = copy.deepcopy(
        base.get("meta") or {}
    )

    meta["built_at"] = built

    write(
        SITE / "data/incidents.json",
        {
            "meta": meta,
            "incidents": rows,
        },
    )

    write(
        SITE / "data/incident_state.json",
        {
            "version": 12,
            "built_at": built,
            "incidents": states,
        },
    )

    print(
        "Published:",
        len(rows),
    )

    print(
        "By sector:",
        dict(
            Counter(
                x["sector"]
                for x in rows
            )
        ),
    )

    print(
        "Articles:",
        sum(
            len(r["articles"])
            for r in rows
        ),
    )

    print(
        "Built:",
        built,
    )


if __name__ == "__main__":
    main()
