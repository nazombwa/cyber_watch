
#!/usr/bin/env python3
"""Cyber Watch: finance/public incidents with permanent records."""

import copy
import hashlib
import json
import re
import shutil
import subprocess
import urllib.parse
import urllib.request

from datetime import date, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
SITE = ROOT / "_site"
REGISTRY = DATA / "registered_incidents.json"

START = "2026-10-01"
KST = ZoneInfo("Asia/Seoul")

SOURCES = (
    "registered_incidents.json",
    "incidents.json",
    "historical_incidents.json",
    "verified_additions.json",
)

TRACKED = (
    "size", "cause", "affected", "impact"
)

EMPTY = {
    "", "알 수 없음", "미확인",
    "불명", "확인 중", "조사 중"
}

PUBLIC_BASE = (
    "https://nazombwa.github.io/"
    "cyber_watch/data/"
)

UNIVERSITY = re.compile(
    r"대학|대학교|대학병원|하버드|harvard",
    re.I
)

FOREIGN = re.compile(
    r"^(싱가포르|일본|미국|영국|중국|"
    r"프랑스|독일|홍콩|대만|호주|"
    r"베트남|태국|인도)",
    re.I
)

EXCLUDE = {
    "메타엠", "metam",
    "롯데온", "lotteon",
    "soop", "숲",
    "웅진프리드라이프",
    "풀무원", "기아샵", "강남언니"
}

GENERIC = {
    "저축은행", "은행",
    "증권사", "보험사", "보험회사",
    "카드사", "금융사", "금융회사",
    "금융권", "공공기관", "정부기관",
    "캐피탈사", "가상자산거래소", "거래소"
}

INSURERS = {
    "삼성화재", "현대해상",
    "한화생명", "교보생명",
    "미래에셋생명", "메트라이프",
    "메트라이프생명", "aia생명",
    "abl생명", "신한라이프",
    "동양생명", "라이나생명",
    "흥국화재", "흥국생명",
    "푸본현대생명", "nh농협생명",
    "에이엠씨손해보험중개"
}

CARDS = {
    "현대카드", "신한카드",
    "삼성카드", "kb국민카드",
    "롯데카드", "하나카드",
    "우리카드", "bc카드",
    "비씨카드", "nh농협카드"
}

CRYPTO = {
    "빗썸", "업비트", "코인원",
    "코빗", "고팍스"
}

FINANCE = re.compile(
    r"은행|증권|보험|손보|생보|"
    r"카드|캐피탈|금융판매|손해사정|"
    r"자산운용|투자자문|투자일임|"
    r"금융보안원|금융투자협회|"
    r"금융결제원|예탁결제원|"
    r"금융감독원|금융위원회|"
    r"페이먼츠|전자금융|결제대행|금융중개"
)

PUBLIC = re.compile(
    r"교육청|시청|구청|군청|도청|"
    r"행정안전부|한국전력|"
    r"국민연금공단|국민건강보험공단|"
    r"한국인터넷진흥원|한국조폐공사|"
    r"한국도로공사|한국가스공사|"
    r"한국수자원공사|정보공개포털"
)

EVENT = re.compile(
    r"개인정보.{0,15}(유출|탈취)|"
    r"고객정보.{0,15}(유출|탈취)|"
    r"회원정보.{0,15}(유출|탈취)|"
    r"정보.{0,12}(유출|탈취)|"
    r"(해킹|랜섬웨어|침해사고)"
    r".{0,20}(발생|피해|확인|당해|당했다)"
)

NOT_EVENT = re.compile(
    r"모의해킹|훈련|취약점|경고|주의보|"
    r"가이드|세미나|칼럼|백서|"
    r"유출\s*없|유출되지"
)

COUNT = re.compile(
    r"(?<!\d)(\d[\d,]*(?:\.\d+)?)"
    r"\s*(억|만|천)?"
    r"\s*(?:여|가량)?"
    r"\s*(명|건|계정)"
)

FACTORS = {
    None: 1,
    "천": 1000,
    "만": 10000,
    "억": 100000000
}


def norm(value):
    value = re.sub(
        r"[^0-9a-z가-힣]",
        "",
        str(value or "").casefold()
    )

    aliases = {
        "에이엠씨손해보험":
            "에이엠씨손해보험중개",
        "lotteon": "롯데온",
        "metam": "메타엠"
    }

    return aliases.get(value, value)


def day(value):
    text = str(value or "")[:10]

    try:
        parsed = date.fromisoformat(text)
    except ValueError:
        return ""

    today = datetime.now(KST).date()

    return (
        text
        if date.fromisoformat(START) <= parsed <= today
        else ""
    )


def read(path):
    if not path.is_file():
        return None

    obj = json.loads(
        path.read_text(encoding="utf-8-sig")
    )

    if (
        not isinstance(obj, dict)
        or not isinstance(obj.get("incidents"), list)
    ):
        raise ValueError(
            f"Invalid incident file: {path}"
        )

    return obj


def save(path, obj):
    path.parent.mkdir(
        parents=True, exist_ok=True
    )

    path.write_text(
        json.dumps(
            obj,
            ensure_ascii=False,
            indent=2
        ) + "\n",
        encoding="utf-8"
    )


def remote(filename):
    try:
        req = urllib.request.Request(
            PUBLIC_BASE + filename,
            headers={
                "User-Agent": "CyberWatch/7",
                "Cache-Control": "no-cache"
            }
        )

        with urllib.request.urlopen(
            req, timeout=8
        ) as response:
            return json.load(response)

    except Exception as exc:
        print(
            "Previous published file unavailable:",
            filename, exc
        )
        return None


def sector(name, stored=""):
    ident = norm(name)

    if (
        ident in {norm(x) for x in CARDS}
        or re.search(r"카드|캐피탈", name)
    ):
        return "카드"

    if (
        ident in {norm(x) for x in INSURERS}
        or re.search(
            r"보험|손보|생보|손해사정|금융판매",
            name
        )
    ):
        return "보험"

    if re.search(
        r"증권|자산운용|투자자문|투자일임",
        name
    ):
        return "증권"

    if "은행" in name:
        return "은행"

    if re.search(r"카드|캐피탈", stored):
        return "카드"

    if re.search(r"보험|손보|생보", stored):
        return "보험"

    if re.search(r"증권|운용", stored):
        return "증권"

    if "은행" in stored:
        return "은행"

    return "기타금융"


# ---------------------------------------
# Article URL normalization and dedup
# ---------------------------------------

def canonical_url(raw):
    url = str(raw or "").strip()

    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return ""

    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.netloc
    ):
        return ""

    host = (
        parsed.hostname.lower().removeprefix("www.")
        if parsed.hostname
        else ""
    )

    path = (
        urllib.parse.unquote(parsed.path)
        .rstrip("/") or "/"
    )

    path = re.sub(r"/{2,}", "/", path)

    # Keep article-identifying parameters,
    # remove tracking and RSS parameters.
    kept = [
        (key.lower(), value)
        for key, value in urllib.parse.parse_qsl(
            parsed.query,
            keep_blank_values=True
        )
        if key.lower() in {
            "id", "no", "idx",
            "article_id", "articleid",
            "aid", "oid", "sid",
            "view", "news_id"
        }
    ]

    query = urllib.parse.urlencode(
        sorted(kept)
    )

    return urllib.parse.urlunsplit(
        ("https", host, path, query, "")
    )


def headline_key(article):
    publisher = norm(
        article.get("publisher")
        or article.get("source")
        or ""
    )

    title = str(
        article.get("title") or ""
    )

    title = re.sub(
        r"\[[^]]+\]|"
        r"\([^)]*(?:속보|종합|단독)[^)]*\)",
        "",
        title
    )

    title = re.sub(
        r"\s*[-|]\s*[^-|]{2,30}$",
        "",
        title
    )

    title = norm(title)

    if publisher and len(title) >= 14:
        return publisher, title

    return None


def dedup_articles(articles):
    result = []
    urls = set()
    titles = set()

    for article in articles:
        if not isinstance(article, dict):
            continue

        link = canonical_url(
            article.get("url")
        )

        title_key = headline_key(article)

        if not link:
            continue

        if link in urls:
            continue

        if title_key and title_key in titles:
            continue

        item = copy.deepcopy(article)
        item["url"] = link

        result.append(item)
        urls.add(link)

        if title_key:
            titles.add(title_key)

    return result


def article_urls(record):
    return {
        canonical_url(article.get("url"))
        for article in (
            record.get("articles") or []
        )
        if isinstance(article, dict)
    } - {""}


# ---------------------------------------
# Institution classification
# ---------------------------------------

def normalize(raw):
    if not isinstance(raw, dict):
        return None

    row = copy.deepcopy(raw)

    name = str(
        row.get("name") or ""
    ).strip()

    ident = norm(name)

    excluded = {
        norm(x) for x in EXCLUDE | GENERIC
    }

    if (
        not ident
        or ident in excluded
        or UNIVERSITY.search(name)
        or FOREIGN.search(name)
    ):
        return None

    if ident == "에이엠씨손해보험중개":
        row["name"] = "에이엠씨손해보험중개"
        name = row["name"]

    group = str(
        row.get("group") or ""
    ).lower()

    old_sector = str(
        row.get("sector") or ""
    )

    known_finance = ident in {
        norm(x)
        for x in INSURERS | CARDS | CRYPTO
    }

    named_finance = (
        known_finance
        or bool(FINANCE.search(name))
    )

    named_public = bool(
        PUBLIC.search(name)
    )

    if group == "business":
        if ident not in {
            norm(x) for x in CRYPTO
        }:
            return None

        group = "finance"

    elif group == "public":
        if not named_public:
            return None

    elif group == "finance":
        # Preserve previously registered finance cases.
        # Some brand names contain no finance keyword.
        pass

    elif named_finance:
        group = "finance"

    elif named_public:
        group = "public"

    else:
        return None

    row["group"] = group

    row["sector"] = (
        "공공기관"
        if group == "public"
        else sector(name, old_sector)
    )

    row["articles"] = dedup_articles(
        row.get("articles") or []
    )

    return row


# ---------------------------------------
# Incident merge and permanent storage
# ---------------------------------------

def same_incident(first, second):
    if str(first.get("id")) == str(
        second.get("id")
    ):
        return True

    if norm(
        first.get("name")
    ) != norm(
        second.get("name")
    ):
        return False

    if article_urls(first) & article_urls(second):
        return True

    a = day(
        first.get("disclosed")
        or first.get("occurred")
    )

    b = day(
        second.get("disclosed")
        or second.get("occurred")
    )

    if not a or not b:
        return False

    gap = abs(
        (
            date.fromisoformat(a)
            - date.fromisoformat(b)
        ).days
    )

    # Do not merge independent reviewed incidents
    # simply because the company is identical.
    return bool(
        gap <= 30
        and (
            first.get("auto_registered")
            or second.get("auto_registered")
        )
    )


def merge(target, source):
    target["articles"] = dedup_articles(
        (target.get("articles") or [])
        + (source.get("articles") or [])
    )

    for field in (
        "size", "cause",
        "affected", "impact", "summary"
    ):
        old = str(
            target.get(field) or ""
        ).strip()

        new = str(
            source.get(field) or ""
        ).strip()

        if (
            old in EMPTY
            and new not in EMPTY
        ):
            target[field] = source[field]

    # Preserve later confirmed corrections.
    confirmed = source.get(
        "size_confirmed_at"
    )

    if (
        confirmed
        and str(confirmed) > str(
            target.get("size_confirmed_at") or ""
        )
    ):
        for field in (
            "size", "numeric_count",
            "updated", "size_confirmed_at",
            "size_source_url",
            "change_at", "change_fields"
        ):
            if field in source:
                target[field] = copy.deepcopy(
                    source[field]
                )


def add(rows, raw):
    if (
        not isinstance(raw, dict)
        or not raw.get("id")
        or not day(
            raw.get("disclosed")
            or raw.get("occurred")
        )
    ):
        return False

    item = normalize(raw)

    if item is None:
        return False

    for existing in rows:
        if same_incident(existing, item):
            merge(existing, item)
            return False

    rows.append(item)
    return True


def recover_git(rows):
    try:
        commits = subprocess.check_output(
            [
                "git", "log", "-n", "80",
                "--format=%H", "--", "data"
            ],
            cwd=ROOT,
            text=True,
            stderr=subprocess.DEVNULL
        ).splitlines()

    except Exception as exc:
        print("Git history unavailable:", exc)
        return

    recovered = 0

    for commit in commits:
        for filename in SOURCES:
            try:
                blob = subprocess.check_output(
                    [
                        "git", "show",
                        f"{commit}:data/{filename}"
                    ],
                    cwd=ROOT,
                    timeout=4,
                    stderr=subprocess.DEVNULL
                )

                obj = json.loads(
                    blob.decode("utf-8-sig")
                )

                if (
                    isinstance(obj, dict)
                    and isinstance(
                        obj.get("incidents"), list
                    )
                ):
                    for item in obj["incidents"]:
                        recovered += int(
                            add(rows, item)
                        )

            except (
                subprocess.CalledProcessError,
                subprocess.TimeoutExpired,
                ValueError,
                UnicodeError
            ):
                continue

    print(
        "Restored eligible incidents from Git:",
        recovered
    )


def restore_hyundai(rows):
    exists = any(
        norm(x.get("name")) == "현대카드"
        and day(
            x.get("disclosed")
        ) >= "2026-12-06"
        for x in rows
    )

    if exists:
        return

    add(
        rows,
        {
            "id": "verified-hyundaicard-20261208",
            "name": "현대카드",
            "group": "finance",
            "sector": "카드",
            "disclosed": "2026-12-08",
            "updated": "2026-12-08",
            "size": (
                "가맹점주 개인정보 "
                "약 80만 건 유출 정황"
            ),
            "cause": "알 수 없음",
            "summary": (
                "2026년 12월 8일 보도된 "
                "개인정보 유출 정황."
            ),
            "status": "언론 보도 기준",
            "articles": [
                {
                    "publisher": "연합뉴스",
                    "date": "2026-12-08",
                    "title": (
                        "현대카드 가맹점주 개인정보 "
                        "약 80만 건 유출 정황"
                    ),
                    "url": (
                        "https://www.yna.co.kr/view/"
                        "AKR20261208178900002"
                    )
                }
            ]
        }
    )


# ---------------------------------------
# Automatic news registration
# ---------------------------------------

def named_org(review):
    title = str(
        review.get("title") or ""
    )

    if (
        UNIVERSITY.search(title)
        or FOREIGN.search(title)
    ):
        return None

    if any(
        norm(x) in norm(title)
        for x in EXCLUDE
        if len(norm(x)) >= 3
    ):
        return None

    if "에이엠씨손해보험" in title:
        return "에이엠씨손해보험중개"

    names = [
        str(x.get("name") or "")
        for x in (
            review.get(
                "mentioned_organizations", []
            ) or []
        )
        if isinstance(x, dict)
    ]

    names += sorted(
        INSURERS | CARDS | CRYPTO,
        key=len,
        reverse=True
    )

    for name in sorted(
        set(names),
        key=len,
        reverse=True
    ):
        if (
            name
            and norm(name) in norm(title)
            and normalize({
                "name": name,
                "group": "unknown"
            })
        ):
            return name

    # Only specifically named institutions.
    match = re.match(
        r"^(?:\[[^]]+\]\s*)?"
        r"([가-힣A-Za-z0-9·]{2,35}?"
        r"(?:저축은행|은행|증권|"
        r"손해보험|생명보험|보험중개|"
        r"보험|카드|캐피탈|금융판매|"
        r"교육청|시청|구청))",
        title
    )

    if match:
        name = match.group(1)

        if normalize({
            "name": name,
            "group": "unknown"
        }):
            return name

    return None


def numeric_count(text):
    matches = list(
        COUNT.finditer(
            str(text or "")
        )
    )

    if not matches:
        return None

    return max(
        int(
            float(
                match.group(1).replace(",", "")
            ) * FACTORS[match.group(2)]
        )
        for match in matches
    )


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

    seen = (
        set().union(
            *(article_urls(x) for x in rows)
        )
        if rows else set()
    )

    counts = {
        "new": 0,
        "linked": 0,
        "changed": 0
    }

    ordered = sorted(
        (
            x for x in reviews
            if isinstance(x, dict)
        ),
        key=lambda x: str(
            x.get("published") or ""
        )
    )

    for review in ordered:
        title = str(
            review.get("title") or ""
        )

        url = str(
            review.get("url") or ""
        )

        published = day(
            review.get("published")
        )

        link = canonical_url(url)

        if (
            not published
            or not link
            or link in seen
            or NOT_EVENT.search(title)
            or not EVENT.search(title)
        ):
            continue

        name = named_org(review)

        if not name:
            continue

        org = normalize({
            "name": name,
            "group": "unknown"
        })

        if not org:
            continue

        article = {
            "publisher": (
                review.get("publisher")
                or "언론"
            ),
            "title": title,
            "url": link,
            "date": published
        }

        uid = hashlib.sha256(
            (
                norm(name)
                + "|" + published
            ).encode()
        ).hexdigest()[:14]

        candidate = {
            "id": "news-auto-" + uid,
            "name": name,
            "group": org["group"],
            "sector": org["sector"],
            "disclosed": published,
            "updated": published,
            "size": "알 수 없음",
            "cause": "알 수 없음",
            "summary": (
                "언론기사 제목 기반 자동 등록. "
                "세부 사실 확인 전."
            ),
            "status": "자동 등록 · 상세 미검증",
            "auto_registered": True,
            "articles": [article]
        }

        target = next(
            (
                x for x in rows
                if same_incident(x, candidate)
            ),
            None
        )

        if target:
            merge(target, candidate)
            counts["linked"] += 1

        elif add(rows, candidate):
            target = next(
                (
                    x for x in rows
                    if x["id"] == candidate["id"]
                ),
                None
            )

            counts["new"] += 1

        if target:
            amount = (
                numeric_count(title)
                if re.search(r"유출|탈취", title)
                else None
            )

            known = target.get("numeric_count")

            if not isinstance(
                known, (int, float)
            ):
                known = numeric_count(
                    target.get("size")
                )

            correction = bool(
                re.search(
                    r"정정|재산정|최종\s*확정",
                    title
                )
            )

            old_date = day(
                target.get("size_confirmed_at")
                or target.get("updated")
                or target.get("disclosed")
            )

            if (
                amount is not None
                and amount != known
                and (
                    known is None
                    or amount > known
                    or correction
                )
                and (
                    not old_date
                    or published >= old_date
                )
            ):
                target.update(
                    size=f"보도 기준 {amount:,}건",
                    numeric_count=amount,
                    updated=published,
                    size_confirmed_at=published,
                    size_source_url=link,
                    change_at=(
                        published
                        + "T00:00:00+09:00"
                    ),
                    change_fields=["size"]
                )

                counts["changed"] += 1

        seen.add(link)

    print("Review queue:", counts)


# ---------------------------------------
# Build and persist
# ---------------------------------------

def main():
    rows = []

    # 1. Existing source files
    for filename in SOURCES:
        obj = read(
            DATA / filename
        )

        if obj:
            for item in obj["incidents"]:
                add(rows, item)

    # 2. Previously published records
    old = remote(
        "incidents.json"
    )

    if isinstance(old, dict):
        for item in old.get(
            "incidents", []
        ):
            add(rows, item)

    # 3. Older Git records
    recover_git(rows)

    # 4. Hyundai Card recovery
    restore_hyundai(rows)

    before_ids = {
        str(x["id"])
        for x in rows
    }

    # 5. New articles and incident updates
    ingest(rows)

    # 6. Final classification and deduplication
    cleaned = []

    for raw in rows:
        item = normalize(raw)

        if item is not None:
            cleaned.append(item)

    rows = cleaned

    if not before_ids.issubset({
        str(x["id"]) for x in rows
    }):
        raise RuntimeError(
            "Previously accepted incident disappeared. "
            "Deployment stopped."
        )

    rows.sort(
        key=lambda x: (
            str(
                x.get("disclosed")
                or x.get("occurred")
                or ""
            ),
            str(x.get("updated") or "")
        ),
        reverse=True
    )

    # 7. Carry over UPDATE history
    previous = remote(
        "incident_state.json"
    )

    past = (
        previous.get("incidents", {})
        if isinstance(previous, dict)
        else {}
    )

    states = {}

    for row in rows:
        rid = str(row["id"])

        old_state = (
            past.get(rid, {})
            if isinstance(past, dict)
            else {}
        )

        if (
            not row.get("change_at")
            and isinstance(old_state, dict)
        ):
            row["change_at"] = (
                old_state.get("change_at")
            )

            row["change_fields"] = (
                old_state.get(
                    "change_fields", []
                )
            )

        states[rid] = {
            "fields": {
                field: str(
                    row.get(field) or ""
                )
                for field in TRACKED
            },
            "change_at": row.get("change_at"),
            "change_fields": row.get(
                "change_fields", []
            )
        }

    built_at = datetime.now(
        KST
    ).isoformat(
        timespec="seconds"
    )

    # 8. Permanent registry
    save(
        REGISTRY,
        {
            "version": 7,
            "built_at": built_at,
            "incidents": rows
        }
    )

    # 9. Public website
    if SITE.exists():
        shutil.rmtree(SITE)

    (SITE / "data").mkdir(
        parents=True
    )

    shutil.copy2(
        ROOT / "index.html",
        SITE / "index.html"
    )

    (SITE / ".nojekyll").write_text(
        "",
        encoding="utf-8"
    )

    source = read(
        DATA / "incidents.json"
    ) or {}

    meta = copy.deepcopy(
        source.get("meta") or {}
    )

    meta["built_at"] = built_at

    save(
        SITE / "data/incidents.json",
        {
            "meta": meta,
            "incidents": rows
        }
    )

    save(
        SITE / "data/incident_state.json",
        {
            "version": 7,
            "built_at": built_at,
            "incidents": states
        }
    )

    from collections import Counter

    print(
        "Published:",
        len(rows),
        dict(
            Counter(
                x["sector"]
                for x in rows
            )
        )
    )

    print(
        "Hyundai Card:",
        any(
            norm(x["name"]) == "현대카드"
            and x["sector"] == "카드"
            for x in rows
        )
    )

    print(
        "Source article count:",
        sum(
            len(x["articles"])
            for x in rows
        )
    )


if __name__ == "__main__":
    main()
