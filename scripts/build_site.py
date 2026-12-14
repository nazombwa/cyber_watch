
#!/usr/bin/env python3
"""Cyber Watch: persistent finance/public incident registry."""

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
DATA = ROOT / "data"
SITE = ROOT / "_site"
REGISTRY = DATA / "registered_incidents.json"

SINCE = "2026-10-01"
KST = ZoneInfo("Asia/Seoul")

BASE_URL = (
    "https://nazombwa.github.io/"
    "cyber_watch/data/"
)

SOURCES = (
    "incidents.json",
    "historical_incidents.json",
    "verified_additions.json",
    "registered_incidents.json",
)

TRACKED = ("size", "cause", "affected", "impact")

UNKNOWN = {
    "", "알 수 없음", "미확인", "불명",
    "조사 중", "확인 중", "해당 없음"
}

# 일반기업 및 특정 제외 대상
EXCLUDED = {
    "메타엠", "metam",
    "롯데온", "롯데on", "lotteon",
    "soop", "숲",
    "stop",
    "웅진프리드라이프",
    "풀무원", "기아샵", "강남언니",
}

# 기관명 자체로 금융업권을 판단
FINANCE_NAME = re.compile(
    r"은행|저축은행|증권|자산운용|"
    r"투자자문|투자일임|"
    r"생명보험|손해보험|보험중개|"
    r"보험대리점|보험사|손보|생보|"
    r"손해사정|금융판매|"
    r"카드|캐피탈|여신전문|"
    r"금융투자협회|금융보안원|"
    r"금융결제원|금융감독원|"
    r"금융위원회|예탁결제원|"
    r"한국거래소|가상자산거래소|"
    r"페이먼츠|전자금융|"
    r"결제대행|온투업"
)

# 일반기업을 공공기관으로 오인하지 않도록
# 실제 공공기관을 식별하는 명칭 중심
PUBLIC_NAME = re.compile(
    r"교육청|시청|구청|군청|도청|"
    r"행정안전부|과학기술정보통신부|"
    r"보건복지부|국토교통부|"
    r"국립|공립|대학교|"
    r"한국전력|한국도로공사|"
    r"한국수자원공사|한국가스공사|"
    r"국민건강보험공단|"
    r"근로복지공단|국민연금공단|"
    r"한국인터넷진흥원|"
    r"한국장학재단|"
    r"공공기관|지방자치단체"
)

# 명칭만으로 금융기관 여부를 식별할 수 있는 예외
KNOWN_FINANCE = {
    "빗썸", "업비트", "코인원", "코빗", "고팍스",
    "토스", "토스뱅크", "토스페이먼츠",
    "카카오페이", "네이버페이", "페이코",
    "쿠팡페이",
    "에이엠씨손해보험중개",
}

KNOWN_PUBLIC = {
    "금융감독원", "금융위원회",
    "한국인터넷진흥원", "한국조폐공사",
}

EVENT = re.compile(
    r"개인정보.{0,12}(?:유출|탈취)|"
    r"고객정보.{0,12}(?:유출|탈취)|"
    r"회원정보.{0,12}(?:유출|탈취)|"
    r"정보.{0,15}(?:유출|탈취)|"
    r"(?:해킹|랜섬웨어|침해사고)"
    r".{0,18}(?:발생|확인|피해|당해|당했다)|"
    r"(?:해킹|랜섬웨어|침해사고)로"
)

UNCERTAIN = re.compile(
    r"가능성|의혹|우려|추정|"
    r"조사\s*중|확인\s*중|"
    r"예방|훈련|모의해킹|"
    r"취약점|경고|주의보|"
    r"가이드|세미나|컨퍼런스|"
    r"칼럼|통계|백서|"
    r"유출\s*없|유출되지"
)

OVERSEAS = re.compile(
    r"^(?:\[[^\]]+\]\s*)?"
    r"(?:싱가포르|창이공항|일본|미국|"
    r"영국|중국|프랑스|독일|"
    r"홍콩|대만|태국|베트남|호주)"
)

COUNT = re.compile(
    r"(?<!\d)(\d[\d,]*(?:\.\d+)?)\s*"
    r"(억|만|천)?\s*"
    r"(?:여|가량)?\s*(명|건|계정)"
)


def now():
    return datetime.now(KST).isoformat(
        timespec="seconds"
    )


def norm(text):
    return re.sub(
        r"[^0-9a-z가-힣]",
        "",
        str(text or "").casefold()
    )


def identity(text):
    value = norm(text)

    aliases = {
        "에이엠씨손해보험":
            "에이엠씨손해보험중개",
        "롯데on": "롯데온",
        "lotteon": "롯데온",
        "metam": "메타엠",
    }

    return aliases.get(value, value)


def valid_day(value):
    text = str(value or "")[:10]

    try:
        date.fromisoformat(text)
    except ValueError:
        return ""

    today = datetime.now(KST).date().isoformat()

    return text if SINCE <= text <= today else ""


def read_json(path):
    if not path.exists():
        return None

    return json.loads(
        path.read_text(encoding="utf-8-sig")
    )


def write_json(path, obj):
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


def remote_json(filename):
    try:
        request = urllib.request.Request(
            BASE_URL + filename,
            headers={
                "User-Agent": "CyberWatch/3.0",
                "Cache-Control": "no-cache"
            }
        )

        with urllib.request.urlopen(
            request, timeout=12
        ) as response:
            return json.load(response)

    except Exception as exc:
        print(
            "Remote file unavailable:",
            filename, exc
        )
        return None


def classify(name):
    """Allow only clearly identified finance/public bodies."""

    ident = identity(name)
    text = str(name or "").strip()

    if not ident:
        return None

    # Explicit exclusions take priority over old group labels.
    if ident in {identity(x) for x in EXCLUDED}:
        return None

    # Do not classify arbitrary companies by their old group.
    if ident in {identity(x) for x in KNOWN_PUBLIC}:
        return ("public", "공공기관")

    if ident in {identity(x) for x in KNOWN_FINANCE}:
        return ("finance", "기타금융")

    if ident == "에이엠씨손해보험중개":
        return ("finance", "보험")

    if PUBLIC_NAME.search(text):
        return ("public", "공공기관")

    if FINANCE_NAME.search(text):
        if re.search(
            r"보험|손보|생보|금융판매|손해사정",
            text
        ):
            return ("finance", "보험")

        if re.search(
            r"증권|자산운용|투자자문|투자일임",
            text
        ):
            return ("finance", "증권")

        if re.search(
            r"카드|캐피탈|여신전문",
            text
        ):
            return ("finance", "카드")

        if re.search(
            r"은행|저축은행",
            text
        ):
            return ("finance", "은행")

        return ("finance", "기타금융")

    return None


def normalize(row):
    """Correct names and reject non-finance/non-public cases."""

    if not isinstance(row, dict):
        return None

    item = dict(row)

    name = str(
        item.get("name") or ""
    ).strip()

    result = classify(name)

    if result is None:
        return None

    group, sector = result

    if identity(name) == "에이엠씨손해보험중개":
        item["name"] = "에이엠씨손해보험중개"
        group = "finance"
        sector = "보험"

    # Preserve an existing valid financial sub-sector
    # only if it agrees with the institution classification.
    item["group"] = group
    item["sector"] = sector

    return item


def article_urls(row):
    return {
        a.get("url")
        for a in row.get("articles", []) or []
        if isinstance(a, dict) and a.get("url")
    }


def same_incident(a, b):
    if str(a.get("id")) == str(b.get("id")):
        return True

    if identity(a.get("name")) != identity(
        b.get("name")
    ):
        return False

    if article_urls(a) & article_urls(b):
        return True

    da = valid_day(
        a.get("disclosed") or a.get("occurred")
    )
    db = valid_day(
        b.get("disclosed") or b.get("occurred")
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

    # Automatic reports are linked provisionally.
    return bool(
        a.get("auto_registered")
        or b.get("auto_registered")
        or identity(a.get("name"))
            == "에이엠씨손해보험중개"
    )


def merge_articles(target, source):
    target.setdefault("articles", [])

    seen = article_urls(target)

    for article in source.get("articles", []) or []:
        if not isinstance(article, dict):
            continue

        url = article.get("url")

        if url and url not in seen:
            target["articles"].append(article)
            seen.add(url)


def merge_record(target, incoming):
    merge_articles(target, incoming)

    for field in (
        "size", "cause", "affected",
        "impact", "summary"
    ):
        old = str(
            target.get(field) or ""
        ).strip()

        new = str(
            incoming.get(field) or ""
        ).strip()

        if old in UNKNOWN and new not in UNKNOWN:
            target[field] = incoming[field]

    if incoming.get("aliases"):
        target["aliases"] = list(
            dict.fromkeys(
                (target.get("aliases") or [])
                + (incoming.get("aliases") or [])
            )
        )


def add_record(records, raw):
    if (
        not isinstance(raw, dict)
        or not raw.get("id")
        or not valid_day(
            raw.get("disclosed")
            or raw.get("occurred")
        )
    ):
        return False

    item = normalize(raw)

    if item is None:
        return False

    for existing in records:
        if same_incident(existing, item):
            merge_record(existing, item)
            return False

    records.append(item)
    return True


def recover_history(records):
    """Recover old committed incidents, applying current filters."""

    try:
        commits = subprocess.check_output(
            [
                "git", "log", "-n", "60",
                "--format=%H", "--", "data"
            ],
            cwd=ROOT,
            text=True
        ).splitlines()

    except Exception as exc:
        print("Git history unavailable:", exc)
        return

    restored = 0

    for commit in commits:
        for filename in (
            "incidents.json",
            "historical_incidents.json",
            "verified_additions.json",
            "registered_incidents.json",
        ):
            try:
                blob = subprocess.check_output(
                    [
                        "git", "show",
                        f"{commit}:data/{filename}"
                    ],
                    cwd=ROOT,
                    stderr=subprocess.DEVNULL,
                    timeout=5
                )

                obj = json.loads(
                    blob.decode("utf-8-sig")
                )

                if not isinstance(obj, dict):
                    continue

                for row in obj.get("incidents", []):
                    if add_record(records, row):
                        restored += 1

            except (
                subprocess.CalledProcessError,
                UnicodeError,
                ValueError,
                TimeoutError
            ):
                continue

    print(
        "Recovered finance/public cases:",
        restored
    )


def quantity(title):
    """Extract a reported leak count near leak wording."""

    positions = [
        m.start()
        for m in re.finditer(
            r"유출|탈취", title
        )
    ]

    if not positions:
        return None

    factors = {
        "억": 100000000,
        "만": 10000,
        "천": 1000,
        None: 1
    }

    values = []

    for m in COUNT.finditer(title):
        near = any(
            abs(m.start() - p) <= 32
            for p in positions
        )

        if not near:
            continue

        number = int(
            float(
                m.group(1).replace(",", "")
            ) * factors[m.group(2)]
        )

        values.append(number)

    return max(values) if values else None


def existing_quantity(row):
    count = row.get("numeric_count")

    if isinstance(count, (int, float)):
        return int(count)

    m = COUNT.search(
        str(row.get("size") or "")
    )

    if not m:
        return None

    factors = {
        "억": 100000000,
        "만": 10000,
        "천": 1000,
        None: 1
    }

    return int(
        float(
            m.group(1).replace(",", "")
        ) * factors[m.group(2)]
    )


def update_size(row, title, published, url):
    count = quantity(title)

    if count is None or UNCERTAIN.search(title):
        return False

    old = existing_quantity(row)

    if old == count:
        return False

    old_day = valid_day(
        row.get("size_confirmed_at")
        or row.get("updated")
        or row.get("disclosed")
    )

    if old is not None and old_day:
        if published < old_day:
            return False

    if (
        old is not None
        and count < old
        and not re.search(
            r"정정|최종|확정|재산정",
            title
        )
    ):
        return False

    row["numeric_count"] = count
    row["size"] = f"보도 기준 {count:,}건"
    row["size_confirmed_at"] = published
    row["size_source_url"] = url
    row["updated"] = published
    row["change_at"] = (
        published + "T00:00:00+09:00"
    )
    row["change_fields"] = ["size"]

    return True


def organization(review):
    """Use only organization names explicitly found in news."""

    title = str(
        review.get("title") or ""
    )

    names = [
        str(org.get("name") or "")
        for org in (
            review.get("mentioned_organizations")
            or []
        )
        if isinstance(org, dict)
    ]

    # Known naming corrections.
    if "에이엠씨손해보험" in title:
        names.insert(
            0, "에이엠씨손해보험중개"
        )

    if "현대카드" in title:
        names.insert(0, "현대카드")

    names.sort(
        key=len, reverse=True
    )

    for name in names:
        if (
            name
            and identity(name) in identity(title)
            and classify(name) is not None
        ):
            return name

    # Conservative title-initial fallback.
    clean = re.sub(
        r"^(?:\[[^\]]+\]\s*)+",
        "",
        title
    )

    match = re.match(
        r"^([가-힣A-Za-z0-9·]{2,30}?"
        r"(?:저축은행|은행|증권|보험중개|"
        r"손해보험|생명보험|보험|손보|"
        r"생보|카드|캐피탈|금융판매|"
        r"대학교|교육청|시청|구청|"
        r"공단|공사))",
        clean
    )

    if not match:
        return None

    name = match.group(1)

    if name.startswith(
        (
            "국내", "해외", "여러",
            "주요", "일부", "전체",
            "복수", "대형"
        )
    ):
        return None

    return name if classify(name) else None


def ingest_news(records):
    path = DATA / "review_queue.json"

    if not path.exists():
        return

    obj = read_json(path) or {}
    reviews = obj.get("reviews", [])

    known = {
        url
        for row in records
        for url in article_urls(row)
    }

    created = 0
    linked = 0
    updated = 0

    for review in sorted(
        (
            r for r in reviews
            if isinstance(r, dict)
        ),
        key=lambda x: str(
            x.get("published") or ""
        )
    ):
        title = str(
            review.get("title") or ""
        ).strip()

        url = str(
            review.get("url") or ""
        ).strip()

        published = valid_day(
            review.get("published")
        )

        if (
            not published
            or not url.startswith(
                ("http://", "https://")
            )
            or url in known
            or OVERSEAS.search(title)
            or UNCERTAIN.search(title)
            or not EVENT.search(title)
        ):
            continue

        name = organization(review)

        if not name:
            continue

        classification = classify(name)

        if not classification:
            continue

        group, sector = classification

        article = {
            "publisher": (
                review.get("publisher")
                or "언론"
            ),
            "title": title,
            "date": published,
            "url": url
        }

        candidate = {
            "id": "news-auto-" + hashlib.sha256(
                (
                    identity(name)
                    + "|" + published
                ).encode("utf-8")
            ).hexdigest()[:14],
            "name": name,
            "group": group,
            "sector": sector,
            "disclosed": published,
            "updated": published,
            "size": "알 수 없음",
            "cause": "알 수 없음",
            "summary": (
                "기사 제목 기반 자동 등록. "
                "세부 경위 및 피해 규모는 "
                "원문 확인 전입니다."
            ),
            "status": "자동 등록 · 상세 미검증",
            "auto_registered": True,
            "articles": [article]
        }

        target = next(
            (
                r for r in records
                if same_incident(r, candidate)
            ),
            None
        )

        if target:
            merge_articles(target, candidate)
            linked += 1
        else:
            add_record(records, candidate)
            target = next(
                (
                    r for r in records
                    if r.get("id") == candidate["id"]
                ),
                None
            )
            created += 1

        if target and update_size(
            target,
            title,
            published,
            url
        ):
            updated += 1

        known.add(url)

    print(
        f"News: new={created}, "
        f"followups={linked}, "
        f"size_updates={updated}"
    )


def main():
    records = []

    # 1. Load current and permanent records.
    for filename in SOURCES:
        obj = read_json(
            DATA / filename
        )

        if not obj:
            continue

        for row in obj.get("incidents", []):
            add_record(records, row)

    # 2. Recover previous published incidents.
    old = remote_json("incidents.json")

    if isinstance(old, dict):
        for row in old.get("incidents", []):
            add_record(records, row)

    # 3. Recover finance/public incidents from Git history.
    recover_history(records)

    before = len(records)

    # 4. Add only new incidents or update existing ones.
    ingest_news(records)

    # 5. Final filtering applies to all sources.
    filtered = []

    for row in records:
        clean = normalize(row)

        if clean is not None:
            filtered.append(clean)

    records = filtered

    records.sort(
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

    if len(records) < before:
        raise RuntimeError(
            "Finance/public incident count "
            "unexpectedly decreased"
        )

    built_at = now()

    # 6. Save the permanent registry.
    write_json(
        REGISTRY,
        {
            "version": 4,
            "built_at": built_at,
            "incidents": records
        }
    )

    # 7. Build public website.
    if SITE.exists():
        shutil.rmtree(SITE)

    (SITE / "data").mkdir(
        parents=True
    )

    shutil.copy2(
        ROOT / "index.html",
        SITE / "index.html"
    )

    previous = remote_json(
        "incident_state.json"
    ) or {}

    old_states = (
        previous.get("incidents", {})
        if isinstance(previous, dict)
        else {}
    )

    states = {}

    for row in records:
        rid = str(row["id"])

        old_state = (
            old_states.get(rid, {})
            if isinstance(old_states, dict)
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
                ).strip()
                for field in TRACKED
            },
            "change_at": row.get("change_at"),
            "change_fields": row.get(
                "change_fields", []
            )
        }

    original = read_json(
        DATA / "incidents.json"
    ) or {}

    meta = original.get("meta") or {}
    meta["built_at"] = built_at
    meta["last_build_note"] = (
        "금융회사·금융 관련 기관·공공기관만 공개. "
        "일반기업 제외. 기존 사고 누적 보존."
    )

    write_json(
        SITE / "data/incidents.json",
        {
            "meta": meta,
            "incidents": records
        }
    )

    write_json(
        SITE / "data/incident_state.json",
        {
            "version": 4,
            "built_at": built_at,
            "incidents": states
        }
    )

    (SITE / ".nojekyll").write_text(
        "",
        encoding="utf-8"
    )

    print(
        f"Published {len(records)} "
        f"finance/public incidents. "
        f"Built at {built_at}"
    )


if __name__ == "__main__":
    main()
