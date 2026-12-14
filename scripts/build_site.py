
#!/usr/bin/env python3
"""Persistent finance/public cyber incident registry and website builder."""

import hashlib
import json
import re
import shutil
import urllib.request

from datetime import date, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
SITE = ROOT / "_site"

REGISTRY = DATA / "registered_incidents.json"

PUBLISHED = (
    "https://nazombwa.github.io/"
    "cyber_watch/data/incidents.json"
)

PRIOR_STATE = (
    "https://nazombwa.github.io/"
    "cyber_watch/data/incident_state.json"
)

SINCE = "2026-10-01"
KST = ZoneInfo("Asia/Seoul")

TRACKED = ("size", "cause", "affected", "impact")

UNKNOWN = {
    "",
    "알 수 없음",
    "미확인",
    "불명",
    "조사 중",
    "확인 중",
    "해당 없음",
}

EVENT = re.compile(
    r"개인정보.{0,14}(?:유출|탈취)|"
    r"고객정보.{0,14}(?:유출|탈취)|"
    r"회원정보.{0,14}(?:유출|탈취)|"
    r"정보.{0,16}유출|"
    r"(?:해킹|랜섬웨어|침해사고|"
    r"사이버공격|사이버 공격)"
    r".{0,18}(?:발생|피해|확인|당해|당했다)|"
    r"(?:피해|발생|확인)"
    r".{0,12}(?:해킹|랜섬웨어|침해사고)"
)

NEGATIVE = re.compile(
    r"가능성|의혹|우려|추정|조사\s*중|"
    r"확인\s*중|예상|예방|훈련|모의해킹|"
    r"취약점|경고|주의보|가이드|대응법|"
    r"세미나|컨퍼런스|칼럼|통계|백서|"
    r"보안 강화|유출\s*없|유출되지"
)

FOREIGN_SUBJECT = re.compile(
    r"^(?:\[[^]]+\]\s*)?"
    r"(?:싱가포르|일본|미국|영국|중국|"
    r"프랑스|독일|인도|베트남|홍콩|"
    r"대만|호주|태국|창이공항)"
)

FINANCE = re.compile(
    r"은행|증권|생명보험|손해보험|"
    r"보험중개|보험대리점|보험|손보|"
    r"생보|금융판매|카드|캐피탈|"
    r"자산운용|금융보안원|금융투자협회|"
    r"예탁결제원|금융결제원|페이먼츠|"
    r"가상자산|결제대행|전자금융"
)

PUBLIC = re.compile(
    r"교육청|대학교|시청|구청|도청|"
    r"군청|공단|공사|국립|한국전력|"
    r"정부|공공기관"
)

COUNT = re.compile(
    r"(?<!\d)(\d[\d,]*(?:\.\d+)?)"
    r"\s*(억|만|천)?"
    r"\s*(?:여|여명|여건|가량)?"
    r"\s*(명|건|계정)(?![가-힣])"
)

LEAK = re.compile(r"유출|탈취|노출")


def now():
    return datetime.now(KST).isoformat(
        timespec="seconds"
    )


def read(path, default=None):
    if not path.is_file():
        return default

    return json.loads(
        path.read_text(encoding="utf-8-sig")
    )


def remote_json(url, required=False):
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "cyber-watch-registry/1.0",
                "Cache-Control": "no-cache",
            },
        )

        with urllib.request.urlopen(
            req, timeout=15
        ) as response:
            return json.load(response)

    except Exception as exc:
        print(
            "Previous publication unavailable:",
            exc
        )

        if required:
            raise RuntimeError(
                "First registry creation requires "
                "the previously published incidents.json. "
                "Aborting to avoid losing existing incidents."
            ) from exc

        return None


def key(name):
    text = re.sub(
        r"[^0-9a-z가-힣]",
        "",
        str(name or "").casefold()
    )

    aliases = {
        "에이엠씨손해보험": "에이엠씨손해보험중개",
        "롯데온": "롯데on",
        "lotteon": "롯데on",
    }

    return aliases.get(text, text)


def day(value):
    s = str(value or "")[:10]

    try:
        date.fromisoformat(s)

        today = datetime.now(
            KST
        ).date().isoformat()

        return s if SINCE <= s <= today else ""

    except ValueError:
        return ""


def allowed(row):
    name = key(row.get("name"))

    # Explicitly excluded contractor.
    if name in ("메타엠", "metam"):
        return False

    group = str(
        row.get("group") or ""
    ).lower()

    if group in ("finance", "public"):
        return True

    if group == "business":
        s = str(row.get("sector") or "")
        n = str(row.get("name") or "")

        return bool(
            re.search(
                r"가상자산|암호화폐", s
            )
            or re.search(
                r"대학교|교육청|국립", n
            )
        )

    return False


def normalize(row):
    item = dict(row)
    n = key(item.get("name"))

    if n == "에이엠씨손해보험중개":
        item.update(
            name="에이엠씨손해보험중개",
            group="finance",
            sector="보험",
        )

        aliases = (
            item.get("aliases") or []
        ) + [
            "에이엠씨손해보험",
            "에이엠씨손해보험중개",
        ]

        item["aliases"] = list(
            dict.fromkeys(aliases)
        )

    elif item.get("group") == "business":
        s = str(item.get("sector") or "")

        financial = bool(
            re.search(
                r"가상자산|암호화폐", s
            )
        )

        item["group"] = (
            "finance" if financial else "public"
        )

        item["sector"] = (
            "기타금융"
            if financial
            else "공공기관"
        )

    return item


def related(existing, incoming):
    """Check organization, date and incident evidence."""

    first = key(existing.get("name"))

    names = [
        incoming.get("name", ""),
        *(incoming.get("aliases") or []),
    ]

    if first not in {
        key(x) for x in names
    }:
        return False

    a = day(
        existing.get("disclosed")
        or existing.get("occurred")
    )

    b = day(
        incoming.get("disclosed")
        or incoming.get("occurred")
    )

    if not a or not b:
        return False

    gap = abs(
        (
            date.fromisoformat(a)
            - date.fromisoformat(b)
        ).days
    )

    if gap > 21:
        return False

    old_urls = {
        x.get("url")
        for x in existing.get(
            "articles", []
        )
        if isinstance(x, dict)
    }

    new_urls = {
        x.get("url")
        for x in incoming.get(
            "articles", []
        )
        if isinstance(x, dict)
    }

    if old_urls & new_urls:
        return True

    if (
        existing.get("auto_registered")
        or incoming.get("auto_registered")
    ):
        return True

    return first == "에이엠씨손해보험중개"


def articles_merge(target, source):
    target.setdefault("articles", [])

    seen = {
        x.get("url")
        for x in target["articles"]
        if isinstance(x, dict)
    }

    for article in source.get(
        "articles"
    ) or []:

        if not isinstance(article, dict):
            continue

        url = article.get("url")

        if url and url not in seen:
            target["articles"].append(
                article
            )
            seen.add(url)


def enrich(target, fresh):
    """Preserve known values during source merging."""

    articles_merge(target, fresh)

    for field in (
        "size",
        "cause",
        "affected",
        "impact",
        "summary",
    ):
        old = str(
            target.get(field) or ""
        ).strip()

        new = str(
            fresh.get(field) or ""
        ).strip()

        if (
            old in UNKNOWN
            and new not in UNKNOWN
        ):
            target[field] = fresh[field]

    target["aliases"] = list(
        dict.fromkeys(
            (target.get("aliases") or [])
            + (fresh.get("aliases") or [])
        )
    )


def add_record(records, incoming):
    if not isinstance(incoming, dict):
        return False

    if not incoming.get("id"):
        return False

    if not day(
        incoming.get("disclosed")
        or incoming.get("occurred")
    ):
        return False

    incoming = normalize(incoming)

    if not allowed(incoming):
        return False

    for current in records:
        same_id = (
            str(current.get("id"))
            == str(incoming["id"])
        )

        if same_id or related(
            current, incoming
        ):
            enrich(current, incoming)
            return False

    records.append(incoming)
    return True


def category(name):
    if re.search(
        r"보험|손보|생보|금융판매|손해사정",
        name
    ):
        return "보험"

    if re.search(
        r"증권|자산운용", name
    ):
        return "증권"

    if re.search(
        r"카드|캐피탈", name
    ):
        return "카드"

    if "은행" in name:
        return "은행"

    return "기타금융"


def organization(review):
    title = str(
        review.get("title") or ""
    )

    scope = str(
        review.get("scope") or ""
    )

    if scope not in (
        "보험업권 검토",
        "금융권 검토",
        "공공기관 검토",
    ):
        return None

    # MetaM: excluded from automatic registration.
    if (
        "메타엠" in title
        or re.search(
            r"(?<![a-z])metam(?![a-z])",
            title,
            re.I
        )
    ):
        return None

    # Insurance broker canonical name.
    if "에이엠씨손해보험" in title:
        return (
            "에이엠씨손해보험중개",
            "finance",
            "보험",
        )

    matches = (
        review.get("mentioned_organizations")
        or []
    )

    matches = sorted(
        (
            x for x in matches
            if isinstance(x, dict)
        ),
        key=lambda x: len(
            str(x.get("name") or "")
        ),
        reverse=True,
    )

    for x in matches:
        name = str(
            x.get("name") or ""
        ).strip()

        if (
            len(key(name)) < 3
            or key(name) not in key(title)
        ):
            continue

        if (
            PUBLIC.search(name)
            and scope == "공공기관 검토"
        ):
            return (
                name, "public", "공공기관"
            )

        if (
            FINANCE.search(name)
            and scope != "공공기관 검토"
        ):
            return (
                name,
                "finance",
                category(name),
            )

    # Fallback only for explicitly named institutions.
    cleaned = re.sub(
        r"^(?:\[[^]]{1,25}\]\s*)+",
        "",
        title
    )

    pattern = re.compile(
        r"^([가-힣A-Za-z0-9·]{2,30}?"
        r"(?:저축은행|은행|증권|"
        r"손해보험중개|손해보험|생명보험|"
        r"보험|손보|생보|캐피탈|카드|"
        r"금융판매|대학교|교육청|"
        r"시청|구청|공단|공사))"
    )

    match = pattern.match(cleaned)

    if not match:
        return None

    name = match.group(1)

    if name.startswith(
        (
            "국내",
            "해외",
            "여러",
            "주요",
            "일부",
            "전체",
            "대형",
            "복수",
        )
    ):
        return None

    if PUBLIC.search(name):
        if scope == "공공기관 검토":
            return (
                name, "public", "공공기관"
            )

        return None

    if FINANCE.search(name):
        if scope != "공공기관 검토":
            return (
                name,
                "finance",
                category(name),
            )

    return None


def count_from_headline(title):
    """Get a leak quantity only when tied to leak wording."""

    positions = [
        m.start()
        for m in LEAK.finditer(title)
    ]

    if not positions:
        return None

    found = []

    factors = {
        "억": 100000000,
        "만": 10000,
        "천": 1000,
        None: 1,
    }

    for match in COUNT.finditer(title):
        distance = min(
            abs(match.start() - p)
            for p in positions
        )

        if distance > 32:
            continue

        number = float(
            match.group(1).replace(",", "")
        )

        value = int(
            number * factors[match.group(2)]
        )

        if value > 0:
            found.append(
                (value, match.group(3))
            )

    return max(found) if found else None


def update_size(target, title, published, article):
    """Update confirmed leak quantity without losing existing figures."""

    amount = count_from_headline(title)

    if not amount or NEGATIVE.search(title):
        return False

    count, unit = amount

    old_count = target.get("numeric_count")

    if not isinstance(
        old_count, (int, float)
    ):
        size_match = COUNT.search(
            str(target.get("size") or "")
        )

        if size_match:
            factors = {
                "억": 100000000,
                "만": 10000,
                "천": 1000,
                None: 1,
            }

            old_count = int(
                float(
                    size_match.group(1).replace(
                        ",", ""
                    )
                ) * factors[size_match.group(2)]
            )

        else:
            old_count = None

    old_day = day(
        target.get("size_confirmed_at")
        or target.get("updated")
        or target.get("disclosed")
    )

    # Do not replace with an older report.
    if (
        old_count is not None
        and published < (old_day or published)
    ):
        return False

    if old_count == count:
        return False

    # A reduction needs explicit correction evidence.
    if (
        old_count is not None
        and count < old_count
        and not re.search(
            r"정정|최종|확정|재산정", title
        )
    ):
        return False

    target["numeric_count"] = count
    target["size"] = (
        f"보도 기준 {count:,}{unit}"
    )

    target["size_confirmed_at"] = published
    target["updated"] = published

    target["change_at"] = (
        published + "T00:00:00+09:00"
    )

    target["change_fields"] = ["size"]
    target["size_source_url"] = article["url"]

    return True


def ingest_news(records):
    data = read(
        DATA / "review_queue.json",
        {"reviews": []}
    ) or {}

    reviews = data.get("reviews") or []

    known_urls = {
        a.get("url")
        for row in records
        for a in row.get("articles") or []
        if isinstance(a, dict)
    }

    added = 0
    updated = 0
    linked = 0

    sorted_reviews = sorted(
        (
            x for x in reviews
            if isinstance(x, dict)
        ),
        key=lambda x: str(
            x.get("published") or ""
        ),
    )

    for review in sorted_reviews:
        title = str(
            review.get("title") or ""
        ).strip()

        url = str(
            review.get("url") or ""
        ).strip()

        published = day(
            review.get("published")
        )

        if not published:
            continue

        if not url.startswith(
            ("https://", "http://")
        ):
            continue

        if url in known_urls:
            continue

        if (
            not EVENT.search(title)
            or NEGATIVE.search(title)
            or FOREIGN_SUBJECT.search(title)
        ):
            continue

        org = organization(review)

        if not org:
            continue

        name, group, sector = org

        if key(name) in (
            "메타엠",
            "metam",
        ):
            continue

        article = {
            "publisher": (
                review.get("publisher") or "언론"
            ),
            "title": title,
            "url": url,
            "date": published,
        }

        sample = {
            "name": name,
            "disclosed": published,
            "auto_registered": True,
            "articles": [article],
        }

        existing = next(
            (
                row for row in records
                if related(row, sample)
            ),
            None,
        )

        if existing:
            existing.setdefault(
                "articles", []
            ).append(article)

            linked += 1

            if update_size(
                existing,
                title,
                published,
                article,
            ):
                updated += 1

        else:
            uid = hashlib.sha256(
                (
                    key(name) + "|" + published
                ).encode("utf-8")
            ).hexdigest()[:14]

            row = {
                "id": "news-auto-" + uid,
                "name": name,
                "group": group,
                "sector": sector,
                "occurred": None,
                "disclosed": published,
                "updated": published,
                "size": "알 수 없음",
                "cause": "알 수 없음",
                "summary": (
                    "언론기사 제목 기반 자동 등록. "
                    "사고 상세 정보는 원문 검증 전입니다."
                ),
                "status": (
                    "기사 제목 기반 자동 등록 "
                    "· 상세 미검증"
                ),
                "articles": [article],
                "auto_registered": True,
            }

            update_size(
                row,
                title,
                published,
                article,
            )

            records.append(row)
            added += 1

        known_urls.add(url)

    print(
        f"NEWS: added={added}, "
        f"follow_ups={linked}, "
        f"size_changes={updated}"
    )


def write_json(path, data):
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    path.write_text(
        json.dumps(
            data,
            ensure_ascii=False,
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )


def main():
    registered = read(REGISTRY)

    # First run: recover the previously published incidents.
    if registered is None:
        deployed = remote_json(
            PUBLISHED,
            required=True,
        )

        if (
            not isinstance(deployed, dict)
            or not isinstance(
                deployed.get("incidents"), list
            )
        ):
            raise ValueError(
                "Previously published incidents.json "
                "is invalid. Initialization aborted."
            )

        records = []

        for row in deployed["incidents"]:
            add_record(records, row)

        print(
            "INITIALIZED registry from "
            f"published website: {len(records)}"
        )

    else:
        if (
            not isinstance(registered, dict)
            or not isinstance(
                registered.get("incidents"), list
            )
        ):
            raise ValueError(
                "registered_incidents.json "
                "has invalid structure"
            )

        records = []

        for row in registered["incidents"]:
            add_record(records, row)

        print(
            "LOADED persisted registry: "
            f"{len(records)} records"
        )

    # Merge the approved historical sources.
    for filename in (
        "incidents.json",
        "historical_incidents.json",
        "verified_additions.json",
    ):
        source = read(
            DATA / filename,
            {"incidents": []},
        )

        if (
            not isinstance(source, dict)
            or not isinstance(
                source.get("incidents"), list
            )
        ):
            raise ValueError(
                "Invalid source data: " + filename
            )

        for row in source["incidents"]:
            add_record(records, row)

    before_count = len(records)

    # Add new cases and update known quantities.
    ingest_news(records)

    # Apply exclusions to persisted records too.
    records = [
        normalize(row)
        for row in records
        if allowed(row)
    ]

    records.sort(
        key=lambda row: (
            str(
                row.get("disclosed")
                or row.get("occurred")
                or ""
            ),
            str(row.get("updated") or ""),
        ),
        reverse=True,
    )

    built = now()

    # Permanent registry: committed by GitHub Actions.
    write_json(
        REGISTRY,
        {
            "version": 1,
            "built_at": built,
            "incidents": records,
        },
    )

    # Build the public website.
    if SITE.exists():
        shutil.rmtree(SITE)

    (SITE / "data").mkdir(
        parents=True
    )

    shutil.copy2(
        ROOT / "index.html",
        SITE / "index.html",
    )

    public = read(
        DATA / "incidents.json",
        {"meta": {}},
    )

    public["incidents"] = records

    public.setdefault(
        "meta", {}
    )["built_at"] = built

    public["meta"]["last_build_note"] = (
        "누적 보존 · 신규 사고 추가 · "
        "근거 있는 유출 규모 변경만 갱신 · "
        "금융/공공만 표시"
    )

    write_json(
        SITE / "data/incidents.json",
        public,
    )

    old_state = remote_json(
        PRIOR_STATE
    ) or {}

    old_items = (
        old_state.get("incidents", {})
        if isinstance(old_state, dict)
        else {}
    )

    snapshot = {}

    for row in records:
        rid = str(row["id"])

        fields = {
            field: str(
                row.get(field) or ""
            ).strip()
            for field in TRACKED
        }

        past = (
            old_items.get(rid, {})
            if isinstance(old_items, dict)
            else {}
        )

        if (
            not row.get("change_at")
            and isinstance(past, dict)
        ):
            row["change_at"] = (
                past.get("change_at")
            )

            row["change_fields"] = (
                past.get("change_fields", [])
            )

        snapshot[rid] = {
            "fields": fields,
            "change_at": row.get("change_at"),
            "change_fields": row.get(
                "change_fields", []
            ),
        }

    # Include inherited NEW/UPDATE metadata.
    write_json(
        SITE / "data/incidents.json",
        public,
    )

    write_json(
        SITE / "data/incident_state.json",
        {
            "version": 1,
            "built_at": built,
            "incidents": snapshot,
        },
    )

    (
        SITE / ".nojekyll"
    ).write_text(
        "",
        encoding="utf-8",
    )

    print(
        f"PUBLISHED: {len(records)} incidents, "
        f"previously {before_count}; "
        f"KST={built}"
    )


if __name__ == "__main__":
    main()
