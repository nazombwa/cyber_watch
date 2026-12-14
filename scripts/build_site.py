
#!/usr/bin/env python3
"""Build finance/public incident dashboard with automatic registration."""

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
DEST = ROOT / "_site"

START = "2026-10-01"
KST = ZoneInfo("Asia/Seoul")

STATE_URL = (
    "https://nazombwa.github.io/"
    "cyber_watch/data/incident_state.json"
)

TRACKED = (
    "size",
    "cause",
    "affected",
    "impact",
)

EVENT = re.compile(
    r"개인정보.{0,8}(?:유출|탈취)|"
    r"고객정보.{0,8}(?:유출|탈취)|"
    r"회원정보.{0,8}(?:유출|탈취)|"
    r"정보.{0,20}(?:유출|탈취)|"
    r"(?:해킹|랜섬웨어|사이버.?공격|침해사고|"
    r"무단.?접근|비인가.?접근)"
    r".{0,18}(?:발생|피해|확인|당해|당했다|공격)|"
    r"(?:피해|발생|확인)"
    r".{0,18}(?:해킹|랜섬웨어|침해|유출)"
)

UNCERTAIN = re.compile(
    r"가능성|의혹|우려|추정|조사\s*중|"
    r"확인\s*중|여부\s*조사|예상|경고|대비|"
    r"모의훈련|모의해킹|훈련|취약점\s*발견|"
    r"유출\s*없|유출되지\s*않|통계|백서|"
    r"가이드|예방법|세미나|컨퍼런스|"
    r"전망|칼럼|사례\s*분석|보안\s*강화"
)

OVERSEAS_HEADLINE = re.compile(
    r"싱가포르|창이공항|일본|미국|영국|"
    r"프랑스|독일|중국|인도|베트남|"
    r"태국|호주|유럽|홍콩|대만|"
    r"바이낸스|라쿠텐"
)

FINANCE_NAME = re.compile(
    r"은행|저축은행|증권|자산운용|투자자문|"
    r"생명보험|손해보험|손보|생보|캐피탈|"
    r"카드|금융판매|보험대리점|손해사정|"
    r"페이먼츠|금융투자협회|금융보안원|"
    r"금융결제원|예탁결제원|가상자산|거래소"
)

PUBLIC_NAME = re.compile(
    r"교육청|시청|구청|도청|군청|"
    r"공단|공사|국립|대학교|한국전력"
)


def norm(value):
    return re.sub(
        r"[^0-9a-z가-힣]",
        "",
        str(value or "").casefold()
    )


def identity(value):
    """Normalize company aliases."""

    key = norm(value)

    if key in (
        "에이엠씨손해보험",
        "에이엠씨손해보험중개",
    ):
        return "에이엠씨손해보험중개"

    if key in (
        "메타엠",
        "metam",
    ):
        return "메타엠"

    return key


def load(name, default=None):
    path = DATA / name

    if not path.is_file():
        return {} if default is None else default

    value = json.loads(
        path.read_text(encoding="utf-8-sig")
    )

    if not isinstance(value, dict):
        raise ValueError(
            "Expected JSON object: " + str(path)
        )

    return value


def valid_day(value):
    text = str(value or "")[:10]

    if not re.fullmatch(
        r"20\d\d-\d\d-\d\d",
        text
    ):
        return ""

    try:
        parsed = date.fromisoformat(text)
    except ValueError:
        return ""

    today = datetime.now(
        KST
    ).date().isoformat()

    if not (START <= text <= today):
        return ""

    return parsed.isoformat()


def canonical(row):
    """Correct organization names and categories."""

    item = dict(row)
    name = identity(item.get("name"))

    if name == "에이엠씨손해보험중개":
        item["name"] = "에이엠씨손해보험중개"
        item["group"] = "finance"
        item["sector"] = "보험"

        item["aliases"] = list(
            dict.fromkeys(
                [
                    *(item.get("aliases") or []),
                    "에이엠씨손해보험",
                    "에이엠씨손해보험중개",
                ]
            )
        )

    elif name == "메타엠":
        item["name"] = "메타엠"
        item["group"] = "finance"
        item["sector"] = "기타금융"

        item["aliases"] = list(
            dict.fromkeys(
                [
                    *(item.get("aliases") or []),
                    "메타엠",
                    "MetaM",
                ]
            )
        )

    elif str(
        item.get("group") or ""
    ).lower() == "business":

        sector = str(
            item.get("sector") or ""
        )
        company = str(
            item.get("name") or ""
        )

        if (
            re.search(
                r"가상자산|암호화폐",
                sector
            )
            or company in (
                "빗썸",
                "코인원",
                "업비트",
                "코빗",
                "고팍스",
            )
        ):
            item["group"] = "finance"
            item["sector"] = "기타금융"

        elif re.search(
            r"대학교|교육청|국립",
            company
        ):
            item["group"] = "public"
            item["sector"] = "공공기관"

    return item


def allowed(item):
    row = canonical(item)

    return str(
        row.get("group") or ""
    ).lower() in (
        "finance",
        "public",
    )


def merge_articles(target, source):
    known = {
        article.get("url")
        for article in target.get("articles", [])
        if isinstance(article, dict)
    }

    target.setdefault("articles", [])

    for article in (
        source.get("articles") or []
    ):
        if not isinstance(article, dict):
            continue

        url = article.get("url")

        if url and url not in known:
            target["articles"].append(article)
            known.add(url)


def days_apart(a, b):
    try:
        return abs(
            (
                date.fromisoformat(a)
                - date.fromisoformat(b)
            ).days
        )
    except (ValueError, TypeError):
        return None


def merge_duplicate(existing, newcomer):
    """Merge known alias duplicates within 21 days."""

    name = identity(
        newcomer.get("name")
    )

    if name not in (
        "에이엠씨손해보험중개",
        "메타엠",
    ):
        return False

    incoming_day = valid_day(
        newcomer.get("disclosed")
        or newcomer.get("occurred")
    )

    for current in existing:
        if identity(
            current.get("name")
        ) != name:
            continue

        old_day = valid_day(
            current.get("disclosed")
            or current.get("occurred")
        )

        gap = days_apart(
            incoming_day,
            old_day
        )

        if gap is None or gap > 21:
            continue

        merge_articles(
            current,
            newcomer
        )

        for field in (
            "size",
            "cause",
            "summary",
            "affected",
            "impact",
        ):
            if (
                not current.get(field)
                or current[field] in (
                    "알 수 없음",
                    "미확인",
                )
            ):
                if newcomer.get(field):
                    current[field] = newcomer[field]

        return True

    return False


def label(name):
    """Assign an incident category."""

    if identity(name) == "메타엠":
        return "기타금융"

    if re.search(
        r"보험|손보|생보|금융판매|손해사정",
        name
    ):
        return "보험"

    if "증권" in name:
        return "증권"

    if re.search(
        r"카드|캐피탈",
        name
    ):
        return "카드"

    if "은행" in name:
        return "은행"

    return "기타금융"


def org_from_review(review):
    """Identify the organization in a report."""

    title = str(
        review.get("title") or ""
    ).strip()

    scope = str(
        review.get("scope") or ""
    )

    if scope not in (
        "보험업권 검토",
        "금융권 검토",
        "공공기관 검토",
    ):
        return None

    # Known correction: AMC is an insurance broker.
    if (
        "에이엠씨손해보험중개" in title
        or "에이엠씨손해보험" in title
    ):
        return (
            "에이엠씨손해보험중개",
            "finance",
            "보험",
        )

    # Known correction: MetaM is a financial
    # sector service provider, not an insurer.
    if (
        "메타엠" in title
        or re.search(
            r"(?<![A-Za-z])MetaM(?![A-Za-z])",
            title,
            re.I
        )
    ):
        return (
            "메타엠",
            "finance",
            "기타금융",
        )

    orgs = (
        review.get("mentioned_organizations")
        or []
    )

    orgs = sorted(
        (
            org
            for org in orgs
            if isinstance(org, dict)
        ),
        key=lambda org: len(
            str(org.get("name") or "")
        ),
        reverse=True,
    )

    for org in orgs:
        name = str(
            org.get("name") or ""
        ).strip()

        if (
            len(norm(name)) < 3
            or norm(name) not in norm(title)
        ):
            continue

        if (
            PUBLIC_NAME.search(name)
            and scope == "공공기관 검토"
        ):
            return (
                name,
                "public",
                "공공기관",
            )

        if (
            FINANCE_NAME.search(name)
            and scope != "공공기관 검토"
        ):
            return (
                name,
                "finance",
                label(name),
            )

    # Conservative fallback: the institution
    # must appear at the beginning of the title.
    clean = re.sub(
        r"^(?:\[[^\]]{1,25}\]\s*)+",
        "",
        title
    )

    pattern = re.compile(
        r"^([가-힣A-Za-z0-9·]{2,30}?"
        r"(?:저축은행|은행|증권|생명보험|"
        r"손해보험중개|손해보험|보험|"
        r"손보|생보|캐피탈|금융판매|"
        r"금융투자협회|금융보안원|"
        r"금융결제원|예탁결제원|"
        r"페이먼츠|대학교|교육청|"
        r"시청|구청|공단|공사))"
    )

    match = pattern.match(clean)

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
            "복수",
            "대형",
        )
    ):
        return None

    if PUBLIC_NAME.search(name):
        if scope == "공공기관 검토":
            return (
                name,
                "public",
                "공공기관",
            )
        return None

    if FINANCE_NAME.search(name):
        if scope != "공공기관 검토":
            return (
                name,
                "finance",
                label(name),
            )
        return None

    return None


def find_related(incidents, name, published):
    """Find a same-organization incident within 21 days."""

    for row in incidents:
        aliases = [
            row.get("name", ""),
            *(row.get("aliases") or []),
        ]

        if not any(
            identity(alias) == identity(name)
            for alias in aliases
        ):
            continue

        day = valid_day(
            row.get("disclosed")
            or row.get("occurred")
        )

        gap = days_apart(
            day,
            published
        )

        if gap is not None and gap <= 21:
            return row

    return None


def auto_register(incidents):
    """Auto-register clear financial/public incidents."""

    reviews = (
        load("review_queue.json").get("reviews")
        or []
    )

    known_urls = {
        article.get("url")
        for row in incidents
        for article in row.get("articles", [])
        if (
            isinstance(article, dict)
            and article.get("url")
        )
    }

    created = 0
    linked = 0
    skipped = 0

    reviews = sorted(
        (
            row
            for row in reviews
            if isinstance(row, dict)
        ),
        key=lambda row: str(
            row.get("published") or ""
        ),
    )

    for review in reviews:
        title = str(
            review.get("title") or ""
        ).strip()

        url = str(
            review.get("url") or ""
        ).strip()

        day = valid_day(
            review.get("published")
        )

        if (
            not day
            or not url.startswith(
                ("https://", "http://")
            )
            or url in known_urls
        ):
            continue

        if (
            not EVENT.search(title)
            or UNCERTAIN.search(title)
        ):
            skipped += 1
            continue

        org = org_from_review(review)

        if not org:
            skipped += 1
            continue

        name, group, sector = org

        # Exclude clear overseas incident subjects.
        if (
            OVERSEAS_HEADLINE.match(title)
            and not re.search(
                r"국내|한국",
                title
            )
        ):
            skipped += 1
            continue

        article = {
            "publisher": str(
                review.get("publisher")
                or "언론"
            ),
            "title": title,
            "date": day,
            "url": url,
        }

        previous = find_related(
            incidents,
            name,
            day
        )

        if previous:
            previous.setdefault(
                "articles", []
            ).append(article)

            linked += 1

        else:
            identifier = hashlib.sha256(
                (
                    identity(name)
                    + "|"
                    + day
                ).encode("utf-8")
            ).hexdigest()[:14]

            incidents.append(
                {
                    "id": (
                        "news-auto-"
                        + identifier
                    ),
                    "name": name,
                    "group": group,
                    "sector": sector,
                    "occurred": None,
                    "disclosed": day,
                    "updated": day,
                    "size": "알 수 없음",
                    "cause": "알 수 없음",
                    "summary": (
                        "기사 제목에서 침해사고 사실을 "
                        "탐지해 자동 등록했습니다. "
                        "상세 경위와 피해 규모는 "
                        "원문 대조 전입니다."
                    ),
                    "status": (
                        "기사 제목 기반 자동 등록 "
                        "· 상세 미검증"
                    ),
                    "articles": [article],
                    "auto_registered": True,
                }
            )

            created += 1

        known_urls.add(url)

    print(
        "Auto-registration: "
        f"created={created}, "
        f"follow_up={linked}, "
        f"skipped={skipped}"
    )


def previous_snapshot():
    try:
        request = urllib.request.Request(
            STATE_URL,
            headers={
                "User-Agent": "CyberWatch/1.0",
                "Cache-Control": "no-cache",
            },
        )

        with urllib.request.urlopen(
            request,
            timeout=8
        ) as response:
            value = json.load(response)

        if isinstance(value, dict):
            return value.get(
                "incidents", {}
            )

    except Exception as exc:
        print(
            "Previous UPDATE snapshot unavailable:",
            exc
        )

    return {}


def write_state(incidents):
    old = previous_snapshot()

    now = datetime.now(
        KST
    ).isoformat(timespec="seconds")

    snapshot = {}

    for row in incidents:
        key = str(row["id"])

        fields = {
            name: " ".join(
                str(row.get(name) or "").split()
            )
            for name in TRACKED
        }

        past = (
            old.get(key, {})
            if isinstance(old, dict)
            else {}
        )

        past_fields = (
            past.get("fields", {})
            if isinstance(past, dict)
            else {}
        )

        change_at = (
            past.get("change_at")
            if isinstance(past, dict)
            else None
        )

        change_fields = (
            past.get("change_fields", [])
            if isinstance(past, dict)
            else []
        )

        if (
            isinstance(past_fields, dict)
            and past_fields
        ):
            differences = [
                name
                for name in TRACKED
                if fields[name] != " ".join(
                    str(
                        past_fields.get(name) or ""
                    ).split()
                )
            ]

            if differences:
                day = valid_day(
                    row.get("updated")
                )

                change_at = (
                    day + "T00:00:00+09:00"
                    if day
                    else None
                )

                change_fields = differences

        row["change_at"] = change_at
        row["change_fields"] = change_fields

        snapshot[key] = {
            "fields": fields,
            "change_at": change_at,
            "change_fields": change_fields,
        }

    state = {
        "version": 1,
        "built_at": now,
        "incidents": snapshot,
    }

    path = (
        DEST
        / "data"
        / "incident_state.json"
    )

    path.write_text(
        json.dumps(
            state,
            ensure_ascii=False,
            indent=2
        ) + "\n",
        encoding="utf-8",
    )

    return now


def main():
    primary = load(
        "incidents.json"
    )

    if not isinstance(
        primary.get("incidents"),
        list
    ):
        raise ValueError(
            "data/incidents.json must "
            "contain an incidents array"
        )

    history = load(
        "historical_incidents.json"
    ).get("incidents")

    if (
        not isinstance(history, list)
        or not history
    ):
        raise ValueError(
            "historical_incidents.json "
            "missing or empty"
        )

    records = []
    identifiers = set()

    for filename in (
        "incidents.json",
        "historical_incidents.json",
        "verified_additions.json",
    ):
        source = load(filename)

        for raw in (
            source.get("incidents") or []
        ):
            if (
                not isinstance(raw, dict)
                or not raw.get("id")
                or not allowed(raw)
            ):
                continue

            if not valid_day(
                raw.get("disclosed")
                or raw.get("occurred")
            ):
                continue

            row = canonical(raw)
            identifier = str(row["id"])

            if identifier in identifiers:
                continue

            identifiers.add(identifier)

            # Merge AMC and MetaM duplicates.
            if merge_duplicate(
                records,
                row
            ):
                continue

            records.append(row)

    # Register and link collected news.
    auto_register(records)

    records.sort(
        key=lambda row: (
            str(
                row.get("disclosed")
                or row.get("occurred")
                or ""
            ),
            str(
                row.get("updated")
                or ""
            ),
        ),
        reverse=True,
    )

    if DEST.exists():
        shutil.rmtree(DEST)

    (
        DEST / "data"
    ).mkdir(parents=True)

    shutil.copy2(
        ROOT / "index.html",
        DEST / "index.html",
    )

    built_at = write_state(
        records
    )

    output = dict(primary)
    output["incidents"] = records

    output.setdefault(
        "meta", {}
    )["built_at"] = built_at

    output["meta"]["last_build_note"] = (
        "금융·공공 사고만 공개. "
        "에이엠씨손해보험중개 명칭 통합. "
        "메타엠은 기타금융으로 분류."
    )

    output_path = (
        DEST
        / "data"
        / "incidents.json"
    )

    output_path.write_text(
        json.dumps(
            output,
            ensure_ascii=False,
            indent=2
        ) + "\n",
        encoding="utf-8",
    )

    (
        DEST / ".nojekyll"
    ).write_text(
        "",
        encoding="utf-8",
    )

    print(
        f"Published {len(records)} incidents; "
        f"built_at={built_at}"
    )


if __name__ == "__main__":
    main()
