
#!/usr/bin/env python3
"""Build a public dashboard from reviewed incidents and article candidates."""
import json
import re
import shutil
import urllib.request
from datetime import datetime
from zoneinfo import ZoneInfo
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
DEST = ROOT / "_site"
START = "2026-10-01"

PUBLISHED_STATE_URL = (
    "https://nazombwa.github.io/cyber_watch/"
    "data/incident_state.json"
)
TRACKED_FIELDS = ("size", "cause", "affected", "impact")


def previous_state():
    try:
        request = urllib.request.Request(
            PUBLISHED_STATE_URL,
            headers={
                "User-Agent": "CyberWatch-build/1.0",
                "Cache-Control": "no-cache"
            }
        )
        with urllib.request.urlopen(
            request, timeout=12
        ) as response:
            value = json.load(response)

        if (
            isinstance(value, dict)
            and isinstance(value.get("incidents"), dict)
        ):
            return value["incidents"], True

    except Exception as exc:
        print(
            f"Previous deployed snapshot unavailable: {exc}; "
            "UPDATE detection disabled for this build."
        )

    return {}, False


def clean_field(value):
    return " ".join(str(value or "").split())


def track_updates(incidents):
    old, available = previous_state()
    now = datetime.now(
        ZoneInfo("Asia/Seoul")
    ).isoformat(timespec="seconds")

    current = {}
    changed = 0

    for entry in incidents:
        key = str(entry["id"])
        fields = {
            field: clean_field(entry.get(field))
            for field in TRACKED_FIELDS
        }

        past = old.get(key) if available else None
        change_at = (
            past.get("change_at")
            if isinstance(past, dict) else None
        )
        change_fields = (
            past.get("change_fields", [])
            if isinstance(past, dict) else []
        )

        if (
            isinstance(past, dict)
            and isinstance(past.get("fields"), dict)
        ):
            differences = [
                f for f in TRACKED_FIELDS
                if fields[f] != clean_field(
                    past["fields"].get(f)
                )
            ]

            if differences:
                announced_day = str(
                    entry.get("updated")
                    or entry.get("disclosed")
                    or ""
                )[:10]

                if re.fullmatch(
                    r"\d{4}-\d{2}-\d{2}",
                    announced_day
                ):
                    change_at = (
                        announced_day + "T00:00:00+09:00"
                    )
                else:
                    change_at = None

                change_fields = differences
                changed += 1

        entry["change_at"] = change_at
        entry["change_fields"] = change_fields

        current[key] = {
            "fields": fields,
            "change_at": change_at,
            "change_fields": change_fields
        }

    if available:
        for key, value in old.items():
            current.setdefault(key, value)

    (DEST / "data/incident_state.json").write_text(
        json.dumps(
            {
                "version": 1,
                "built_at": now,
                "incidents": current
            },
            ensure_ascii=False,
            indent=2
        ) + "\n",
        encoding="utf-8"
    )

    print(
        f"Meaningful incident changes detected: {changed}; "
        f"prior snapshot available: {available}"
    )


INCIDENT = re.compile(
    r"해킹|침해|사이버.{0,3}공격|정보.{0,3}유출|"
    r"데이터.{0,3}유출|개인정보|랜섬웨어|비인가|"
    r"비정상.{0,3}접근|탈취|외부.{0,3}침입"
)

NOISE = re.compile(
    r"세미나|컨퍼런스|포럼|연구보고|백서|"
    r"신제품|출시|인사발령|투자유치|보안교육|"
    r"경진대회|카드뉴스|칼럼|좌담회|"
    r"보안 이슈 결산|예측|대회|주의보|정책|"
    r"지침|대응 가이드|연쇄 해킹 종합|종합분석|"
    r"보고서|모의해킹|훈련|투자 분야|수상|"
    r"해킹 공격.*경고"
)

FOREIGN = re.compile(
    r"일본|미국|영국|중국|프랑스|인도 |"
    r"브라질|유럽 |하버드|바이낸스|라쿠텐|"
    r"마넥스|폴리마켓|FBI|아르케아"
)

EXPLICIT_FINANCE = re.compile(
    r"(?:KB|NH|BNK|Sh|DB|OK|KIS)?"
    r"[가-힣A-Za-z0-9·]+"
    r"(?:은행|증권|보험|손보|생보|카드|캐피탈|"
    r"저축은행|금융투자협회|금융보안원|"
    r"금융결제원|예탁결제원|거래소)|"
    r"페이코|이나인페이|웰컴페이먼츠|"
    r"글로벌금융판매|법인보험대리점|보험대리점|"
    r"NHN KCP|KIS정보통신|비트썸|빗썸|"
    r"코인원|고팍스|한국조폐공사"
)

EXPLICIT_PUBLIC = re.compile(
    r"한국전력|한전ON|교육청|국립|"
    r"부산대학교|순천대학교|한국해양대학교|"
    r"한국조폐공사|박물관|정부 정보공개포털"
)

CATEGORY_RULES = [
    (
        "보험",
        re.compile(
            r"생명보험|손해보험|보험중개|보험대리점|"
            r"보험사|손보|생보|GA|글로벌금융판매"
        )
    ),
    (
        "증권",
        re.compile(
            r"증권|자산운용|투자자문|투자일임"
        )
    ),
    (
        "카드",
        re.compile(
            r"카드|캐피탈|할부금융|여신전문"
        )
    ),
    (
        "은행",
        re.compile(
            r"저축은행|인터넷은행|은행|신협|"
            r"새마을금고|상호금융"
        )
    ),
    (
        "기타금융",
        re.compile(
            r"금융|전자금융|페이먼츠|결제|"
            r"PG사|온투|가상자산|보험공제|예탁"
        )
    ),
    (
        "공공기관",
        re.compile(
            r"정부|지자체|시청|구청|공단|"
            r"공사|교육청|국립|대학교"
        )
    )
]


def read_json(name, default):
    path = DATA / name

    if not path.exists():
        return default

    try:
        return json.loads(
            path.read_text(encoding="utf-8-sig")
        )
    except json.JSONDecodeError as exc:
        lines = path.read_text(
            encoding="utf-8-sig"
        ).splitlines()

        bad = (
            lines[exc.lineno - 1]
            if 0 < exc.lineno <= len(lines) else ""
        )

        raise ValueError(
            f"JSON syntax error in data/{name} "
            f"at line {exc.lineno}, column {exc.colno}: "
            f"{exc.msg}.\nProblem line: {bad[:250]!r}"
        ) from exc


def category(item):
    title = str(item.get("title", ""))

    orgs = " ".join(
        str(o.get("name", ""))
        for o in item.get("mentioned_organizations", [])
        if isinstance(o, dict)
    )

    text = title + " " + orgs

    for label, regex in CATEGORY_RULES:
        if regex.search(text):
            return label

    if item.get("scope") == "금융권 검토":
        return "기타금융"

    if item.get("scope") == "보험업권 검토":
        return "보험"

    if item.get("scope") == "공공기관 검토":
        return "공공기관"

    return "일반기업"


def leaked_records(size):
    size = str(size or "")

    if re.search(
        r"없음|미확인|불명|조사\s*중|확인\s*중|"
        r"추정|가능성|대상자|공격\s*시도",
        size
    ):
        return None

    amounts = []

    for large, small, label in re.findall(
        r"(\d+)\s*만\s*(\d+)\s*천\s*"
        r"(명|건|개|계정)",
        size
    ):
        amounts.append(
            int(large) * 10000 + int(small) * 1000
        )

    for number, unit, label in re.findall(
        r"(\d[\d,]*(?:\.\d+)?)\s*"
        r"(억|만|천)?\s*(명|건|개|계정)",
        size
    ):
        factor = {
            "억": 100000000,
            "만": 10000,
            "천": 1000,
            "": 1
        }[unit]

        amounts.append(
            float(number.replace(",", "")) * factor
        )

    return max(amounts) if amounts else None


def eligible_incident(item):
    group = item.get("group")

    if group in ("finance", "public"):
        return True

    if group != "business":
        return False

    count = item.get("numeric_count")

    if (
        not isinstance(count, (int, float))
        or isinstance(count, bool)
    ):
        count = leaked_records(item.get("size"))

    text = " ".join(
        str(item.get(k) or "")
        for k in ("summary", "cause", "status")
    )

    return (
        count is not None
        and count >= 10000
        and bool(re.search(r"유출|탈취|노출", text))
    )


def main():
    if DEST.exists():
        shutil.rmtree(DEST)

    (DEST / "data").mkdir(parents=True)
    shutil.copy2(
        ROOT / "index.html",
        DEST / "index.html"
    )

    main_data = read_json(
        "incidents.json", {"incidents": []}
    )

    history_file = DATA / "historical_incidents.json"

    if not history_file.is_file():
        raise FileNotFoundError(
            "Required historical incidents file is missing: "
            "data/historical_incidents.json. "
            "Create and commit this file before deployment."
        )

    extra = read_json(
        "historical_incidents.json", {"incidents": []}
    )

    if (
        not isinstance(main_data, dict)
        or not isinstance(main_data.get("incidents"), list)
    ):
        raise ValueError(
            "Invalid data/incidents.json: "
            "incidents must be a list"
        )

    if (
        not isinstance(extra, dict)
        or not isinstance(extra.get("incidents"), list)
    ):
        raise ValueError(
            "Invalid data/historical_incidents.json: "
            "'incidents' must be a list"
        )

    if not extra["incidents"]:
        raise ValueError(
            "data/historical_incidents.json "
            "contains no historical incidents"
        )

    additions = read_json(
        "verified_additions.json", {"incidents": []}
    )

    if (
        not isinstance(additions, dict)
        or not isinstance(additions.get("incidents"), list)
    ):
        raise ValueError(
            "Invalid data/verified_additions.json: "
            "incidents must be a list"
        )

    print(
        "Source incidents: "
        f"current={len(main_data.get('incidents', []))}, "
        f"historical={len(extra['incidents'])}, "
        f"newly_verified={len(additions['incidents'])}"
    )

    merged = []
    seen_ids = set()

    all_entries = (
        main_data.get("incidents", [])
        + extra.get("incidents", [])
        + additions.get("incidents", [])
    )

    for entry in all_entries:
        if not isinstance(entry, dict):
            continue

        key = str(entry.get("id", "")).strip()

        if not key or key in seen_ids:
            continue

        seen_ids.add(key)

        if (
            entry.get("disclosed")
            or entry.get("occurred")
            or ""
        ) < START:
            continue

        if not eligible_incident(entry):
            continue

        merged.append(entry)

    print(
        "Merged incidents after date/scope filters: "
        f"{len(merged)}"
    )

    if len(merged) < 25:
        print(
            "WARNING: unusually low incident count. "
            "Verify source datasets and scope filters."
        )

    merged.sort(
        key=lambda x: (
            x.get("disclosed") or x.get("occurred") or "",
            x.get("updated") or "",
            x.get("id") or ""
        ),
        reverse=True
    )

    track_updates(merged)

    main_data["incidents"] = merged
    main_data.setdefault("meta", {})["last_build_note"] = (
        "기존 등록 사고와 추가 검증 사고를 병합. "
        "전체 신고 사고 통계는 아님."
    )

    (DEST / "data/incidents.json").write_text(
        json.dumps(
            main_data, ensure_ascii=False, indent=2
        ) + "\n",
        encoding="utf-8"
    )

    review = read_json(
        "review_queue.json", {"reviews": []}
    )

    if (
        not isinstance(review, dict)
        or not isinstance(review.get("reviews"), list)
    ):
        raise ValueError(
            "Invalid data/review_queue.json: "
            "reviews must be a list"
        )

    rows = []
    seen_urls = set()

    for entry in review.get("reviews", []):
        title = str(
            entry.get("title") or ""
        ).strip()
        published = str(
            entry.get("published") or ""
        )[:10]
        url = str(
            entry.get("url") or ""
        ).strip()

        if (
            published < START
            or not title
            or not url.startswith(("http://", "https://"))
        ):
            continue

        if (
            not INCIDENT.search(title)
            or NOISE.search(title)
            or FOREIGN.search(title)
        ):
            continue

        if (
            not EXPLICIT_FINANCE.search(title)
            and not EXPLICIT_PUBLIC.search(title)
        ):
            continue

        # Keep ?idxno=..., which identifies DailySecu articles.
        key = url

        if key in seen_urls:
            continue

        seen_urls.add(key)
        detected_category = category(entry)

        if detected_category == "일반기업":
            continue

        rows.append({
            "id": entry.get("candidate_id", ""),
            "published": published,
            "title": title,
            "url": url,
            "publisher": entry.get("publisher", ""),
            "category": detected_category,
            "review_status": "미검증 기사"
        })

    rows.sort(
        key=lambda x: (
            x["published"], x["title"]
        ),
        reverse=True
    )

    candidates = {
        "meta": {
            "since": START,
            "source_articles": len(
                review.get("reviews", [])
            ),
            "candidate_articles": len(rows),
            "notice": (
                "기사 후보는 실제 사고 수가 아니며 "
                "중복 보도 및 일반 기사를 포함할 수 있습니다."
            )
        },
        "candidates": rows
    }

    (
        DEST / "data/incident_candidates.json"
    ).write_text(
        json.dumps(
            candidates, ensure_ascii=False, indent=2
        ) + "\n",
        encoding="utf-8"
    )

    (DEST / ".nojekyll").write_text(
        "", encoding="utf-8"
    )

    print(
        f"Built {len(merged)} eligible incidents "
        "(finance/public all, general business "
        "verified >= 10,000) "
        f"and {len(rows)} finance/public review candidates."
    )


if __name__ == "__main__":
    main()
