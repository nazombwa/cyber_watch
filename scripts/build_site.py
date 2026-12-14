
#!/usr/bin/env python3
"""Build a public incident dashboard from reviewed cases and separate article candidates."""
import json
import hashlib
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
PUBLISHED_STATE_URL = "https://nazombwa.github.io/cyber_watch/data/incident_state.json"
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
        with urllib.request.urlopen(request, timeout=12) as response:
            value = json.load(response)
        if isinstance(value, dict) and isinstance(value.get("incidents"), dict):
            return value["incidents"], True
    except Exception as exc:
        print(f"Previous deployed snapshot unavailable: {exc}; UPDATE detection disabled for this build.")
    return {}, False


def clean_field(value):
    return " ".join(str(value or "").split())


def track_updates(incidents):
    old, available = previous_state()
    now = datetime.now(ZoneInfo("Asia/Seoul")).isoformat(timespec="seconds")
    current = {}
    changed = 0

    for entry in incidents:
        key = str(entry["id"])
        fields = {
            field: clean_field(entry.get(field))
            for field in TRACKED_FIELDS
        }
        past = old.get(key) if available else None

        change_at = past.get("change_at") if isinstance(past, dict) else None
        change_fields = past.get("change_fields", []) if isinstance(past, dict) else []

        if isinstance(past, dict) and isinstance(past.get("fields"), dict):
            differences = [
                f for f in TRACKED_FIELDS
                if fields[f] != clean_field(past["fields"].get(f))
            ]

            if differences:
                announced_day = str(
                    entry.get("updated") or entry.get("disclosed") or ""
                )[:10]

                if re.fullmatch(r"\d{4}-\d{2}-\d{2}", announced_day):
                    change_at = announced_day + "T00:00:00+09:00"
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
            {"version": 1, "built_at": now, "incidents": current},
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
    r"세미나|컨퍼런스|포럼|연구보고|백서|신제품|출시|"
    r"인사발령|투자유치|보안교육|경진대회|카드뉴스|"
    r"칼럼|좌담회|보안 이슈 결산|예측|대회|주의보|"
    r"정책|지침|대응 가이드|연쇄 해킹 종합|종합분석|"
    r"보고서|모의해킹|훈련|투자 분야|수상|해킹 공격.*경고"
)

FOREIGN = re.compile(
    r"일본|미국|영국|중국|프랑스|인도 |브라질|유럽 |"
    r"하버드|바이낸스|라쿠텐|마넥스|폴리마켓|FBI|아르케아"
)

EXPLICIT_FINANCE = re.compile(
    r"(?:KB|NH|BNK|Sh|DB|OK|KIS)?[가-힣A-Za-z0-9·]+"
    r"(?:은행|증권|보험|손보|생보|카드|캐피탈|저축은행|"
    r"금융투자협회|금융보안원|금융결제원|예탁결제원|거래소)|"
    r"페이코|이나인페이|웰컴페이먼츠|글로벌금융판매|"
    r"법인보험대리점|보험대리점|NHN KCP|KIS정보통신|"
    r"비트썸|빗썸|코인원|고팍스|한국조폐공사"
)

EXPLICIT_PUBLIC = re.compile(
    r"한국전력|한전ON|교육청|국립|부산대학교|"
    r"순천대학교|한국해양대학교|한국조폐공사|"
    r"박물관|정부 정보공개포털"
)

CATEGORY_RULES = [
    ("보험", re.compile(
        r"생명보험|손해보험|보험중개|보험대리점|보험사|"
        r"손보|생보|GA|글로벌금융판매"
    )),
    ("증권", re.compile(r"증권|자산운용|투자자문|투자일임")),
    ("카드", re.compile(r"카드|캐피탈|할부금융|여신전문")),
    ("은행", re.compile(
        r"저축은행|인터넷은행|은행|신협|새마을금고|상호금융"
    )),
    ("기타금융", re.compile(
        r"금융|전자금융|페이먼츠|결제|PG사|온투|"
        r"가상자산|보험공제|예탁"
    )),
    ("공공기관", re.compile(
        r"정부|지자체|시청|구청|공단|공사|교육청|국립|대학교"
    )),
]


def read_json(name, default):
    path = DATA / name
    if not path.exists():
        return default

    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
        bad = lines[exc.lineno - 1] if 0 < exc.lineno <= len(lines) else ""
        raise ValueError(
            f"JSON syntax error in data/{name} at line {exc.lineno}, "
            f"column {exc.colno}: {exc.msg}.\n"
            f"Problem line: {bad[:250]!r}"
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
        r"(\d+)\s*만\s*(\d+)\s*천\s*(명|건|개|계정)",
        size
    ):
        amounts.append(int(large) * 10000 + int(small) * 1000)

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

        amounts.append(float(number.replace(",", "")) * factor)

    return max(amounts) if amounts else None


def eligible_incident(item):
    group = item.get("group")

    if group in ("finance", "public"):
        return True

    if group != "business":
        return False

    count = item.get("numeric_count")

    if not isinstance(count, (int, float)) or isinstance(count, bool):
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


LEAK_TITLE = re.compile(
    r"(?:개인정보|고객정보|회원정보|이용자정보|가입자정보|"
    r"계정정보|정보|데이터).{0,8}(?:유출|탈취)|"
    r"(?:유출|탈취).{0,8}(?:개인정보|고객정보|회원정보|"
    r"이용자정보|가입자정보|계정정보|정보|데이터)"
)

NUMBER = re.compile(
    r"(?<!\d)(\d[\d,]*(?:\.\d+)?)\s*(억|만|천)?"
    r"\s*(?:여|가량|약)?\s*(명|건|계정)(?![가-힣])"
)

UNCERTAIN = re.compile(
    r"의혹|가능성|우려|추정|미확인|확인\s*중|"
    r"조사\s*중|유출\s*없|유출되지|유출\s*아니|"
    r"예상|최대\s*\d"
)

NOT_AN_INCIDENT = re.compile(
    r"비교|예방법|가이드|통계|순위|분석|전망|"
    r"보고서|보안\s*강화|공격\s*경고|대비|과거\s*사례"
)

BUSINESS_ALIASES = {
    "풀무원": ("풀무원", "샵풀무원"),
    "기아샵": ("기아샵", "기아샵(NHN커머스 운영)"),
    "강남언니": ("강남언니", "힐링페이퍼")
}


def normalized_company(name):
    return re.sub(r"[^0-9a-z가-힣]", "", str(name).casefold())


def company_from_title(title):
    text = re.sub(
        r"^\s*(?:\[[^]]{1,20}\]\s*)+",
        "",
        title
    ).strip()

    for canonical, aliases in BUSINESS_ALIASES.items():
        if any(alias in text for alias in aliases):
            return canonical

    match = re.match(
        r"^[‘'\"“]?([가-힣A-Za-z][가-힣A-Za-z0-9·&._-]{1,24})"
        r"(?:[’'\"”]|[,，:…]|\s|의\s|서\s|에\s|가\s|는\s|은\s)",
        text
    )

    if not match:
        return None

    name = match.group(1)

    forbidden = {
        "개인정보", "고객정보", "대규모", "해킹으로",
        "긴급", "단독", "기업", "업체", "국내",
        "해커", "정부", "금융", "보안", "고객", "회원"
    }

    if name in forbidden or len(name) < 2 or name.isdigit():
        return None

    return name


def headline_leak_count(title):
    if (
        not LEAK_TITLE.search(title)
        or UNCERTAIN.search(title)
        or NOT_AN_INCIDENT.search(title)
    ):
        return None

    leak_positions = [
        m.start() for m in re.finditer(r"유출|탈취", title)
    ]

    counts = []

    for match in NUMBER.finditer(title):
        value = float(match.group(1).replace(",", ""))

        value *= {
            None: 1,
            "억": 100000000,
            "만": 10000,
            "천": 1000
        }[match.group(2)]

        if (
            value >= 10000
            and any(
                abs(match.start() - pos) <= 34
                for pos in leak_positions
            )
        ):
            counts.append((int(value), match.group(3)))

    return max(counts, key=lambda pair: pair[0]) if counts else None


def auto_business_incidents(candidates, approved):
    known_names = {
        normalized_company(x.get("name", ""))
        for x in approved
    }

    known_names |= {
        normalized_company(alias)
        for x in approved
        for alias in (x.get("aliases") or [])
    }

    known_links = {
        a.get("url", "")
        for x in approved
        for a in (x.get("articles") or [])
        if isinstance(a, dict)
    }

    grouped = {}
    examined = 0

    for article in candidates:
        if not isinstance(article, dict):
            continue

        title = str(article.get("title") or "").strip()
        url = str(article.get("url") or "").strip()
        published = str(article.get("published") or "")[:10]

        if not (
            re.fullmatch(r"20\d\d-\d\d-\d\d", published)
            and published >= START
        ):
            continue

        if not url.startswith(("https://", "http://")) or url in known_links:
            continue

        if NOISE.search(title) or FOREIGN.search(title):
            continue

        measured = headline_leak_count(title)

        if measured is None:
            continue

        count, unit = measured
        company = company_from_title(title)

        if not company:
            continue

        if (
            EXPLICIT_FINANCE.search(company)
            or EXPLICIT_PUBLIC.search(company)
        ):
            continue

        if re.search(
            r"은행|증권|보험|손보|생보|저축은행|캐피탈|"
            r"카드사|정부|공공|국립|교육청|대학교",
            company
        ):
            continue

        key = normalized_company(company)

        if not key or any(
            key == prior or (len(key) >= 3 and key in prior)
            for prior in known_names
        ):
            continue

        examined += 1

        if key not in grouped:
            id_ = hashlib.sha256(
                key.encode("utf-8")
            ).hexdigest()[:12]

            grouped[key] = {
                "id": f"auto-business-{id_}",
                "name": company,
                "sector": "일반기업",
                "group": "business",
                "status": "기사 제목 기반 자동 집계 · 원문 대조 전",
                "occurred": None,
                "disclosed": published,
                "updated": published,
                "numeric_count": count,
                "size": f"기사 제목 기준 {count:,}{unit}",
                "cause": "정확한 침투 경로 알 수 없음",
                "summary": (
                    "기사 제목에서 기업명·정보유출·1만 명/건 이상의 "
                    "수치를 탐지해 자동 등록. 수치의 중복·후속 정정 및 "
                    "사실관계는 원문 검증 필요."
                ),
                "articles": [],
                "auto_registered": True
            }

        row = grouped[key]

        if published < row["disclosed"]:
            row["disclosed"] = published

        if count > row["numeric_count"]:
            row["numeric_count"] = count
            row["size"] = f"기사 제목 기준 {count:,}{unit}"
            row["updated"] = published

        if not any(a["url"] == url for a in row["articles"]):
            row["articles"].append({
                "publisher": article.get("publisher", "언론"),
                "title": title,
                "url": url
            })

    print(
        f"Auto business: {examined} qualifying article(s), "
        f"{len(grouped)} company record(s)"
    )

    return list(grouped.values())


def main():
    if DEST.exists():
        shutil.rmtree(DEST)

    (DEST / "data").mkdir(parents=True)
    shutil.copy2(ROOT / "index.html", DEST / "index.html")

    main_data = read_json("incidents.json", {"incidents": []})

    history_file = DATA / "historical_incidents.json"

    if not history_file.is_file():
        raise FileNotFoundError(
            "Required historical incidents file is missing: "
            "data/historical_incidents.json."
        )

    extra = read_json(
        "historical_incidents.json",
        {"incidents": []}
    )

    if not isinstance(main_data, dict) or not isinstance(
        main_data.get("incidents"), list
    ):
        raise ValueError("Invalid data/incidents.json")

    if not isinstance(extra, dict) or not isinstance(
        extra.get("incidents"), list
    ):
        raise ValueError("Invalid data/historical_incidents.json")

    if not extra["incidents"]:
        raise ValueError("historical_incidents.json contains no incidents")

    additions = read_json(
        "verified_additions.json",
        {"incidents": []}
    )

    major = read_json(
        "major_business_incidents.json",
        {"incidents": []}
    )

    for filename, dataset in (
        ("verified_additions.json", additions),
        ("major_business_incidents.json", major)
    ):
        if not isinstance(dataset, dict) or not isinstance(
            dataset.get("incidents"), list
        ):
            raise ValueError(f"Invalid data/{filename}")

    print(
        "Source incidents: "
        f"current={len(main_data.get('incidents', []))}, "
        f"historical={len(extra['incidents'])}, "
        f"newly_verified={len(additions['incidents'])}, "
        f"major_business={len(major['incidents'])}"
    )

    merged = []
    seen_ids = set()

    all_entries = (
        main_data.get("incidents", [])
        + extra.get("incidents", [])
        + additions.get("incidents", [])
        + major.get("incidents", [])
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

    source_articles = read_json(
        "candidates.json",
        {"candidates": []}
    )

    if not isinstance(source_articles, dict) or not isinstance(
        source_articles.get("candidates"), list
    ):
        raise ValueError("Invalid data/candidates.json")

    auto_cases = auto_business_incidents(
        source_articles["candidates"], merged
    )

    for entry in auto_cases:
        if entry["id"] not in seen_ids and eligible_incident(entry):
            seen_ids.add(entry["id"])
            merged.append(entry)

    print(
        f"Merged incidents after date/scope filters: {len(merged)}"
    )

    if len(merged) < 25:
        print("WARNING: incident count unusually low.")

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
        "기존 사고와 자동선별된 일반기업 대형 유출사고 병합. "
        "전체 신고 사고 통계는 아님."
    )

    (DEST / "data/incidents.json").write_text(
        json.dumps(
            main_data, ensure_ascii=False, indent=2
        ) + "\n",
        encoding="utf-8"
    )

    review = read_json(
        "review_queue.json",
        {"reviews": []}
    )

    if not isinstance(review, dict) or not isinstance(
        review.get("reviews"), list
    ):
        raise ValueError("Invalid data/review_queue.json")

    rows = []

    seen_urls = {
        article.get("url")
        for incident in merged
        for article in (incident.get("articles") or [])
        if isinstance(article, dict) and article.get("url")
    }

    for entry in review.get("reviews", []):
        title = str(entry.get("title") or "").strip()
        published = str(entry.get("published") or "")[:10]
        url = str(entry.get("url") or "").strip()

        if (
            published < START
            or not title
            or not url.startswith(("http://", "https://"))
        ):
            continue

        if (
            not (INCIDENT.search(title) or LEAK_TITLE.search(title))
            or NOISE.search(title)
            or FOREIGN.search(title)
        ):
            continue

        if (
            not EXPLICIT_FINANCE.search(title)
            and not EXPLICIT_PUBLIC.search(title)
            and not headline_leak_count(title)
        ):
            continue

        if url in seen_urls:
            continue

        seen_urls.add(url)
        detected_category = category(entry)

        if (
            detected_category == "일반기업"
            and not headline_leak_count(title)
        ):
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
        key=lambda x: (x["published"], x["title"]),
        reverse=True
    )

    candidates = {
        "meta": {
            "since": START,
            "source_articles": len(review.get("reviews", [])),
            "candidate_articles": len(rows),
            "notice": (
                "기사 후보는 실제 사고 수가 아니며 "
                "중복 보도 및 일반 기사를 포함할 수 있습니다."
            )
        },
        "candidates": rows
    }

    (DEST / "data/incident_candidates.json").write_text(
        json.dumps(
            candidates, ensure_ascii=False, indent=2
        ) + "\n",
        encoding="utf-8"
    )

    (DEST / ".nojekyll").write_text("", encoding="utf-8")

    print(
        f"Built {len(merged)} eligible incidents "
        f"and {len(rows)} review candidates."
    )


if __name__ == "__main__":
    main()
