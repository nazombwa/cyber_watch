
#!/usr/bin/env python3
"""Cyber Watch - unified incident registration and publishing."""

import copy
import hashlib
import json
import re
import shutil
import subprocess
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

REGISTRY = DATA / "registered_incidents.json"

FILES = (
    "manual_confirmed_incidents.json",
    "registered_incidents.json",
    "incidents.json",
    "historical_incidents.json",
    "verified_additions.json",
)

PUBLIC_BASE = (
    "https://nazombwa.github.io/"
    "cyber_watch/data/"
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

TRACKED = ("size", "cause", "affected", "impact")

ALIASES = {
    "국민은행": "KB국민은행",
    "kb국민은행": "KB국민은행",
    "수협은행": "Sh수협은행",
    "sh수협은행": "Sh수협은행",
    "sc은행": "SC제일은행",
    "sc제일은행": "SC제일은행",
    "스탠다드차타드은행": "SC제일은행",
    "에이엠씨손해보험": "에이엠씨손해보험중개",
    "lotteon": "롯데온",
    "metam": "메타엠",
}

EXCLUDE = {
    "메타엠",
    "롯데온",
    "SOOP",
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
    "캐피탈사",
    "공공기관",
    "정부기관",
    "가상자산거래소",
    "거래소",
}

INSURANCE = {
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
    "DB손해보험",
    "KB손해보험",
    "롯데손해보험",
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

NON_EVENT = re.compile(
    r"모의해킹|훈련|취약점|"
    r"세미나|가이드|칼럼|백서|"
    r"예방수칙|주의보|"
    r"유출\s*없|유출되지",
)

NUMBER = re.compile(
    r"(?<!\d)(\d[\d,]*(?:\.\d+)?)"
    r"\s*(억|만|천)?\s*(?:여|가량)?"
    r"\s*(명|건|계정)",
)

FACTORS = {
    None: 1,
    "천": 1000,
    "만": 10000,
    "억": 100000000,
}


def plain(value):
    return re.sub(
        r"[^0-9a-z가-힣]",
        "",
        str(value or "").casefold(),
    )


def canonical_name(name):
    text = str(name or "").strip()
    return ALIASES.get(plain(text), text)


def norm(name):
    return plain(canonical_name(name))


def valid_day(value):
    text = str(value or "")[:10]

    try:
        d = date.fromisoformat(text)
    except ValueError:
        return ""

    today = datetime.now(KST).date()

    if date.fromisoformat(START) <= d <= today:
        return text

    return ""


def load(path):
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
            "Invalid incident data: " + str(path)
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
        req = urllib.request.Request(
            PUBLIC_BASE + filename,
            headers={
                "User-Agent": "CyberWatch/10",
                "Cache-Control": "no-cache",
            },
        )

        with urllib.request.urlopen(
            req, timeout=8
        ) as response:
            return json.load(response)

    except Exception as exc:
        print(
            "Previous website unavailable:",
            filename,
            str(exc)[:100],
        )
        return None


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

        host = p.hostname.lower().removeprefix("www.")

        path = re.sub(
            r"/+",
            "/",
            urllib.parse.unquote(p.path),
        ).rstrip("/") or "/"

        allowed = {
            "id", "no", "idx",
            "aid", "oid",
            "article_id", "articleid",
            "news_id",
        }

        query = sorted(
            (k.lower(), v)
            for k, v in urllib.parse.parse_qsl(
                p.query
            )
            if k.lower() in allowed
        )

        return urllib.parse.urlunsplit((
            "https",
            host,
            path,
            urllib.parse.urlencode(query),
            "",
        ))

    except ValueError:
        return ""


def dedup_articles(articles):
    result = []
    urls = set()
    titles = set()

    for article in articles or []:
        if not isinstance(article, dict):
            continue

        item = copy.deepcopy(article)
        url = canonical_url(
            item.get("url")
        )

        if not url:
            continue

        publisher = plain(
            item.get("publisher")
            or item.get("source")
        )

        title = plain(
            item.get("title")
        )

        key = (
            publisher,
            title,
        ) if publisher and len(title) >= 14 else None

        if url in urls:
            continue

        if key and key in titles:
            continue

        item["url"] = url
        result.append(item)

        urls.add(url)

        if key:
            titles.add(key)

    return result


def urls(row):
    return {
        canonical_url(a.get("url"))
        for a in row.get("articles", []) or []
        if isinstance(a, dict)
    } - {""}


def count_value(text):
    matches = list(
        NUMBER.finditer(
            str(text or "")
        )
    )

    if not matches:
        return None

    return max(
        int(
            float(
                m.group(1).replace(",", "")
            ) * FACTORS[m.group(2)]
        )
        for m in matches
    )


def affected_count(row):
    value = row.get("numeric_count")

    if isinstance(value, (int, float)):
        return int(value)

    return count_value(row.get("size"))


def sector(name, existing=""):
    identity = norm(name)

    if (
        identity in {norm(x) for x in CARDS}
        or re.search(r"카드|캐피탈", name)
    ):
        return "카드"

    if (
        identity in {norm(x) for x in INSURANCE}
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

    if re.search(r"카드|캐피탈", existing):
        return "카드"

    if re.search(r"보험|손보|생보", existing):
        return "보험"

    if re.search(r"증권|운용", existing):
        return "증권"

    if "은행" in existing:
        return "은행"

    return "기타금융"


def classify(raw):
    if not isinstance(raw, dict):
        return None

    row = copy.deepcopy(raw)

    name = canonical_name(
        row.get("name")
    )

    identity = norm(name)

    excluded = {
        norm(x)
        for x in EXCLUDE | GENERIC
    }

    if (
        not identity
        or identity in excluded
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

    known = {
        norm(x)
        for x in INSURANCE | CARDS | CRYPTO
    }

    financial = bool(
        identity in known
        or FINANCE.search(name)
    )

    public = bool(
        PUBLIC.search(name)
    )

    if group == "business":
        if identity not in {
            norm(x) for x in CRYPTO
        }:
            return None
        group = "finance"

    elif group == "public":
        if not public:
            return None

    elif group == "finance":
        pass

    elif financial:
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
        else sector(name, old_sector)
    )

    row["articles"] = dedup_articles(
        row.get("articles")
    )

    return row


def incident_date(row):
    return valid_day(
        row.get("disclosed")
        or row.get("occurred")
    )


def difference_days(a, b):
    da = incident_date(a)
    db = incident_date(b)

    if not da or not db:
        return 99999

    return abs(
        (
            date.fromisoformat(da)
            - date.fromisoformat(db)
        ).days
    )


def same_incident(a, b):
    if str(a.get("id")) == str(b.get("id")):
        return True

    if norm(a.get("name")) != norm(b.get("name")):
        return False

    # An identical article identifies the same incident.
    if urls(a) & urls(b):
        return True

    name = norm(a.get("name"))
    gap = difference_days(a, b)

    # Hyundai Card: follow-up to December 8 disclosure.
    if name == norm("현대카드"):
        da = incident_date(a)
        db = incident_date(b)

        return (
            da >= "2026-12-08"
            and db >= "2026-12-08"
            and gap <= 30
        )

    # Manually anchored December 17 bank incidents.
    if name in {
        norm("우리은행"),
        norm("SC제일은행"),
    }:
        da = incident_date(a)
        db = incident_date(b)

        return (
            da >= "2026-12-13"
            and db >= "2026-12-13"
            and gap <= 7
        )

    # KB Kookmin Bank and Sh Suhyup Bank:
    # same disclosure date + same affected count.
    if name in {
        norm("KB국민은행"),
        norm("Sh수협은행"),
    }:
        da = incident_date(a)
        db = incident_date(b)

        ca = affected_count(a)
        cb = affected_count(b)

        if (
            da
            and da == db
            and ca is not None
            and ca == cb
        ):
            return True

    # Other incidents are not merged by name alone.
    if not (
        a.get("auto_registered")
        or b.get("auto_registered")
    ):
        return False

    if gap > 7:
        return False

    # Automatic report with a matching impact count
    # and same organization/disclosure date.
    ca = affected_count(a)
    cb = affected_count(b)

    if (
        incident_date(a) == incident_date(b)
        and ca is not None
        and ca == cb
    ):
        return True

    return False


def merge(target, source):
    target["articles"] = dedup_articles(
        (target.get("articles") or [])
        + (source.get("articles") or [])
    )

    earliest = [
        x for x in (
            incident_date(target),
            incident_date(source),
        )
        if x
    ]

    if earliest:
        target["disclosed"] = min(earliest)

    if target.get("verified_seed"):
        return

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
            source.get(field) or ""
        ).strip()

        if (
            old in UNKNOWN
            and new not in UNKNOWN
        ):
            target[field] = copy.deepcopy(
                source[field]
            )

    for field in (
        "change_at",
        "change_fields",
    ):
        if (
            not target.get(field)
            and source.get(field)
        ):
            target[field] = copy.deepcopy(
                source[field]
            )


def add(rows, raw):
    if (
        not isinstance(raw, dict)
        or not raw.get("id")
        or not incident_date(raw)
    ):
        return False

    item = classify(raw)

    if item is None:
        return False

    for existing in rows:
        if same_incident(existing, item):
            merge(existing, item)
            return False

    rows.append(item)
    return True


def manual_seeds():
    """Fallback anchors when the optional manual file is absent."""

    return [
        {
            "id": "manual-hyundaicard-20261208",
            "incident_key": "hyundaicard-20261208",
            "name": "현대카드",
            "group": "finance",
            "sector": "카드",
            "disclosed": "2026-12-08",
            "updated": "2026-12-08",
            "size": "가맹점주 개인정보 약 80만 건 유출 정황",
            "numeric_count": 800000,
            "cause": "비정상적 대량 정보 조회",
            "summary": (
                "2026년 12월 8일 개인정보 유출 정황 공개. "
                "후속 보도는 동일 사고의 출처에 병합."
            ),
            "status": "언론 보도 기준",
            "verified_seed": True,
            "articles": [
                {
                    "publisher": "연합뉴스",
                    "date": "2026-12-08",
                    "title": "현대카드 가맹점주 개인정보 유출 보도",
                    "url": (
                        "https://www.yna.co.kr/view/"
                        "AKR20261208178900002"
                    ),
                }
            ],
        },
        {
            "id": "manual-wooribank-20261217",
            "incident_key": "wooribank-20261217",
            "name": "우리은행",
            "group": "finance",
            "sector": "은행",
            "disclosed": "2026-12-17",
            "updated": "2026-12-17",
            "size": "개인정보 14,175건(보도 수치 재확인 필요)",
            "numeric_count": 14175,
            "cause": "외부 제휴서비스 신청 시스템 관련 침해 보도",
            "summary": (
                "2026년 12월 17일 개인정보 유출 보도. "
                "피해 범위 및 사고 세부사항 추가 확인 필요."
            ),
            "status": "기사 기반 등록 · 추가 확인 필요",
            "verified_seed": True,
            "articles": [
                {
                    "publisher": "뉴스핌",
                    "date": "2026-12-17",
                    "title": "우리은행 개인정보 유출 관련 보도",
                    "url": (
                        "https://www.newspim.com/news/view/"
                        "20261217000836"
                    ),
                }
            ],
        },
        {
            "id": "manual-scbank-20261217",
            "incident_key": "scbank-20261217",
            "name": "SC제일은행",
            "group": "finance",
            "sector": "은행",
            "disclosed": "2026-12-17",
            "updated": "2026-12-17",
            "size": "고객 236명",
            "numeric_count": 236,
            "cause": "인터넷뱅킹 부가서비스 비정상적 조회",
            "summary": (
                "2026년 12월 17일 고객정보 유출 보도. "
                "인터넷뱅킹 이용자번호 및 계좌번호 유출."
            ),
            "status": "언론 보도 기준",
            "verified_seed": True,
            "articles": [
                {
                    "publisher": "파이낸셜뉴스",
                    "date": "2026-12-17",
                    "title": "SC제일은행 고객 236명 정보유출",
                    "url": (
                        "https://www.fnnews.com/news/"
                        "202612171313337653"
                    ),
                }
            ],
        },
    ]


def recover_git(rows):
    """Recover history only when the permanent registry is absent."""

    if REGISTRY.exists():
        return

    try:
        commits = subprocess.check_output(
            [
                "git",
                "log",
                "-n",
                "40",
                "--format=%H",
                "--",
                "data",
            ],
            cwd=ROOT,
            text=True,
            stderr=subprocess.DEVNULL,
        ).splitlines()

    except Exception as exc:
        print(
            "Git history unavailable:",
            exc,
        )
        return

    for commit in commits:
        for filename in (
            "incidents.json",
            "historical_incidents.json",
            "verified_additions.json",
        ):
            try:
                blob = subprocess.check_output(
                    [
                        "git",
                        "show",
                        f"{commit}:data/{filename}",
                    ],
                    cwd=ROOT,
                    stderr=subprocess.DEVNULL,
                    timeout=4,
                )

                obj = json.loads(
                    blob.decode("utf-8-sig")
                )

                for item in obj.get(
                    "incidents", []
                ):
                    add(rows, item)

            except (
                subprocess.CalledProcessError,
                subprocess.TimeoutExpired,
                ValueError,
                UnicodeError,
            ):
                continue


def candidate_org(review):
    title = str(
        review.get("title") or ""
    )

    if (
        UNIVERSITY.search(title)
        or FOREIGN.search(title)
        or NON_EVENT.search(title)
        or not EVENT.search(title)
    ):
        return None

    for value in EXCLUDE:
        if (
            len(plain(value)) >= 3
            and plain(value) in plain(title)
        ):
            return None

    special = (
        list(INSURANCE)
        + list(CARDS)
        + list(CRYPTO)
        + [
            "KB국민은행",
            "국민은행",
            "Sh수협은행",
            "수협은행",
            "SC제일은행",
            "우리은행",
            "현대카드",
        ]
    )

    for name in sorted(
        special,
        key=len,
        reverse=True,
    ):
        if plain(name) in plain(title):
            return canonical_name(name)

    for org in review.get(
        "mentioned_organizations", []
    ) or []:
        if not isinstance(org, dict):
            continue

        name = str(
            org.get("name") or ""
        )

        if (
            name
            and plain(name) in plain(title)
            and classify({
                "name": name,
                "group": "unknown",
            })
        ):
            return canonical_name(name)

    # Named financial institutions only.
    match = re.match(
        r"^(?:\[[^\]]+\]\s*)?"
        r"([가-힣A-Za-z0-9·]{2,35}?"
        r"(?:저축은행|은행|증권|"
        r"손해보험|생명보험|보험중개|"
        r"보험|카드|캐피탈|금융판매))",
        title,
    )

    if match:
        name = canonical_name(
            match.group(1)
        )

        if classify({
            "name": name,
            "group": "unknown",
        }):
            return name

    return None


def ingest_news(rows):
    path = DATA / "review_queue.json"

    if not path.exists():
        return

    obj = json.loads(
        path.read_text(encoding="utf-8-sig")
    )

    reviews = (
        obj.get("reviews", [])
        if isinstance(obj, dict)
        else []
    )

    new_count = 0
    merged_count = 0

    for review in sorted(
        (
            r for r in reviews
            if isinstance(r, dict)
        ),
        key=lambda r: str(
            r.get("published") or ""
        ),
    ):
        published = valid_day(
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

        org = classify({
            "name": name,
            "group": "unknown",
        })

        if not org:
            continue

        article = {
            "publisher": (
                review.get("publisher")
                or "언론"
            ),
            "title": str(
                review.get("title") or ""
            ),
            "date": published,
            "url": url,
        }

        uid = hashlib.sha256(
            (
                norm(name)
                + "|"
                + url
            ).encode("utf-8")
        ).hexdigest()[:16]

        candidate = {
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
                "세부 사실 검증 전."
            ),
            "status": "자동 등록 · 상세 미검증",
            "auto_registered": True,
            "articles": [article],
        }

        if add(rows, candidate):
            new_count += 1
        else:
            merged_count += 1

    print(
        "News: new=",
        new_count,
        " merged=",
        merged_count,
    )


def main():
    if not (
        ROOT / "index.html"
    ).exists():
        raise RuntimeError(
            "index.html not found"
        )

    rows = []

    manual = load(
        DATA / "manual_confirmed_incidents.json"
    )

    # Manual records or built-in fallback anchors.
    seeds = (
        manual["incidents"]
        if manual
        else manual_seeds()
    )

    for item in seeds:
        add(rows, item)

    # Current and historical data.
    for filename in FILES[1:]:
        obj = load(
            DATA / filename
        )

        if obj:
            for item in obj["incidents"]:
                add(rows, item)

    # Recover currently published records.
    old = remote("incidents.json")

    if isinstance(old, dict):
        for item in old.get(
            "incidents", []
        ):
            add(rows, item)

    # Recover Git history only if registry is missing.
    recover_git(rows)

    # Add newly collected reports.
    ingest_news(rows)

    # Final cleanup.
    cleaned = []

    for item in rows:
        normalized = classify(item)

        if normalized is not None:
            cleaned.append(normalized)

    rows = sorted(
        cleaned,
        key=lambda r: (
            incident_date(r),
            str(r.get("updated") or ""),
        ),
        reverse=True,
    )

    # Safety checks for mandatory incidents.
    required = {
        "현대카드": ("카드", "2026-12-08"),
        "우리은행": ("은행", "2026-12-17"),
        "SC제일은행": ("은행", "2026-12-17"),
    }

    for name, (expected_sector, expected_day) in required.items():
        selected = [
            r for r in rows
            if norm(r.get("name")) == norm(name)
        ]

        if len(selected) != 1:
            raise RuntimeError(
                f"{name}: expected 1 record, got {len(selected)}"
            )

        record = selected[0]

        if record["sector"] != expected_sector:
            raise RuntimeError(
                f"{name}: incorrect sector"
            )

        if record["disclosed"] != expected_day:
            raise RuntimeError(
                f"{name}: incorrect disclosure date"
            )

    # Make sure the two renamed banks have no
    # duplicate records with identical incidents.
    for name in ("KB국민은행", "Sh수협은행"):
        group = [
            r for r in rows
            if norm(r.get("name")) == norm(name)
        ]

        for i, a in enumerate(group):
            for b in group[i + 1:]:
                if same_incident(a, b):
                    raise RuntimeError(
                        f"Duplicate incident remains: {name}"
                    )

    built_at = datetime.now(KST).isoformat(
        timespec="seconds"
    )

    # Carry previous UPDATE metadata.
    previous = remote(
        "incident_state.json"
    ) or {}

    states_before = previous.get(
        "incidents", {}
    )

    states = {}

    for row in rows:
        key = str(
            row["id"]
        )

        past = (
            states_before.get(key, {})
            if isinstance(
                states_before, dict
            )
            else {}
        )

        if not row.get("change_at"):
            row["change_at"] = past.get(
                "change_at"
            )

            row["change_fields"] = past.get(
                "change_fields", []
            )

        states[key] = {
            "fields": {
                field: str(
                    row.get(field) or ""
                )
                for field in TRACKED
            },
            "change_at": row.get("change_at"),
            "change_fields": row.get(
                "change_fields", []
            ),
        }

    # Save permanent registry.
    save(
        REGISTRY,
        {
            "version": 10,
            "built_at": built_at,
            "incidents": rows,
        },
    )

    # Build website.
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

    original = load(
        DATA / "incidents.json"
    ) or {}

    meta = copy.deepcopy(
        original.get("meta") or {}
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
            "version": 10,
            "built_at": built_at,
            "incidents": states,
        },
    )

    print("Total incidents:", len(rows))
    print("Sector totals:", dict(
        Counter(r["sector"] for r in rows)
    ))
    print("Total articles:", sum(
        len(r.get("articles", []))
        for r in rows
    ))

    for name in (
        "KB국민은행",
        "Sh수협은행",
        "현대카드",
        "우리은행",
        "SC제일은행",
    ):
        selected = [
            r for r in rows
            if norm(r["name"]) == norm(name)
        ]

        print(
            name,
            "records:",
            len(selected),
        )

    print("Built at:", built_at)


if __name__ == "__main__":
    main()
