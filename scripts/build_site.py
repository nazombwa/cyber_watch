
#!/usr/bin/env python3
"""Cyber Watch: cumulative finance/public incident publishing."""

import copy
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

START = "2026-10-01"
KST = ZoneInfo("Asia/Seoul")

BASE = (
    "https://nazombwa.github.io/"
    "cyber_watch/data/"
)

SOURCES = (
    "registered_incidents.json",
    "incidents.json",
    "historical_incidents.json",
    "verified_additions.json",
)

UNKNOWN = {
    "",
    "알 수 없음",
    "미확인",
    "불명",
    "확인 중",
    "조사 중",
}

TRACKED = (
    "size",
    "cause",
    "affected",
    "impact",
)

# All universities and university hospitals are excluded.
UNIVERSITY = re.compile(
    r"대학|대학교|대학병원|하버드|harvard",
    re.I,
)

# General businesses explicitly excluded.
GENERAL = {
    "메타엠",
    "metam",
    "롯데온",
    "롯데on",
    "lotteon",
    "soop",
    "숲",
    "stop",
    "웅진프리드라이프",
    "풀무원",
    "기아샵",
    "강남언니",
}

# Generic sector names are not organization names.
GENERIC = {
    "저축은행",
    "은행",
    "보험사",
    "보험회사",
    "보험업계",
    "증권사",
    "카드사",
    "금융회사",
    "금융사",
    "캐피탈사",
    "공공기관",
    "정부기관",
    "국내은행",
    "국내저축은행",
    "국내보험사",
    "금융권",
    "손해보험사",
    "생명보험사",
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
    "aia생명",
    "abl생명",
    "신한라이프",
    "동양생명",
    "라이나생명",
    "흥국화재",
    "흥국생명",
    "푸본현대생명",
    "농협생명",
    "nh농협생명",
    "에이엠씨손해보험중개",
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
    r"자산운용|투자자문|투자일임|"
    r"페이먼츠|금융투자협회|"
    r"금융보안원|금융결제원|"
    r"예탁결제원|금융위원회|"
    r"금융감독원|전자금융|결제대행"
)

PUBLIC = re.compile(
    r"교육청|시청|구청|군청|도청|"
    r"정부|행정안전부|"
    r"국민건강보험공단|국민연금공단|"
    r"한국전력|한국조폐공사|"
    r"한국인터넷진흥원|한국도로공사|"
    r"한국가스공사|한국수자원공사|"
    r"공단|공사|정보공개포털"
)

FOREIGN = re.compile(
    r"^(?:\[[^]]+\]\s*)?"
    r"(?:싱가포르|창이공항|일본|"
    r"미국|영국|중국|프랑스|"
    r"독일|홍콩|대만|호주|"
    r"베트남|태국|인도|하버드)",
    re.I,
)

EVENT = re.compile(
    r"개인정보.{0,12}(?:유출|탈취)|"
    r"고객정보.{0,12}(?:유출|탈취)|"
    r"회원정보.{0,12}(?:유출|탈취)|"
    r"정보.{0,12}(?:유출|탈취)|"
    r"(?:해킹|랜섬웨어|침해사고)"
    r".{0,18}(?:피해|확인|발생|당해)|"
    r"(?:해킹|랜섬웨어|침해사고)로"
)

NOT_EVENT = re.compile(
    r"가능성|의혹|우려|추정|"
    r"모의해킹|훈련|취약점|"
    r"경고|주의보|가이드|"
    r"세미나|칼럼|통계|백서|"
    r"유출\s*없|유출되지"
)

NUMBER = re.compile(
    r"(?<!\d)(\d[\d,]*(?:\.\d+)?)"
    r"\s*(억|만|천)?"
    r"\s*(?:여|가량)?"
    r"\s*(명|건|계정)"
)


def norm(value):
    x = re.sub(
        r"[^0-9a-z가-힣]",
        "",
        str(value or "").casefold(),
    )

    aliases = {
        "에이엠씨손해보험":
            "에이엠씨손해보험중개",
        "lotteon": "롯데온",
        "롯데on": "롯데온",
        "metam": "메타엠",
    }

    return aliases.get(x, x)


def valid_day(value):
    x = str(value or "")[:10]

    try:
        date.fromisoformat(x)
    except ValueError:
        return ""

    today = datetime.now(
        KST
    ).date().isoformat()

    return x if START <= x <= today else ""


def read(path):
    if not path.is_file():
        return None

    x = json.loads(
        path.read_text(
            encoding="utf-8-sig"
        )
    )

    if (
        not isinstance(x, dict)
        or not isinstance(
            x.get("incidents"), list
        )
    ):
        raise ValueError(
            f"Invalid incident JSON: {path}"
        )

    return x


def write(path, obj):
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
            BASE + filename,
            headers={
                "User-Agent": "CyberWatch/6",
                "Cache-Control": "no-cache",
            },
        )

        with urllib.request.urlopen(
            req,
            timeout=10,
        ) as response:
            return json.load(response)

    except Exception as exc:
        print(
            "Remote unavailable:",
            filename,
            str(exc)[:130],
        )
        return None


def sector_of(name):
    n = norm(name)

    insurance_names = {
        norm(x) for x in INSURERS
    }

    if (
        n in insurance_names
        or re.search(
            r"보험|손보|생보|금융판매|손해사정",
            name,
        )
    ):
        return "보험"

    if re.search(
        r"카드|캐피탈",
        name,
    ):
        return "카드"

    if re.search(
        r"증권|자산운용|투자자문",
        name,
    ):
        return "증권"

    if "은행" in name:
        return "은행"

    return "기타금융"


def normalize(raw):
    """Preserve finance/public sectors and exclude universities."""

    if not isinstance(raw, dict):
        return None

    row = copy.deepcopy(raw)

    name = str(
        row.get("name") or ""
    ).strip()

    ident = norm(name)

    excluded = {
        norm(x)
        for x in GENERAL | GENERIC
    }

    if (
        not ident
        or UNIVERSITY.search(name)
        or ident in excluded
        or FOREIGN.search(name)
    ):
        return None

    if ident == "에이엠씨손해보험중개":
        row.update(
            name="에이엠씨손해보험중개",
            group="finance",
            sector="보험",
        )
        return row

    group = str(
        row.get("group") or ""
    ).lower()

    previous_sector = str(
        row.get("sector") or ""
    )

    if group == "finance":
        # Keep the original classification for insurers.
        insurance_names = {
            norm(x)
            for x in INSURERS
        }

        if (
            re.search(
                r"보험|손보|생보",
                previous_sector,
            )
            or ident in insurance_names
        ):
            row["sector"] = "보험"

        elif (
            re.search(
                r"카드|캐피탈",
                previous_sector,
            )
            or re.search(
                r"카드|캐피탈",
                name,
            )
        ):
            row["sector"] = "카드"

        elif re.search(
            r"증권|운용",
            previous_sector,
        ):
            row["sector"] = "증권"

        elif "은행" in previous_sector:
            row["sector"] = "은행"

        else:
            row["sector"] = sector_of(name)

        return row

    if group == "public":
        # A wrongly labelled private business is rejected.
        if not PUBLIC.search(name):
            return None

        row["sector"] = "공공기관"
        return row

    if group == "business":
        crypto_names = {
            norm(x)
            for x in CRYPTO
        }

        if (
            ident in crypto_names
            or re.search(
                r"가상자산|암호화폐",
                previous_sector,
            )
        ):
            row.update(
                group="finance",
                sector="기타금융",
            )
            return row

        return None

    # Missing or unknown group:
    # permit only clearly named organizations.
    known = {
        norm(x)
        for x in INSURERS | CRYPTO
    }

    if (
        ident in known
        or FINANCE.search(name)
    ):
        row.update(
            group="finance",
            sector=sector_of(name),
        )
        return row

    if PUBLIC.search(name):
        row.update(
            group="public",
            sector="공공기관",
        )
        return row

    return None


def links(row):
    return {
        a.get("url")
        for a in (
            row.get("articles", []) or []
        )
        if (
            isinstance(a, dict)
            and a.get("url")
        )
    }


def same(a, b):
    if str(a.get("id")) == str(
        b.get("id")
    ):
        return True

    if norm(
        a.get("name")
    ) != norm(
        b.get("name")
    ):
        return False

    if links(a) & links(b):
        return True

    da = valid_day(
        a.get("disclosed")
        or a.get("occurred")
    )

    db = valid_day(
        b.get("disclosed")
        or b.get("occurred")
    )

    if not da or not db:
        return False

    gap = abs(
        (
            date.fromisoformat(da)
            - date.fromisoformat(db)
        ).days
    )

    # Only provisional automatic reports are
    # merged by date proximity.
    return (
        gap <= 21
        and bool(
            a.get("auto_registered")
            or b.get("auto_registered")
            or norm(a.get("name"))
                == "에이엠씨손해보험중개"
        )
    )


def merge(target, source):
    target.setdefault(
        "articles", []
    )

    seen = links(target)

    for article in (
        source.get("articles", []) or []
    ):
        if not isinstance(
            article, dict
        ):
            continue

        url = article.get("url")

        if url and url not in seen:
            target["articles"].append(
                article
            )
            seen.add(url)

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
            target[field] = source[field]

    # Preserve confirmed quantitative corrections.
    if (
        source.get("size_confirmed_at")
        and (
            not target.get("size_confirmed_at")
            or str(
                source["size_confirmed_at"]
            ) > str(
                target["size_confirmed_at"]
            )
        )
    ):
        for field in (
            "size",
            "numeric_count",
            "updated",
            "change_at",
            "change_fields",
            "size_confirmed_at",
            "size_source_url",
        ):
            if field in source:
                target[field] = copy.deepcopy(
                    source[field]
                )


def add(rows, raw):
    if (
        not isinstance(raw, dict)
        or not raw.get("id")
    ):
        return False

    if not valid_day(
        raw.get("disclosed")
        or raw.get("occurred")
    ):
        return False

    item = normalize(raw)

    if item is None:
        return False

    for old in rows:
        if same(old, item):
            merge(old, item)
            return False

    rows.append(item)
    return True


def recover_history(rows):
    """Recover eligible incidents from previous Git commits."""

    try:
        commits = subprocess.check_output(
            [
                "git",
                "log",
                "-n",
                "80",
                "--format=%H",
                "--",
                "data",
            ],
            cwd=ROOT,
            text=True,
        ).splitlines()

    except Exception as exc:
        print(
            "Git history unavailable:",
            exc,
        )
        return

    recovered = 0

    for commit in commits:
        for filename in SOURCES:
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
                    blob.decode(
                        "utf-8-sig"
                    )
                )

                for row in obj.get(
                    "incidents", []
                ):
                    recovered += int(
                        add(rows, row)
                    )

            except (
                subprocess.CalledProcessError,
                TimeoutError,
                ValueError,
                UnicodeError,
                AttributeError,
            ):
                continue

    print(
        "Restored old eligible cases:",
        recovered,
    )


def restore_hyundai(rows):
    """Restore the previously confirmed Hyundai Card incident."""

    exists = any(
        norm(r.get("name")) == "현대카드"
        and valid_day(
            r.get("disclosed")
        ) >= "2026-12-06"
        for r in rows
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
            "occurred": None,
            "disclosed": "2026-12-08",
            "updated": "2026-12-08",
            "size": (
                "약 80만 건"
                "(가맹점주 개인정보 유출 정황)"
            ),
            "numeric_count": 800000,
            "cause": "정확한 원인 확인 필요",
            "summary": (
                "2026년 12월 8일 가맹점주 "
                "개인정보 약 80만 건 "
                "유출 정황 보도."
            ),
            "status": "언론 보도 기준",
            "articles": [
                {
                    "publisher": "연합뉴스",
                    "title": (
                        "현대카드 가맹점주 개인정보 "
                        "약 80만 건 유출 정황 보도"
                    ),
                    "date": "2026-12-08",
                    "url": (
                        "https://www.yna.co.kr/view/"
                        "AKR20261208178900002"
                    ),
                }
            ],
        },
    )


def organization(review):
    title = str(
        review.get("title") or ""
    )

    if (
        UNIVERSITY.search(title)
        or FOREIGN.search(title)
    ):
        return None

    excluded_words = (
        "메타엠",
        "롯데온",
        "롯데ON",
        "SOOP",
        "웅진프리드라이프",
    )

    if any(
        norm(bad) in norm(title)
        for bad in excluded_words
    ):
        return None

    if "에이엠씨손해보험" in title:
        return "에이엠씨손해보험중개"

    if "현대카드" in title:
        return "현대카드"

    names = [
        str(x.get("name") or "")
        for x in (
            review.get(
                "mentioned_organizations", []
            ) or []
        )
        if isinstance(x, dict)
    ]

    for name in sorted(
        names,
        key=len,
        reverse=True,
    ):
        if (
            name
            and norm(name) in norm(title)
            and normalize(
                {
                    "name": name,
                    "group": "unknown",
                    "sector": "",
                }
            ) is not None
        ):
            return name

    # Fallback: a specific organization
    # at the beginning of the headline.
    cleaned = re.sub(
        r"^(?:\[[^]]+\]\s*)+",
        "",
        title,
    )

    match = re.match(
        r"^([가-힣A-Za-z0-9·]{2,30}?"
        r"(?:저축은행|은행|증권|"
        r"보험중개|손해보험|생명보험|"
        r"보험|카드|캐피탈|금융판매|"
        r"교육청|시청|구청|공단|공사))",
        cleaned,
    )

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

    if norm(name) in {
        norm(x)
        for x in GENERIC
    }:
        return None

    return (
        name
        if normalize(
            {
                "name": name,
                "group": "unknown",
                "sector": "",
            }
        )
        else None
    )


def leak_quantity(title):
    hits = [
        m.start()
        for m in re.finditer(
            r"유출|탈취",
            title,
        )
    ]

    values = []

    factors = {
        None: 1,
        "천": 1000,
        "만": 10000,
        "억": 100000000,
    }

    for match in NUMBER.finditer(title):
        if not any(
            abs(match.start() - pos) <= 30
            for pos in hits
        ):
            continue

        value = int(
            float(
                match.group(1).replace(
                    ",", ""
                )
            ) * factors[match.group(2)]
        )

        values.append(value)

    return max(values) if values else None


def known_quantity(row):
    if isinstance(
        row.get("numeric_count"),
        (float, int),
    ):
        return int(
            row["numeric_count"]
        )

    match = NUMBER.search(
        str(
            row.get("size") or ""
        )
    )

    if not match:
        return None

    factors = {
        None: 1,
        "천": 1000,
        "만": 10000,
        "억": 100000000,
    }

    return int(
        float(
            match.group(1).replace(
                ",", ""
            )
        ) * factors[match.group(2)]
    )


def ingest_news(rows):
    path = DATA / "review_queue.json"

    if not path.exists():
        return

    obj = json.loads(
        path.read_text(
            encoding="utf-8-sig"
        )
    )

    reviews = obj.get(
        "reviews", []
    )

    seen = (
        set().union(
            *(links(x) for x in rows)
        )
        if rows else set()
    )

    created = 0
    updated = 0
    linked = 0

    ordered = sorted(
        (
            x for x in reviews
            if isinstance(x, dict)
        ),
        key=lambda x: str(
            x.get("published") or ""
        ),
    )

    for review in ordered:
        title = str(
            review.get("title") or ""
        ).strip()

        url = str(
            review.get("url") or ""
        ).strip()

        when = valid_day(
            review.get("published")
        )

        if (
            not when
            or not url.startswith(
                ("https://", "http://")
            )
            or url in seen
        ):
            continue

        if (
            FOREIGN.search(title)
            or UNIVERSITY.search(title)
            or NOT_EVENT.search(title)
            or not EVENT.search(title)
        ):
            continue

        name = organization(review)

        if not name:
            continue

        org = normalize(
            {
                "name": name,
                "group": "unknown",
                "sector": "",
            }
        )

        if org is None:
            continue

        group = org["group"]
        sector = org["sector"]

        article = {
            "publisher": (
                review.get("publisher")
                or "언론"
            ),
            "title": title,
            "date": when,
            "url": url,
        }

        uid = hashlib.sha256(
            (
                norm(name)
                + "|"
                + when
            ).encode()
        ).hexdigest()[:14]

        candidate = {
            "id": "news-auto-" + uid,
            "name": name,
            "group": group,
            "sector": sector,
            "disclosed": when,
            "updated": when,
            "size": "알 수 없음",
            "cause": "알 수 없음",
            "summary": (
                "기사 제목 기반 자동 등록. "
                "세부 내용 원문 검증 전."
            ),
            "status": (
                "자동 등록 · 상세 미검증"
            ),
            "auto_registered": True,
            "articles": [article],
        }

        target = next(
            (
                x for x in rows
                if same(x, candidate)
            ),
            None,
        )

        if target is None:
            if add(rows, candidate):
                created += 1

            target = next(
                (
                    x for x in rows
                    if x.get("id")
                    == candidate["id"]
                ),
                None,
            )

        else:
            merge(target, candidate)
            linked += 1

        amount = leak_quantity(title)

        if (
            target
            and amount is not None
        ):
            old = known_quantity(target)

            old_day = valid_day(
                target.get(
                    "size_confirmed_at"
                )
                or target.get("updated")
                or target.get("disclosed")
            )

            correction = bool(
                re.search(
                    r"정정|재산정|최종\s*확정",
                    title,
                )
            )

            if (
                amount != old
                and (
                    not old_day
                    or when >= old_day
                )
                and (
                    old is None
                    or amount > old
                    or correction
                )
            ):
                target.update(
                    size=(
                        f"보도 기준 {amount:,}건"
                    ),
                    numeric_count=amount,
                    size_confirmed_at=when,
                    size_source_url=url,
                    updated=when,
                    change_at=(
                        when
                        + "T00:00:00+09:00"
                    ),
                    change_fields=["size"],
                )
                updated += 1

        seen.add(url)

    print(
        f"News: new={created}, "
        f"followups={linked}, "
        f"sizes={updated}"
    )


def main():
    rows = []

    # 1. Load saved incident data.
    for filename in SOURCES:
        obj = read(
            DATA / filename
        )

        if obj:
            for item in obj["incidents"]:
                add(rows, item)

    # 2. Recover prior published records.
    old = remote(
        "incidents.json"
    )

    if isinstance(old, dict):
        for item in old.get(
            "incidents", []
        ):
            add(rows, item)

    # 3. Recover past Git records.
    recover_history(rows)

    # 4. Preserve the Hyundai Card incident.
    restore_hyundai(rows)

    before_ids = {
        str(x["id"])
        for x in rows
    }

    # 5. Add qualifying new incidents.
    ingest_news(rows)

    # 6. Reapply exclusion rules to all sources.
    cleaned = []

    for row in rows:
        item = normalize(row)

        if item is not None:
            cleaned.append(item)

    rows = cleaned

    current_ids = {
        str(x["id"])
        for x in rows
    }

    if not before_ids.issubset(
        current_ids
    ):
        raise RuntimeError(
            "Previously accepted finance/public "
            "record disappeared"
        )

    # Latest original disclosure first.
    rows.sort(
        key=lambda x: (
            str(
                x.get("disclosed")
                or x.get("occurred")
                or ""
            ),
            str(
                x.get("updated")
                or ""
            ),
        ),
        reverse=True,
    )

    built = datetime.now(
        KST
    ).isoformat(
        timespec="seconds"
    )

    # 7. Preserve UPDATE metadata.
    previous = remote(
        "incident_state.json"
    )

    old_states = (
        previous.get("incidents", {})
        if isinstance(previous, dict)
        else {}
    )

    states = {}

    for row in rows:
        ident = str(
            row["id"]
        )

        past = (
            old_states.get(ident, {})
            if isinstance(old_states, dict)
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
                past.get(
                    "change_fields", []
                )
            )

        states[ident] = {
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

    # 8. Build GitHub Pages output.
    if SITE.exists():
        shutil.rmtree(SITE)

    (
        SITE / "data"
    ).mkdir(
        parents=True
    )

    shutil.copy2(
        ROOT / "index.html",
        SITE / "index.html",
    )

    base = read(
        DATA / "incidents.json"
    ) or {}

    meta = copy.deepcopy(
        base.get("meta") or {}
    )

    meta["built_at"] = built

    meta["last_build_note"] = (
        "기존 금융·공공 보존 / "
        "대학·대학병원·일반기업·"
        "업권명 제외"
    )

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
            "version": 6,
            "built_at": built,
            "incidents": states,
        },
    )

    (
        SITE / ".nojekyll"
    ).write_text(
        "",
        encoding="utf-8",
    )

    # 9. Save permanent registry.
    write(
        REGISTRY,
        {
            "version": 6,
            "built_at": built,
            "incidents": rows,
        },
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
        ),
        "Hyundai Card:",
        any(
            norm(x["name"]) == "현대카드"
            for x in rows
        ),
    )


if __name__ == "__main__":
    main()
