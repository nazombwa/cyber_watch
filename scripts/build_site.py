
#!/usr/bin/env python3
"""Cyber Watch unified incident registry builder."""

import copy
import difflib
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

SOURCE_FILES = [
    "manual_confirmed_incidents.json",
    "registered_incidents.json",
    "incidents.json",
    "historical_incidents.json",
    "verified_additions.json"
]

PUBLIC_URL = (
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
    "저축은행", "은행", "증권사",
    "보험사", "보험회사", "카드사",
    "금융사", "금융회사", "금융권",
    "공공기관", "정부기관",
    "캐피탈사", "가상자산거래소"
}

INSURERS = {
    "삼성화재", "현대해상", "한화생명",
    "교보생명", "미래에셋생명",
    "신한라이프", "메트라이프",
    "aia생명", "abl생명",
    "라이나생명", "동양생명",
    "흥국화재", "흥국생명",
    "푸본현대생명", "nh농협생명",
    "에이엠씨손해보험중개"
}

CARDS = {
    "현대카드", "신한카드", "삼성카드",
    "kb국민카드", "롯데카드",
    "하나카드", "우리카드",
    "bc카드", "비씨카드",
    "nh농협카드"
}

CRYPTO = {
    "빗썸", "업비트", "코인원",
    "코빗", "고팍스"
}

FINANCE = re.compile(
    r"은행|증권|보험|손보|생보|카드|"
    r"캐피탈|금융판매|손해사정|"
    r"자산운용|투자자문|페이먼츠|"
    r"금융보안원|금융투자협회|"
    r"금융결제원|예탁결제원|"
    r"금융위원회|금융감독원|"
    r"전자금융|결제대행"
)

PUBLIC = re.compile(
    r"교육청|시청|구청|군청|도청|"
    r"행정안전부|한국전력|"
    r"한국인터넷진흥원|"
    r"국민연금공단|국민건강보험공단|"
    r"한국조폐공사|한국도로공사|"
    r"한국가스공사|한국수자원공사|"
    r"정보공개포털"
)

EVENT = re.compile(
    r"유출|탈취|해킹|랜섬웨어|"
    r"침해사고|비인가\s*접근|불법\s*접근"
)

NON_EVENT = re.compile(
    r"모의해킹|훈련|취약점|"
    r"세미나|가이드|칼럼|백서|"
    r"예방수칙|주의보"
)

UNKNOWN = {
    "", "알 수 없음", "미확인",
    "불명", "확인 중", "조사 중"
}

TRACKED = ("size", "cause", "affected", "impact")

MANUAL_KEYS = {
    "현대카드": ("hyundaicard-20261208", "2026-12-08"),
    "우리은행": ("wooribank-20261217", "2026-12-17"),
    "SC제일은행": ("scbank-20261217", "2026-12-17")
}


def norm(value):
    x = re.sub(
        r"[^0-9a-z가-힣]",
        "",
        str(value or "").casefold()
    )

    aliases = {
        "국민은행": "kb국민은행",
        "kb국민은행": "kb국민은행",
        "수협은행": "sh수협은행",
        "sh수협은행": "sh수협은행",
        "에이엠씨손해보험": "에이엠씨손해보험중개",
        "sc은행": "sc제일은행",
        "스탠다드차타드은행": "sc제일은행",
        "lotteon": "롯데온",
        "metam": "메타엠"
    }

    return aliases.get(x, x)

def valid_date(value):
    x = str(value or "")[:10]
    try:
        d = date.fromisoformat(x)
    except ValueError:
        return ""
    return x if START <= x <= datetime.now(KST).date().isoformat() else ""


def load_json(path):
    if not path.is_file():
        return None
    obj = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(obj, dict):
        raise ValueError(f"Invalid JSON object: {path}")
    if not isinstance(obj.get("incidents"), list):
        raise ValueError(f"Missing incidents array: {path}")
    return obj


def save_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(obj, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8"
    )


def published(filename):
    try:
        req = urllib.request.Request(
            PUBLIC_URL + filename,
            headers={
                "User-Agent": "CyberWatch/8.0",
                "Cache-Control": "no-cache"
            }
        )
        with urllib.request.urlopen(req, timeout=8) as res:
            return json.load(res)
    except Exception as exc:
        print("Remote unavailable:", filename, exc)
        return None


def canonical_url(url):
    try:
        p = urllib.parse.urlsplit(str(url or "").strip())
        if p.scheme not in ("http", "https") or not p.hostname:
            return ""
        host = p.hostname.lower().removeprefix("www.")
        path = re.sub(r"/+", "/", p.path).rstrip("/") or "/"
        allowed = {
            "id", "no", "idx", "aid", "oid",
            "article_id", "articleid", "news_id"
        }
        query = sorted(
            (k.lower(), v)
            for k, v in urllib.parse.parse_qsl(p.query)
            if k.lower() in allowed
        )
        return urllib.parse.urlunsplit((
            "https", host, path,
            urllib.parse.urlencode(query), ""
        ))
    except ValueError:
        return ""


def dedup_articles(articles):
    result = []
    urls, titles = set(), set()

    for source in articles or []:
        if not isinstance(source, dict):
            continue

        a = copy.deepcopy(source)
        url = canonical_url(a.get("url"))
        if not url:
            continue

        publisher = norm(a.get("publisher") or a.get("source"))
        title = norm(a.get("title"))
        title_key = (
            (publisher, title)
            if publisher and len(title) >= 14
            else None
        )

        if url in urls or (title_key and title_key in titles):
            continue

        a["url"] = url
        result.append(a)
        urls.add(url)
        if title_key:
            titles.add(title_key)

    return result


def classify(raw):
    if not isinstance(raw, dict):
        return None

    row = copy.deepcopy(raw)
    name = str(row.get("name") or "").strip()
    ident = norm(name)

    excluded = {norm(x) for x in EXCLUDE | GENERIC}
    if (
        not ident or ident in excluded
        or UNIVERSITY.search(name)
        or FOREIGN.search(name)
    ):
        return None

    if ident == "에이엠씨손해보험중개":
        row["name"] = "에이엠씨손해보험중개"
        name = row["name"]

    group = str(row.get("group") or "").lower()
    existing_sector = str(row.get("sector") or "")

    known_finance = {
        norm(x)
        for x in INSURERS | CARDS | CRYPTO
    }

    if group == "business":
        if ident not in {norm(x) for x in CRYPTO}:
            return None
        group = "finance"

    if group == "public":
        if not PUBLIC.search(name):
            return None
        row["sector"] = "공공기관"

    elif group == "finance" or ident in known_finance or FINANCE.search(name):
        group = "finance"

        if ident in {norm(x) for x in CARDS} or re.search(
            r"카드|캐피탈", name
        ):
            row["sector"] = "카드"
        elif ident in {norm(x) for x in INSURERS} or re.search(
            r"보험|손보|생보|손해사정|금융판매", name
        ):
            row["sector"] = "보험"
        elif re.search(r"증권|자산운용|투자자문", name):
            row["sector"] = "증권"
        elif "은행" in name:
            row["sector"] = "은행"
        elif re.search(r"카드|캐피탈", existing_sector):
            row["sector"] = "카드"
        elif re.search(r"보험|손보|생보", existing_sector):
            row["sector"] = "보험"
        elif re.search(r"증권|운용", existing_sector):
            row["sector"] = "증권"
        elif "은행" in existing_sector:
            row["sector"] = "은행"
        else:
            row["sector"] = "기타금융"

    elif PUBLIC.search(name):
        group = "public"
        row["sector"] = "공공기관"
    else:
        return None

    row["group"] = group
    row["articles"] = dedup_articles(row.get("articles"))
    return row


def article_urls(row):
    return {
        canonical_url(a.get("url"))
        for a in row.get("articles", [])
        if isinstance(a, dict)
    } - {""}


def story_text(row):
    titles = [
        str(a.get("title") or "")
        for a in row.get("articles", [])
        if isinstance(a, dict)
    ]
    return norm(" ".join(titles + [
        str(row.get("summary") or "")
    ]))


def days_apart(a, b):
    da = valid_date(a.get("disclosed") or a.get("occurred"))
    db = valid_date(b.get("disclosed") or b.get("occurred"))
    if not da or not db:
        return 99999
    return abs((date.fromisoformat(da) - date.fromisoformat(db)).days)


def same_incident(a, b):
    if str(a.get("id")) == str(b.get("id")):
        return True

    if norm(a.get("name")) != norm(b.get("name")):
        return False

    if article_urls(a) & article_urls(b):
        return True

    name = norm(a.get("name"))

    # Three anchored incidents:
    # old and new records of the same disclosed incident.
    if name == "현대카드":
        return (
            valid_date(a.get("disclosed")) >= "2026-12-08"
            and valid_date(b.get("disclosed")) >= "2026-12-08"
            and days_apart(a, b) <= 30
        )

    if name in ("우리은행", "sc제일은행"):
        anchor = (
            "2026-12-17"
        )
        return (
            valid_date(a.get("disclosed")) >= "2026-12-13"
            and valid_date(b.get("disclosed")) >= "2026-12-13"
            and days_apart(a, b) <= 7
        )

    # Other institutions: do not merge purely by 30-day gap.
    if not (
        a.get("auto_registered")
        or b.get("auto_registered")
    ):
        return False

    if days_apart(a, b) > 7:
        return False

    x = story_text(a)
    y = story_text(b)
    if not x or not y:
        return False

    return difflib.SequenceMatcher(None, x, y).ratio() >= 0.72


def merge(target, incoming):
    target["articles"] = dedup_articles(
        target.get("articles", [])
        + incoming.get("articles", [])
    )

    # Preserve the verified manual representative.
    if target.get("verified_seed"):
        return

    first_day = valid_date(
        target.get("disclosed") or target.get("occurred")
    )
    second_day = valid_date(
        incoming.get("disclosed") or incoming.get("occurred")
    )

    if second_day and (not first_day or second_day < first_day):
        target["disclosed"] = second_day

    for field in ("size", "cause", "affected", "impact", "summary"):
        old = str(target.get(field) or "").strip()
        new = str(incoming.get(field) or "").strip()
        if old in UNKNOWN and new not in UNKNOWN:
            target[field] = copy.deepcopy(incoming[field])

    for field in ("change_at", "change_fields"):
        if not target.get(field) and incoming.get(field):
            target[field] = copy.deepcopy(incoming[field])


def add(rows, raw):
    if not isinstance(raw, dict) or not raw.get("id"):
        return False

    if not valid_date(raw.get("disclosed") or raw.get("occurred")):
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


def recover_git(rows):
    # Only a one-time safety net when the registry is unavailable.
    # Avoid re-importing deleted Git-history records every run.
    if (DATA / "registered_incidents.json").exists():
        return

    try:
        commits = subprocess.check_output(
            ["git", "log", "-n", "40", "--format=%H", "--", "data"],
            cwd=ROOT, text=True, stderr=subprocess.DEVNULL
        ).splitlines()
    except Exception as exc:
        print("Git recovery unavailable:", exc)
        return

    for commit in commits:
        for filename in (
            "incidents.json",
            "verified_additions.json",
            "historical_incidents.json"
        ):
            try:
                content = subprocess.check_output(
                    ["git", "show", f"{commit}:data/{filename}"],
                    cwd=ROOT,
                    stderr=subprocess.DEVNULL,
                    timeout=4
                )
                obj = json.loads(content.decode("utf-8-sig"))
                for item in obj.get("incidents", []):
                    add(rows, item)
            except Exception:
                continue


def candidate_org(item):
    title = str(item.get("title") or "")
    if UNIVERSITY.search(title) or FOREIGN.search(title):
        return None
    if not EVENT.search(title) or NON_EVENT.search(title):
        return None

    special = [
        "현대카드", "우리은행", "SC제일은행",
        "삼성화재", "현대해상", "한화생명",
        "미래에셋생명", "신한라이프"
    ]

    for name in special:
        if norm(name) in norm(title):
            return name

    mentioned = item.get("mentioned_organizations") or []
    for org in mentioned:
        if not isinstance(org, dict):
            continue
        name = str(org.get("name") or "")
        if name and norm(name) in norm(title):
            if classify({
                "id": "check",
                "name": name,
                "group": "unknown",
                "disclosed": "2026-12-17"
            }):
                return name

    # No generic-name fallback: prevent "저축은행" incidents.
    return None


def ingest_news(rows):
    path = DATA / "review_queue.json"
    if not path.is_file():
        return

    obj = json.loads(path.read_text(encoding="utf-8-sig"))
    reviews = obj.get("reviews", []) if isinstance(obj, dict) else []
    created, linked = 0, 0

    for review in reviews:
        if not isinstance(review, dict):
            continue

        when = valid_date(review.get("published"))
        link = canonical_url(review.get("url"))
        name = candidate_org(review)

        if not (when and link and name):
            continue

        org = classify({
            "id": "temporary",
            "name": name,
            "disclosed": when,
            "group": "unknown"
        })
        if org is None:
            continue

        item = {
            "id": "news-" + hashlib.sha256(
                (norm(name) + "|" + link).encode()
            ).hexdigest()[:16],
            "name": name,
            "group": org["group"],
            "sector": org["sector"],
            "disclosed": when,
            "updated": when,
            "size": "알 수 없음",
            "cause": "알 수 없음",
            "summary": "언론기사 기반 자동 등록, 상세 검증 전",
            "status": "자동 등록 · 상세 미검증",
            "auto_registered": True,
            "articles": [{
                "publisher": review.get("publisher") or "언론",
                "title": review.get("title") or "",
                "date": when,
                "url": link
            }]
        }

        if add(rows, item):
            created += 1
        else:
            linked += 1

    print("News registered:", created, "merged:", linked)


def main():
    if not (ROOT / "index.html").exists():
        raise RuntimeError("index.html not found")

    manual = DATA / "manual_confirmed_incidents.json"
    if not manual.exists():
        raise RuntimeError("manual_confirmed_incidents.json not found")

    rows = []

    # Manual anchors always load first.
    for filename in SOURCE_FILES:
        obj = load_json(DATA / filename)
        if obj:
            for item in obj["incidents"]:
                add(rows, item)

    # Recover currently published cases.
    previous = published("incidents.json")
    if isinstance(previous, dict):
        for item in previous.get("incidents", []):
            add(rows, item)

    recover_git(rows)
    ingest_news(rows)

    # Final normalization and per-case article deduplication.
    output = []
    for item in rows:
        clean = classify(item)
        if clean:
            output.append(clean)

    rows = sorted(
        output,
        key=lambda x: (
            x.get("disclosed") or "",
            x.get("updated") or ""
        ),
        reverse=True
    )

    for name, expected_sector in (
        ("현대카드", "카드"),
        ("우리은행", "은행"),
        ("SC제일은행", "은행")
    ):
        selected = [
            r for r in rows if norm(r["name"]) == norm(name)
        ]
        if len(selected) != 1:
            raise RuntimeError(
                f"{name}: expected exactly one record, got {len(selected)}"
            )
        if selected[0]["sector"] != expected_sector:
            raise RuntimeError(
                f"{name}: incorrect sector"
            )

    hyundai = next(
        r for r in rows if norm(r["name"]) == "현대카드"
    )
    if hyundai["disclosed"] != "2026-12-08":
        raise RuntimeError("Hyundai Card first date changed")

    built_at = datetime.now(KST).isoformat(
        timespec="seconds"
    )

    # Preserve prior UPDATE indicators without inventing changes.
    prior_state = published("incident_state.json")
    states_before = (
        prior_state.get("incidents", {})
        if isinstance(prior_state, dict)
        else {}
    )

    states = {}
    for row in rows:
        key = str(row["id"])
        old = states_before.get(key, {})
        if not isinstance(old, dict):
            old = {}

        if not row.get("change_at"):
            row["change_at"] = old.get("change_at")
            row["change_fields"] = old.get("change_fields", [])

        states[key] = {
            "fields": {
                x: str(row.get(x) or "") for x in TRACKED
            },
            "change_at": row.get("change_at"),
            "change_fields": row.get("change_fields", [])
        }

    # Persist corrected registry.
    save_json(
        DATA / "registered_incidents.json",
        {
            "version": 9,
            "built_at": built_at,
            "incidents": rows
        }
    )

    # Build GitHub Pages.
    if SITE.exists():
        shutil.rmtree(SITE)

    (SITE / "data").mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "index.html", SITE / "index.html")
    (SITE / ".nojekyll").write_text("", encoding="utf-8")

    base = load_json(DATA / "incidents.json") or {}
    meta = copy.deepcopy(base.get("meta") or {})
    meta["built_at"] = built_at

    save_json(
        SITE / "data/incidents.json",
        {"meta": meta, "incidents": rows}
    )

    save_json(
        SITE / "data/incident_state.json",
        {
            "version": 9,
            "built_at": built_at,
            "incidents": states
        }
    )

    print("Total:", len(rows))
    print("Sectors:", dict(Counter(
        r["sector"] for r in rows
    )))
    print("Articles:", sum(
        len(r.get("articles", [])) for r in rows
    ))
    print("Build:", built_at)


if __name__ == "__main__":
    main()
