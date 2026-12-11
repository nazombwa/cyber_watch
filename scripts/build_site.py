
#!/usr/bin/env python3
import json
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
DEST = ROOT / "_site"
START = "2026-10-01"

INCIDENT = re.compile(
    r"해킹|침해사고|사이버.?공격|정보.?유출|개인정보.?유출|"
    r"유출.?확인|랜섬웨어|비인가.?접근|비정상.?접근|"
    r"정보.?탈취|서버.?침입|계정.?탈취|데이터.?탈취"
)
EXCLUDE = re.compile(
    r"예방|훈련|모의해킹|세미나|컨퍼런스|좌담회|기고|"
    r"칼럼|동향|보안 솔루션|보안 강화|대응 전략|수상|"
    r"주의보|예측|공모전|제품 출시|인터뷰|"
    r"투자 분야|가이드라인|교육|경진대회"
)
OVERSEAS = re.compile(
    r"일본|미국|영국|프랑스|중국|인도|싱가포르|"
    r"베트남|러시아|독일|호주|태국|대만|해외|"
    r"라쿠텐|마넥스|SBI"
)
FINANCE = re.compile(
    r"은행|증권|보험|손보|카드|캐피탈|전자금융|"
    r"페이코|결제|PG사|온투|투자|금융|예탁결제"
)
PUBLIC = re.compile(
    r"정부|지자체|시청|구청|공단|공사|공공기관|"
    r"교육청|대학교|한전|한국전력"
)

def load(name, default):
    path = DATA / name
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))

def classify(item):
    title = item.get("title", "")
    scope = item.get("scope", "")

    if scope == "보험업권 검토":
        return "보험"
    if scope == "금융권 검토":
        return "기타금융"
    if scope == "공공기관 검토":
        return "공공기관"

    if FINANCE.search(title):
        return "기타금융"
    if PUBLIC.search(title):
        return "공공기관"
    return "일반기업"

def main():
    if DEST.exists():
        shutil.rmtree(DEST)

    (DEST / "data").mkdir(parents=True)

    shutil.copy2(
        ROOT / "index.html",
        DEST / "index.html"
    )

    approved = load("incidents.json", {"incidents": []})
    (DEST / "data/incidents.json").write_text(
        json.dumps(approved, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    raw = load("review_queue.json", {"reviews": []})
    rows = []
    seen = set()

    for item in raw.get("reviews", []):
        title = str(item.get("title", "")).strip()
        published = str(item.get("published", ""))[:10]
        url = str(item.get("url", ""))

        if not title or published < START:
            continue
        if not url.startswith(("https://", "http://")):
            continue
        if not INCIDENT.search(title):
            continue
        if EXCLUDE.search(title):
            continue
        if OVERSEAS.search(title):
            continue

        key = re.sub(
            r"\s+|[-\[\]·.,…“”\"']",
            "",
            title.lower()
        )
        key = key.replace("보안뉴스", "")
        key = key.replace("데일리시큐", "")

        if key in seen:
            continue
        seen.add(key)

        rows.append({
            "id": item.get("candidate_id", ""),
            "published": published,
            "publisher": item.get("publisher", ""),
            "title": title,
            "url": url,
            "category": classify(item),
            "review_status": "미검증 기사 후보"
        })

    rows.sort(
        key=lambda x: (x["published"], x["title"]),
        reverse=True
    )

    result = {
        "meta": {
            "since": START,
            "total_reviewed_articles": len(
                raw.get("reviews", [])
            ),
            "candidate_articles": len(rows),
            "notice": "자동선별 기사 후보. 사고 여부 미검증."
        },
        "candidates": rows
    }

    (DEST / "data/incident_candidates.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    status = load("collection_status.json", {})
    public_status = {
        "last_attempt": status.get("last_attempt"),
        "last_success": status.get("last_success"),
        "successes": status.get("successes", 0),
        "candidates_added": status.get("candidates_added", 0),
        "feed_error_count": len(status.get("failures", []))
    }

    (DEST / "data/collection_status.json").write_text(
        json.dumps(
            public_status,
            ensure_ascii=False,
            indent=2
        ),
        encoding="utf-8"
    )

    (DEST / ".nojekyll").write_text("", encoding="utf-8")

    print(
        f"Published {len(approved.get('incidents', []))} "
        f"registered incidents and {len(rows)} "
        f"unverified article candidates."
    )

if __name__ == "__main__":
    main()
