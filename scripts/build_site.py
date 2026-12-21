
#!/usr/bin/env python3
"""Cyber Watch: durable incident registry and verified publisher links."""
import copy
import hashlib
import json
import re
import shutil
import urllib.parse
import urllib.request
from collections import Counter
from datetime import date, datetime, timedelta
from pathlib import Path
from html.parser import HTMLParser
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
SITE = ROOT / "_site"
REGISTRY = DATA / "registered_incidents.json"
KST = ZoneInfo("Asia/Seoul")
START = date(2026, 10, 1)

SOURCES = (
    "manual_confirmed_incidents.json",
    "registered_incidents.json",
    "incidents.json",
    "historical_incidents.json",
    "verified_additions.json",
)

REMOTE_BASE = "https://nazombwa.github.io/cyber_watch/data/"
TRACKED = ("size", "cause", "affected", "impact")

# Recheck only recent unverified incidents.
RECHECK_DAYS = 7
RECHECK_MAX_ARTICLES = 3
TRUSTED_ARTICLE_DOMAINS = (
    "boannews.com",
    "dailysecu.com",
    "news1.kr",
)

UNKNOWN = {
    "", "알 수 없음", "미확인",
    "불명", "확인 중", "조사 중", "해당 없음",
}

ALIASES = {
    "국민은행": "KB국민은행",
    "kb국민은행": "KB국민은행",
    "수협은행": "Sh수협은행",
    "sh수협은행": "Sh수협은행",
    "sc은행": "SC제일은행",
    "스탠다드차타드은행": "SC제일은행",
    "에이엠씨손해보험": "에이엠씨손해보험중개",
    "국민건강보험": "국민건강보험공단",
    "상호저축은행중앙회": "저축은행중앙회",
}

EXCLUDED = {
    "메타엠", "metam",
    "롯데온", "lotteon",
    "soop", "숲",
    "웅진프리드라이프",
    "풀무원", "기아샵",
    "강남언니", "은행증권",
}

GENERIC = {
    "저축은행", "은행",
    "보험사", "보험회사",
    "증권사", "카드사",
    "금융사", "금융회사",
    "금융권", "공공기관",
    "정부기관", "캐피탈사",
    "가상자산거래소", "거래소",
}

INSURERS = {
    "삼성화재", "현대해상",
    "한화생명", "교보생명",
    "미래에셋생명", "메트라이프",
    "AIA생명", "ABL생명",
    "신한라이프", "동양생명",
    "라이나생명", "흥국화재",
    "흥국생명", "푸본현대생명",
    "NH농협생명",
    "에이엠씨손해보험중개",
}

CARDS = {
    "현대카드", "신한카드",
    "삼성카드", "KB국민카드",
    "롯데카드", "하나카드",
    "우리카드", "BC카드",
    "비씨카드", "NH농협카드",
}

CRYPTO = {
    "빗썸", "업비트",
    "코인원", "코빗", "고팍스",
}

FINANCE_INSTITUTIONS = {
    "저축은행중앙회",
    "새마을금고중앙회",
    "금융투자협회",
    "금융보안원",
    "생명보험협회",
    "손해보험협회",
    "은행연합회",
    "여신금융협회",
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
    r"은행|증권|보험|손보|생보|카드|"
    r"캐피탈|금융판매|손해사정|"
    r"자산운용|투자자문|금융보안원|"
    r"금융투자협회|금융결제원|"
    r"예탁결제원|금융감독원|"
    r"금융위원회|전자금융|"
    r"페이먼츠|결제대행|"
    r"저축은행중앙회|금융협회|금융중앙회"
)

PUBLIC = re.compile(
    r"교육청|시청|구청|군청|도청|"
    r"행정안전부|한국전력|"
    r"한국인터넷진흥원|한국조폐공사|"
    r"한국도로공사|한국가스공사|"
    r"한국수자원공사|국민연금공단|"
    r"국민건강보험공단|정보공개포털"
)

EVENT = re.compile(
    r"유출|탈취|해킹|랜섬웨어|"
    r"침해사고|비인가\s*접근|불법\s*접근"
)

NOT_EVENT = re.compile(
    r"모의해킹|훈련|취약점|세미나|"
    r"가이드|칼럼|백서|예방수칙|"
    r"주의보|유출\s*없|유출되지"
)

RECAP = re.compile(
    r"과거|지난해|작년|재조명|재발|"
    r"반면교사|되짚|돌아보|비교|"
    r"타산지석|[①②③④⑤]|"
    r"1년\s*만|사태\s*1년"
)

COMPOSITE = re.compile(
    r"[·ㆍ•/／＆&+]|\s(?:및|와|과)\s"
)

AUTO_ID = re.compile(
    r"^(news-|news-auto-)"
)


# ----------------------------------
# General utilities
# ----------------------------------

def key(value):
    return re.sub(
        r"[^0-9a-z가-힣]",
        "",
        str(value or "").casefold()
    )


def name_of(name):
    text = str(name or "").strip()
    return ALIASES.get(key(text), text)


def org_key(name):
    return key(name_of(name))


def valid_day(value):
    try:
        d = date.fromisoformat(
            str(value or "")[:10]
        )
    except ValueError:
        return ""

    today = datetime.now(KST).date()

    return (
        d.isoformat()
        if START <= d <= today
        else ""
    )


def read_json(path):
    if not path.is_file():
        return None

    data = json.loads(
        path.read_text(encoding="utf-8-sig")
    )

    if (
        not isinstance(data, dict)
        or not isinstance(data.get("incidents"), list)
    ):
        raise ValueError(
            f"Invalid incidents array: {path}"
        )

    return data


def write_json(path, data):
    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    path.write_text(
        json.dumps(
            data,
            ensure_ascii=False,
            indent=2
        ) + "\n",
        encoding="utf-8"
    )


def remote(filename):
    try:
        req = urllib.request.Request(
            REMOTE_BASE + filename,
            headers={
                "User-Agent": "CyberWatch/16",
                "Cache-Control": "no-cache",
            },
        )

        with urllib.request.urlopen(
            req,
            timeout=7
        ) as response:
            return json.load(response)

    except Exception as exc:
        print(
            "Prior published file unavailable:",
            filename,
            str(exc)[:100]
        )
        return None


# ----------------------------------
# Article links and deduplication
# ----------------------------------

def publisher_link(url):
    """Accept direct article URLs, not aggregator links."""

    text = str(url or "").strip()

    try:
        parsed = urllib.parse.urlsplit(text)

        host = (
            parsed.hostname or ""
        ).lower().removeprefix("www.")

        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not host
        ):
            return ""

        if host in {
            "news.google.com",
            "news.google.co.kr",
            "google.com",
            "naver.me",
        }:
            return ""

        if (
            host.endswith(".google.com")
            or host.endswith(".google.co.kr")
        ):
            return ""

        return text

    except ValueError:
        return ""


def url_identity(url):
    """
    Normalized comparison key only.
    Do not replace the original article URL.
    """

    text = publisher_link(url)

    if not text:
        return ""

    p = urllib.parse.urlsplit(text)

    host = (
        p.hostname.lower()
        .removeprefix("www.")
    )

    path = re.sub(
        r"/+",
        "/",
        urllib.parse.unquote(p.path)
    ).rstrip("/") or "/"

    tracking = {
        "utm_source", "utm_medium",
        "utm_campaign", "utm_term",
        "utm_content", "fbclid",
        "gclid", "ref", "source",
        "from", "input",
    }

    params = [
        (k.lower(), v)
        for k, v in urllib.parse.parse_qsl(
            p.query,
            keep_blank_values=True
        )
        if k.lower() not in tracking
    ]

    return (
        host + path + "?"
        + urllib.parse.urlencode(
            sorted(params)
        )
    )


def article_identity(article):
    publisher = key(
        article.get("publisher")
        or article.get("source")
    )

    title = str(
        article.get("title") or ""
    )

    title = re.sub(
        r"\s*[-|]\s*"
        r"(?:보안뉴스|데일리시큐|이데일리|"
        r"연합뉴스|파이낸셜뉴스)\s*$",
        "",
        title
    )

    title = re.sub(
        r"^\s*\[(?:단독|속보|종합)\]\s*",
        "",
        title
    )

    normalized = key(title)

    return (
        (publisher, normalized)
        if publisher and len(normalized) >= 14
        else None
    )


def dedup_articles(articles):
    result = []
    used_urls = set()
    used_titles = set()

    for source in articles or []:
        if not isinstance(source, dict):
            continue

        publisher = str(
            source.get("publisher")
            or source.get("source")
            or ""
        )

        if (
            "구글뉴스" in publisher
            or key(publisher) in {
                "googlenews",
                "구글뉴스검색",
            }
        ):
            continue

        original = publisher_link(
            source.get("url")
        )

        normalized = url_identity(original)

        if not normalized:
            continue

        title_id = article_identity(source)

        if normalized in used_urls:
            continue

        if (
            title_id
            and title_id in used_titles
        ):
            continue

        article = copy.deepcopy(source)
        article["url"] = original

        result.append(article)
        used_urls.add(normalized)

        if title_id:
            used_titles.add(title_id)

    return result


def article_links(row):
    return {
        url_identity(a.get("url"))
        for a in row.get("articles", []) or []
        if isinstance(a, dict)
    } - {""}


# ----------------------------------
# Institution classification
# ----------------------------------

def category(name, old=""):
    ident = org_key(name)

    if ident in {
        org_key(x)
        for x in FINANCE_INSTITUTIONS
    }:
        return "기타금융"

    if (
        ident in {
            org_key(x) for x in CARDS
        }
        or re.search(r"카드|캐피탈", name)
    ):
        return "카드"

    if (
        ident in {
            org_key(x) for x in INSURERS
        }
        or re.search(
            r"보험|손보|생보|금융판매|손해사정",
            name
        )
    ):
        return "보험"

    if re.search(
        r"증권|자산운용|투자자문",
        name
    ):
        return "증권"

    if "은행" in name:
        return "은행"

    for label, pattern in (
        ("카드", r"카드|캐피탈"),
        ("보험", r"보험|손보|생보"),
        ("증권", r"증권|운용"),
        ("은행", r"은행"),
    ):
        if re.search(pattern, old):
            return label

    return "기타금융"


def classify(raw):
    if not isinstance(raw, dict):
        return None

    row = copy.deepcopy(raw)
    name = name_of(row.get("name"))
    ident = org_key(name)

    if (
        not ident
        or ident in {
            org_key(x)
            for x in EXCLUDED | GENERIC
        }
        or COMPOSITE.search(name)
        or UNIVERSITY.search(name)
        or FOREIGN.search(name)
    ):
        return None

    group = str(
        row.get("group") or ""
    ).lower()

    public = bool(PUBLIC.search(name))

    finance = (
        bool(FINANCE.search(name))
        or ident in {
            org_key(x)
            for x in (
                INSURERS
                | CARDS
                | CRYPTO
                | FINANCE_INSTITUTIONS
            )
        }
    )

    if ident == org_key(
        "국민건강보험공단"
    ):
        group = "public"

    elif group == "business":
        if ident not in {
            org_key(x) for x in CRYPTO
        }:
            return None

        group = "finance"

    elif group == "public":
        if not public:
            return None

    elif group == "finance":
        pass

    elif finance:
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
        else category(
            name,
            str(row.get("sector") or "")
        )
    )

    row["articles"] = dedup_articles(
        row.get("articles")
    )

    is_auto = (
        row.get("auto_registered")
        or AUTO_ID.match(
            str(row.get("id") or "")
        )
    )

    if not row["articles"] and is_auto:
        return None

    return row


# ----------------------------------
# Incident identity and merging
# ----------------------------------

def disclosed(row):
    return valid_day(
        row.get("disclosed")
        or row.get("occurred")
    )


def wrong_auto(row):
    is_auto = (
        row.get("auto_registered")
        or AUTO_ID.match(
            str(row.get("id") or "")
        )
    )

    if not is_auto:
        return False

    who = org_key(row.get("name"))
    d = disclosed(row)

    return (
        (
            who == org_key("롯데카드")
            and d in {
                "2026-12-15",
                "2026-12-16",
                "2026-12-18",
            }
        )
        or (
            who in {
                org_key("한투저축은행"),
                org_key("예가람저축은행"),
                org_key("한투·예가람저축은행"),
            }
            and d == "2026-12-17"
        )
    )


def same_incident(a, b):
    if str(a.get("id")) == str(
        b.get("id")
    ):
        return True

    if org_key(
        a.get("name")
    ) != org_key(
        b.get("name")
    ):
        return False

    if (
        a.get("incident_key")
        and a.get("incident_key")
        == b.get("incident_key")
    ):
        return True

    if article_links(a) & article_links(b):
        return True

    da = disclosed(a)
    db = disclosed(b)

    if not da or not db:
        return False

    name = org_key(a.get("name"))

    if name == org_key("현대카드"):
        return (
            "2026-12-08" <= da <= "2026-12-17"
            and "2026-12-08" <= db <= "2026-12-17"
        )

    if name == org_key("저축은행중앙회"):
        return (
            "2026-12-18" <= da <= "2026-12-19"
            and "2026-12-18" <= db <= "2026-12-19"
        )

    if name == org_key("빗썸"):
        return (
            "2026-10-01" <= da <= "2026-11-30"
            and "2026-10-01" <= db <= "2026-11-30"
        )

    if da != db:
        return False

    if (
        a.get("auto_registered")
        or b.get("auto_registered")
        or AUTO_ID.match(
            str(a.get("id"))
        )
        or AUTO_ID.match(
            str(b.get("id"))
        )
    ):
        return True

    cause_a = key(a.get("cause"))
    cause_b = key(b.get("cause"))

    return bool(
        cause_a and cause_a == cause_b
    )


def quality(row):
    result = (
        100 if row.get("verified_seed")
        else 0
    )

    if (
        not row.get("auto_registered")
        and not AUTO_ID.match(
            str(row.get("id"))
        )
    ):
        result += 40

    for field in (
        "summary",
        "cause",
        "size",
        "affected",
        "impact",
    ):
        text = str(
            row.get(field) or ""
        ).strip()

        if (
            text not in UNKNOWN
            and "자동 등록" not in text
            and "검증 전" not in text
        ):
            result += min(len(text), 150) / 10

    return result


def merge(target, incoming):
    target["articles"] = dedup_articles(
        (target.get("articles") or [])
        + (incoming.get("articles") or [])
    )

    days = [
        d
        for d in (
            disclosed(target),
            disclosed(incoming)
        )
        if d
    ]

    if days:
        target["disclosed"] = min(days)

    for field in (
        "summary",
        "cause",
        "size",
        "affected",
        "impact",
        "status",
    ):
        old = str(
            target.get(field) or ""
        ).strip()

        new = str(
            incoming.get(field) or ""
        ).strip()

        if (
            old in UNKNOWN
            and new not in UNKNOWN
        ):
            target[field] = copy.deepcopy(
                incoming[field]
            )

    if (
        not target.get("change_at")
        and incoming.get("change_at")
    ):
        target["change_at"] = (
            incoming["change_at"]
        )

        target["change_fields"] = copy.deepcopy(
            incoming.get("change_fields") or []
        )


def add(rows, raw):
    if (
        not isinstance(raw, dict)
        or not raw.get("id")
        or not disclosed(raw)
    ):
        return False

    item = classify(raw)

    if item is None or wrong_auto(item):
        return False

    for i, current in enumerate(rows):
        if same_incident(current, item):

            if (
                quality(item) > quality(current)
                and not current.get("verified_seed")
            ):
                merge(item, current)
                rows[i] = item

            else:
                merge(current, item)

            return False

    rows.append(item)
    return True


# ----------------------------------
# Previously established incidents
# ----------------------------------

def manual_seeds():
    return [
        {
            "id": "manual-hyundaicard-20261208",
            "name": "현대카드",
            "group": "finance",
            "sector": "카드",
            "disclosed": "2026-12-08",
            "size": (
                "가맹점주 개인정보 "
                "약 80만 건 유출 정황"
            ),
            "summary": (
                "2026년 12월 8일 공개된 "
                "개인정보 유출 정황."
            ),
            "verified_seed": True,
            "articles": [
                {
                    "publisher": "연합뉴스",
                    "date": "2026-12-08",
                    "title": (
                        "현대카드 가맹점주 "
                        "개인정보 유출 정황"
                    ),
                    "url": (
                        "https://www.yna.co.kr/view/"
                        "AKR20261208178900002"
                    ),
                }
            ],
        },
        {
            "id": "manual-wooribank-20261217",
            "name": "우리은행",
            "group": "finance",
            "sector": "은행",
            "disclosed": "2026-12-17",
            "size": (
                "14,175건"
                "(기사 보도 기준, 재확인 필요)"
            ),
            "summary": (
                "외부 제휴서비스 신청 시스템 "
                "관련 개인정보 유출 보도."
            ),
            "verified_seed": True,
            "articles": [
                {
                    "publisher": "뉴스핌",
                    "date": "2026-12-17",
                    "title": (
                        "우리은행 개인정보 유출 보도"
                    ),
                    "url": (
                        "https://www.newspim.com/news/"
                        "view/20261217000836"
                    ),
                }
            ],
        },
        {
            "id": "manual-scbank-20261217",
            "name": "SC제일은행",
            "group": "finance",
            "sector": "은행",
            "disclosed": "2026-12-17",
            "size": "고객 236명",
            "summary": (
                "인터넷뱅킹 부가서비스 "
                "비정상적 조회에 따른 "
                "고객정보 유출 보도."
            ),
            "verified_seed": True,
            "articles": [
                {
                    "publisher": "파이낸셜뉴스",
                    "date": "2026-12-17",
                    "title": (
                        "SC제일은행 고객 "
                        "236명 정보유출"
                    ),
                    "url": (
                        "https://www.fnnews.com/news/"
                        "202612171313337653"
                    ),
                }
            ],
        },
    ]


def savings_center_seed():
    """December 18 disclosure; affected count is unknown."""

    return {
        "id": "manual-savings-bank-federation-20261218",
        "incident_key": (
            "savings-bank-federation-"
            "ad-review-20261128"
        ),
        "name": "저축은행중앙회",
        "group": "finance",
        "sector": "기타금융",
        "occurred": "2026-11-28",
        "disclosed": "2026-12-18",
        "updated": "2026-12-18",
        "size": "알 수 없음",
        "affected": (
            "광고심의시스템 이용 "
            "회원사 임직원"
        ),
        "cause": (
            "광고심의시스템 회원 계정 "
            "탈취 및 비인가 접속"
        ),
        "summary": (
            "2026년 11월 28일 광고심의시스템 침해. "
            "12월 18일 회원사에 개인정보 유출 사실을 통지. "
            "유출 항목은 소속 저축은행명, 성명, 부서명, "
            "직함, 아이디, 이메일 및 전화번호 등이며 "
            "피해 인원은 조사 중."
        ),
        "status": (
            "유출 사실 보도 확인 · "
            "피해 규모 조사 중"
        ),
        "verified_seed": True,
        "articles": [
            {
                "publisher": "뉴스1",
                "title": (
                    "저축은행중앙회 광고심의시스템도 "
                    "해킹…유출 규모 조사 중"
                ),
                "date": "2026-12-18",
                "url": (
                    "https://www.news1.kr/finance/"
                    "general-finance/6392107"
                ),
            },
            {
                "publisher": "데일리시큐",
                "title": (
                    "저축은행중앙회 광고심의시스템 "
                    "해킹…회원사 임직원 개인정보 유출"
                ),
                "date": "2026-12-19",
                "url": (
                    "https://www.dailysecu.com/news/"
                    "articleView.html?idxno=210356"
                ),
            },
        ],
    }


# ----------------------------------
# Automatic news registration
# ----------------------------------

def news_subject(news):
    title = str(
        news.get("title") or ""
    ).strip()

    head = re.sub(
        r"^(?:\[[^]]+\]\s*)+",
        "",
        title
    )

    if (
        not EVENT.search(head)
        or NOT_EVENT.search(head)
        or RECAP.search(head)
        or FOREIGN.search(head)
        or UNIVERSITY.search(head)
    ):
        return None

    prefix = re.split(
        r"[.…!?]|\s[-—]\s",
        head,
        maxsplit=1
    )[0].strip()

    if re.match(
        r"^(금융권|금융사|은행권|"
        r"금융회사|개인정보|해킹)",
        prefix
    ):
        return None

    opening = re.split(
        r"\s(?:해킹|침해|유출|고객정보|"
        r"개인정보|정보유출|사고)",
        prefix,
        maxsplit=1
    )[0]

    if COMPOSITE.search(opening):
        return None

    known = sorted(
        INSURERS
        | CARDS
        | CRYPTO
        | FINANCE_INSTITUTIONS
        | {
            "글로벌금융판매",
            "KB국민은행",
            "국민은행",
            "Sh수협은행",
            "수협은행",
            "SC제일은행",
            "우리은행",
            "국민건강보험공단",
            "한양증권",
        },
        key=len,
        reverse=True
    )

    for name in known:
        if prefix.startswith(name):
            remain = prefix[len(name):]

            if (
                not remain
                or not re.match(
                    r"[가-힣A-Za-z0-9]",
                    remain
                )
            ):
                return name_of(name)

    match = re.match(
        r"^([가-힣A-Za-z0-9]{2,32}?"
        r"(?:저축은행|은행|증권|"
        r"손해보험|생명보험|보험중개|"
        r"보험|카드|캐피탈|금융판매))"
        r"(?=\s|[,·…“\"'‘’]|$)",
        prefix
    )

    return (
        name_of(match.group(1))
        if match
        else None
    )


def ingest(rows):
    path = DATA / "review_queue.json"

    if not path.exists():
        return

    queue = json.loads(
        path.read_text(
            encoding="utf-8-sig"
        )
    )

    reviews = (
        queue.get("reviews", [])
        if isinstance(queue, dict)
        else []
    )

    added = 0

    for review in sorted(
        (
            r for r in reviews
            if isinstance(r, dict)
        ),
        key=lambda r: str(
            r.get("published") or ""
        )
    ):
        when = valid_day(
            review.get("published")
        )

        url = publisher_link(
            review.get("url")
        )

        if not when or not url:
            continue

        if "구글뉴스" in str(
            review.get("publisher") or ""
        ):
            continue

        name = news_subject(review)

        if not name:
            continue

        kind = classify({
            "name": name,
            "group": "unknown",
        })

        if not kind:
            continue

        uid = hashlib.sha256(
            (
                org_key(name)
                + "|"
                + url_identity(url)
            ).encode()
        ).hexdigest()[:16]

        candidate = {
            "id": "news-" + uid,
            "name": name,
            "group": kind["group"],
            "sector": kind["sector"],
            "disclosed": when,
            "updated": when,
            "size": "알 수 없음",
            "cause": "알 수 없음",
            "summary": (
                "기사 제목 기반 자동 등록. "
                "세부 사실 확인 전."
            ),
            "status": (
                "자동 등록 · 상세 미검증"
            ),
            "auto_registered": True,
            "articles": [
                {
                    "publisher": (
                        review.get("publisher")
                        or "언론"
                    ),
                    "title": (
                        review.get("title") or ""
                    ),
                    "date": when,
                    "url": url,
                }
            ],
        }

        existing = [
            r for r in rows
            if org_key(
                r.get("name")
            ) == org_key(name)
        ]

        if existing and not any(
            same_incident(r, candidate)
            for r in existing
        ):
            print(
                "Manual review needed:",
                name,
                str(
                    review.get("title") or ""
                )[:90]
            )
            continue

        added += int(
            add(rows, candidate)
        )

    print(
        "Automatically added incident records:",
        added
    )


# ----------------------------------
# Recent unverified article recheck
# ----------------------------------

class ArticleHTMLParser(HTMLParser):
    """Extract article text and metadata."""

    def __init__(self):
        super().__init__(
            convert_charrefs=True
        )

        self.meta = []
        self.text = []
        self.capture = []
        self.ignored = 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)

        if tag in {
            "script", "style", "nav", "footer"
        }:
            self.ignored += 1

        if tag == "meta":
            prop = (
                attrs.get("property")
                or attrs.get("name")
                or ""
            ).lower()

            if prop in {
                "description",
                "og:description",
                "twitter:description",
            }:
                self.meta.append(
                    attrs.get("content", "")
                )

        if tag in {
            "article", "section", "div"
        }:
            identifier = (
                attrs.get("id", "")
                + " "
                + attrs.get("class", "")
            ).lower()

            is_content = (
                tag == "article"
                or any(
                    x in identifier
                    for x in (
                        "article-body",
                        "articlebody",
                        "article_view",
                        "article-view",
                        "article_txt",
                        "view_content",
                        "view-content",
                        "news_content",
                        "news-content",
                        "articlecontent",
                        "article_content",
                        "article-content",
                    )
                )
            )

            self.capture.append(
                is_content or any(
                    self.capture
                )
            )

        if (
            tag in {"p", "br"}
            and self.capture
            and self.capture[-1]
            and not self.ignored
        ):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in {
            "script", "style", "nav", "footer"
        }:
            self.ignored = max(
                0,
                self.ignored - 1
            )

        if (
            tag in {
                "article", "section", "div"
            }
            and self.capture
        ):
            self.capture.pop()

        if (
            tag in {"p", "br"}
            and self.capture
            and self.capture[-1]
            and not self.ignored
        ):
            self.text.append("\n")

    def handle_data(self, data):
        if (
            self.capture
            and self.capture[-1]
            and not self.ignored
        ):
            self.text.append(data)


def permitted_article_url(url):
    url = publisher_link(url)

    if not url:
        return False

    try:
        host = (
            urllib.parse.urlsplit(url).hostname
            or ""
        ).lower()

        return any(
            host == domain
            or host.endswith("." + domain)
            for domain in TRUSTED_ARTICLE_DOMAINS
        )

    except ValueError:
        return False


def fetch_article_text(url):
    """
    Fetch bounded article HTML.
    Restrict redirects to known news domains.
    """

    if not permitted_article_url(url):
        return ""

    try:
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": (
                    "Mozilla/5.0 "
                    "(compatible; CyberWatchBot/1.0)"
                ),
                "Accept": (
                    "text/html,"
                    "application/xhtml+xml"
                ),
            }
        )

        with urllib.request.urlopen(
            request,
            timeout=7
        ) as response:
            if not permitted_article_url(
                response.geturl()
            ):
                return ""

            raw = response.read(500_000)

            charset = (
                response.headers.get_content_charset()
                or "utf-8"
            )

        html = raw.decode(
            charset,
            errors="replace"
        )

        parser = ArticleHTMLParser()
        parser.feed(html)

        body = " ".join(
            " ".join(parser.text).split()
        )[:15_000]

        description = " ".join(
            " ".join(parser.meta).split()
        )[:1000]

        if len(body) < 180:
            return ""

        return (
            description + " " + body
        ).strip()

    except Exception as exc:
        print(
            "Article fetch skipped:",
            str(exc)[:110]
        )

        return ""


def is_unverified(row):
    summary = str(
        row.get("summary") or ""
    )

    status = str(
        row.get("status") or ""
    )

    return (
        "세부 사실 확인 전" in summary
        or "세부 사실 확인전" in summary
        or "상세 미검증" in status
    )


def recent_for_recheck(row, today):
    value = disclosed(row)

    if (
        not value
        or not is_unverified(row)
    ):
        return False

    age = (
        today - date.fromisoformat(value)
    ).days

    return (
        0 <= age <= RECHECK_DAYS
    )


def evidence_facts(text, name):
    """
    Strict evidence extraction.
    No guessed numbers or causes.
    """

    namekey = org_key(name)

    if namekey not in key(
        text[:2000]
    ):
        return {}

    sentences = [
        x.strip()
        for x in re.split(
            r"[.!?。\n]",
            text
        )
        if len(x.strip()) >= 15
    ]

    personal = {
        "성명": r"성명|이름",
        "고객 ID": (
            r"고객\s*(?:아이디|ID)|"
            r"이용자\s*ID"
        ),
        "계좌번호": r"계좌\s*번호",
        "통장 비밀번호": r"통장\s*비밀번호",
        "이메일": r"이메일|전자우편",
        "전화번호": (
            r"전화번호|휴대전화번호|연락처"
        ),
        "주민등록번호": r"주민등록번호",
        "주소": r"주소",
    }

    details = []

    for sentence in sentences:
        if not re.search(
            r"유출|노출|탈취|"
            r"유출된\s*정보|유출\s*항목",
            sentence
        ):
            continue

        if re.search(
            r"유출되지|유출\s*없|"
            r"유출한\s*적\s*없|"
            r"유출\s*가능성\s*없",
            sentence
        ):
            continue

        hits = [
            label
            for label, pattern in personal.items()
            if re.search(
                pattern,
                sentence,
                re.I
            )
        ]

        for hit in hits:
            if hit not in details:
                details.append(hit)

    if not details:
        return {}

    return {
        "impact": (
            "기사에서 언급된 유출 정보 항목: "
            + ", ".join(details[:7])
        ),
        "summary": (
            "개인정보 유출 보도 확인. "
            "유출 정보 항목: "
            + ", ".join(details[:7])
            + ". 피해 규모와 경위는 별도 확인 필요."
        ),
    }


def recheck_recent_unverified(rows):
    today = datetime.now(KST).date()

    checked = 0
    updated = 0

    for row in rows:
        if not recent_for_recheck(
            row,
            today
        ):
            continue

        checked += 1

        articles = sorted(
            [
                article
                for article in row.get(
                    "articles", []
                )
                if (
                    isinstance(article, dict)
                    and permitted_article_url(
                        article.get("url")
                    )
                )
            ],
            key=lambda article: str(
                article.get("date", "")
            ),
            reverse=True
        )[:RECHECK_MAX_ARTICLES]

        for article in articles:
            body = fetch_article_text(
                article.get("url")
            )

            if not body:
                continue

            facts = evidence_facts(
                body,
                row.get("name", "")
            )

            if not facts:
                continue

            changed = []

            for field, value in facts.items():
                old = str(
                    row.get(field) or ""
                ).strip()

                if (
                    old in UNKNOWN
                    or "세부 사실 확인 전" in old
                    or "자동 등록" in old
                ):
                    row[field] = value
                    changed.append(field)

            if changed:
                row["status"] = (
                    "상세 미검증 · 기사 일부 사실 확인"
                )

                row["updated"] = (
                    today.isoformat()
                )

                row["change_at"] = (
                    datetime.now(KST).isoformat(
                        timespec="seconds"
                    )
                )

                row["change_fields"] = changed

                updated += 1

            break

    print(
        "Recent unverified reviewed:",
        checked,
        "updated:",
        updated
    )


# ----------------------------------
# Build and publish
# ----------------------------------

def main():
    if not (
        ROOT / "index.html"
    ).is_file():
        raise RuntimeError(
            "index.html missing"
        )

    rows = []

    manual = read_json(
        DATA / SOURCES[0]
    )

    for record in (
        manual["incidents"]
        if manual
        else manual_seeds()
    ):
        add(rows, record)

    add(
        rows,
        savings_center_seed()
    )

    for filename in SOURCES[1:]:
        source = read_json(
            DATA / filename
        )

        if source:
            for record in source["incidents"]:
                add(rows, record)

    prior = remote(
        "incidents.json"
    )

    if isinstance(prior, dict):
        for record in prior.get(
            "incidents", []
        ):
            add(rows, record)

    ingest(rows)

    final = []

    for record in rows:
        add(final, record)

    # Only recent unverified incidents.
    recheck_recent_unverified(final)

    final.sort(
        key=lambda row: (
            disclosed(row),
            str(
                row.get("updated") or ""
            )
        ),
        reverse=True
    )

    built = datetime.now(
        KST
    ).isoformat(
        timespec="seconds"
    )

    prior_state = remote(
        "incident_state.json"
    )

    old_states = (
        prior_state.get("incidents", {})
        if isinstance(prior_state, dict)
        else {}
    )

    states = {}

    for row in final:
        ident = str(row["id"])

        prev = (
            old_states.get(ident, {})
            if isinstance(
                old_states,
                dict
            )
            else {}
        )

        if not isinstance(prev, dict):
            prev = {}

        if not row.get("change_at"):
            row["change_at"] = (
                prev.get("change_at")
            )

            row["change_fields"] = (
                prev.get(
                    "change_fields",
                    []
                )
            )

        states[ident] = {
            "fields": {
                field: str(
                    row.get(field) or ""
                )
                for field in TRACKED
            },
            "change_at": row.get(
                "change_at"
            ),
            "change_fields": row.get(
                "change_fields",
                []
            ),
        }

    if SITE.exists():
        shutil.rmtree(SITE)

    (SITE / "data").mkdir(
        parents=True,
        exist_ok=True
    )

    shutil.copy2(
        ROOT / "index.html",
        SITE / "index.html"
    )

    (SITE / ".nojekyll").write_text(
        "",
        encoding="utf-8"
    )

    base = read_json(
        DATA / "incidents.json"
    ) or {}

    meta = copy.deepcopy(
        base.get("meta") or {}
    )

    meta["built_at"] = built

    write_json(
        SITE / "data/incidents.json",
        {
            "meta": meta,
            "incidents": final,
        }
    )

    write_json(
        SITE / "data/incident_state.json",
        {
            "version": 16,
            "built_at": built,
            "incidents": states,
        }
    )

    write_json(
        REGISTRY,
        {
            "version": 16,
            "built_at": built,
            "incidents": final,
        }
    )

    print(
        "Published:",
        len(final)
    )

    print(
        "Sectors:",
        dict(
            Counter(
                x["sector"]
                for x in final
            )
        )
    )

    print(
        "Publisher links:",
        sum(
            len(
                x.get("articles", [])
            )
            for x in final
        )
    )

    print(
        "Built:",
        built
    )


if __name__ == "__main__":
    main()
