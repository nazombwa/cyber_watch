#!/usr/bin/env python3
"""Build a public incident dashboard from reviewed cases and separate article candidates."""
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
# The previously published site holds the last approved snapshot. No GitHub
# workflow changes are necessary; the history is carried forward in _site.
PUBLISHED_STATE_URL = "https://nazombwa.github.io/cyber_watch/data/incident_state.json"
TRACKED_FIELDS = ("size", "cause", "affected", "impact")


def previous_state():
    """Fetch prior PUBLIC build state. If unavailable, do not invent updates."""
    try:
        request = urllib.request.Request(
            PUBLISHED_STATE_URL, headers={"User-Agent": "CyberWatch-build/1.0", "Cache-Control": "no-cache"}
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
        fields = {field: clean_field(entry.get(field)) for field in TRACKED_FIELDS}
        past = old.get(key) if available else None
        # Carry over previously detected updates even after the 72-hour badge expires.
        change_at = past.get("change_at") if isinstance(past, dict) else None
        change_fields = past.get("change_fields", []) if isinstance(past, dict) else []
        if isinstance(past, dict) and isinstance(past.get("fields"), dict):
            differences = [f for f in TRACKED_FIELDS
                           if fields[f] != clean_field(past["fields"].get(f))]
            if differences:
                change_at = now
                change_fields = differences
                changed += 1
        entry["change_at"] = change_at
        entry["change_fields"] = change_fields
        current[key] = {"fields": fields, "change_at": change_at,
                        "change_fields": change_fields}
    # Preserve state even for temporarily hidden/removed incidents so they are not
    # reported as new updates when they reappear later.
    if available:
        for key, value in old.items():
            current.setdefault(key, value)
    (DEST / "data/incident_state.json").write_text(
        json.dumps({"version": 1, "built_at": now, "incidents": current},
                   ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Meaningful incident changes detected: {changed}; prior snapshot available: {available}")


INCIDENT = re.compile(r"해킹|침해|사이버.{0,3}공격|정보.{0,3}유출|데이터.{0,3}유출|개인정보|랜섬웨어|비인가|비정상.{0,3}접근|탈취|외부.{0,3}침입")
NOISE = re.compile(r"세미나|컨퍼런스|포럼|연구보고|백서|신제품|출시|인사발령|투자유치|보안교육|경진대회")
CATEGORY_RULES = [
    ("보험", re.compile(r"생명보험|손해보험|보험중개|보험대리점|보험사|손보|생보|GA")),
    ("증권", re.compile(r"증권|자산운용|투자자문|투자일임")),
    ("카드", re.compile(r"카드|캐피탈|할부금융|여신전문")),
    ("은행", re.compile(r"저축은행|인터넷은행|은행|신협|새마을금고|상호금융")),
    ("기타금융", re.compile(r"금융|전자금융|페이먼츠|결제|PG사|온투|가상자산|보험공제|예탁")),
    ("공공기관", re.compile(r"정부|지자체|시청|구청|공단|공사|교육청|국립|대학교")),
]

def read_json(name, default):
    path = DATA / name
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))

def category(item):
    title = str(item.get("title", ""))
    orgs = " ".join(str(o.get("name", "")) for o in item.get("mentioned_organizations", []) if isinstance(o, dict))
    text = title + " " + orgs
    for label, regex in CATEGORY_RULES:
