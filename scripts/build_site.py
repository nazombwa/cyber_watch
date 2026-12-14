
#!/usr/bin/env python3
"""Build financial/public cyber incidents without publishing review candidates."""

import json
import re
import shutil
import urllib.request

from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
DEST = ROOT / "_site"
SINCE = "2026-10-01"

STATE_URL = (
    "https://nazombwa.github.io/"
    "cyber_watch/data/incident_state.json"
)

FIELDS = (
    "size",
    "cause",
    "affected",
    "impact",
)


def read_data(filename, required=False):
    path = DATA / filename

    if not path.is_file():
        if required:
            raise FileNotFoundError(
                f"Missing required file: {path}"
            )
        return {"incidents": []}

    obj = json.loads(
        path.read_text(encoding="utf-8-sig")
    )

    if (
        not isinstance(obj, dict)
        or not isinstance(obj.get("incidents"), list)
    ):
        raise ValueError(
            f"Invalid incidents structure: {path}"
        )

    return obj


def eligible(item):
    group = str(
        item.get("group") or ""
    ).lower()

    if group in ("finance", "public"):
        return True

    if group != "business":
        return False

    # Correct historically misclassified records.
    name = str(item.get("name") or "")
    sector = str(item.get("sector") or "")

    return bool(
        re.search(
            r"가상자산|암호화폐|가상자산거래소",
            sector
        )
        or re.search(
            r"대학교|교육청|국립",
            name
        )
    )


def canonical_group(item):
    result = dict(item)

    if result.get("group") == "business":
        sector = str(
            result.get("sector") or ""
        )

        if re.search(
            r"가상자산|암호화폐",
            sector
        ):
            result["group"] = "finance"
            result["sector"] = "기타금융(가상자산)"

        else:
            result["group"] = "public"
            result["sector"] = "교육기관"

    return result


def old_state():
    try:
        req = urllib.request.Request(
            STATE_URL,
            headers={
                "User-Agent": "CyberWatch-build/1.0",
                "Cache-Control": "no-cache",
            },
        )

        with urllib.request.urlopen(
            req,
            timeout=10
        ) as response:
            data = json.load(response)

        if (
            isinstance(data, dict)
            and isinstance(
                data.get("incidents"),
                dict
            )
        ):
            return data["incidents"]

    except Exception as exc:
        print(
            "Prior UPDATE snapshot unavailable: "
            f"{exc}"
        )

    return {}


def track_changes(entries):
    old = old_state()
    current = {}

    for entry in entries:
        ident = str(entry["id"])

        fields = {
            name: " ".join(
                str(entry.get(name) or "").split()
            )
            for name in FIELDS
        }

        past = old.get(ident, {})

        changed_at = (
            past.get("change_at")
            if isinstance(past, dict)
            else None
        )

        changed_fields = (
            past.get("change_fields", [])
            if isinstance(past, dict)
            else []
        )

        if (
            isinstance(past, dict)
            and isinstance(
                past.get("fields"),
                dict
            )
        ):
            differences = [
                name
                for name in FIELDS
                if fields[name]
                != " ".join(
                    str(
                        past["fields"].get(name)
                        or ""
                    ).split()
                )
            ]

            if differences:
                # Use the reported update date,
                # never the build execution time.
                update_day = str(
                    entry.get("updated") or ""
                )[:10]

                if re.fullmatch(
                    r"20\d\d-\d\d-\d\d",
                    update_day
                ):
                    changed_at = (
                        update_day
                        + "T00:00:00+09:00"
                    )
                else:
                    changed_at = None

                changed_fields = differences

        entry["change_at"] = changed_at
        entry["change_fields"] = changed_fields

        current[ident] = {
            "fields": fields,
            "change_at": changed_at,
            "change_fields": changed_fields,
        }

    output = {
        "version": 1,
        "built_at": datetime.now(
            ZoneInfo("Asia/Seoul")
        ).isoformat(timespec="seconds"),
        "incidents": current,
    }

    (
        DEST / "data" / "incident_state.json"
    ).write_text(
        json.dumps(
            output,
            ensure_ascii=False,
            indent=2
        ) + "\n",
        encoding="utf-8",
    )


def main():
    if DEST.exists():
        shutil.rmtree(DEST)

    (DEST / "data").mkdir(
        parents=True
    )

    shutil.copy2(
        ROOT / "index.html",
        DEST / "index.html",
    )

    primary = read_data(
        "incidents.json",
        required=True
    )

    sources = [
        primary,
        read_data(
            "historical_incidents.json"
        ),
        read_data(
            "verified_additions.json"
        ),
    ]

    result = []
    seen = set()

    for source in sources:
        for raw in source["incidents"]:
            if not isinstance(raw, dict):
                continue

            if not eligible(raw):
                continue

            ident = str(
                raw.get("id") or ""
            ).strip()

            disclosed = str(
                raw.get("disclosed")
                or raw.get("occurred")
                or ""
            )[:10]

            if not ident:
                continue

            if ident in seen:
                continue

            if disclosed < SINCE:
                continue

            seen.add(ident)
            result.append(
                canonical_group(raw)
            )

    result.sort(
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

    track_changes(result)

    output = dict(primary)
    output["incidents"] = result

    output.setdefault(
        "meta", {}
    )["last_build_note"] = (
        "금융회사·금융 관련 업체·공공기관만 표시. "
        "일반기업 제외. "
        "추가 검토 후보 비공개."
    )

    (
        DEST / "data" / "incidents.json"
    ).write_text(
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
        f"Published {len(result)} "
        "financial/public incidents."
    )

    print(
        "General businesses and public "
        "review candidates excluded."
    )


if __name__ == "__main__":
    main()
