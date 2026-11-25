"""Small helpers shared across the package: dates, hashing, CSV/JSON I/O."""
from __future__ import annotations

import csv
import hashlib
import json
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

UTC = timezone.utc

# Values AWS and Graph exports use for "no data".
_EMPTY = {"", "n/a", "no_information", "not_supported", "null", "none", "never"}


def parse_dt(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp (or date) into an aware UTC datetime. Empty markers -> None."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    text = str(value).strip()
    if text.lower() in _EMPTY:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        try:
            dt = datetime.combine(date.fromisoformat(text[:10]), datetime.min.time())
        except ValueError as exc:
            raise ValueError(f"unrecognised timestamp: {value!r}") from exc
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def parse_bool(value: Any, default: bool | None = None) -> bool | None:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("true", "yes", "1", "y", "enabled"):
        return True
    if text in ("false", "no", "0", "n", "disabled"):
        return False
    return default


def as_of_datetime(value: str | None) -> datetime:
    """Review date: end of the given day (UTC), or now."""
    if not value:
        return datetime.now(UTC)
    d = date.fromisoformat(value)
    return datetime.combine(d, datetime.min.time(), tzinfo=UTC) + timedelta(hours=23, minutes=59, seconds=59)


def days_between(earlier: datetime, later: datetime) -> int:
    return (later - earlier).days


def fmt_dt(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d") if value else ""


def now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def slug(text: str) -> str:
    text = text.lower().split("#ext#")[0]
    return re.sub(r"[^a-z0-9]+", "-", text).strip("-") or "unknown"


def short_hash(*parts: str, length: int = 10) -> str:
    return hashlib.sha1("|".join(parts).encode("utf-8")).hexdigest()[:length]


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def read_csv(path: Path) -> list[dict[str, str]]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return [{(k or "").strip(): (v or "").strip() for k, v in row.items()} for row in csv.DictReader(fh)]


def write_csv(path: Path, rows: Iterable[dict[str, Any]], fieldnames: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def read_json(path: Path) -> Any:
    with open(path, encoding="utf-8-sig") as fh:
        return json.load(fh)


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False, default=str)
        fh.write("\n")
