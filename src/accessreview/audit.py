"""Append-only, hash-chained audit log (JSON Lines). Each entry carries the hash of the
previous one, so editing or deleting a line breaks the chain and `verify-audit` reports it."""
from __future__ import annotations

import json
from pathlib import Path

from .util import canonical_json, now_iso, sha256_text

GENESIS = "0" * 64


def _last_hash(path: Path) -> str:
    if not path.exists():
        return GENESIS
    last = GENESIS
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                last = json.loads(line)["hash"]
    return last


def append(path: Path, event: str, actor: str, **data) -> dict:
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {"at": now_iso(), "event": event, "actor": actor, "data": data, "prev": _last_hash(path)}
    entry["hash"] = sha256_text(canonical_json(entry))
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
    return entry


def verify(path: Path) -> tuple[bool, list[str]]:
    problems = []
    prev = GENESIS
    if not path.exists():
        return False, [f"{path} not found"]
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            entry = json.loads(line)
            claimed = entry.pop("hash", "")
            if entry.get("prev") != prev:
                problems.append(f"line {n}: chain broken (prev does not match line {n - 1})")
            if sha256_text(canonical_json(entry)) != claimed:
                problems.append(f"line {n}: content does not match its hash (edited)")
            prev = claimed
    return not problems, problems
