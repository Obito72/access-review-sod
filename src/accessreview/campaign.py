"""`analyze`: load exports, classify entitlements, run rules, build the recertification packets."""
from __future__ import annotations

import getpass
from pathlib import Path

from . import __version__, audit
from .config import Config, load_config
from .ingest import load_dataset
from .recommend import build_review
from .reports import write_reports
from .rules import Context, run_rules
from .util import as_of_datetime, now_iso, write_json


def analyze(input_dir: Path, config_dir: Path, out_dir: Path, as_of: str | None = None,
            campaign_id: str | None = None) -> dict:
    cfg: Config = load_config(config_dir)
    data = load_dataset(input_dir, cfg.settings)
    for ident in data.identities.values():
        for e in ident.entitlements:
            cfg.classify(e)

    as_of_dt = as_of_datetime(as_of)
    ctx = Context(identities=data.identities, as_of=as_of_dt, settings=cfg.settings)
    warnings = list(data.warnings)
    findings = run_rules(cfg.rules, ctx, cfg.exceptions, warnings)
    lines = build_review(ctx, findings)

    meta = {
        "campaign_id": campaign_id or f"AR-{as_of_dt:%Y%m%d}",
        "as_of": as_of_dt.date().isoformat(),
        "generated_at": now_iso(),
        "tool_version": __version__,
        "input_dir": str(input_dir),
        "input_hashes": data.file_hashes,
        "config_hashes": cfg.file_hashes,
        "correlation": data.correlation,
        "warnings": warnings,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    write_json(out_dir / "campaign.json", meta)
    summary = write_reports(out_dir, meta, findings, data.identities, lines, cfg.rules)
    audit.append(out_dir / "audit.jsonl", "analyze", _actor(), campaign_id=meta["campaign_id"],
                 as_of=meta["as_of"], inputs=data.file_hashes, config=cfg.file_hashes,
                 findings_open=summary["findings_open"], review_lines=summary["review_lines"],
                 recommend_revoke=summary["recommend_revoke"])
    return {"meta": meta, "summary": summary, "findings": findings, "lines": lines, "identities": data.identities}


def _actor() -> str:
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover - no user in some CI containers
        return "unknown"
