"""Shared test fixtures: a fresh copy of the sample data and config in a temp folder."""
from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from accessreview.campaign import analyze  # noqa: E402

AS_OF = "2026-12-01"
D = "@contoso.com"


class CampaignTestCase(unittest.TestCase):
    """Copies data/sample and config/ to a temp dir so tests can edit them freely."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ars-test-"))
        self.data = self.tmp / "data"
        self.config = self.tmp / "config"
        shutil.copytree(ROOT / "data" / "sample", self.data)
        shutil.copytree(ROOT / "config", self.config)
        self.campaign = self.tmp / "campaign"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_analyze(self, data: Path | None = None, out: Path | None = None):
        return analyze(data or self.data, self.config, out or self.campaign, AS_OF)

    @staticmethod
    def by_rule(result) -> dict[str, set[str]]:
        idents = result["identities"]
        out: dict[str, set[str]] = {}
        for f in result["findings"]:
            if f.status != "open":
                continue
            i = idents[f.identity_key]
            out.setdefault(f.rule_id, set()).add(i.upn.split("@")[0].split("_")[0] if i.upn else i.aws.username)
        return out
