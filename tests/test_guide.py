"""Every command doc/guide.md runs on the shipped record, run here: same exit code, same verdicts.

The network is stubbed (Sigsum and Rekor counts: the fixture's own entries; Algorand: the saved
answers, conftest.py), so the test runs offline. If the guide or the audit changes, this fails,
and the guide must be run again.
"""

from __future__ import annotations

import base64
import hashlib
import json
import shlex
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest
from test_rules import fake_sigsum

from vispera_audit import audit as A
from vispera_audit import logs as L

ROOT = Path(__file__).resolve().parent.parent
GUIDE = (ROOT / "doc" / "guide.md").read_text()
FIXTURE = "tests/fixtures/record"
PINS = ("algorand 95b4d53812b1873cc7fd2b6e67f80ac89464ed0b8695203816b7a2a32eb42106\n"
        "rekor-rsa 39e3028896a8f3eba5347827bfc13bcaa0de6579d3302b2c33597a803d6f72ac\n"
        "sigsum b141b240b13e4d50738f0da263fe600b5ad3ebe9b1c111787d36a2d4cc4df7b5\n")
NOW = "--now 2026-12-23T18:00Z"
OFF = f"uv run vispera-audit --site {FIXTURE} {NOW} --no-sigsum-scan --no-algo-scan"
DAY = "2026-12-23"
LATER = datetime(2026, 12, 28, 18, 0, tzinfo=timezone.utc)   # "Run on 28 December 2026" (section 3.1)

# (command as printed in the guide, exit code, verdict lines the guide shows)
CASES = [
    (f"uv run vispera-audit --site {FIXTURE} --no-sigsum-scan", 1,
     ["timeliness: PASS", "continuity: FAIL (10)", "uniqueness: NOT CHECKED (sigsum: not counted)", "declarations: PASS"]),
    (f"uv run vispera-audit --site {FIXTURE} {NOW}", 0,
     ["timeliness: PASS", "continuity: PASS", "uniqueness: PASS", "declarations: PASS"]),
    (OFF, 3,
     ["timeliness: PASS", "continuity: PASS",
      "uniqueness: NOT CHECKED (sigsum: not counted; algorand: not counted)", "declarations: PASS"]),
    (f"uv run vispera-audit --site broken {NOW} --no-sigsum-scan --no-algo-scan", 1,
     ["timeliness: FAIL (1)", "continuity: FAIL (3)", "declarations: PASS", "1 warning(s)"]),
    (f"{OFF} --rekor-scan --rekor-to 384174020", 3,
     ["rekor: read entries 384165869-384174020: 3 under our keys; 3 of 3 site files found",
      "continuity: PASS"]),
    (f"{OFF} --root-keys pins.txt", 3,
     ["ok    root key algorand: the pinned one", "ok    root key rekor-rsa: the pinned one",
      "ok    root key sigsum: the pinned one", "declarations: PASS"]),
    (f"{OFF} --root-keys wrong-pins.txt", 1,
     ["FAIL  declarations root key algorand: not the pinned one",
      "FAIL  declarations root key rekor-rsa: not the pinned one",
      "FAIL  declarations root key sigsum: not the pinned one"]),
    (f"{OFF} --day 2026-12-25", 3,
     ["sin.d-1          not yet  gate 2026-12-24T11:22-06:00", "sin.d-2          ON TIME    2 lines (2 forecast)",
      "0 failure(s) in the whole record", "declarations: PASS"]),
]


def fake_rekor(base, first, keys_b64, workers=8, last=None, progress=None):
    """The fixture's 3 Rekor entries, as a real scan of 384165869-384174020 finds them."""
    site = A.Site(str(ROOT / FIXTURE))
    rec = A.read_record(site, A.Report())
    files = [("declarations/0001.txt", rec.roots["rekor-rsa"])] + [
        (f"gates/{g}/{DAY}.txt", rec.keys[("rekor-rsa", "2026-12")]) for g in ("sin.d-1", "sin.d-2")]
    hits = []
    for rel, key in files:
        idx = json.loads(site.get(f"proofs/{rel.removesuffix('.txt')}/rekor-rsa.json"))["logIndex"]
        hits.append((int(idx), key, base64.b64encode(hashlib.sha256(site.get(rel)).digest()).decode()))
    return last + 1, hits


class Later(datetime):
    @classmethod
    def now(cls, tz=None):
        return LATER


@pytest.mark.parametrize("cmd,code,shown", CASES, ids=[c[0].split("--site ")[1] for c in CASES])
def test_guide_command(cmd, code, shown, tmp_path, monkeypatch, capsys):
    assert cmd in GUIDE, f"not in doc/guide.md: {cmd}"
    monkeypatch.setattr(L, "sigsum_scan", fake_sigsum())
    monkeypatch.setattr(L, "rekor_scan", fake_rekor)
    monkeypatch.setattr(A, "datetime", Later)
    monkeypatch.chdir(ROOT)
    broken = tmp_path / "broken"
    shutil.copytree(ROOT / FIXTURE, broken)
    f = broken / "gates" / "sin.d-1" / f"{DAY}.txt"
    f.write_bytes(f.read_bytes().replace(b" forecast ", b" fallback-prices-d-1 ", 1))
    (broken / "proofs" / "gates" / "sin.d-2" / DAY / "sigsum.proof").unlink()
    (tmp_path / "pins.txt").write_text(PINS)
    (tmp_path / "wrong-pins.txt").write_text("sigsum " + "00" * 32 + "\n")
    paths = {"broken": str(broken), "pins.txt": str(tmp_path / "pins.txt"),
             "wrong-pins.txt": str(tmp_path / "wrong-pins.txt")}
    argv = [paths.get(a, a) for a in shlex.split(cmd)[3:]]
    assert A.main(argv) == code
    out = capsys.readouterr().out
    for line in shown:
        assert line in out, (line, out)
        assert line.split(" (")[0] in GUIDE, f"guide does not show: {line}"


def test_guide_pin_file_is_the_fixture_fingerprints():
    roots = A.read_record(A.Site(str(ROOT / FIXTURE)), A.Report()).roots
    for ln in PINS.splitlines():
        log, fp = ln.split()
        assert f"    {ln}\n" in GUIDE and A.fingerprint(roots[log]) == fp
