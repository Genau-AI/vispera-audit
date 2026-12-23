"""The rules decided after the audit of 21 December 2026, each first written as a failing test.

Most tests change the fixture's declarations or hash files, so the real proofs no longer match.
They stub the proof check ("every file is logged at time T in the logs it has a key for"): the
adversary modelled is the record's owner, who can get valid proofs for any file it writes. The
rules under test are the audit's own logic, not the proofs.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest

from vispera_audit import audit as A
from vispera_audit import logs as L

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "record"
DECLARED = datetime(2026, 12, 23, 16, 0, tzinfo=timezone.utc)   # before the 23 Dec gates (11:22 CST = 17:22 UTC)
STAMPED = datetime(2026, 12, 23, 16, 40, tzinfo=timezone.utc)   # 4 min before the gate
LATE = datetime(2026, 12, 23, 17, 23, tzinfo=timezone.utc)      # 1 min after the gate
AFTER = datetime(2026, 12, 23, 18, 0, tzinfo=timezone.utc)
NEXT = datetime(2026, 12, 24, 18, 0, tzinfo=timezone.utc)
ID = "test.mx.prices-mda.sin.zona.{zone}.pnd.d-{n}"
SIGSUM_KEY = "ba2849e9c1a550b227c7a0be39be45cc2b7752e8d9e0cb52cf5833eeb9c8dc10"   # the fixture's, for 2026-12


def copy(tmp_path: Path) -> Path:
    site = tmp_path / "site"
    shutil.copytree(FIXTURE, site)
    return site


def run(site: Path, now: datetime = AFTER, **kw) -> A.Report:
    return A.audit(A.Site(str(site)), now, None, rekor_scan=False, sigsum_scan=False,
                   algo_scan=False, **kw)


def stub(monkeypatch, when=None, logs=("sigsum", "rekor-rsa", "algorand"), clock="digicert"):
    """Every file is logged in `logs` (those it has a key for), stamped by `clock` at when(rel)."""
    when = when or (lambda rel: DECLARED if rel.startswith("declarations/") else STAMPED)

    def fake(site, rel, blob, keys, rec, clocks=None):
        t = when(rel)
        out = {lg: t for lg in logs if lg in keys}
        if clocks is not None:
            clocks.update({lg: {clock: t} for lg in out})
        return out
    monkeypatch.setattr(A, "logged", fake)


def declaration(site: Path, n: int, body: str) -> None:
    head = (site / "declarations" / "0001.txt").read_text().split("\n")[:2]
    (site / "declarations" / f"{n:04d}.txt").write_text("\n".join(head) + "\n" + body)


def edit_series(site: Path, change) -> None:
    d = site / "declarations" / "0001.txt"
    out = []
    for ln in d.read_text().split("\n"):
        if ln.startswith("series "):
            s = json.loads(ln[7:])
            change(s)
            ln = "series " + json.dumps(s, sort_keys=True, separators=(",", ":"))
        out.append(ln)
    d.write_text("\n".join(out))


# --- 1. one active series per (kind, system, zone, horizon) ------------------------------------

def with_terms(s: dict, zone: str | None = None) -> None:
    sid = s["series_id"]
    s.update(kind="prices-mda", system="sin", zone=zone or sid.split(".")[5], horizon=sid.rsplit(".", 1)[1])


def test_two_active_series_for_one_product_fail(tmp_path, monkeypatch):
    site = copy(tmp_path)
    edit_series(site, lambda s: with_terms(s, zone="monterrey"))   # puebla's series now claim monterrey
    stub(monkeypatch)
    rep = run(site)
    assert rep.failed["uniqueness"] == 2, rep.lines   # d-1 and d-2
    bad = [ln for ln in rep.lines if ln.startswith("FAIL  uniqueness")]
    assert any(ID.format(zone="monterrey", n=1) in ln and ID.format(zone="puebla", n=1) in ln for ln in bad), bad


def test_distinct_products_pass_and_retired_series_does_not_clash(tmp_path, monkeypatch):
    site = copy(tmp_path)
    stub(monkeypatch)
    rep = run(site)
    assert rep.failed["uniqueness"] == 0, rep.lines
    # a second monterrey d-1 series that starts the day after the first one's declared retirement
    new = {"gate_id": "sin.d-1", "series_id": "test.mx.prices-mda.sin.zona.monterrey.pnd.d-1.v2",
           "start_date": "2026-12-25"}
    with_terms(new, zone="monterrey")
    new["horizon"] = "d-1"
    declaration(site, 2, f"retire {ID.format(zone='monterrey', n=1)} 2026-12-24\n"
                         f"series {json.dumps(new)}\n")
    rep = run(site)
    assert rep.failed["uniqueness"] == 0, rep.lines


def test_hidden_terms_are_listed_as_not_checkable(tmp_path, monkeypatch):
    site = copy(tmp_path)
    edit_series(site, lambda s: [s.pop(k) for k in ("kind", "system", "zone", "horizon")] and s.update(terms_sha256="ab" * 32))
    stub(monkeypatch)
    rep = run(site)
    assert any("not checkable" in ln and ID.format(zone="puebla", n=2) in ln for ln in rep.lines), rep.lines
    assert rep.failed["uniqueness"] == 0


# --- 2. a later declaration cannot replace a key ------------------------------------------------

def test_later_declaration_cannot_replace_a_month_key(tmp_path, monkeypatch):
    site = copy(tmp_path)
    declaration(site, 2, "key sigsum 2026-12 " + "ee" * 32 + "\n")
    stub(monkeypatch)
    rep = run(site)
    assert rep.failed["declarations"] >= 1, rep.lines
    rec = A.read_record(A.Site(str(site)), A.Report())
    assert rec.keys[("sigsum", "2026-12")] == SIGSUM_KEY


def test_later_declaration_cannot_change_a_gate_or_a_series(tmp_path, monkeypatch):
    site = copy(tmp_path)
    d1 = (site / "declarations" / "0001.txt").read_text()
    gate = next(ln for ln in d1.split("\n") if ln.startswith("gate "))
    series = next(ln for ln in d1.split("\n") if ln.startswith("series "))
    declaration(site, 2, gate.replace('"time":"11:22"', '"time":"11:44"') + "\n"
                + series.replace('"start_date":"2026-12-24"', '"start_date":"2026-12-31"') + "\n")
    stub(monkeypatch)
    rep = run(site)
    assert rep.failed["declarations"] == 2, rep.lines
    rec = A.read_record(A.Site(str(site)), A.Report())
    assert rec.gates["sin.d-1"]["time"] == "11:22"


def test_repeating_a_key_unchanged_is_harmless(tmp_path, monkeypatch):
    site = copy(tmp_path)
    declaration(site, 2, f"key sigsum 2026-12 {SIGSUM_KEY}\n")
    stub(monkeypatch)
    assert run(site).failed["declarations"] == 0


# --- 3. a retirement must be declared before the first gate it drops -----------------------------

def retire_all(site: Path) -> None:
    declaration(site, 2, f"retire {ID.format(zone='monterrey', n=1)} 2026-12-24\n"
                         f"retire {ID.format(zone='puebla', n=1)} 2026-12-24\n")


def test_back_dated_retirement_fails_and_the_gap_stays(tmp_path, monkeypatch):
    site = copy(tmp_path)
    retire_all(site)   # drops delivery day 25 Dec, whose gate is 24 Dec 17:22 UTC
    late = datetime(2026, 12, 24, 17, 50, tzinfo=timezone.utc)
    stub(monkeypatch, lambda rel: late if rel.endswith("0002.txt") else DECLARED if rel.startswith("decl") else STAMPED)
    rep = run(site, NEXT)
    assert rep.failed["declarations"] == 2, rep.lines
    assert rep.failed["continuity"] == 2, rep.lines   # the sin.d-1 gap is still a gap, and so is sin.d-2


def test_retirement_declared_in_time_drops_the_series(tmp_path, monkeypatch):
    site = copy(tmp_path)
    retire_all(site)
    stub(monkeypatch)   # declaration 0002 logged on 23 Dec, before the 24 Dec gate
    rep = run(site, NEXT)
    assert rep.failed["declarations"] == 0, rep.lines
    assert rep.failed["continuity"] == 1, rep.lines   # only sin.d-2 of 24 Dec is missing


# --- 4. continuity counts lines by kind; a `none` line is a miss -------------------------------

def test_kinds_are_counted_per_series():
    rep = run(FIXTURE)
    assert rep.kinds[ID.format(zone="puebla", n=1)] == {"forecast": 1, "fallback": 0, "none": 0}
    assert any(ln.strip().startswith("total: forecast 4, fallback 0, none 0") for ln in rep.lines), rep.lines


def test_none_lines_are_misses(tmp_path, monkeypatch):
    site = copy(tmp_path)
    for f in (site / "gates").rglob("*.txt"):
        ls = f.read_text().split("\n")
        f.write_text("\n".join(ls[:4] + [" ".join(x.split(" ")[:2]) + " none -" for x in ls[4:-1]]) + "\n")
    stub(monkeypatch)
    rep = run(site)
    assert rep.failed["continuity"] == 4, rep.lines
    assert rep.kinds[ID.format(zone="puebla", n=2)] == {"forecast": 0, "fallback": 0, "none": 1}


def test_fallback_is_counted_but_not_a_miss(tmp_path, monkeypatch):
    site = copy(tmp_path)
    f = site / "gates" / "sin.d-1" / "2026-12-23.txt"
    f.write_text(f.read_text().replace(" forecast ", " fallback-prices-d-1 ", 1))
    stub(monkeypatch)
    rep = run(site)
    assert rep.failed["continuity"] == 0, rep.lines
    assert rep.kinds[ID.format(zone="monterrey", n=1)]["fallback"] == 1


# --- 5. uniqueness: Sigsum and Algorand required, Rekor optional ------------------------------

def test_skipped_counts_are_not_checked_never_pass():
    rep = run(FIXTURE)
    assert rep.verdicts()["uniqueness"].startswith("NOT CHECKED"), rep.verdicts()
    assert any("Rekor: not counted (optional)" in ln for ln in rep.lines), rep.lines
    assert not rep.passed()


def test_sigsum_count_that_errors_is_not_checked(monkeypatch):
    def boom(*a, **k):
        raise OSError("network down")
    monkeypatch.setattr(L, "sigsum_scan", boom)
    rep = A.audit(A.Site(str(FIXTURE)), AFTER, None, rekor_scan=False, sigsum_scan=True, algo_scan=True)
    assert rep.verdicts()["uniqueness"].startswith("NOT CHECKED"), rep.verdicts()


def fake_sigsum(found_extra: int = 0):
    """A Sigsum count that finds exactly the site's files (and `found_extra` copies of one)."""
    def scan(policy, key_hashes):
        site = A.Site(str(FIXTURE))
        rec = A.read_record(site, A.Report())
        url = next(u for _, u in policy.logs.values())
        p0 = dict(ln.split("=", 1) for ln in site.get("proofs/declarations/0001/sigsum.proof").decode().splitlines() if "=" in ln)
        hits = []
        files = [("declarations/0001.txt", rec.roots["sigsum"])] + [
            (f"gates/{g}/2026-12-23.txt", rec.keys[("sigsum", "2026-12")]) for g in ("sin.d-1", "sin.d-2")]
        for i, (rel, key) in enumerate(files + files[-1:] * found_extra):
            kh = hashlib.sha256(bytes.fromhex(key)).hexdigest()
            hits.append((kh, int(p0["leaf_index"]) + i, L.sigsum_leaf_checksum(site.get(rel)).hex(), ""))
        return {url: hits}
    return scan


def full(sigsum_scan=True, algo_scan=True, **kw) -> A.Report:
    return A.audit(A.Site(str(FIXTURE)), AFTER, None, rekor_scan=False, sigsum_scan=sigsum_scan, algo_scan=algo_scan, **kw)


def test_both_counts_pass_and_a_copy_of_the_same_file_only_warns(monkeypatch):
    """A second entry of the same file cannot hide a second forecast: a warning (decided 22 Dec)."""
    monkeypatch.setattr(L, "sigsum_scan", fake_sigsum())
    rep = full()
    assert rep.verdicts()["uniqueness"] == "PASS", (rep.verdicts(), rep.lines)
    monkeypatch.setattr(L, "sigsum_scan", fake_sigsum(found_extra=1))
    rep = full()
    assert rep.verdicts()["uniqueness"] == "PASS", rep.verdicts()
    assert any("logged more than once: the same file" in ln for ln in rep.lines) and rep.warnings >= 1, rep.lines


def test_an_unexplained_algorand_transaction_fails(monkeypatch):
    import base64
    monkeypatch.setattr(L, "sigsum_scan", fake_sigsum())
    month = A.read_record(A.Site(str(FIXTURE)), A.Report()).keys[("algorand", "2026-12")]
    real = L.algo_sent(month)
    extra = dict(real[-1], id="EXTRA", note=base64.b64encode(b"vispera" + b"\1" * 32).decode(),
                 lease=base64.b64encode(b"\1" * 32).decode())
    monkeypatch.setattr(L, "algo_sent", lambda a, indexer=None: real + [extra] if a == month else [])
    rep = full()
    assert any(ln.startswith("FAIL  uniqueness") and "EXTRA" in ln for ln in rep.lines), rep.lines


def test_no_algorand_key_is_not_checked(tmp_path, monkeypatch):
    site = copy(tmp_path)
    for f in (site / "keys.txt", site / "declarations" / "0001.txt"):
        f.write_text("".join(ln for ln in f.read_text().splitlines(True) if " algorand " not in ln))
    stub(monkeypatch)
    monkeypatch.setattr(L, "sigsum_scan", lambda policy, kh: {})
    rep = A.audit(A.Site(str(site)), AFTER, None, rekor_scan=False, sigsum_scan=True, algo_scan=True)
    assert rep.verdicts()["uniqueness"] == "NOT CHECKED (algorand: no key declared)", rep.verdicts()


def test_algorand_count_skipped_is_not_checked(monkeypatch):
    monkeypatch.setattr(L, "sigsum_scan", fake_sigsum())
    rep = full(algo_scan=False)
    assert rep.verdicts()["uniqueness"] == "NOT CHECKED (algorand: not counted)", rep.verdicts()


# --- 6. a hash file missing from a log is a gap in that log -----------------------------------

def test_missing_from_sigsum_breaks_continuity(tmp_path):
    site = copy(tmp_path)
    (site / "proofs" / "gates" / "sin.d-2" / "2026-12-23" / "sigsum.proof").unlink()
    rep = run(site)
    assert rep.failed["continuity"] == 1, rep.lines
    assert any("sigsum: 1 of 2 hash files" in ln for ln in rep.lines), rep.lines


def test_missing_from_rekor_only_is_a_warning(tmp_path, monkeypatch):
    site = copy(tmp_path)
    stub(monkeypatch, logs=("sigsum", "algorand"))
    rep = run(site)
    assert rep.failed["continuity"] == 0, rep.lines
    assert any(ln.startswith("WARN") and "rekor" in ln for ln in rep.lines), rep.lines


# --- 7. on time: a stamp by the gate; nothing after it ----------------------------------------

def test_a_stamp_after_the_gate_is_late(tmp_path, monkeypatch):
    site = copy(tmp_path)
    stub(monkeypatch, lambda rel: DECLARED if rel.startswith("declarations/") else LATE)
    rep = run(site)
    assert rep.failed["timeliness"] == 2, rep.lines
    stub(monkeypatch)   # stamped before the gate
    assert run(site).failed["timeliness"] == 0


def test_a_hash_file_whose_deadline_is_not_the_gate_fails(tmp_path, monkeypatch):
    site = copy(tmp_path)
    f = site / "gates" / "sin.d-1" / "2026-12-23.txt"
    f.write_text(f.read_text().replace("deadline=2026-12-23T11:22-06:00", "deadline=2026-12-23T12:07-06:00"))
    stub(monkeypatch)
    assert run(site).failed["continuity"] == 1


def test_the_on_time_verdict_names_its_logs_and_clocks():
    rep = run(FIXTURE)
    ok = [ln for ln in rep.lines if ln.startswith("ok    gates/")]
    assert ok and all("rests on" in ln and "digicert" in ln and "sigsum" in ln and "algorand" in ln for ln in ok), ok
    assert all("rests on" in v for v in rep.gates.values()), rep.gates


# --- 8. root keys: printed, and pinned on request ---------------------------------------------

def fingerprints() -> dict[str, str]:
    out = {}
    for ln in (FIXTURE / "keys.txt").read_text().splitlines()[1:]:
        _, log, key = ln.split(" ")
        out[log] = hashlib.sha256(key.encode()).hexdigest()
    return out


def test_root_key_fingerprints_are_printed():
    rep = run(FIXTURE)
    for log, fp in fingerprints().items():
        assert any(log in ln and fp in ln for ln in rep.lines[:6]), rep.lines[:6]


def test_pinned_root_keys(tmp_path):
    pins = tmp_path / "pins.txt"
    pins.write_text("".join(f"{log} {fp}\n" for log, fp in fingerprints().items()))
    assert run(FIXTURE, root_keys=pins).failed["declarations"] == 0
    pins.write_text((FIXTURE / "keys.txt").read_text())   # keys.txt itself also works
    assert run(FIXTURE, root_keys=pins).failed["declarations"] == 0
    pins.write_text("sigsum " + "00" * 32 + "\n")
    rep = run(FIXTURE, root_keys=pins)
    assert rep.failed["declarations"] >= 1 and any("pinned" in ln for ln in rep.lines if ln.startswith("FAIL"))


# --- 9. bad input: one line, non-zero exit ----------------------------------------------------

def test_bad_keys_file_is_a_one_line_error(tmp_path, capsys):
    site = copy(tmp_path)
    (site / "keys.txt").write_text("vispera-keys-v1\nnot a key line at all\n")
    assert A.main(["--site", str(site)]) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err and len(err.strip().splitlines()) == 1 and "keys.txt" in err, err


def test_wrong_address_is_a_one_line_error(tmp_path, capsys):
    assert A.main(["--site", str(tmp_path / "nothing")]) == 2
    err = capsys.readouterr().err
    assert "keys.txt" in err and len(err.strip().splitlines()) == 1


@pytest.mark.parametrize("bad", ["series {not json\n", "key sigsum\n", "retire x not-a-date\n"])
def test_bad_declaration_line_is_a_one_line_error(tmp_path, capsys, bad):
    site = copy(tmp_path)
    declaration(site, 2, bad)
    assert A.main(["--site", str(site), "--now", "2026-12-23T18:00Z", "--no-sigsum-scan", "--no-algo-scan"]) == 2
    err = capsys.readouterr().err
    assert "declarations/0002.txt" in err and len(err.strip().splitlines()) == 1, err


def test_malformed_proof_is_a_failed_proof_not_a_crash(tmp_path):
    site = copy(tmp_path)
    p = site / "proofs" / "gates" / "sin.d-1" / "2026-12-23" / "sigsum.proof"
    p.write_text("\n".join("size=abc" if ln.startswith("size=") else ln for ln in p.read_text().split("\n")))
    rep = run(site)   # still on time in Rekor and Algorand, but a gap in Sigsum
    assert rep.failed["timeliness"] == 0 and rep.failed["continuity"] == 1, rep.lines
    assert any("not in sigsum (no valid proof)" in ln for ln in rep.lines), rep.lines


# --- exit codes -------------------------------------------------------------------------------

def test_exit_codes(tmp_path, capsys, monkeypatch):
    args = ["--site", str(FIXTURE), "--now", "2026-12-23T18:00Z", "--no-sigsum-scan", "--no-algo-scan"]
    assert A.main(args) == 3                     # every rule passes, but uniqueness was not counted
    assert "uniqueness: NOT CHECKED" in capsys.readouterr().out
    monkeypatch.setattr(L, "sigsum_scan", fake_sigsum())
    assert A.main(args[:4]) == 0
    assert "uniqueness: PASS" in capsys.readouterr().out
    site = copy(tmp_path)
    (site / "gates" / "sin.d-2" / "2026-12-23.txt").unlink()
    assert A.main(["--site", str(site), "--now", "2026-12-23T18:00Z", "--no-algo-scan"]) == 1


def test_rekor_count_is_optional_and_its_errors_only_warn(monkeypatch, capsys):
    monkeypatch.setattr(L, "sigsum_scan", fake_sigsum())

    def boom(*a, **k):
        raise OSError("tile not found")
    monkeypatch.setattr(L, "rekor_scan", boom)
    rep = A.audit(A.Site(str(FIXTURE)), AFTER, None, rekor_scan=True, sigsum_scan=True, algo_scan=True)
    assert rep.verdicts()["uniqueness"] == "PASS" and rep.warnings == 1, rep.lines
    A.rekor_progress(3, 3, 768)
    assert "3 of 3 tiles" in capsys.readouterr().err


def test_daily_check_output(capsys, monkeypatch):
    monkeypatch.setattr(L, "sigsum_scan", fake_sigsum())
    assert A.main(["--site", str(FIXTURE), "--now", "2026-12-23T18:00Z", "--day", "2026-12-24"]) == 0
    out = capsys.readouterr().out
    assert "sin.d-1          ON TIME" in out and "rests on" in out and "0 failure(s)" in out, out


def test_day_says_no_series_due_for_a_passed_gate_with_nothing_due(capsys):
    """sin.d-2's series start on 25 Dec: its gate for 24 Dec has passed, with nothing due (22 Dec)."""
    A.main(["--site", str(FIXTURE), "--now", "2026-12-23T18:00Z", "--no-sigsum-scan", "--day", "2026-12-24"])
    out = capsys.readouterr().out
    assert "sin.d-2          no series due" in out and "sin.d-2          not yet" not in out, out


def test_hash_files_are_read_in_parallel_and_the_report_keeps_its_order(monkeypatch):
    monkeypatch.setattr(A, "WORKERS", 1)
    one = run(FIXTURE).lines
    monkeypatch.setattr(A, "WORKERS", 16)
    assert run(FIXTURE).lines == one



# --- --cache: files read from the site's URL are kept, and read from the folder next time (22 Dec) --

def test_cache_keeps_the_files_and_downloads_only_new_ones(tmp_path):
    import functools
    import http.server
    import threading
    asked: list[str] = []

    class Handler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            asked.append(self.path)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=str(FIXTURE)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url, cache = f"http://127.0.0.1:{server.server_address[1]}", tmp_path / "cache"
    try:
        first = A.audit(A.Site(url, cache), AFTER, None, rekor_scan=False, sigsum_scan=False, algo_scan=False)
        fetched = len(asked)
        assert fetched > 0 and (cache / "declarations" / "0001.txt").read_bytes() == (FIXTURE / "declarations" / "0001.txt").read_bytes()
        again = A.audit(A.Site(url, cache), AFTER, None, rekor_scan=False, sigsum_scan=False, algo_scan=False)
        assert again.lines == first.lines
        assert all(not (cache / p.lstrip("/")).is_file() for p in asked[fetched:]), asked[fetched:]   # only files not there
    finally:
        server.shutdown()
