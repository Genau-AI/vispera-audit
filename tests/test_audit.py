"""Offline tests on a real, clean test record (fresh keys; logged in Sigsum, Rekor v2 and Algorand on 23 Dec 2026;
fixtures/)."""

from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path

from vispera_audit import audit as A
from vispera_audit import logs as L
from vispera_audit import merkle as M

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "record"
AFTER = datetime(2026, 12, 23, 18, 0, tzinfo=timezone.utc)  # after both test gates (11:22 CST = 17:22 UTC), same day


def run(site: Path, now: datetime = AFTER) -> A.Report:
    return A.audit(A.Site(str(site)), now, None, rekor_scan=False, sigsum_scan=False, algo_scan=False)


def test_clean_record_passes_every_rule():
    rep = run(FIXTURE)
    assert not any(rep.failed.values()), rep.lines


def test_before_the_gate_is_pending_not_late():
    rep = run(FIXTURE, datetime(2026, 12, 23, 17, 15, tzinfo=timezone.utc))
    assert not any(rep.failed.values()), rep.lines


def test_changed_gate_file_is_not_logged(tmp_path):
    site = tmp_path / "site"
    shutil.copytree(FIXTURE, site)
    f = site / "gates" / "sin.d-1" / "2026-12-23.txt"
    f.write_bytes(f.read_bytes().replace(b" forecast ", b" fallback-prices-d-1 ", 1))
    rep = run(site)
    assert rep.failed["timeliness"] == 1, rep.lines


def test_missing_gate_file_breaks_continuity(tmp_path):
    site = tmp_path / "site"
    shutil.copytree(FIXTURE, site)
    (site / "gates" / "sin.d-2" / "2026-12-23.txt").unlink()
    assert run(site).failed["continuity"] == 1


def test_next_day_without_gate_files_is_a_gap():
    rep = run(FIXTURE, datetime(2026, 12, 24, 18, 0, tzinfo=timezone.utc))
    assert rep.failed["continuity"] == 2  # both gates of 24 Dec are missing


def test_inclusion_proof_small_tree():
    leaves = [M.leaf_hash(bytes([i])) for i in range(5)]
    l01, l23 = M.node_hash(leaves[0], leaves[1]), M.node_hash(leaves[2], leaves[3])
    root = M.node_hash(M.node_hash(l01, l23), leaves[4])
    assert M.root_from_inclusion(2, 5, leaves[2], [leaves[3], l01, leaves[4]]) == root
    assert M.root_from_inclusion(4, 5, leaves[4], [M.node_hash(l01, l23)]) == root


def test_sigsum_quorum():
    p = L.SigsumPolicy.parse("witness a 00\nwitness b 01\nwitness c 02\ngroup g 2 a b c\nquorum g\n".replace(
        " 00", " " + "00" * 32).replace(" 01", " " + "01" * 32).replace(" 02", " " + "02" * 32))
    assert p.quorum_met({"a", "c"}) and not p.quorum_met({"b"})


# --- RSA Rekor keys, Algorand, fixed files ---------------------------------------------------

def test_rsa_rekor_signature():
    import hashlib

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

    from vispera_audit import crypto as X
    k = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    der = k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    d = hashlib.sha256(b"gate file").digest()
    sig = k.sign(d, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    assert X.rekor_sig_ok(der, sig, d) and not X.rekor_sig_ok(der, sig, hashlib.sha256(b"other").digest())


def test_algorand_entry_rules():
    import base64
    import hashlib
    e = hashlib.sha256(b"gate file").digest()
    tx = {"tx-type": "pay", "sender": "A", "payment-transaction": {"amount": 0, "receiver": "A"},
          "note": base64.b64encode(b"vispera" + e).decode(), "lease": base64.b64encode(e).decode()}
    assert L.algo_entry(tx) == e
    assert L.algo_entry(tx | {"lease": base64.b64encode(b"\0" * 32).decode()}) is None
    assert L.algo_entry(tx | {"payment-transaction": {"amount": 1000, "receiver": "A"}}) is None
    assert L.algo_entry(tx | {"payment-transaction": {"amount": 0, "receiver": "B"}}) is None


def test_counted_logs_and_lead_days():
    t1 = datetime(2026, 12, 25, 1, tzinfo=timezone.utc)
    t2 = datetime(2026, 12, 25, 2, tzinfo=timezone.utc)
    assert A.counted({"rekor-rsa": t2, "algorand": t1, "!sigsum": None}, by=t1) == [t1]
    assert A.horizon("sin.d-1", {"lead_days": 1}) == 1 and A.horizon("bca.d-3") == 3


def test_fixed_file_lines_are_read(tmp_path):
    site = tmp_path / "site"
    shutil.copytree(FIXTURE, site)
    d = site / "declarations" / "0001.txt"
    extra = 'fixed {"file":"dispatch.csv","sha256":"' + "ab" * 32 + '"}\n'
    lines = d.read_text().split("\n")
    d.write_text("\n".join(lines[:2]) + "\n" + extra + "\n".join(lines[2:]))
    rep = A.Report()
    rec = A.read_record(A.Site(str(site)), rep)
    assert rec.fixed == {"dispatch.csv": "ab" * 32}


def test_daily_check_line_per_gate():
    rep = run(FIXTURE)
    days = {d for _, d in rep.gates}
    lines = [rep.gates[k] for k in sorted(rep.gates) if k[1] == max(days)]
    assert lines and all(" ON TIME " in ln and "sigsum=" in ln for ln in lines), lines
