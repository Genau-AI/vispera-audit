"""vispera-audit: the public audit of a Víspera record. No key needed, only the site and the logs.

Three rules, each checked against the logs, not against our word:
  timeliness   each gate file is in at least 2 of the 3 logs (Sigsum, Rekor v2, Algorand), in a
               checkpoint or block stamped by at least one clock by the gate: nothing after it;
  continuity   one gate file per gate and day, from each gate's first day to today, with one line
               per series active that day, and no other; a `none` line is a miss; a gate file
               missing from Sigsum or Algorand is a gap (missing from Rekor only: a warning);
  uniqueness   under each declared key, Sigsum and Algorand (and Rekor, if counted: optional)
               hold exactly the entries the site explains: one per gate and day, one per
               declaration, and nothing else; and at most one active series per (kind, system,
               zone, horizon) on any day. A required count skipped or broken: NOT CHECKED.
And the declarations themselves: each is in at least 2 logs with a stamp; each key and series
is declared before the first gate that uses it (so no record can be chosen after the fact); no
later declaration changes a key, gate or series already declared; a retirement is declared
before the first gate it drops.

Usage:
    vispera-audit --site https://vispera.genau-ai.com [--rekor-scan [--rekor-from INDEX]] [--root-keys FILE]

Exit: 0 every rule passes; 1 a rule fails; 2 bad input or an error; 3 nothing fails, but uniqueness
was not checked (a required count was skipped or could not run).
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from . import crypto as X
from . import logs as L

TSAS = ("freetsa", "digicert")
LOGS = ("sigsum", "rekor-rsa", "algorand")   # key names as declared
LOG_OF = {"rekor-rsa": "rekor"}   # the key name -> its log
PROOF = {"sigsum": "sigsum.proof", "rekor-rsa": "rekor-rsa.json", "algorand": "algorand.json"}
KINDS = ("gate", "key", "series", "retire", "fixed")
REKOR_BASE = "https://log2025-1.rekor.sigstore.dev"
REQUIRED = ("sigsum", "algorand")   # uniqueness needs these two counts; Rekor's is optional


class InputError(Exception):
    """The site or a file given does not read as a Víspera record: a one-line message, exit 2."""


def fingerprint(key: str) -> str:
    """A root key's fingerprint: SHA-256 of the key as written in keys.txt (UTF-8), in hex."""
    return X.sha256(key.encode()).hex()


WORKERS = 16   # hash files read and verified at once (the site, the logs' nodes and openssl)


class Site:
    """The record's site: a URL or a local folder. With `keep` (--cache), every file read from a URL is
    kept in that folder and read from there the next time: published files never change, so only new
    ones are downloaded. The folder is also your own copy of what the site served."""

    def __init__(self, where: str, keep: Path | None = None):
        self.where = where.rstrip("/")
        self.keep = keep if keep and self.where.startswith(("http://", "https://")) else None
        self.cache: dict[str, bytes | None] = {}

    def get(self, path: str) -> bytes | None:
        if path not in self.cache:
            kept = self.keep / path if self.keep else None
            if kept is not None and kept.is_file():
                self.cache[path] = kept.read_bytes()
            else:
                self.cache[path] = blob = self._fetch(path)
                if kept is not None and blob is not None:   # a file not there yet is asked again next time
                    kept.parent.mkdir(parents=True, exist_ok=True)
                    tmp = kept.with_name(kept.name + ".part")
                    tmp.write_bytes(blob)
                    tmp.replace(kept)
        return self.cache[path]

    def _fetch(self, path: str) -> bytes | None:
        if self.where.startswith(("http://", "https://")):
            try:
                req = urllib.request.Request(f"{self.where}/{path}", headers=dict(L.UA))
                with urllib.request.urlopen(req, timeout=60) as r:
                    return r.read()
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return None
                raise
        p = Path(self.where) / path
        return p.read_bytes() if p.exists() else None


@dataclass
class Record:
    roots: dict[str, str] = field(default_factory=dict)               # log -> key
    gates: dict[str, dict] = field(default_factory=dict)              # gate id -> terms
    keys: dict[tuple[str, str], str] = field(default_factory=dict)    # (log, YYYY-MM) -> key
    series: dict[str, dict] = field(default_factory=dict)             # series id -> terms
    retired: dict[str, date] = field(default_factory=dict)            # series id -> last delivery day
    fixed: dict[str, str] = field(default_factory=dict)               # fixed fallback file -> SHA-256
    algod: str = L.ALGOD
    indexer: str = L.ALGO_INDEXER
    genesis: str = L.ALGO_GENESIS
    policy: L.SigsumPolicy | None = None
    trusted_root: Path | None = None  # Sigstore trusted root (Rekor shard keys); None: the shipped copy
    expired: list[str] = field(default_factory=list)  # stamps whose certificate expired after the stamp
    declarations: list[tuple[str, bytes]] = field(default_factory=list)  # (path, bytes)
    declared_in: dict[str, int] = field(default_factory=dict)  # "series <id>" / "key <log> <month>" -> declaration no.
    declared_at: dict[int, datetime | None] = field(default_factory=dict)  # declaration no. -> logged (2nd log's stamp)
    retired_in: dict[str, int] = field(default_factory=dict)  # series id -> declaration no. of its `retire`


@dataclass
class Report:
    lines: list[str] = field(default_factory=list)
    gates: dict[tuple[str, date], str] = field(default_factory=dict)   # (gate id, delivery day) -> one line
    gate_times: dict[str, tuple[dict, int]] = field(default_factory=dict)  # gate id -> (declared gate, lead days)
    failed: dict[str, int] = field(default_factory=lambda: {"timeliness": 0, "continuity": 0, "uniqueness": 0,
                                                             "declarations": 0})
    unchecked: list[str] = field(default_factory=list)   # required uniqueness counts not done, and why
    warnings: int = 0
    kinds: dict[str, dict[str, int]] = field(default_factory=dict)   # series id -> forecast/fallback/none -> lines

    def bad(self, rule: str, msg: str) -> None:
        self.failed[rule] += 1
        self.lines.append(f"FAIL  {rule:<12} {msg}")

    def warn(self, msg: str) -> None:
        self.warnings += 1
        self.lines.append(f"WARN  {msg}")

    def verdicts(self) -> dict[str, str]:
        out = {}
        for rule, n in self.failed.items():
            if n:
                out[rule] = f"FAIL ({n})"
            elif rule == "uniqueness" and self.unchecked:
                out[rule] = f"NOT CHECKED ({'; '.join(self.unchecked)})"
            else:
                out[rule] = "PASS"
        return out

    def passed(self) -> bool:
        return all(v == "PASS" for v in self.verdicts().values())

    def ok(self, msg: str) -> None:
        self.lines.append(f"ok    {msg}")

    def note(self, msg: str) -> None:
        self.lines.append(f"      {msg}")


# --- reading the record ----------------------------------------------------------------------

def read_record(site: Site, rep: Report) -> Record:
    rec = Record()
    keys = site.get("keys.txt")
    if keys is None:
        raise InputError(f"no keys.txt at {site.where}: is it the record's address?")
    try:
        for ln in keys.decode().splitlines()[1:]:
            if ln.strip():
                _, log, key = ln.split(" ")
                rec.roots[log] = key
    except (ValueError, UnicodeDecodeError) as e:
        raise InputError(f"keys.txt: not a keys file ({e})") from None
    policy_bytes = site.get("sigsum.policy") or b""
    rec.policy = L.SigsumPolicy.parse(policy_bytes.decode())
    n = 1
    while (blob := site.get(f"declarations/{n:04d}.txt")) is not None:
        rel = f"declarations/{n:04d}.txt"
        for i, ln in enumerate(blob.decode(errors="replace").split("\n")[1:-1], 2):
            try:
                declare(rec, rep, n, ln)
            except (ValueError, KeyError, TypeError, AttributeError) as e:
                raise InputError(f"{rel} line {i}: cannot read {ln[:60]!r} ({type(e).__name__}: {e})") from None
        head = dict(x.split("=", 1) for x in blob.decode(errors="replace").split("\n")[1:-1]
                    if x.split(" ", 1)[0] not in KINDS and "=" in x)
        if head.get("sigsum_policy") != X.sha256(policy_bytes).hex():
            rep.bad("declarations", f"{rel}: sigsum.policy is not the declared one")
        rec.declarations.append((rel, blob))
        n += 1
    if not rec.declarations:
        raise InputError(f"no declaration at {site.where} (declarations/0001.txt)")
    return rec


def declare(rec: Record, rep: Report, n: int, ln: str) -> None:
    """One line of declaration n. What an earlier declaration fixed stays: a later one that changes
    a key, a gate, a series or a retirement fails, and the first value stands."""
    kind, _, rest = ln.partition(" ")
    if kind not in KINDS:
        return  # a header line: name=value

    def first(what: str, old, new) -> bool:
        if old is None or old == new:
            return True
        rep.bad("declarations", f"declarations/{n:04d}.txt: {what} was already declared otherwise "
                                f"(declaration {rec.declared_in.get(what, 0):04d}); the first stands")
        return False

    if kind == "gate":
        g = json.loads(rest)
        gid = g["gate_id"]
        if first(f"gate {gid}", rec.gates.get(gid), g):
            rec.gates[gid] = g
            rec.declared_in.setdefault(f"gate {gid}", n)
    elif kind == "key":
        log, month, key = rest.split(" ")
        if first(f"key {log} {month}", rec.keys.get((log, month)), key):
            rec.keys[(log, month)] = key
            rec.declared_in.setdefault(f"key {log} {month}", n)
    elif kind == "series":
        t = json.loads(rest)
        sid = t["series_id"]
        date.fromisoformat(t["start_date"])
        if first(f"series {sid}", rec.series.get(sid), t):
            rec.series[sid] = t
            rec.declared_in.setdefault(f"series {sid}", n)
    elif kind == "retire":
        sid, last = rest.split(" ")
        day = date.fromisoformat(last)
        if first(f"retire {sid}", rec.retired.get(sid), day):
            rec.retired[sid] = day
            rec.retired_in.setdefault(sid, n)
            rec.declared_in.setdefault(f"retire {sid}", n)
    elif kind == "fixed":
        f = json.loads(rest)
        rec.fixed[f["file"]] = f["sha256"]


def print_root_keys(rec: Record, rep: Report, pins: Path | None) -> None:
    """Print the root keys' fingerprints; with `pins` (keys.txt itself, or `<log> <fingerprint>`
    lines), every root key on the site must be a pinned one, and every pinned log must be there."""
    rep.lines.append("Root keys (keys.txt on the site; compare them with a second source, or pin them with --root-keys)")
    for log, key in sorted(rec.roots.items()):
        rep.note(f"{log:<10} sha256 {fingerprint(key)}")
    if pins is None:
        return
    want: dict[str, str] = {}
    try:
        for ln in pins.read_text().splitlines():
            p = ln.split("#", 1)[0].split()
            if not p or p[0].startswith("vispera-"):
                continue
            if p[0] == "root" and len(p) == 3:
                want[p[1]] = fingerprint(p[2])
            elif len(p) == 2 and len(p[1]) == 64:
                want[p[0]] = p[1].lower()
            else:
                raise ValueError(f"line {ln[:60]!r}")
    except (OSError, ValueError, UnicodeDecodeError) as e:
        raise InputError(f"--root-keys {pins}: cannot read it ({e})") from None
    for log in sorted(set(want) | set(rec.roots)):
        if log not in rec.roots:
            rep.bad("declarations", f"root key {log}: pinned, but not in keys.txt")
        elif want.get(log) != fingerprint(rec.roots[log]):
            rep.bad("declarations", f"root key {log}: not the pinned one")
        else:
            rep.ok(f"root key {log}: the pinned one")


# --- one logged file -------------------------------------------------------------------------

def logged(site: Site, rel: str, blob: bytes, keys: dict[str, str], rec: Record,
           clocks: dict[str, dict[str, datetime]] | None = None) -> dict[str, datetime | None]:
    """log -> earliest valid stamp on a checkpoint that verifiably holds the file (None: proof but no stamp).
    A log missing from the result has no proof; `!log`: a proof that does not verify (or does not read).
    `clocks`, if given, gets log -> clock -> that clock's valid stamp time."""
    base = "proofs/" + rel.removesuffix(".txt")
    out: dict[str, datetime | None] = {}
    proofs: list[tuple[str, L.Proof]] = []

    def check(log: str, verify) -> None:
        try:
            proofs.append((log, verify()))
        except (ValueError, KeyError, IndexError, TypeError, AttributeError) as e:   # a malformed proof
            proofs.append((log, L.Proof(log, False, b"", f"malformed proof ({type(e).__name__}: {e})")))

    if (p := site.get(f"{base}/sigsum.proof")) is not None and "sigsum" in keys and rec.policy:
        check("sigsum", lambda: L.sigsum_verify(p.decode(), blob, bytes.fromhex(keys["sigsum"]), rec.policy))
    if (q := site.get(f"{base}/rekor-rsa.json")) is not None and "rekor-rsa" in keys:
        check("rekor-rsa", lambda: L.rekor_verify(json.loads(q), blob, keys["rekor-rsa"], rec.trusted_root))
    if (a := site.get(f"{base}/algorand.json")) is not None and "algorand" in keys:
        check("algorand", lambda: L.algo_verify(json.loads(a), blob, keys["algorand"], rec.algod, rec.indexer, rec.genesis))
    for log, pr in proofs:
        if not pr.ok:
            out[f"!{log}"] = None
            continue
        times = []
        for tsa in TSAS:
            tsr = site.get(f"{base}/{log}.{tsa}.tsr")
            if tsr is None:
                continue
            t, expired = X.stamp_check(tsr, pr.checkpoint, tsa)
            if t is not None:
                times.append(t)
                if clocks is not None:
                    clocks.setdefault(log, {})[tsa] = t
                if expired:
                    rec.expired.append(f"{base}/{log}.{tsa}.tsr: certificate no longer valid today, "
                                       f"valid on {t.date().isoformat()} when the stamp was made")
        out[log] = min(times) if times else None
    return out


def counted(res: dict[str, datetime | None], by: datetime | None = None) -> list[datetime]:
    """One time per log, for proofs that verify and are stamped by `by`."""
    best: dict[str, datetime] = {}
    for k, t in res.items():
        if k.startswith("!") or t is None or (by is not None and t > by):
            continue
        log = LOG_OF.get(k, k)
        best[log] = min(t, best.get(log, t))
    return sorted(best.values())


def evidence(clocks: dict[str, dict[str, datetime]], by: datetime, tz) -> str:
    """The logs and clocks an on-time verdict rests on: each stamp made by `by`, in the gate's clock."""
    parts = [f"{log} ({', '.join(f'{tsa} {t.astimezone(tz):%H:%M:%S}' for tsa, t in sorted(c.items()) if t <= by)})"
             for log, c in sorted(clocks.items()) if any(t <= by for t in c.values())]
    return "rests on " + (", ".join(parts) if parts else "nothing")


def describe(res: dict[str, datetime | None]) -> str:
    return ", ".join(f"{k} {'no proof' if k.startswith('!') else (v.isoformat() if v else 'no stamp')}"
                     for k, v in sorted(res.items()))


# --- the audit -------------------------------------------------------------------------------

def gate_instant(g: dict, day: date) -> datetime:
    hh, mm = (int(x) for x in g["time"].split(":"))
    return datetime.combine(day, time(hh, mm), tzinfo=ZoneInfo(g["tz"]))


def horizon(gate_id: str, g: dict | None = None) -> int:
    """Days between the gate and the delivery day: the declared `lead_days`, else from the id (sin.d-2)."""
    if g and "lead_days" in g:
        return int(g["lead_days"])
    return int(gate_id.split(".d-")[1].split("-")[0])


def kind_of(k: str) -> str:
    return "fallback" if k.startswith("fallback-") else k


def check_retirements(rec: Record, rep: Report) -> None:
    """A retirement counts only if its declaration was logged by the gate of the first delivery day
    it drops. Otherwise it fails, and is ignored: the days it would hide are still owed."""
    for sid, last in sorted(rec.retired.items()):
        rel = f"declarations/{rec.retired_in.get(sid, 0):04d}.txt"
        s = rec.series.get(sid)
        g = rec.gates.get(s["gate_id"]) if s else None
        if g is None:
            rep.bad("declarations", f"{rel}: retire {sid}: no such series or gate declared")
            del rec.retired[sid]
            continue
        dropped = last + timedelta(days=1)
        gate_at = gate_instant(g, dropped - timedelta(days=horizon(s["gate_id"], g)))
        t = rec.declared_at.get(rec.retired_in.get(sid, 0))
        if t is None or t > gate_at:
            rep.bad("declarations", f"{rel}: retire {sid} {last}: logged {t.isoformat() if t else 'never (not in 2 logs)'}, "
                                    f"after the gate {gate_at.isoformat()} of {dropped}, the first day it drops; ignored")
            del rec.retired[sid]


PRODUCT = ("kind", "system", "zone", "horizon")


def one_per_product(rec: Record, rep: Report) -> None:
    """At most one active series per (kind, system, zone, horizon) on any delivery day, from the
    declared terms and the retirements. Series whose terms are hidden cannot be checked."""
    rep.lines.append("One active series per (kind, system, zone, horizon)")
    groups: dict[tuple, list[tuple[date, date | None, str]]] = {}
    hidden, unclear = [], []
    for sid, s in sorted(rec.series.items()):
        if all(k in s for k in ("kind", "system", "horizon")):
            groups.setdefault(tuple(s.get(k) for k in PRODUCT), []).append(
                (date.fromisoformat(s["start_date"]), rec.retired.get(sid), sid))
        elif "terms_sha256" in s:
            hidden.append(sid)
        else:
            unclear.append(sid)
    clash = 0
    for key, ss in sorted(groups.items(), key=lambda kv: str(kv[0])):
        ss.sort()
        for i, (a0, a1, a) in enumerate(ss):
            for b0, b1, b in ss[i + 1:]:
                if b0 <= (a1 or date.max) and a0 <= (b1 or date.max):
                    clash += 1
                    rep.bad("uniqueness", f"{a} and {b}: both active from {max(a0, b0)} for "
                                          f"{', '.join(f'{k}={v}' for k, v in zip(PRODUCT, key))}")
    if groups and not clash:
        rep.ok(f"{sum(map(len, groups.values()))} series checked, in {len(groups)} products: one active series each")
    if hidden:
        rep.note(f"not checkable, terms hidden (a salted hash): {', '.join(hidden)}")
    if unclear:
        rep.note(f"not checkable, terms without {', '.join(PRODUCT)}: {', '.join(unclear)}")


def active(rec: Record, gate_id: str, delivery: date) -> list[str]:
    return sorted(sid for sid, s in rec.series.items() if s["gate_id"] == gate_id
                  and date.fromisoformat(s["start_date"]) <= delivery
                  and (sid not in rec.retired or delivery <= rec.retired[sid]))


def audit(site: Site, now: datetime, rekor_from: int | None, rekor_scan: bool,
          sigsum_scan: bool = True, trusted_root: Path | None = None, rekor_to: int | None = None,
          algod: str = L.ALGOD, indexer: str = L.ALGO_INDEXER, algo_scan: bool = True,
          genesis: str = L.ALGO_GENESIS, root_keys: Path | None = None, progress=None) -> Report:
    rep = Report()
    rec = read_record(site, rep)
    rec.trusted_root, rec.algod, rec.indexer, rec.genesis = trusted_root, algod, indexer, genesis
    files: list[tuple[str, bytes, str]] = []  # (path, bytes, key owner: "root" or YYYY-MM)
    print_root_keys(rec, rep, root_keys)

    rep.lines.append("Declarations")
    for n, (rel, blob) in enumerate(rec.declarations, 1):
        res = logged(site, rel, blob, rec.roots, rec)
        files.append((rel, blob, "root"))
        good = counted(res)
        rec.declared_at[n] = good[1] if len(good) >= 2 else None
        if len(good) < 2:
            rep.bad("declarations", f"{rel}: in fewer than 2 logs with a stamp ({describe(res)})")
        else:
            rep.ok(f"{rel}: logged {good[1].isoformat()} ({describe(res)})")
    check_retirements(rec, rep)
    one_per_product(rec, rep)

    rep.lines.append("Gate files")
    in_log: dict[str, list[int | list[str]]] = {}   # log -> [gate files due in it, [those not in it]]

    def keys_of(day: date) -> dict[str, str]:
        return {log: rec.keys[(log, day.strftime("%Y-%m"))] for log in LOGS if (log, day.strftime("%Y-%m")) in rec.keys}

    def read_and_verify(job: tuple[str, date]):
        """One hash file read, and its proofs and stamps checked: done WORKERS at a time, before the
        report is written in order below."""
        gid, day = job
        rel = f"gates/{gid}/{day}.txt"
        blob = site.get(rel)
        if blob is None:
            return None
        clocks: dict[str, dict[str, datetime]] = {}
        return logged(site, rel, blob, keys_of(day), rec, clocks), clocks
    jobs = []
    for gid, g in sorted(rec.gates.items()):
        starts = [date.fromisoformat(s["start_date"]) for s in rec.series.values() if s["gate_id"] == gid]
        if starts:
            day = min(starts) - timedelta(days=horizon(gid, g))
            while gate_instant(g, day) <= now:
                jobs.append((gid, day))
                day += timedelta(days=1)
    with ThreadPoolExecutor(WORKERS) as pool:
        verified = dict(zip(jobs, pool.map(read_and_verify, jobs)))
    for gid, g in sorted(rec.gates.items()):
        n = horizon(gid, g)
        rep.gate_times[gid] = (g, n)
        starts = [date.fromisoformat(s["start_date"]) for s in rec.series.values() if s["gate_id"] == gid]
        if not starts:
            continue
        day = min(starts) - timedelta(days=n)
        while (gate_at := gate_instant(g, day)) <= now:
            rel = f"gates/{gid}/{day}.txt"
            blob = site.get(rel)
            delivery = day + timedelta(days=n)
            want = active(rec, gid, delivery)
            deadline = gate_at   # nothing after the gate
            if blob is None:
                if want and now >= deadline:
                    rep.bad("continuity", f"{rel}: missing")
                rep.gates[(gid, delivery)] = (f"{gid:<16} MISSING" if want and now >= deadline
                                              else f"{gid:<16} no series due" if not want
                                              else f"{gid:<16} not yet (deadline {deadline.isoformat()})")
                day += timedelta(days=1)
                continue
            text = blob.decode(errors="replace")
            lines = text.split("\n")
            head: dict[str, str] = {}
            k = 1
            while k < len(lines) - 1 and "=" in lines[k] and " " not in lines[k]:
                name, _, value = lines[k].partition("=")
                head[name] = value
                k += 1
            body = lines[k:-1]
            try:
                head_ok = (text.endswith("\n") and lines[0] == "vispera-gate-v1" and head.get("gate_id") == gid
                           and datetime.fromisoformat(head.get("gate", "")) == gate_at
                           and ("deadline" not in head or datetime.fromisoformat(head["deadline"]) == deadline))
            except ValueError:
                head_ok = False
            ids = [ln.split(" ")[0] for ln in body]
            well = all(len(p := ln.split(" ")) == 4 and p[1] == str(delivery)
                       and ((p[2] == "none" and p[3] == "-") or
                            (p[2] in ("forecast",) or p[2].startswith("fallback-")) and len(p[3]) == 64)
                       for ln in body)
            if not head_ok or ids != want or not well:
                rep.bad("continuity", f"{rel}: header, lines or active series do not match the declarations")
            kinds: dict[str, int] = {}
            for ln in body:
                p = ln.split(" ")
                kind = p[2] if len(p) > 2 else "?"
                kinds[kind] = kinds.get(kind, 0) + 1
                if p[0] in rec.series and len(p) > 2:
                    per = rep.kinds.setdefault(p[0], {"forecast": 0, "fallback": 0, "none": 0})
                    per[kind_of(kind)] = per.get(kind_of(kind), 0) + 1
                    if kind == "none":
                        rep.bad("continuity", f"{rel}: {p[0]} {delivery}: none, nothing was sealed: a miss")
            late = [w for w in [f"series {sid}" for sid in want] +
                    [f"key {lg} {day:%Y-%m}" for lg in LOGS if (lg, day.strftime("%Y-%m")) in rec.keys]
                    if (t := rec.declared_at.get(rec.declared_in.get(w, 0))) is None or t > gate_at]
            if late:
                rep.bad("declarations", f"{rel}: used before it was declared: {', '.join(late)}")
            keys = keys_of(day)
            res, clocks = verified[(gid, day)]
            files.append((rel, blob, day.strftime("%Y-%m")))
            on_time = counted(res, deadline)
            if now >= deadline:   # a gate file each log should hold by now
                there = {LOG_OF.get(k, k) for k in res if not k.startswith("!")}
                for log in sorted({LOG_OF.get(k, k) for k in keys} & {"sigsum", "rekor", "algorand"}):
                    due = in_log.setdefault(log, [0, []])
                    due[0] += 1
                    if log not in there:
                        due[1].append(rel)
                        if log in REQUIRED:
                            rep.bad("continuity", f"{rel}: not in {log} (no valid proof): a gap in {log}")
                        else:
                            rep.warn(f"{rel}: not in {log} (no valid proof): a gap in {log}, optional")
            status = ("ON TIME" if len(on_time) >= 2 else "pending" if now < deadline else "LATE")
            stamps = " ".join(f"{k}={'NO PROOF' if k.startswith('!') else (v.astimezone(gate_at.tzinfo).strftime('%H:%M:%S') if v else 'NO STAMP')}"
                              for k, v in sorted(res.items()))
            basis = evidence(clocks, deadline, gate_at.tzinfo)
            rep.gates[(gid, delivery)] = (
                f"{gid:<16} {status:<8} {len(body):>3} lines ({', '.join(f'{v} {k}' for k, v in sorted(kinds.items()))}); "
                f"deadline {deadline.strftime('%H:%M')}; {stamps}; {basis}")
            if len(on_time) >= 2:
                rep.ok(f"{rel}: {len(on_time)} logs on time, deadline {deadline.isoformat()}; {basis}")
            elif now < deadline:
                rep.note(f"{rel}: pending, deadline {deadline.isoformat()} ({describe(res)})")
            else:
                rep.bad("timeliness", f"{rel}: {len(on_time)} log(s) stamped by {deadline.isoformat()} "
                                      f"({describe(res)}); {basis}")
            day += timedelta(days=1)

    rep.lines.append("Gate files per log (a gap in Sigsum or Algorand fails continuity; in Rekor, a warning)")
    for log, (due, gaps) in sorted(in_log.items()):
        rep.note(f"{log}: {due - len(gaps)} of {due} hash files logged" + (f"; not in it: {', '.join(gaps)}" if gaps else ""))

    rep.lines.append("Lines by kind, per series (a `none` line is a miss)")
    total = {"forecast": 0, "fallback": 0, "none": 0}
    for sid, per in sorted(rep.kinds.items()):
        rep.note(f"{sid}: " + ", ".join(f"{k} {v}" for k, v in per.items()))
        for k, v in per.items():
            total[k] = total.get(k, 0) + v
    rep.note("total: " + ", ".join(f"{k} {v}" for k, v in total.items()))

    rep.lines.append("Uniqueness: every entry under a declared key, in every log")
    uniqueness(rec, files, rep, rekor_from, rekor_scan, site, sigsum_scan, rekor_to, algo_scan, progress)
    for e in sorted(set(rec.expired)):
        rep.note(e)
    return rep


def uniqueness(rec: Record, files: list[tuple[str, bytes, str]], rep: Report, rekor_from: int | None,
               rekor_scan: bool, site: Site, sigsum_scan: bool = True,
               rekor_to: int | None = None, algo_scan: bool = True, progress=None) -> None:
    """Sigsum and Algorand are required: a count skipped or that cannot run leaves uniqueness NOT
    CHECKED (never PASS). Rekor is optional: skipped or broken, it is only said."""
    owners = {"root": rec.roots, **{m: {lg: k for (lg, mm), k in rec.keys.items() if mm == m}
                                    for m in {m for _, m in rec.keys}}}
    first = rec.declarations[0][0].removesuffix(".txt")
    steps = {"sigsum": (sigsum_scan and rec.policy is not None, _sigsum_count),
             "rekor": (rekor_scan, _rekor_count), "algorand": (algo_scan, _algo_count)}
    for log, (run, count) in steps.items():
        declared = any(("rekor-rsa" if log == "rekor" else log) in k for k in owners.values())
        if not declared:   # a required log with no key: the record cannot show uniqueness (decided 21 Dec)
            if log in REQUIRED:
                rep.unchecked.append(f"{log}: no key declared")
                rep.note(f"{log}: no key declared in this record: uniqueness NOT CHECKED")
            else:
                rep.note(f"{log}: no key declared in this record, nothing to count")
            continue
        if not run:
            if log in REQUIRED:
                rep.unchecked.append(f"{log}: not counted")
                rep.note(f"{log}: not counted (--no-{'algo' if log == 'algorand' else log}-scan): uniqueness NOT CHECKED")
            else:
                rep.note("Rekor: not counted (optional); --rekor-scan counts it")
            continue
        try:
            count(rec, files, rep, owners, first, site, rekor_from=rekor_from, rekor_to=rekor_to,
                  progress=progress)
        except Exception as e:   # a log or node that cannot be read: said, never a PASS
            msg = f"{log}: the count could not run ({type(e).__name__}: {e})"
            if log in REQUIRED:
                rep.unchecked.append(msg)
                rep.note(msg + ": uniqueness NOT CHECKED")
            else:
                rep.warn("Rekor: not counted (optional): " + msg)


def _sigsum_count(rec: Record, files, rep: Report, owners, first, site: Site, **_) -> None:
    by_hash = {X.sha256(bytes.fromhex(k["sigsum"])).hex(): o for o, k in owners.items() if "sigsum" in k}
    expect = {(L.sigsum_leaf_checksum(b).hex(), o): rel for rel, b, o in files}
    found = L.sigsum_scan(rec.policy, set(by_hash))
    seen: dict[tuple[str, str], int] = {}
    for url, hits in found.items():
        for kh, idx, checksum, _ in hits:
            key = (checksum, by_hash[kh])
            seen[key] = seen.get(key, 0) + 1
            if key not in expect:
                rep.bad("uniqueness", f"sigsum {url} leaf {idx}: under key {by_hash[kh]}, not on the site")
    dupes = [expect[k] for k, c in seen.items() if c > 1 and k in expect]
    missing = [rel for k, rel in expect.items() if k not in seen]
    for rel in dupes:
        rep.warn(f"sigsum: {rel} logged more than once: the same file, so no second forecast")
    rep.note(f"sigsum: {sum(seen.values())} entries under our keys in {len(found)} logs; "
             f"{len(expect) - len(missing)} of {len(expect)} site files found")


def _rekor_count(rec: Record, files, rep: Report, owners, first, site: Site, rekor_from=None, rekor_to=None,
                 progress=None, **_) -> None:
    by_key = {k["rekor-rsa"]: o for o, k in owners.items() if "rekor-rsa" in k}
    p0 = site.get(f"proofs/{first}/rekor-rsa.json")
    if rekor_from is None:
        rekor_from = int(json.loads(p0)["logIndex"]) if p0 else 0
    size, hits = L.rekor_scan(REKOR_BASE, rekor_from, set(by_key), last=rekor_to, progress=progress)
    expect = {(base64.b64encode(X.sha256(b)).decode(), o): rel for rel, b, o in files}
    seen = {}
    for idx, k, digest in hits:
        key = (digest, by_key[k], k)
        seen[key] = seen.get(key, 0) + 1
        if key[:2] not in expect:
            rep.bad("uniqueness", f"rekor index {idx}: under key {by_key[k]}, not on the site")
    for k, c in seen.items():
        if c > 1 and k[:2] in expect:
            rep.warn(f"rekor: {expect[k[:2]]} logged {c} times under one key: the same file, so no second forecast")
    got = {k[:2] for k in seen}
    rep.note(f"rekor: read entries {rekor_from}-{size - 1}: {len(hits)} under our keys; "
             f"{sum(1 for k in expect if k in got)} of {len(expect)} site files found")


def _algo_count(rec: Record, files, rep: Report, owners, first, site: Site, **_) -> None:
    # Algorand: each account serves one month; every transaction it sent must be one site file's
    # entry, each file at most once.
    for o, k in owners.items():
        if "algorand" not in k:
            continue
        sent = L.algo_sent(k["algorand"], rec.indexer)
        expect = {X.sha256(b): rel for rel, b, oo in files if oo == o}
        count: dict[bytes, int] = {}
        for t in sent:
            e = L.algo_entry(t)
            if e is None or e not in expect:
                rep.bad("uniqueness", f"algorand {t['id']} ({o}): not a site file's entry")
                continue
            count[e] = count.get(e, 0) + 1
        for e, c in count.items():
            if c > 1:
                rep.warn(f"algorand: {expect[e]} logged {c} times: the same file, so no second forecast")
        rep.note(f"algorand {k['algorand']} ({o}): {len(sent)} transactions; {len(count)} of {len(expect)} site files")


def rekor_progress(done: int, total: int, entries: int) -> None:
    """One line on stderr, rewritten in place: the Rekor count can take hours."""
    end = "\n" if done == total else ""
    print(f"\rrekor: {done} of {total} tiles read ({entries:,} entries, {100 * done // max(total, 1)}%)",
          end=end, file=sys.stderr, flush=True)


def when(text: str) -> datetime:
    t = datetime.fromisoformat(text)
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="vispera-audit", description="The public audit of a Víspera record.",
        epilog="Exit: 0 every rule passes; 1 a rule fails; 2 bad input or an error; "
               "3 nothing fails, but uniqueness was not checked.")
    ap.add_argument("--site", required=True, help="the record's public site: a URL (https://vispera.genau-ai.com) or a local copy")
    ap.add_argument("--cache", type=Path, metavar="FOLDER",
                    help="keep every file read from the site URL in FOLDER, and read it from there next time: "
                         "only new files are downloaded")
    ap.add_argument("--root-keys", type=Path,
                    help="pin the root keys: a copy of keys.txt from a second source, or lines `<log> <sha256 fingerprint>`")
    ap.add_argument("--rekor-scan", action="store_true",
                    help="count Rekor too (optional; about 13 GB and 30 min per day of record)")
    ap.add_argument("--rekor-from", type=int, help="with --rekor-scan: first Rekor index (default: the first declaration's)")
    ap.add_argument("--rekor-to", type=int, help="with --rekor-scan: last Rekor index (default: the log's size)")
    ap.add_argument("--no-rekor-scan", action="store_true", help=argparse.SUPPRESS)   # the default now; kept for old scripts
    ap.add_argument("--no-sigsum-scan", action="store_true", help="skip the Sigsum count (uniqueness: NOT CHECKED)")
    ap.add_argument("--trusted-root", type=Path, help="a Sigstore trusted_root.json (default: the copy shipped here)")
    ap.add_argument("--algod", help="an Algorand MainNet node (algod API); default: a public one")
    ap.add_argument("--algo-indexer", help="an Algorand MainNet indexer; default: a public one")
    ap.add_argument("--no-algo-scan", action="store_true", help="skip the Algorand count (uniqueness: NOT CHECKED)")
    ap.add_argument("--day", type=date.fromisoformat, help="the daily check: one line per gate for this delivery day")
    ap.add_argument("--now", type=when, help="audit as of this time (ISO 8601, e.g. 2026-12-23T18:00Z): "
                                             "for a saved copy of the site; default: now")
    a = ap.parse_args(argv)
    try:
        now = a.now or datetime.now(timezone.utc)
        rep = audit(Site(a.site, a.cache), now, a.rekor_from, a.rekor_scan and not a.no_rekor_scan,
                    not a.no_sigsum_scan, a.trusted_root, a.rekor_to, a.algod or L.ALGOD,
                    a.algo_indexer or L.ALGO_INDEXER, not a.no_algo_scan, L.ALGO_GENESIS, a.root_keys, rekor_progress)
    except KeyboardInterrupt:
        print("vispera-audit: interrupted", file=sys.stderr)
        return 130
    except InputError as e:
        print(f"vispera-audit: error: {e}", file=sys.stderr)
        return 2
    except Exception as e:   # a site, log or node that cannot be read, or a file that does not parse
        print(f"vispera-audit: error: {type(e).__name__}: {str(e).splitlines()[0] if str(e) else ''}", file=sys.stderr)
        return 2
    if a.day:
        print(f"Delivery day {a.day}: one line per gate (stamp times in the gate's clock)")
        for gid, (g, n) in sorted(rep.gate_times.items()):
            line = rep.gates.get((gid, a.day))
            at = gate_instant(g, a.day - timedelta(days=n))
            print("  " + (line or (f"{gid:<16} no series due" if at <= now
                                   else f"{gid:<16} not yet  gate {at.isoformat(timespec='minutes')}")))
        fails = [ln for ln in rep.lines if ln.startswith("FAIL")]
        print(f"\n{len(fails)} failure(s) in the whole record" + (":" if fails else ""))
        print("\n".join(fails))
    else:
        print("\n".join(rep.lines))
    print()
    for rule, verdict in rep.verdicts().items():
        print(f"{rule}: {verdict}")
    if rep.warnings:
        print(f"{rep.warnings} warning(s)")
    if any(rep.failed.values()):
        return 1
    return 0 if rep.passed() else 3


if __name__ == "__main__":
    sys.exit(main())
