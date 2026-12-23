# vispera-audit

The public audit of a Víspera record. Anyone can run it, with no key and no account: it needs
only the record's public site and the public logs.

Genau publishes one forecast per series, every day, sealed before the day it predicts. This
program checks that claim against the logs, not against Genau's word.

## Run

    uv tool install git+https://github.com/Genau-AI/vispera-audit
    vispera-audit --site https://vispera.genau-ai.com

The record's site is `https://vispera.genau-ai.com`. Needs Python 3.11 or later, `openssl` on the
PATH (for the clocks' stamps), and the network. The default run counts Sigsum and Algorand and
takes a few minutes; it does not count Rekor (below).

A hands-on guide, with a worked example, its output, run times and how to read each line: [`doc/guide.md`](doc/guide.md).

To try it first on the small, real record shipped with the tests (logged on 23 December 2026):

    vispera-audit --site tests/fixtures/record --now 2026-12-23T18:00Z

| Option | |
|---|---|
| `--root-keys FILE` | pin the root keys: a copy of `keys.txt` from a second source, or lines `<log> <fingerprint>` (below) |
| `--rekor-scan` | also count Rekor: optional, and slow (about 13 GB and 30 min per day of record; below). Prints its progress |
| `--rekor-from N`, `--rekor-to N` | with `--rekor-scan`: the range of Rekor indexes to read (default: from the first declaration's entry to the log's end) |
| `--no-sigsum-scan`, `--no-algo-scan` | skip the Sigsum or Algorand count: uniqueness is then `NOT CHECKED` |
| `--algod URL`, `--algo-indexer URL` | an Algorand MainNet node and indexer (default: public ones, algonode) |
| `--trusted-root FILE` | a newer Sigstore trusted root (below) |
| `--day YYYY-MM-DD` | the daily check: one line per gate for that delivery day (status, lines by kind, each log's stamp time, the logs and clocks the verdict rests on), then the record's failures |
| `--now TIME` | audit as of that time (ISO 8601), for a saved copy of the site; default: now |

It prints the root keys' fingerprints, one line per declaration and per hash file, the hash
files each log holds, the lines by kind for each series, the counts, then one verdict per rule:
`PASS`, `FAIL (n)` or, for uniqueness only, `NOT CHECKED`.

| Exit | |
|---|---|
| 0 | every rule passes |
| 1 | a rule fails |
| 2 | bad input or an error: the site, a log or a node cannot be read, or a file does not parse (one line on stderr) |
| 3 | nothing fails, but uniqueness was not checked: the Sigsum or Algorand count was skipped or could not run, or the record declares no key in one of them |

## The root keys

Everything else is checked against the root keys in `keys.txt`, and the audit reads that file
from the site it is given. A site with other root keys is another record. So the audit prints
each root key's fingerprint first: the SHA-256 of the key as written in `keys.txt`. Compare
them with a copy you got another way (the white paper, an earlier download), or pin them:

    vispera-audit --site https://vispera.genau-ai.com --root-keys my-copy-of-keys.txt

A root key on the site that is not the pinned one fails.

## The three rules

- **Timeliness.** Each hash file is in at least 2 of the 3 logs (Sigsum, Rekor v2, Algorand),
  each time in a checkpoint or block that at least one of the 2 clocks (freetsa, DigiCert) stamped
  by the declared gate: nothing counts after the gate. For each hash file the audit prints
  which logs and which clocks the verdict rests on, so you can apply your own rule, for example
  refuse a verdict that rests on one clock alone.
- **Continuity.** One hash file per gate and day, from each gate's first day to today. Each has
  one line per series active that day, sorted, and no other line. Each line is `forecast`, a
  `fallback-...`, or `none`; a `none` line is a miss, and fails. The audit prints, for each
  series, how many lines of each kind it has. A hash file that is not in Sigsum or not in Algorand
  is a gap in that log, and fails; one missing only from Rekor is a warning.
- **Uniqueness.** Under each declared key, Sigsum and Algorand hold exactly the entries the
  site explains: one per gate and day, one per declaration, nothing else. A second entry for a
  day would be a second, hidden forecast; the count finds it. Both counts are required: if one is
  skipped or cannot run, or the record declares no key in one of the two, uniqueness is `NOT CHECKED`, never `PASS`. The Rekor count is optional.
  Also, at most one series is active per (kind, system, zone, horizon) on any day, from the
  declared terms and retirements; the audit names the series that break it.

Declarations (the series, the gates, the keys) are logged under the root keys in `keys.txt`.
Each key and each series must be declared (in 2 logs, with a stamp) before the first gate that
uses it. Otherwise Genau could run several records under undeclared keys and declare only the
best one afterwards. What a declaration fixes stays fixed: a later declaration that changes a
key, a gate or a series fails, and the first one stands. A series is retired by a `retire`
line; it counts only if its declaration was logged before the gate of the first day it drops.
A retirement declared later fails, and the days it would drop are still owed.

## What it verifies, log by log

- **Sigsum.** The leaf's signature by the declared key, the inclusion proof, the log's signature
  on the tree head, and the witness quorum of the declared policy.
- **Rekor v2.** The entry's signature by the declared key (RSA-3072), the inclusion proof, and the log's
  signature on the checkpoint. The log keys come from Sigstore's trusted root: a copy ships in
  `vispera_audit/certs/sigstore-trusted-root.json`; give a newer one with `--trusted-root FILE`
  (for example the copy `cosign` or `sigstore-python` keep after verifying it through TUF).
  A new Rekor shard appears there when Sigstore opens one; `log2025-1` has been the only v2
  shard since 23 September 2025.
- **Algorand.** The transaction, from any public node: on MainNet, in a block, sent by the
  declared account (a Falcon-1024 account: the chain checked its signature before taking it),
  a 0-ALGO payment to itself with note `vispera` + the hash file's SHA-256 and lease = that
  SHA-256; the proof's round and block hash are the transaction's.
- **Clocks.** Each RFC 3161 stamp, over the SHA-256 of the checkpoint (Sigsum and Rekor: the
  signed note body; Algorand: the 32-byte block hash), verified to the clock's root certificate
  (`vispera_audit/certs/`). Certificates are checked at the stamp's own time, so a stamp stays
  valid after the clock's certificate expires.

## Sigsum is several logs

Sigsum is not one log. Each entry goes to **one log of the declared Sigsum policy**
(`sigsum.policy` on the site, its SHA-256 in the declarations), picked by the submit tool among
the logs the policy lists: today `seasalp.glasklar.is` and `ginkgo.tlog.mullvad.net`. Genau
chooses the list; the tool picks within it, so two days' entries may sit in two different logs.

So the audit reads the policy from the site, checks it is the declared one, and **scans every
log it names**. A change of policy is a new declaration, logged before the first gate it applies to.

## The cost of counting, and who counts

- **Sigsum:** the logs are small. A full scan reads about 25 MB, in under a minute.
- **Algorand:** each month has its own account. An indexer lists every transaction it ever sent:
  each must be one hash file's entry, each file at most once. A few calls per month.
- **Rekor v2:** it cannot be searched by key, so the count reads every entry in a range. The log
  grew by about 8.9 million entries a day in December 2026: about 13 GB to download, and about
  29 minutes of scan on a good link, per day of record. A year is several terabytes.

The Rekor count is optional and off by default. Turn it on with `--rekor-scan`, over the range you choose with `--rekor-from` and `--rekor-to`; it prints its progress as it reads.

A client loses little by skipping it. A hidden second entry only counts if it is on time in 2 of
the 3 logs, so it must also appear in Sigsum or Algorand, and those two are cheap to count in
full. The Rekor count is a second net, not the only one.

## The code

| File | Does |
|---|---|
| `vispera_audit/audit.py` | reads the site, applies the three rules, prints the result |
| `vispera_audit/logs.py` | reads and checks each log |
| `vispera_audit/crypto.py` | signatures, signed notes, RFC 3161 stamps |
| `vispera_audit/merkle.py` | inclusion proofs |

`doc/` lists every function. To rebuild it:

    uv run python tools/make_doc.py vispera_audit --cli "uv run vispera-audit"

The program prints "gate file" for what this page calls the hash file.

## Tests

    uv run --with pytest pytest -q

The tests run offline on a small real record, logged in Sigsum, Rekor v2 and Algorand MainNet on
23 December 2026 with test keys (`tests/fixtures/record`); the Algorand nodes' answers for it are
saved in `tests/fixtures/algorand.json` (`tools/save_algorand.py`). `tests/test_rules.py` changes that record to break
each rule (a replaced key, a back-dated retirement, `none` lines, two series for one product,
a gap in one log, a late stamp, a skipped count, bad input) and checks the audit catches it.

## License

MIT, copyright (c) 2026 Genau AI LLC: see [`LICENSE`](LICENSE).

---

[Víspera](https://vispera.genau-ai.com) · [Genau](https://genau-ai.com) · [LinkedIn](https://www.linkedin.com/company/genau-ai)
