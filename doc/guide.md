# Auditing a Víspera record: a hands-on guide

This guide walks you through an audit of the Víspera public record.
It assumes you are a software engineer.
You need no key and no account from Genau.
Plan for about one hour of your time, plus compute time.

The [README](../README.md) states the rules.
This guide shows how to run the audit and how to read its result.
The [reference](README.md) lists every function and option.

The program prints "gate file".
This guide says "hash file".
They are the same thing: one file per gate and day, one line per series.

## Contents

1. [What you need](#1-what-you-need)
2. [Install](#2-install)
3. [A first run on the shipped record](#3-a-first-run-on-the-shipped-record)
4. [Auditing the live record](#4-auditing-the-live-record)
5. [Pinning the root keys](#5-pinning-the-root-keys)
6. [Reading the report](#6-reading-the-report)
7. [The daily check](#7-the-daily-check)
8. [Troubleshooting](#8-troubleshooting)
9. [What the audit does not prove](#9-what-the-audit-does-not-prove)

## 1. What you need

- Python 3.11 or later.
- [uv](https://docs.astral.sh/uv/), or pip.
- `openssl` on the PATH. It checks the clocks' stamps. Tested with OpenSSL 3.0.2.
- git, to get the shipped test record.
- The network, for the live record and for the counts.
- For the optional Rekor count only: a fast link. It downloads about 13 GB per day of record (section 4.2).

On Windows, read [Windows](#windows) first.

## 2. Install

Clone the repository and build its environment:

    git clone https://github.com/Genau-AI/vispera-audit
    cd vispera-audit
    uv sync

`uv sync` took about 1 second on a Linux laptop, with its packages already cached.
Every command below runs from the repository's root, with `uv run`.

You can also install the command alone:

    uv tool install git+https://github.com/Genau-AI/vispera-audit

or, without uv:

    python -m pip install git+https://github.com/Genau-AI/vispera-audit

The installed command does not include the test record.
For section 3, use the clone.

The repository has no release tag yet.
To fix the version you audit with, note the commit you cloned (`git rev-parse HEAD`).
To install that exact commit, add `@<commit>` to the URL.

## 3. A first run on the shipped record

`tests/fixtures/record` is a small, real record.
It was logged in Sigsum, Rekor v2 and Algorand MainNet on 23 December 2026, with test keys.
It has one declaration, four series and two hash files, one per gate.
Both gates were at 11:22, Mexico City time.

### 3.1 Why `--now`

By default the audit runs as of now.
The shipped record stops on 23 December 2026.
So without `--now`, every later day is missing:

    uv run vispera-audit --site tests/fixtures/record --no-sigsum-scan

Run on 28 December 2026, it ends with:

    timeliness: PASS
    continuity: FAIL (10)
    uniqueness: NOT CHECKED (sigsum: not counted)
    declarations: PASS

Exit code 1.
That is 2 gates times 5 days, 24 to 28 December.
The number grows by 2 each day.
This is the right answer for a record that stopped.

`--now` audits as of a past time.
Use it for any saved copy of a site.
Below, `--now 2026-12-23T18:00Z` is after both gates of 23 December, and before the next ones.

### 3.2 The full run

    uv run vispera-audit --site tests/fixtures/record --now 2026-12-23T18:00Z

It took 48 seconds, almost all of it the Sigsum count.
Output:

    Root keys (keys.txt on the site; compare them with a second source, or pin them with --root-keys)
          algorand   sha256 95b4d53812b1873cc7fd2b6e67f80ac89464ed0b8695203816b7a2a32eb42106
          rekor-rsa  sha256 39e3028896a8f3eba5347827bfc13bcaa0de6579d3302b2c33597a803d6f72ac
          sigsum     sha256 b141b240b13e4d50738f0da263fe600b5ad3ebe9b1c111787d36a2d4cc4df7b5
    Declarations
    ok    declarations/0001.txt: logged 2026-12-23T17:07:34+00:00 (algorand 2026-12-23T17:07:42+00:00, rekor-rsa 2026-12-23T17:07:34+00:00, sigsum 2026-12-23T17:07:29+00:00)
    One active series per (kind, system, zone, horizon)
    ok    4 series checked, in 4 products: one active series each
    Gate files
    ok    gates/sin.d-1/2026-12-23.txt: 3 logs on time, deadline 2026-12-23T11:22:00-06:00; rests on algorand (digicert 11:08:05, freetsa 11:08:06), rekor-rsa (digicert 11:08:00, freetsa 11:08:01), sigsum (digicert 11:07:56, freetsa 11:07:57)
    ok    gates/sin.d-2/2026-12-23.txt: 3 logs on time, deadline 2026-12-23T11:22:00-06:00; rests on algorand (digicert 11:08:29, freetsa 11:08:29), rekor-rsa (digicert 11:08:20, freetsa 11:08:21), sigsum (digicert 11:08:16, freetsa 11:08:17)
    Gate files per log (a gap in Sigsum or Algorand fails continuity; in Rekor, a warning)
          algorand: 2 of 2 hash files logged
          rekor: 2 of 2 hash files logged
          sigsum: 2 of 2 hash files logged
    Lines by kind, per series (a `none` line is a miss)
          test.mx.prices-mda.sin.zona.monterrey.pnd.d-1: forecast 1, fallback 0, none 0
          test.mx.prices-mda.sin.zona.monterrey.pnd.d-2: forecast 1, fallback 0, none 0
          test.mx.prices-mda.sin.zona.puebla.pnd.d-1: forecast 1, fallback 0, none 0
          test.mx.prices-mda.sin.zona.puebla.pnd.d-2: forecast 1, fallback 0, none 0
          total: forecast 4, fallback 0, none 0
    Uniqueness: every entry under a declared key, in every log
          sigsum: 3 entries under our keys in 2 logs; 3 of 3 site files found
          Rekor: not counted (optional); --rekor-scan counts it
          algorand AXEQIOJUXRAFKHVBWKWA5BQT6MPT7Q2SWSKWVCPWAPNI3KAGOG3EEEH6V4 (root): 1 transactions; 1 of 1 site files
          algorand UADG2S6XMDWC3CTREFSHD3BKTWMRSTVFWJZ2YSP5CX4QMGTVKRPOZWDTTY (2026-12): 2 transactions; 2 of 2 site files

    timeliness: PASS
    continuity: PASS
    uniqueness: PASS
    declarations: PASS

Exit code 0.
Section 6 explains each line.
In short:

- The declaration is in 3 logs, each with a stamp.
- Each hash file is in 3 logs, stamped before its gate.
- Each series has its line, and no line is `none`.
- The Sigsum and Algorand counts found the 3 site files and nothing else.

The deadline the audit prints is the gate itself: nothing counts after it.

### 3.3 Without the counts

Skip the Sigsum and Algorand counts for a quick run:

    uv run vispera-audit --site tests/fixtures/record --now 2026-12-23T18:00Z --no-sigsum-scan --no-algo-scan

It took 1 second.
The verdicts:

    timeliness: PASS
    continuity: PASS
    uniqueness: NOT CHECKED (sigsum: not counted; algorand: not counted)
    declarations: PASS

Exit code 3.
The Sigsum and Rekor proofs and the stamps are checked from local files.
The Algorand proofs are checked against a public Algorand node, so this still needs the network.

### 3.4 Break it

Make a copy of the record and change it:

1. Copy `tests/fixtures/record` to a folder named `broken`.
2. In `broken/gates/sin.d-1/2026-12-23.txt`, change the first `forecast` to `fallback-prices-d-1`.
3. Delete `broken/proofs/gates/sin.d-2/2026-12-23/sigsum.proof`.

Then run:

    uv run vispera-audit --site broken --now 2026-12-23T18:00Z --no-sigsum-scan --no-algo-scan

The middle of the report:

    FAIL  continuity   gates/sin.d-1/2026-12-23.txt: not in algorand (no valid proof): a gap in algorand
    WARN  gates/sin.d-1/2026-12-23.txt: not in rekor (no valid proof): a gap in rekor, optional
    FAIL  continuity   gates/sin.d-1/2026-12-23.txt: not in sigsum (no valid proof): a gap in sigsum
    FAIL  timeliness   gates/sin.d-1/2026-12-23.txt: 0 log(s) stamped by 2026-12-23T11:22:00-06:00 (!algorand no proof, !rekor-rsa no proof, !sigsum no proof); rests on nothing
    FAIL  continuity   gates/sin.d-2/2026-12-23.txt: not in sigsum (no valid proof): a gap in sigsum
    ok    gates/sin.d-2/2026-12-23.txt: 2 logs on time, deadline 2026-12-23T11:22:00-06:00; rests on algorand (digicert 11:08:29, freetsa 11:08:29), rekor-rsa (digicert 11:08:20, freetsa 11:08:21)

and the end:

    timeliness: FAIL (1)
    continuity: FAIL (3)
    uniqueness: NOT CHECKED (sigsum: not counted; algorand: not counted)
    declarations: PASS
    1 warning(s)

Exit code 1.
The changed file no longer matches what the logs hold.
So no proof verifies, and the file counts as in no log.
The file without its Sigsum proof is still on time, in Rekor and Algorand.
But it is missing from Sigsum, a required log: a gap.

`tests/test_guide.py` runs every command this guide shows on the shipped record.
It checks each one's exit code and verdicts, so this guide stays true.

## 4. Auditing the live record

The record's site is `https://vispera.genau-ai.com`.

**It is not live yet.**
In December 2026 the address serves a placeholder.
Until the record starts, the audit stops with exit code 2:

    vispera-audit: error: no keys.txt at https://vispera.genau-ai.com: is it the record's address?

Once it is live, run:

    uv run vispera-audit --site https://vispera.genau-ai.com --root-keys pins.txt > audit.txt

Write `pins.txt` first (section 5).
Saving the report to a file lets you read it at leisure.

### 4.1 What runs, and how long

The figures for the live record are estimates.
They come from the shipped record.

| Step | Your time | Compute | Measured? |
|---|---|---|---|
| Read the README | 10 min | | |
| Install | 2 min | about 1 s | measured |
| First run on the shipped record (section 3) | 10 min | 1 s without the counts, 48 s with them | measured |
| Pin the root keys (section 5) | 10 min | | |
| Read the site, check each proof and stamp | | about 3 s per hash file, 16 at a time: about 0.2 s per hash file in all | estimate |
| Sigsum count (required) | | under a minute: 47 s on 23 December 2026 | measured; grows with the logs |
| Algorand count (required) | | a few indexer calls per month of record: under 1 s for the shipped record | measured on the shipped record |
| Rekor count (optional, `--rekor-scan`) | | about 13 GB and 30 min per day of record | estimate |
| Read the report (section 6) | 15 min | | |

A record has one hash file per gate and day: its declarations say how many gates it has.
Up to 16 hash files are read and checked at a time, with their proofs and stamps.
The run time still grows with the age of the record.
By this estimate, a year of one gate a day is about 70 s of compute; multiply by the number of
gates the declarations hold.

### 4.2 The Rekor count

The Rekor count is off by default.
Rekor cannot be searched by key, so the count reads every entry in a range.
In December 2026 Rekor v2 grew by about 9 million entries a day.

Count a range of your choice:

    uv run vispera-audit --site tests/fixtures/record --now 2026-12-23T18:00Z --no-sigsum-scan --no-algo-scan --rekor-scan --rekor-to 384174020

This reads the shipped record's range, from its first declaration's entry to its last hash file's.
It took 2 seconds.
Progress goes to stderr, on one line:

    rekor: 33 of 33 tiles read (8,152 entries, 100%)

The report then says:

    rekor: read entries 384165869-384174020: 3 under our keys; 3 of 3 site files found

With no `--rekor-from`, the range starts at the first declaration's Rekor entry.
With no `--rekor-to`, it ends at the log's current end.

You lose little by skipping it.
A hidden second entry counts only if it is on time in 2 of the 3 logs.
So it must also be in Sigsum or Algorand, and both are counted in full.

### 4.3 Your own Algorand node

By default the audit asks public Algorand servers (algonode).
To use your own, give `--algod URL` and `--algo-indexer URL`.
The record is on Algorand MainNet.

## 5. Pinning the root keys

Everything is checked against the root keys in `keys.txt`.
The audit reads that file from the site you give it.
A site with other root keys is another record.
So you must check the root keys against a second source.

### 5.1 The fingerprint

The audit prints each root key's fingerprint first.
A fingerprint is the SHA-256 of the key as written in `keys.txt`.
The key is hashed as UTF-8 text, with no newline.
For a Sigsum key, that is the 64 hex characters, not the raw bytes.

To compute one yourself:

    python -c "import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest())" <key>

For the shipped record's Sigsum key, `ead0872c...76e10ff9`, this prints `b141b240...cc4df7b5`.
That matches the audit's line.

### 5.2 A second source

Use a copy you got another way:

- The white paper on Zenodo prints the record's root key fingerprints.
- A copy of `keys.txt` you downloaded earlier and kept.
- Fingerprints from another person who audited the record.

The root keys are fixed for the life of the record.
A site with other root keys is another record.

### 5.3 The pin file

`--root-keys FILE` takes one of two forms.

Lines `<log> <fingerprint>`:

    algorand 95b4d53812b1873cc7fd2b6e67f80ac89464ed0b8695203816b7a2a32eb42106
    rekor-rsa 39e3028896a8f3eba5347827bfc13bcaa0de6579d3302b2c33597a803d6f72ac
    sigsum b141b240b13e4d50738f0da263fe600b5ad3ebe9b1c111787d36a2d4cc4df7b5

Or a copy of `keys.txt` itself.
Blank lines, comments after `#`, and lines starting with `vispera-` are ignored.

With the file above saved as `pins.txt`:

    uv run vispera-audit --site tests/fixtures/record --now 2026-12-23T18:00Z --no-sigsum-scan --no-algo-scan --root-keys pins.txt

The report starts:

    Root keys (keys.txt on the site; compare them with a second source, or pin them with --root-keys)
          algorand   sha256 95b4d53812b1873cc7fd2b6e67f80ac89464ed0b8695203816b7a2a32eb42106
          rekor-rsa  sha256 39e3028896a8f3eba5347827bfc13bcaa0de6579d3302b2c33597a803d6f72ac
          sigsum     sha256 b141b240b13e4d50738f0da263fe600b5ad3ebe9b1c111787d36a2d4cc4df7b5
    ok    root key algorand: the pinned one
    ok    root key rekor-rsa: the pinned one
    ok    root key sigsum: the pinned one

Exit code 3, as in section 3.3.

The pin file must list every root key on the site.
A key on the site that the file does not match fails.
A key the file lists that the site lacks also fails.
With a pin file that holds only `sigsum` and a wrong fingerprint (`wrong-pins.txt`):

    uv run vispera-audit --site tests/fixtures/record --now 2026-12-23T18:00Z --no-sigsum-scan --no-algo-scan --root-keys wrong-pins.txt

all three keys fail, and the exit code is 1:

    FAIL  declarations root key algorand: not the pinned one
    FAIL  declarations root key rekor-rsa: not the pinned one
    FAIL  declarations root key sigsum: not the pinned one

`algorand` and `rekor-rsa` fail because the file does not list them.

## 6. Reading the report

### 6.1 The parts, in order

1. **Root keys.** One fingerprint per log. With `--root-keys`, one `ok` or `FAIL` per key.
2. **Declarations.** One line per declaration file. `logged` is the time it reached its second log.
3. **One active series per (kind, system, zone, horizon).** At most one series per product on any day.
   Series whose terms are hidden (a salted hash) are listed as not checkable.
4. **Gate files.** One line per hash file, from each gate's first day to now.
5. **Gate files per log.** How many hash files each log holds, and which are missing.
6. **Lines by kind, per series.** Counts of `forecast`, `fallback` and `none` lines.
7. **Uniqueness.** One line per count: Sigsum, Rekor, Algorand.
8. **Verdicts.** One per rule, then the number of warnings.

Each line starts with a word:

- `ok`: a check passed.
- `FAIL`: a check failed. The second word is the rule.
- `WARN`: worth knowing, but not a failure.
- blank: a note.

### 6.2 The verdicts

There are four: `timeliness`, `continuity`, `uniqueness`, `declarations`.

- `PASS`: no line of that rule failed.
- `FAIL (n)`: n lines of that rule failed. Search the report for `FAIL  <rule>`.
- `NOT CHECKED (...)`: uniqueness only. A required count did not run. The reason is in brackets.

`NOT CHECKED` has three causes:

- `sigsum: not counted` or `algorand: not counted`: you gave `--no-sigsum-scan` or `--no-algo-scan`.
- `<log>: the count could not run (...)`: a network or server error. Run again later.
- `<log>: no key declared`: the record has no key in that log. Running again will not help.

The Rekor count never changes the verdict when it is skipped.

### 6.3 Exit codes

| Exit | Meaning | What to do |
|---|---|---|
| 0 | every rule passes | nothing |
| 1 | a rule fails | read the `FAIL` lines (6.4) |
| 2 | bad input or an error: the site, a log or a node cannot be read, or a file does not parse | read the one line on stderr (section 8) |
| 3 | nothing fails, but uniqueness was not checked | read the `NOT CHECKED` reason (6.2) |

A run with a failure and a skipped count exits 1.
Ctrl-C stops the run with exit code 130.

### 6.4 Each failure line

`REL` is a file's path on the site, such as `gates/sin.d-1/2026-12-23.txt`.

**Timeliness**

- `REL: n log(s) stamped by DEADLINE (...); rests on ...`
  Fewer than 2 logs hold the hash file with a stamp by its deadline.
  In brackets, each log's earliest valid stamp.
  `!log no proof`: the proof is missing or does not verify.
  `no stamp`: a proof, but no valid stamp.
  The forecasts in that file may have been sealed late.

**Continuity**

- `REL: missing`: the hash file for that gate and day is not on the site. A gap.
- `REL: header, lines or active series do not match the declarations`:
  the file's header is wrong, or its series are not the active ones, or a line is malformed.
- `REL: SID DAY: none, nothing was sealed: a miss`: that series has no forecast for that day.
- `REL: not in sigsum (no valid proof): a gap in sigsum`, and the same for `algorand`:
  a required log does not hold the file.
  The same in Rekor is a `WARN`, not a failure.

A `fallback-...` line is not a miss.
It is counted in "Lines by kind", so you can judge it yourself.

**Uniqueness**

- `A and B: both active from DAY for kind=..., system=..., zone=..., horizon=...`:
  two series forecast the same product on the same day.
- `sigsum URL leaf N: under key OWNER, not on the site`:
  an entry under a declared key that the site does not explain. A possible hidden forecast.
- `sigsum: REL logged more than once`: the same file twice in the log.
- `rekor index N: ...`: the same two failures, in Rekor.
- `algorand TXID (OWNER): not a site file's entry`, `algorand: REL logged N times`: the same, in Algorand.

`OWNER` is `root` (a root key) or a month `YYYY-MM` (that month's key).

**Declarations**

- `root key LOG: not the pinned one`, `root key LOG: pinned, but not in keys.txt`: see section 5.
- `declarations/NNNN.txt: in fewer than 2 logs with a stamp (...)`: the declaration is not properly logged.
- `declarations/NNNN.txt: sigsum.policy is not the declared one`:
  the site's `sigsum.policy` differs from the one the declaration fixes.
- `declarations/NNNN.txt: WHAT was already declared otherwise (declaration MMMM); the first stands`:
  a later declaration tries to change a key, a gate or a series. The first one is used.
- `REL: used before it was declared: ...`: a series or key was logged after the gate that used it.
  It could have been chosen after the fact.
- `declarations/NNNN.txt: retire SID DAY: logged ..., after the gate ... of DAY, the first day it drops; ignored`:
  a retirement came too late.
  It is ignored, so the days it would drop are still owed. Expect `missing` lines for them.
- `declarations/NNNN.txt: retire SID: no such series or gate declared`.

In every case, the report alone is the finding.
Keep `audit.txt` and the exact command, and send them to Genau with your question.

### 6.5 The notes

- `certificate no longer valid today, valid on DAY when the stamp was made`:
  a clock's certificate has expired since. The stamp still counts.
- `not checkable, terms hidden`, `not checkable, terms without ...`:
  the one-per-product check cannot see those series' terms.
- `sigsum: E entries under our keys in L logs; F of G site files found`:
  the Sigsum count. `F of G` should be `G of G`.
  Sigsum is several logs; the count reads every log of the declared policy.

## 7. The daily check

`--day YYYY-MM-DD` prints one line per gate for one **delivery day**.
The delivery day is the day the forecasts predict.
A `d-1` gate runs the day before it; a `d-2` gate two days before.

    uv run vispera-audit --site tests/fixtures/record --now 2026-12-23T18:00Z --no-sigsum-scan --no-algo-scan --day 2026-12-25

Output:

    Delivery day 2026-12-25: one line per gate (stamp times in the gate's clock)
      sin.d-1          not yet  gate 2026-12-24T11:22-06:00
      sin.d-2          ON TIME    2 lines (2 forecast); deadline 11:22; algorand=11:08:29 rekor-rsa=11:08:20 sigsum=11:08:16; rests on algorand (digicert 11:08:29, freetsa 11:08:29), rekor-rsa (digicert 11:08:20, freetsa 11:08:21), sigsum (digicert 11:08:16, freetsa 11:08:17)

    0 failure(s) in the whole record


    timeliness: PASS
    continuity: PASS
    uniqueness: NOT CHECKED (sigsum: not counted; algorand: not counted)
    declarations: PASS

Exit code 3.

Each gate's line holds:

- a status: `ON TIME`, `LATE`, `pending` (before its gate), `MISSING`, `no series due`
  (the gate has passed, but no series was due that day), or `not yet` (the gate has not passed);
- the number of lines, by kind;
- the deadline (the gate), in the gate's clock;
- each log's earliest valid stamp (`NO PROOF`, `NO STAMP` if none);
- the logs and clocks the on-time verdict rests on.

The last part lets you apply a stricter rule of your own.
For example, refuse a verdict that rests on one clock alone.

Here, `sin.d-1` for 3 December runs on 2 December, after `--now`: `not yet`.

`--day` runs the whole audit, then prints one day.
It takes as long as a full run.
Its failure list and verdicts cover the whole record, not the one day.

Run it once a day, after the day's last gate.
The gates and their times are in the declarations on the site.

## 8. Troubleshooting

Errors print one line on stderr, starting `vispera-audit: error:`, and exit with 2.

| Message | Cause | What to do |
|---|---|---|
| `no keys.txt at SITE: is it the record's address?` | wrong address, or the site is not live | check `--site` |
| `no declaration at SITE` | the site has no `declarations/0001.txt` | check `--site` |
| `keys.txt: not a keys file` | `keys.txt` is malformed | report it to Genau |
| `declarations/NNNN.txt line N: cannot read ...` | a declaration line does not parse | report it to Genau |
| `--root-keys FILE: cannot read it` | your pin file is missing or malformed | check the file (5.3) |
| `FileNotFoundError: ... 'openssl'` | `openssl` is not on the PATH | install it |
| `ZoneInfoNotFoundError: 'No time zone found with key ...'` | no time zone database (Windows) | see [Windows](#windows) |
| `URLError`, `HTTPError`, `TimeoutError` | a site, log or node did not answer | run again; there is no retry |

Other problems:

- **Every stamp is `NO STAMP`.** The audit reads the stamp time from `openssl ts -text`.
  Another OpenSSL may print it differently. Try OpenSSL 3.0.
- **A count could not run.** The run still finishes. Uniqueness is `NOT CHECKED`, exit 3. Run again later.
- **Many `missing` lines on a saved copy.** Give `--now` with the time you saved it.
- **A Rekor proof fails on a new shard.** Sigstore may have opened a new Rekor log.
  Give a newer trusted root with `--trusted-root FILE`.
  `cosign` and `sigstore-python` keep a copy after verifying it.
- **The public Algorand servers refuse or throttle.** Use your own with `--algod` and `--algo-indexer`.

### Windows

The audit is tested on Linux.
On Windows, two things differ.

- **Time zones.** Python on Windows has no time zone database.
  The audit installs the `tzdata` package there by itself.
- **OpenSSL.** It is not installed by default.
  Git for Windows ships one in `C:\Program Files\Git\usr\bin`.
  Add that folder to the PATH, or install OpenSSL another way.
  Check with `openssl version`.

The commands are the same in PowerShell.
Read the exit code with `$LASTEXITCODE`, not `$?`.

## 9. What the audit does not prove

- **The forecasts' contents.** The audit sees only salted hashes.
  It does not know what was forecast.
  A customer who holds the forecasts checks them against the hash files with `vispera-check`.
- **Accuracy.** Víspera never claims anything about accuracy.
  The audit checks one claim: at most one forecast per series and day, sealed before its gate; a day without one isn't hidden, it shows as a gap.
- **The root keys' origin.** The audit checks that the site matches its root keys.
  Only a second source tells you they are the record's keys (section 5).
- **Uniqueness in Rekor**, unless you run `--rekor-scan`.
