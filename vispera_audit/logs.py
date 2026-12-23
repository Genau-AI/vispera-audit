"""The logs: verify one proof, and count every entry under a key. Sigsum, Rekor v2 and Algorand.

Sigsum is several logs. Each entry goes to one log of the declared policy file, picked by the
submit tool among the logs it lists. So a proof names its log, and a count scans every log the
policy names.
"""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from . import crypto as X
from . import merkle as M

UA = {"User-Agent": "vispera-audit/2.0"}
# Sigstore's trusted root (from its TUF repository, 1 Dec 2026). A newer one: --trusted-root FILE,
# e.g. the copy cosign or sigstore-python keep after verifying it through TUF.
TRUSTED_ROOT = Path(__file__).resolve().parent / "certs" / "sigstore-trusted-root.json"


def http(url: str, data: bytes | None = None) -> bytes:
    req = urllib.request.Request(url, data=data, headers=dict(UA))
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


@dataclass
class Proof:
    log: str               # "sigsum <log url>", "rekor <origin>", "algorand"
    ok: bool
    checkpoint: bytes      # the bytes the clocks stamp
    problem: str = ""
    index: int | None = None


# --- Sigsum ----------------------------------------------------------------------------------

@dataclass
class SigsumPolicy:
    logs: dict[str, tuple[bytes, str]]       # log key hash hex -> (public key, url)
    witnesses: dict[str, tuple[bytes, str]]  # witness key hash hex -> (public key, name)
    groups: dict[str, tuple[int, list[str]]]  # group name -> (threshold, member names)
    quorum: str

    @classmethod
    def parse(cls, text: str) -> "SigsumPolicy":
        logs, wits, groups, quorum, names = {}, {}, {}, "", {}
        for ln in text.splitlines():
            p = ln.split("#", 1)[0].split()
            if not p:
                continue
            if p[0] == "log":
                k = bytes.fromhex(p[1])
                logs[X.sha256(k).hex()] = (k, p[2])
            elif p[0] == "witness":
                k = bytes.fromhex(p[2])
                wits[X.sha256(k).hex()] = (k, p[1])
                names[p[1]] = p[1]
            elif p[0] == "group":
                n = len(p) - 3 if p[2] == "all" else (1 if p[2] == "any" else int(p[2]))
                groups[p[1]] = (n, p[3:])
            elif p[0] == "quorum":
                quorum = p[1]
        return cls(logs, wits, groups, quorum)

    def quorum_met(self, cosigned: set[str]) -> bool:
        def met(name: str) -> bool:
            if name in self.groups:
                n, members = self.groups[name]
                return sum(met(m) for m in members) >= n
            return name in cosigned
        return True if self.quorum in ("", "none") else met(self.quorum)


def sigsum_leaf_checksum(file_bytes: bytes) -> bytes:
    """sigsum-submit signs message = SHA-256(file); the leaf holds checksum = SHA-256(message)."""
    return X.sha256(X.sha256(file_bytes))


def sigsum_verify(proof_text: str, file_bytes: bytes, key: bytes, policy: SigsumPolicy) -> Proof:
    kv, path, cos = {}, [], []
    for ln in proof_text.splitlines():
        if "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        if k == "node_hash":
            path.append(bytes.fromhex(v))
        elif k == "cosignature":
            cos.append(v.split())
        else:
            kv[k] = v
    log = policy.logs.get(kv.get("log", ""))
    if log is None:
        return Proof("sigsum ?", False, b"", "the proof's log is not in the declared policy")
    name = f"sigsum {log[1]}"
    root_b64 = base64.b64encode(bytes.fromhex(kv["root_hash"])).decode()
    body = f"sigsum.org/v1/tree/{kv['log']}\n{kv['size']}\n{root_b64}\n".encode()
    kh, sig = kv["leaf"].split()
    checksum = sigsum_leaf_checksum(file_bytes)
    if kh != X.sha256(key).hex():
        return Proof(name, False, body, "the entry is not under the declared key")
    if not X.ed25519_ok(key, bytes.fromhex(sig), b"sigsum.org/v1/tree-leaf\x00" + checksum):
        return Proof(name, False, body, "the leaf signature does not verify")
    leaf = M.leaf_hash(checksum + bytes.fromhex(sig) + bytes.fromhex(kh))
    index = int(kv["leaf_index"])
    try:
        root = M.root_from_inclusion(index, int(kv["size"]), leaf, path)
    except ValueError as e:
        return Proof(name, False, body, f"inclusion: {e}")
    if root.hex() != kv["root_hash"]:
        return Proof(name, False, body, "the inclusion path does not give the root")
    if not X.ed25519_ok(log[0], bytes.fromhex(kv["signature"]), body):
        return Proof(name, False, body, "the log's signature on the tree head does not verify")
    cosigned = set()
    for wkh, t, s in cos:
        w = policy.witnesses.get(wkh)
        if w and X.ed25519_ok(w[0], bytes.fromhex(s), f"cosignature/v1\ntime {t}\n".encode() + body):
            cosigned.add(w[1])
    if not policy.quorum_met(cosigned):
        return Proof(name, False, body, f"witness quorum not met ({len(cosigned)} cosigned)")
    return Proof(name, True, body, index=index)


def sigsum_scan(policy: SigsumPolicy, key_hashes: set[str], batch: int = 512) -> dict[str, list[tuple[str, int, str, str]]]:
    """Every leaf under one of the keys, in every log of the policy: url -> [(key hash, index, checksum, sig)]."""
    out = {}
    for _, url in policy.logs.values():
        head = dict(ln.split("=", 1) for ln in http(f"{url}/get-tree-head").decode().splitlines() if "=" in ln)
        size, start, hits = int(head["size"]), 0, []
        while start < size:
            body = http(f"{url}/get-leaves/{start}/{min(start + batch, size)}").decode()
            leaves = [ln.split("=", 1)[1].split() for ln in body.splitlines() if ln.startswith("leaf=")]
            if not leaves:
                break
            hits += [(kh, start + i, c, s) for i, (c, s, kh) in enumerate(leaves) if kh in key_hashes]
            start += len(leaves)
        out[url] = hits
    return out


# --- Rekor v2 --------------------------------------------------------------------------------

def rekor_log_keys(trusted_root: Path | None = None) -> dict[str, bytes]:
    """origin -> Ed25519 public key of every Rekor v2 shard in the Sigstore trusted root."""
    root = json.loads((trusted_root or TRUSTED_ROOT).read_text())
    out = {}
    for t in root.get("tlogs", []):
        pk = t.get("publicKey", {})
        if pk.get("keyDetails") == "PKIX_ED25519":
            origin = t["baseUrl"].split("://", 1)[1].rstrip("/")
            out[origin] = base64.b64decode(pk["rawBytes"])[-32:]  # SPKI DER: the key is the last 32 bytes
    return out


def rekor_verify(reply: dict, file_bytes: bytes, key_der_b64: str, trusted_root: Path | None = None) -> Proof:
    ip = reply["inclusionProof"]
    envelope = ip["checkpoint"]["envelope"]
    origin = envelope.split("\n", 1)[0]
    name = f"rekor {origin}"
    pub = rekor_log_keys(trusted_root).get(origin)
    if pub is None:
        return Proof(name, False, b"", "Rekor shard not in the Sigstore trusted root")
    body = X.note_signed_by(envelope, origin, pub)
    if body is None:
        return Proof(name, False, b"", "the checkpoint signature does not verify")
    lines = body.split("\n")
    entry_body = base64.b64decode(reply["canonicalizedBody"])
    index, size = int(ip["logIndex"]), int(ip["treeSize"])
    if int(lines[1]) != size or base64.b64decode(lines[2]) != base64.b64decode(ip["rootHash"]):
        return Proof(name, False, body.encode(), "the checkpoint is not the proof's tree")
    try:
        root = M.root_from_inclusion(index, size, M.leaf_hash(entry_body), [base64.b64decode(h) for h in ip["hashes"]])
    except ValueError as e:
        return Proof(name, False, body.encode(), f"inclusion: {e}")
    if root != base64.b64decode(ip["rootHash"]):
        return Proof(name, False, body.encode(), "the inclusion path does not give the root")
    spec = json.loads(entry_body)["spec"]["hashedRekordV002"]
    digest = base64.b64decode(spec["data"]["digest"])
    vkey = spec["signature"]["verifier"]["publicKey"]["rawBytes"]
    if digest != X.sha256(file_bytes):
        return Proof(name, False, body.encode(), "the entry is not this file's SHA-256")
    if vkey != key_der_b64:
        return Proof(name, False, body.encode(), "the entry is not under the declared key")
    if not X.rekor_sig_ok(base64.b64decode(vkey), base64.b64decode(spec["signature"]["content"]), digest):
        return Proof(name, False, body.encode(), "the entry's signature does not verify")
    return Proof(name, True, body.encode(), index=index)


def _tile_path(n: int) -> str:
    s = str(n)
    s = s.zfill((len(s) + 2) // 3 * 3)
    parts = [s[i:i + 3] for i in range(0, len(s), 3)]
    return "/".join([f"x{p}" for p in parts[:-1]] + [parts[-1]])


def rekor_scan(base: str, first: int, keys_b64: set[str], workers: int = 8,
               last: int | None = None, progress=None) -> tuple[int, list[tuple[int, str, str]]]:
    """Every entry under one of the keys from index `first` to `last` (default: the log's size - 1):
    (end of the range + 1, [(index, key, digest b64)]). `progress(tiles done, tiles, entries)` is
    called as tiles are read."""
    size = int(http(f"{base}/api/v2/checkpoint").decode().splitlines()[1])
    if last is not None:
        size = min(size, last + 1)
    full, rest = divmod(size, 256)
    tiles = list(range(first // 256, full)) + ([full] if rest else [])

    def read(t: int) -> list[tuple[int, str, str]]:
        url = f"{base}/api/v2/tile/entries/{_tile_path(t)}"
        if t == full and rest:
            try:
                blob = http(f"{url}.p/{rest}")
            except urllib.error.HTTPError as e:
                if e.code != 404:
                    raise
                blob = http(url)  # the log grew since the checkpoint: the partial tile is now full
        else:
            blob = http(url)
        i, j, hits = 0, 0, []
        while i < len(blob):
            n = int.from_bytes(blob[i:i + 2], "big")
            e = blob[i + 2:i + 2 + n]
            if any(k.encode() in e for k in keys_b64):
                spec = json.loads(e)["spec"]["hashedRekordV002"]
                k = spec["signature"]["verifier"]["publicKey"]["rawBytes"]
                if k in keys_b64 and first <= t * 256 + j < size:
                    hits.append((t * 256 + j, k, spec["data"]["digest"]))
            i, j = i + 2 + n, j + 1
        return hits

    found: list[tuple[int, str, str]] = []
    with ThreadPoolExecutor(workers) as pool:
        for done, hs in enumerate(pool.map(read, tiles), 1):
            found += hs
            if progress and (done == len(tiles) or done % 100 == 0):
                progress(done, len(tiles), min(done * 256, max(size - first, 0)))
    return size, sorted(found)


# --- Algorand --------------------------------------------------------------------------------
# A 0-ALGO payment from the month's account to itself, note "vispera" + SHA-256(file), lease =
# SHA-256(file). The chain checked the account's Falcon-1024 signature before taking it into a
# block; the audit checks the sender, the note, the lease and the block, from any public node.

ALGOD = "https://mainnet-api.algonode.cloud"
ALGO_INDEXER = "https://mainnet-idx.algonode.cloud"
ALGO_GENESIS = "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8="   # MainNet


def _b32(s: str) -> bytes:
    return base64.b32decode(s + "=" * (-len(s) % 8))


def algo_tx(indexer: str, txid: str) -> dict | None:
    try:
        return json.loads(http(f"{indexer}/v2/transactions/{txid}"))["transaction"]
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def algo_block_hash(algod: str, rnd: int) -> bytes:
    return _b32(json.loads(http(f"{algod}/v2/blocks/{rnd}/hash"))["blockHash"])


def algo_entry(tx: dict) -> bytes | None:
    """The 32-byte entry a transaction carries, or None if it is not a Víspera entry."""
    note = base64.b64decode(tx.get("note", ""))
    lease = base64.b64decode(tx.get("lease", "")) if tx.get("lease") else b""
    pay = tx.get("payment-transaction") or {}
    if (tx.get("tx-type") != "pay" or pay.get("amount") != 0 or pay.get("receiver") != tx.get("sender")
            or not note.startswith(b"vispera") or len(note) != 39 or lease != note[7:]):
        return None
    return note[7:]


def algo_verify(info: dict, file_bytes: bytes, address: str, algod: str = ALGOD, indexer: str = ALGO_INDEXER,
                genesis: str = ALGO_GENESIS) -> Proof:
    tx = algo_tx(indexer, info["tx"])
    if tx is None or not tx.get("confirmed-round"):
        return Proof("algorand", False, b"", "transaction not in a block")
    rnd = int(tx["confirmed-round"])
    block = algo_block_hash(algod, rnd)
    if tx.get("genesis-hash") != genesis:
        return Proof("algorand", False, block, "not on the expected Algorand network")
    if tx["sender"] != address:
        return Proof("algorand", False, block, "not sent from the declared account")
    if algo_entry(tx) != X.sha256(file_bytes):
        return Proof("algorand", False, block, "the note is not this file's entry")
    if int(info["round"]) != rnd or _b32(info["block_hash"]) != block:
        return Proof("algorand", False, block, "the proof's round or block hash is not the transaction's")
    return Proof("algorand", True, block, index=rnd)


def algo_sent(address: str, indexer: str = ALGO_INDEXER) -> list[dict]:
    """Every transaction the account ever sent, in a block, from the indexer (oldest first)."""
    out, token = [], ""
    while True:
        q = f"{indexer}/v2/accounts/{address}/transactions?limit=1000" + (f"&next={token}" if token else "")
        page = json.loads(http(q))
        out += [t for t in page.get("transactions", []) if t.get("sender") == address]
        token = page.get("next-token", "")
        if not token or not page.get("transactions"):
            break
    return sorted(out, key=lambda t: (t.get("confirmed-round", 0), t.get("intra-round-offset", 0)))
