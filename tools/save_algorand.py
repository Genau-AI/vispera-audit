"""Save the Algorand node answers the shipped test record needs, so the tests run offline.

    uv run python tools/save_algorand.py      (writes tests/fixtures/algorand.json)

Reads tests/fixtures/record; asks the public Algorand MainNet nodes (algonode).
"""
import json, sys
from pathlib import Path
from vispera_audit import logs as L
site = Path("tests/fixtures/record")
out = {"tx": {}, "blocks": {}, "sent": {}}
for p in sorted(site.rglob("algorand.json")):
    info = json.loads(p.read_text())
    tx = L.algo_tx(L.ALGO_INDEXER, info["tx"])
    out["tx"][info["tx"]] = tx
    r = int(tx["confirmed-round"])
    out["blocks"][str(r)] = json.loads(L.http(f"{L.ALGOD}/v2/blocks/{r}/hash"))["blockHash"]
addrs = [ln.split()[2] for ln in (site / "keys.txt").read_text().splitlines() if ln.startswith("root algorand")]
addrs += [ln.split()[3] for ln in (site / "declarations/0001.txt").read_text().splitlines() if ln.startswith("key algorand")]
for a in addrs:
    out["sent"][a] = L.algo_sent(a)
Path("tests/fixtures/algorand.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
print({k: len(v) for k, v in out.items()})
