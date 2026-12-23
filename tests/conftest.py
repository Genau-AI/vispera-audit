"""The Algorand nodes, answered from tests/fixtures/algorand.json (tools/save_algorand.py): the tests
run offline, and the proofs are still checked by the audit's own code."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vispera_audit import logs as L

SAVED = json.loads((Path(__file__).resolve().parent / "fixtures" / "algorand.json").read_text())


@pytest.fixture(autouse=True)
def algorand_offline(monkeypatch):
    monkeypatch.setattr(L, "algo_tx", lambda indexer, txid: SAVED["tx"].get(txid))
    monkeypatch.setattr(L, "algo_block_hash", lambda algod, rnd: L._b32(SAVED["blocks"][str(rnd)]))
    monkeypatch.setattr(L, "algo_sent", lambda address, indexer=L.ALGO_INDEXER: list(SAVED["sent"].get(address, [])))
