# SPDX-License-Identifier: MIT
# Copyright (c) 2026 EoS Project

"""A receipt that lists a gate twice must not be authorized.

The gates were collected into a dict by name, so the last entry won: a receipt
holding V2 as FAIL and, after it, V2 as PASS was authorized. Bundle files
declared twice were already refused.
"""

import hashlib
import json

import pytest

from ebuild.validation.receipts import GATES, ReceiptPin, validate_receipts

COMMIT = "a" * 40
CONTRACT_VERSION = "0.1.0"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _bundle_digest(entries):
    digest = hashlib.sha256()
    for rel, hex_digest in sorted(entries):
        digest.update(f"{rel}\0{hex_digest}\n".encode("utf-8"))
    return digest.hexdigest()


@pytest.fixture
def bundle(tmp_path):
    """A self-consistent receipt + bundle that must authorize."""
    bundle_dir = tmp_path / "bundle"
    (bundle_dir / "cad").mkdir(parents=True)
    files = {
        "cad/board.kicad_pcb": b"board-bytes",
        "report.json": b"{}",
    }
    for rel, data in files.items():
        (bundle_dir / rel).write_bytes(data)
    entries = [(rel, _sha(data)) for rel, data in files.items()]
    receipt = {
        "product_id": "eos-test-product",
        "ecad_commit": COMMIT,
        "contract_version": CONTRACT_VERSION,
        "schema_digest": _sha(b"schema-bytes"),
        "bundle_digest": _bundle_digest(entries),
        "files": [{"path": rel, "sha256": h} for rel, h in entries],
        "gates": [
            {"gate": g, "status": "PASS", "checks": [{"id": f"{g}-1", "status": "PASS"}]}
            for g in GATES
        ],
        "result": "PASS",
    }
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    pin = ReceiptPin(
        ecad_commit=COMMIT,
        contract_version=CONTRACT_VERSION,
        schema_digest=receipt["schema_digest"],
        bundle_digest=receipt["bundle_digest"],
    )
    return tmp_path, bundle_dir, receipt_path, receipt, pin


def _failing(gate):
    return {"gate": gate, "status": "FAIL",
            "checks": [{"id": f"{gate}-1", "status": "FAIL"}]}


@pytest.mark.parametrize("position", ["before", "after"])
def test_a_failing_gate_is_not_hidden_by_a_passing_one(bundle, position):
    _, bundle_dir, receipt_path, receipt, pin = bundle
    if position == "before":
        receipt["gates"].insert(0, _failing("V2"))
    else:
        receipt["gates"].append(_failing("V2"))
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")

    verdict = validate_receipts(receipt_path, bundle_dir, pin)

    assert not verdict.authorized
    assert "gate V2 is declared twice" in verdict.reasons
