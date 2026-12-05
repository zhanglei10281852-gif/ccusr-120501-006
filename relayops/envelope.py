"""Versioned signed route envelopes and custody receipts.

A route envelope is the "完整报文 +  detached signature" pair carried by the
relay network (``fixtures/envelopes/<route>.bin`` + ``.sig``).  The envelope
bytes are the exact signed bytes; ``envelope-index.json`` records their
SHA-256 and size.  A recipient may only start the counter business once the
*whole* object and signature are durably present and verified
(``proof_policy.confirmation_for_release``).

A station hand-over additionally produces a custody receipt that references
the original package digest (``CustodyReceipt``).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .crypto_ed25519 import (
    KeyPair,
    sha256_hex,
    sign,
    verify,
    verify_or_raise,
)


def canonical_bytes(obj: Any) -> bytes:
    """Compact UTF-8 JSON with insertion order preserved (the fixture style)."""
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def pretty_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=False)


@dataclass
class VerifiedEnvelope:
    route: str
    raw: bytes
    obj: dict[str, Any]
    signature: bytes
    signer_public: bytes
    sig_valid: bool
    source_path: Path | None = None
    sig_path: Path | None = None
    expected_sha256: str | None = None
    index_size: int | None = None

    @property
    def sha256(self) -> str:
        return sha256_hex(self.raw)

    @property
    def size(self) -> int:
        return len(self.raw)

    @property
    def case(self) -> str:
        return self.obj["case"]

    @property
    def destination(self) -> str:
        return self.obj["next"]

    @property
    def source(self) -> str:
        return self.obj.get("source", "")

    @property
    def max_quantity(self) -> int:
        return int(self.obj["max_quantity"])

    @property
    def issue_seconds(self) -> int:
        return int(self.obj["issue_seconds"])

    @property
    def expiry_seconds(self) -> int:
        return int(self.obj["expiry_seconds"])

    @property
    def batches(self) -> list[str]:
        return list(self.obj.get("item", {}).get("codes", []))

    @property
    def authority_revision(self) -> str:
        return self.obj.get("item", {}).get("authority_revision", "")

    @property
    def claims(self) -> list[dict[str, str]]:
        return list(self.obj.get("lines", []))

    def within_validity(self, at_seconds: int) -> bool:
        return self.issue_seconds <= at_seconds <= self.expiry_seconds

    def verify_index(self, index_entry: dict | None,
                     signature_size: int | None = None) -> list[str]:
        """Check the envelope-index entry.

        ``sha256`` covers the ``.bin`` bytes; ``size_bytes`` is the total
        route-package size (``.bin`` + detached ``.sig``), e.g. 876 + 64 = 940
        for clinic-record (matching ``slot_file_and_signature_B``).
        """
        problems = []
        if index_entry is None:
            return ["missing envelope-index entry"]
        if index_entry.get("sha256") != self.sha256:
            problems.append(
                f"sha256 mismatch: file {self.sha256[:16]} != index "
                f"{str(index_entry.get('sha256'))[:16]}")
        sig_size = len(self.signature) if signature_size is None else signature_size
        package_size = self.size + sig_size
        if int(index_entry.get("size_bytes", -1)) != package_size:
            problems.append(
                f"package size mismatch: bin {self.size} + sig {sig_size} "
                f"= {package_size} != index {index_entry.get('size_bytes')}")
        return problems


def load_verified_envelope(bin_path: str | Path, sig_path: str | Path,
                           signer_public: bytes,
                           index_entry: dict | None = None
                           ) -> VerifiedEnvelope:
    bin_path = Path(bin_path)
    sig_path = Path(sig_path)
    raw = bin_path.read_bytes()
    signature = sig_path.read_bytes()
    sig_valid = verify(signer_public, raw, signature)
    if not sig_valid:
        raise ValueError(f"signature invalid for envelope {bin_path.name}")
    obj = json.loads(raw.decode("utf-8"))
    env = VerifiedEnvelope(
        route=obj["route"], raw=raw, obj=obj, signature=signature,
        signer_public=signer_public, sig_valid=True,
        source_path=bin_path, sig_path=sig_path,
        expected_sha256=(index_entry or {}).get("sha256"),
        index_size=(index_entry or {}).get("size_bytes"))
    problems = env.verify_index(index_entry)
    if problems:
        raise ValueError("; ".join(problems))
    return env


@dataclass
class SignedDocument:
    """A generic signed JSON document (signature change, counter receipt...)."""
    doc: dict[str, Any]
    raw: bytes
    signature: bytes
    signer_public: bytes | None = None

    def verify(self, public_key: bytes) -> bool:
        return verify(public_key, self.raw, self.signature)


def issue_signed_document(doc: dict[str, Any], keypair: KeyPair) -> SignedDocument:
    raw = canonical_bytes(doc)
    sig = sign(keypair.seed, raw)
    return SignedDocument(doc=doc, raw=raw, signature=sig,
                          signer_public=keypair.public)


def verify_signed_document(raw: bytes, signature: bytes,
                           public_key: bytes) -> dict[str, Any]:
    verify_or_raise(public_key, raw, signature)
    return json.loads(raw.decode("utf-8"))


def write_signed_document(path_stem: str | Path, doc: dict[str, Any],
                          keypair: KeyPair) -> tuple[Path, Path, SignedDocument]:
    """Write ``<stem>.json`` + ``<stem>.sig``; return paths and document."""
    stem = Path(path_stem)
    raw = canonical_bytes(doc)
    sig = sign(keypair.seed, raw)
    json_path = stem.with_suffix(".json")
    sig_path = stem.with_suffix(".sig")
    json_path.write_bytes(raw)
    sig_path.write_bytes(sig)
    return json_path, sig_path, SignedDocument(doc, raw, sig, keypair.public)


def make_custody_receipt(*, receipt_id: str, custodian: str, site: str,
                         action: str, route: str, original_sha256: str,
                         original_size: int, at_seconds: int,
                         items: list[dict[str, Any]] | None = None,
                         evidence_refs: list[str] | None = None,
                         signature_sha256: str | None = None,
                         extra: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build the station custody credential that carries the original digest.

    This is the "本站实际移交产生另一个带有原件摘要的保管凭据" artifact.
    """
    doc: dict[str, Any] = {
        "kind": "custody-receipt",
        "receipt_id": receipt_id,
        "custodian": custodian,
        "site": site,
        "action": action,  # handover / intake / return / relay-accept
        "route": route,
        "at_seconds": at_seconds,
        "original_package": {
            "route": route,
            "sha256": original_sha256,
            "size_bytes": original_size,
        },
        "items": items or [],
        "evidence_refs": evidence_refs or [],
    }
    if signature_sha256:
        doc["original_signature_sha256"] = signature_sha256
    if extra:
        doc.update(extra)
    return doc
