"""Local trust store for publisher signing keys (TOFU + revocation).

This is deliberately small: a JSON file that pins Ed25519 public keys by keyId.
It does not solve global key distribution; it makes the trust decision explicit
and auditable. Registries may distribute signed trust metadata out of band.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TRUST_FORMAT = "io.modelcontextprotocol.bundle/trust-store/0.1"


class TrustError(Exception):
    """Trust policy violation or invalid trust store."""


# How a pin was established. "registry" is reserved: nothing here writes it yet.
# "rotation" means only the previous key vouches for this one.
PIN_SOURCES = ("tofu", "registry", "manual", "rotation")
UNKNOWN_SOURCE = "unknown"  # pinned before the source was recorded


def key_fingerprint(public_key: str) -> str:
    """SHA-256 of the raw public key bytes, for out-of-band comparison."""
    try:
        return hashlib.sha256(bytes.fromhex(public_key.strip())).hexdigest()
    except ValueError as exc:
        raise TrustError("publicKey must be hexadecimal") from exc


def describe_source(source: str) -> str:
    if source == "manual":
        return "pin source: manual, fingerprint checked out of band"
    if source == "registry":
        return "pin source: registry"
    return f"pin source: {source}, publisher identity NOT verified"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(slots=True)
class TrustedKey:
    key_id: str
    algorithm: str
    public_key: str
    publisher: str = ""
    status: str = "active"  # active | revoked
    pinned_at: str = ""
    rotated_from: str | None = None
    revoked_at: str | None = None
    note: str = ""
    pin_source: str = UNKNOWN_SOURCE

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TrustedKey":
        return cls(
            key_id=str(data.get("keyId", "")),
            algorithm=str(data.get("algorithm", "ed25519")),
            public_key=str(data.get("publicKey", "")).lower(),
            publisher=str(data.get("publisher", "")),
            status=str(data.get("status", "active")),
            pinned_at=str(data.get("pinnedAt", "")),
            rotated_from=data.get("rotatedFrom"),
            revoked_at=data.get("revokedAt"),
            note=str(data.get("note", "")),
            pin_source=source if (source := data.get("pinSource")) in PIN_SOURCES else UNKNOWN_SOURCE,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "keyId": self.key_id,
            "algorithm": self.algorithm,
            "publicKey": self.public_key,
            "publisher": self.publisher,
            "status": self.status,
            "pinnedAt": self.pinned_at,
            "pinSource": self.pin_source,
        }
        if self.rotated_from:
            out["rotatedFrom"] = self.rotated_from
        if self.revoked_at:
            out["revokedAt"] = self.revoked_at
        if self.note:
            out["note"] = self.note
        return out


class TrustStore:
    def __init__(self, path: Path, data: dict[str, Any] | None = None):
        self.path = Path(path)
        self.format = TRUST_FORMAT
        self.keys: dict[str, TrustedKey] = {}
        if data:
            if data.get("format") != TRUST_FORMAT:
                raise TrustError(f"unsupported trust store format: {data.get('format')!r}")
            for item in data.get("keys", []):
                if not isinstance(item, dict):
                    raise TrustError("trust store key entry must be an object")
                key = TrustedKey.from_dict(item)
                if not key.key_id:
                    raise TrustError("trust store key entry missing keyId")
                self.keys[key.key_id] = key

    @classmethod
    def load(cls, path: Path) -> "TrustStore":
        path = Path(path)
        if not path.exists():
            return cls(path, {"format": TRUST_FORMAT, "keys": []})
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise TrustError(f"cannot read trust store {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise TrustError("trust store root must be an object")
        return cls(path, data)

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "format": self.format,
            "keys": [self.keys[k].to_dict() for k in sorted(self.keys)],
        }
        self.path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def get(self, key_id: str) -> TrustedKey | None:
        return self.keys.get(key_id)

    def _refuse_revoked(self, public_key: str) -> None:
        """A revoked key stays revoked when it comes back under another keyId."""
        for key in self.keys.values():
            if key.status == "revoked" and key.public_key == public_key:
                raise TrustError(f"public key was revoked as keyId {key.key_id!r}; refusing to trust it again")

    def pin(self, *, key_id: str, public_key: str, publisher: str = "", algorithm: str = "ed25519", note: str = "", tofu: bool = False, fingerprint: str = "") -> TrustedKey:
        if algorithm != "ed25519":
            raise TrustError(f"unsupported trust algorithm: {algorithm!r}")
        public_key = public_key.lower().strip()
        if not key_id:
            raise TrustError("keyId is required")
        if not public_key:
            raise TrustError("publicKey is required")
        if fingerprint:
            expected = fingerprint.lower().replace(":", "").strip()
            if key_fingerprint(public_key) != expected:
                raise TrustError(f"fingerprint for keyId {key_id!r} does not match the public key; refusing to pin")
        existing = self.keys.get(key_id)
        if existing:
            if existing.public_key != public_key:
                raise TrustError(
                    f"keyId {key_id!r} is already pinned to a different public key; refusing to replace"
                )
            if existing.status == "revoked":
                raise TrustError(f"keyId {key_id!r} is revoked; refusing to pin")
            if fingerprint:
                existing.pin_source = "manual"
            return existing
        if not tofu and not fingerprint:
            raise TrustError(
                f"keyId {key_id!r} is not pinned; pass --trust-tofu to pin this key on first use"
            )
        self._refuse_revoked(public_key)
        key = TrustedKey(
            key_id=key_id,
            algorithm=algorithm,
            public_key=public_key,
            publisher=publisher,
            status="active",
            pinned_at=_now(),
            note=note,
            pin_source="manual" if fingerprint else "tofu",
        )
        self.keys[key_id] = key
        return key

    def revoke(self, key_id: str, *, note: str = "") -> TrustedKey:
        """Revoke a key and every successor that only this key vouches for."""
        key = self.keys.get(key_id)
        if key is None:
            raise TrustError(f"keyId {key_id!r} is not in trust store")
        key.status = "revoked"
        key.revoked_at = _now()
        if note:
            key.note = note
        # Walk through already retired keys too, or a double rotation would escape.
        seen, pending = {key_id}, [key_id]
        while pending:
            parent = pending.pop()
            for successor in self.keys.values():
                if (
                    successor.rotated_from != parent
                    or successor.key_id in seen
                    or successor.pin_source == "manual"
                ):
                    continue
                seen.add(successor.key_id)
                pending.append(successor.key_id)
                if successor.status == "active":
                    successor.status = "revoked"
                    successor.revoked_at = key.revoked_at
                    successor.note = f"predecessor {key_id} was revoked"
        return key

    def rotate(self, *, old_key_id: str, new_key_id: str, new_public_key: str, publisher: str = "", note: str = "") -> TrustedKey:
        old = self.keys.get(old_key_id)
        if old is None:
            raise TrustError(f"old keyId {old_key_id!r} is not pinned")
        if old.status != "active":
            raise TrustError(f"old keyId {old_key_id!r} is not active")
        existing = self.keys.get(new_key_id)
        if existing:
            raise TrustError(f"new keyId {new_key_id!r} already exists in trust store")
        new_public_key = new_public_key.lower().strip()
        self._refuse_revoked(new_public_key)
        if new_public_key == old.public_key:
            raise TrustError("the new key is the same as the old key")
        new_key = TrustedKey(
            key_id=new_key_id,
            algorithm="ed25519",
            public_key=new_public_key,
            publisher=publisher or old.publisher,
            status="active",
            pinned_at=_now(),
            rotated_from=old_key_id,
            note=note,
            pin_source="rotation",
        )
        self.keys[new_key_id] = new_key
        old.status = "revoked"
        old.revoked_at = _now()
        old.note = old.note or f"rotated to {new_key_id}"
        return new_key

    def check_ed25519(self, *, key_id: str, public_key: str, tofu: bool = False, publisher: str = "") -> tuple[bool, str]:
        """Return (ok, message). Pins on TOFU if allowed."""
        public_key = public_key.lower().strip()
        existing = self.keys.get(key_id)
        if existing is None:
            if not tofu:
                return False, f"keyId {key_id!r} is not pinned (use --trust-tofu to pin on first use)"
            try:
                self.pin(key_id=key_id, public_key=public_key, publisher=publisher, tofu=True)
            except TrustError as exc:
                return False, str(exc)
            return True, f"pinned keyId {key_id!r} on first use ({describe_source('tofu')})"
        if existing.algorithm != "ed25519":
            return False, f"keyId {key_id!r} has unsupported algorithm {existing.algorithm!r}"
        if existing.status == "revoked":
            return False, f"keyId {key_id!r} is revoked"
        if existing.public_key != public_key:
            return False, f"public key for keyId {key_id!r} does not match pinned key"
        return True, f"keyId {key_id!r} matches pinned trust store entry ({describe_source(existing.pin_source)})"
