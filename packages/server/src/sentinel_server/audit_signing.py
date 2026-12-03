"""The audit log's signing key.

The hash chain in :mod:`.audit` detects an edit to a sealed entry, but anyone who can write the database file
can recompute every hash and present a chain that verifies. Signing closes that: each time entries are sealed,
the new head of the chain is signed with an Ed25519 key that is **not in the database**. It lives in the
operating system's credential store (Windows Credential Manager, the Linux Secret Service) or, where there is
none, in the same private file as Sentinel's other secrets. A rebuilt chain then has no valid signature.

Be clear about the limit. This defends against a database file that is edited by someone, or something,
without access to this user's credential store: a tampered backup, another account, a copy altered on another
machine. Code running as the signed-in user can read the credential store too. The key's fingerprint is what
you compare over time; note it once.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import threading
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .audit_verify import key_id_of, signed_message
from .services import secrets

log = logging.getLogger(__name__)

SECRET_NAME = "audit-signing-key"  # noqa: S105 - the name of the secret, not its value
_lock = threading.Lock()
_cached: Ed25519PrivateKey | None = None


def reset_cache() -> None:
    """Forget the loaded key (tests switch data folders; a running server never needs this)."""
    global _cached
    with _lock:
        _cached = None


def _load_or_create() -> Ed25519PrivateKey:
    global _cached
    with _lock:
        if _cached is not None:
            return _cached
        stored = secrets.get_secret(SECRET_NAME)
        if stored:
            try:
                _cached = Ed25519PrivateKey.from_private_bytes(base64.b64decode(stored, validate=True))
                return _cached
            except ValueError:
                log.error("the stored audit signing key is unreadable; a new key will be created and earlier "
                          "signatures will be reported as made with a key that is no longer present")
        key = Ed25519PrivateKey.generate()
        raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
        where = secrets.set_secret(SECRET_NAME, base64.b64encode(raw).decode("ascii"))
        log.info("created the audit signing key %s (stored in the %s)", key_id_of(_public_bytes(key)), where)
        _cached = key
        return key


def _public_bytes(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def public_key_b64() -> str:
    return base64.b64encode(_public_bytes(_load_or_create())).decode("ascii")


def key_id() -> str:
    return key_id_of(_public_bytes(_load_or_create()))


def sign(seq: int, entry_hash: str) -> tuple[str, str]:
    """Sign the chain head at ``seq``. Returns (key id, base64 signature)."""
    key = _load_or_create()
    signature = key.sign(signed_message(seq, entry_hash))
    return key_id_of(_public_bytes(key)), base64.b64encode(signature).decode("ascii")


# --------------------------------------------------------------------------- anchor and entry authentication
#
# A signature proves "the key holder signed this head". It does not stop the server itself from being talked
# into signing a head an attacker prepared, and that is exactly what a database-only attacker would try: edit
# rows, delete the signature rows, and wait for the server to sign the result. Two more facts kept *outside*
# the database close that:
#
# * the **anchor**: the sequence number and hash of the last head this server sealed. Before sealing anything
#   new, and whenever the log is verified, the database must still contain exactly that entry. A rewritten,
#   reordered or shortened history does not.
# * an **entry tag**: every audit row carries an HMAC made with a key derived from the signing key when the row
#   is written. Only rows with a valid tag are ever sealed, so a row inserted straight into the database (a
#   forged or back-dated entry) is never chained or signed.

ANCHOR_PREFIX = "audit-anchor-"


def database_key(bind: Any) -> str:
    """A short, stable name for the database behind ``bind`` (one credential store may serve several)."""
    url = getattr(bind, "url", None)
    if url is None:  # a Connection: go to its engine
        url = bind.engine.url
    return hashlib.sha256(url.render_as_string(hide_password=True).encode("utf-8")).hexdigest()[:16]


def load_anchor(db_key: str) -> dict[str, Any] | None:
    raw = secrets.get_secret(ANCHOR_PREFIX + db_key)
    if not raw:
        return None
    try:
        data = json.loads(raw)
        return {"seq": int(data["seq"]), "hash": str(data["hash"]),
                "prev_seq": int(data["prev_seq"]), "prev_hash": str(data["prev_hash"])}
    except (ValueError, KeyError, TypeError):
        log.error("the stored audit anchor is unreadable; the audit log will be reported as unanchored")
        return None


def save_anchor(db_key: str, seq: int, entry_hash: str, prev_seq: int, prev_hash: str) -> None:
    secrets.set_secret(ANCHOR_PREFIX + db_key, json.dumps(
        {"seq": seq, "hash": entry_hash, "prev_seq": prev_seq, "prev_hash": prev_hash}, separators=(",", ":")))


def entry_tag(ts_iso: str, actor: str, action: str, target_type: str | None, target_id: str | None,
              detail: dict[str, Any]) -> str:
    """The authentication tag stored with a new audit row (HMAC-SHA256, key derived from the signing key)."""
    key = _load_or_create()
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    mac_key = hashlib.sha256(b"sentinel-audit-entry-tag-v1\n" + raw).digest()
    message = json.dumps({"ts": ts_iso, "actor": actor, "action": action, "target_type": target_type,
                          "target_id": target_id, "detail": detail},
                         sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    return hmac.new(mac_key, message, hashlib.sha256).hexdigest()


def entry_tag_valid(tag: str | None, ts_iso: str, actor: str, action: str, target_type: str | None,
                    target_id: str | None, detail: dict[str, Any]) -> bool:
    if not tag:
        return False
    return hmac.compare_digest(tag, entry_tag(ts_iso, actor, action, target_type, target_id, detail))
