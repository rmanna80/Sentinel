"""Tamper-evident audit log.

Entries are inserted unsealed inside the caller's transaction. Right after that transaction commits, a
single sealer numbers them (``seq``) in commit order and chains each one to the previous with SHA-256.
Sealing after commit is what keeps the chain intact when requests run concurrently: nothing is chained to a
row another transaction has not committed yet.

What the chain proves: an edit to any sealed row, or a row removed from the middle, is detected.

The chain alone cannot stop someone who can write the database file from recomputing every hash. Three
things kept **outside the database** (in the credential store, see ``audit_signing``) deal with that:

* each new head is signed with an Ed25519 key, so an export can be verified anywhere;
* the **anchor** records the last head this server sealed. Nothing new is sealed or signed unless the database
  still ends in exactly that entry, and verification compares the two. A rewritten or shortened history, or
  signature rows deleted in the hope that the server signs again, is reported instead of repaired;
* each row carries a tag made when it was written. Rows without a valid tag (inserted straight into the
  table) are never sealed.

The server therefore only ever signs a head that it produced itself, on top of the head it produced last
time. Restoring an older backup makes the database disagree with the anchor on purpose: accept the restored
state explicitly with ``sentinel-server reanchor-audit``.

The limit that remains: code running as the signed-in user can read the credential store, and so can do
everything the server can. Where there is no credential store the key and anchor sit in a private file next
to the database, which protects against a copied or altered database file but not against someone who can
write that folder.
"""

from __future__ import annotations

import json
import logging
import threading
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import event, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import audit_signing
from .audit_verify import FORMAT, GENESIS, VERSION, entry_digest, signature_valid
from .models import AuditEntry, AuditSignature, now

log = logging.getLogger(__name__)

_seal_lock = threading.Lock()


def _digest(prev_hash: str, seq: int, ts: datetime, actor: str, action: str, target_type: str | None,
            target_id: str | None, detail: dict[str, Any]) -> str:
    return entry_digest(prev_hash, seq, ts.isoformat(), actor, action, target_type, target_id, detail)


def record(db: Session, actor: str, action: str, target_type: str | None = None,
           target_id: object | None = None, detail: dict[str, Any] | None = None) -> AuditEntry:
    """Append an unsealed audit entry. The caller commits; sealing follows the commit automatically."""
    ts = now().replace(microsecond=0)
    clean_detail = json.loads(json.dumps(detail or {}, default=str))
    target = str(target_id) if target_id is not None else None
    entry = AuditEntry(ts=ts, actor=actor, action=action, target_type=target_type, target_id=target,
                       detail=clean_detail, prev_hash="", hash="", seq=None,
                       auth=audit_signing.entry_tag(ts.isoformat(), actor, action, target_type, target, clean_detail))
    db.add(entry)
    db.flush()
    db.info["audit_pending"] = True
    return entry


def _tagged(e: AuditEntry) -> bool:
    return audit_signing.entry_tag_valid(e.auth, e.ts.isoformat(), e.actor, e.action, e.target_type, e.target_id,
                                         e.detail)


def _head_row(db: Session) -> tuple[int, str]:
    last = db.execute(select(AuditEntry.seq, AuditEntry.hash).where(AuditEntry.seq.is_not(None))
                      .order_by(AuditEntry.seq.desc()).limit(1)).first()
    return (int(last[0] or 0), str(last[1])) if last is not None else (0, GENESIS)


def _signature_covers(db: Session, seq: int, entry_hash: str) -> bool:
    """True if a stored signature made with the current key covers exactly this head."""
    row = db.execute(select(AuditSignature).where(AuditSignature.seq == seq)).scalar_one_or_none()
    return (row is not None and row.entry_hash == entry_hash and row.key_id == audit_signing.key_id()
            and signature_valid(audit_signing.public_key_b64(), seq, entry_hash, row.signature))


def _chain_intact(db: Session) -> tuple[bool, int | None]:
    prev = GENESIS
    rows = db.execute(select(AuditEntry).where(AuditEntry.seq.is_not(None)).order_by(AuditEntry.seq)).scalars()
    for expected_seq, entry in enumerate(rows, start=1):
        assert entry.seq is not None
        digest = _digest(prev, entry.seq, entry.ts, entry.actor, entry.action, entry.target_type, entry.target_id,
                         entry.detail)
        if entry.seq != expected_seq or entry.prev_hash != prev or entry.hash != digest:
            return False, entry.id
        prev = entry.hash
    return True, None


_reported: set[tuple[str, str]] = set()


def _refuse(db_key: str, why: str) -> int:
    if (db_key, why) not in _reported:  # say it once per process, not on every commit
        _reported.add((db_key, why))
        log.error("audit log NOT sealed: %s Run `sentinel-server verify-audit` for details.", why)
    return 0


def seal(bind: Any | None = None) -> int:
    """Chain every committed, authentic, unsealed entry. Returns how many were sealed.

    Refuses (returns 0, seals and signs nothing) when the database no longer ends in the entry this server
    sealed last: that is what tampering or a restored backup looks like, and neither may be signed silently.
    """
    from .db import get_engine, write_lock_held_by_this_thread

    engine = bind or get_engine()
    if engine.dialect.name == "sqlite" and write_lock_held_by_this_thread() is not None:
        # The caller is inside its own write transaction, so the lock below could never be granted. The
        # entries stay unsealed until that transaction commits or the background loop runs, whichever is first.
        log.debug("audit sealing postponed: this thread is inside a write transaction")
        return 0
    db_key = audit_signing.database_key(engine)
    with _seal_lock, Session(engine) as db:
        if engine.dialect.name == "sqlite":
            # One sealer at a time across processes too (the CLI seals as well): take the write lock before
            # reading the head, so the anchor and the database always move together.
            db.execute(text("BEGIN IMMEDIATE"))
        head_seq, head_hash = _head_row(db)
        anchor = audit_signing.load_anchor(db_key)
        resume_to: tuple[int, str] | None = None  # a seal that was interrupted between anchor and commit
        if anchor is None:
            if head_seq > 0:
                # A log from before anchors existed. Adopt it only if it is whole and its head is signed.
                if not (_chain_intact(db)[0] and _signature_covers(db, head_seq, head_hash)):
                    return _refuse(db_key, "this log has no anchor and its head has no valid signature.")
                audit_signing.save_anchor(db_key, head_seq, head_hash, head_seq, head_hash)
                log.info("audit anchor created at entry %d", head_seq)
        elif (head_seq, head_hash) == (anchor["seq"], anchor["hash"]):
            pass
        elif (head_seq, head_hash) == (anchor["prev_seq"], anchor["prev_hash"]) and anchor["seq"] > head_seq:
            resume_to = (anchor["seq"], anchor["hash"])
        else:
            return _refuse(db_key, f"the database ends at entry {head_seq}, but this server last sealed entry "
                                   f"{anchor['seq']} with a different hash. The log was changed outside Sentinel, "
                                   "or an older backup was restored.")

        pending = [e for e in db.execute(select(AuditEntry).where(AuditEntry.seq.is_(None))
                                         .order_by(AuditEntry.id)).scalars() if _tagged(e)]
        prev, seq = head_hash, head_seq
        hash_at: dict[int, str] = {}
        for e in pending:
            seq += 1
            e.seq, e.prev_hash = seq, prev
            e.hash = prev = _digest(prev, seq, e.ts, e.actor, e.action, e.target_type, e.target_id, e.detail)
            hash_at[seq] = prev
        if resume_to is not None and hash_at.get(resume_to[0]) != resume_to[1]:
            db.rollback()
            return _refuse(db_key, f"entries up to {resume_to[0]} were being sealed when the server stopped, and "
                                   "they are no longer the same entries.")
        if pending:
            # Anchor first, then commit: if the process dies in between, the next seal finds the database one
            # step behind the anchor and re-derives the same head (checked above), instead of finding a
            # database that is ahead of anything it can vouch for.
            audit_signing.save_anchor(db_key, seq, prev, head_seq, head_hash)
        db.commit()
        _sign_head(db, seq, prev)
        return len(pending)


def _sign_head(db: Session, seq: int, entry_hash: str) -> None:
    """Sign the head ``seal`` just confirmed, unless it already is. Never raises: verification reports a gap."""
    if seq == 0:
        return
    try:
        if db.execute(select(AuditSignature.id).where(AuditSignature.seq == seq)).first() is not None:
            return
        key_id, signature = audit_signing.sign(seq, entry_hash)
        db.add(AuditSignature(seq=seq, entry_hash=entry_hash, key_id=key_id, signature=signature))
        db.commit()
    except IntegrityError:  # another process signed the same head first
        db.rollback()
    except Exception:
        db.rollback()
        log.exception("could not sign the audit chain head; it will be signed on the next attempt")


def reanchor(db: Session, *, force: bool = False) -> tuple[bool, str]:
    """Accept the database's current audit log as the one to continue from (after restoring a backup).

    Without ``force`` this only succeeds for a log that is internally whole and whose head carries a valid
    signature from the current key, i.e. a genuine earlier state of this server's own log.
    """
    engine = db.get_bind()
    db_key = audit_signing.database_key(engine)
    head_seq, head_hash = _head_row(db)
    intact, bad = _chain_intact(db)
    if not intact:
        return False, f"The hash chain is broken at entry id {bad}; this log cannot be accepted."
    if head_seq and not _signature_covers(db, head_seq, head_hash) and not force:
        return False, (f"Entry {head_seq}, the newest, is not covered by a valid signature from this server's key. "
                       "If you are sure this database is the one you want, repeat with --force.")
    audit_signing.save_anchor(db_key, head_seq, head_hash, head_seq, head_hash)
    _reported.clear()
    record(db, "local-cli", "audit.reanchored", "audit", None, {"at_seq": head_seq, "forced": force})
    db.commit()
    return True, f"The audit log now continues from entry {head_seq}."


@event.listens_for(Session, "after_commit")
def _seal_after_commit(session: Session) -> None:
    # SQLAlchemy also fires this when a SAVEPOINT is released, while the surrounding transaction is still open
    # and still holds SQLite's write lock. Sealing then would open a second connection and wait for a lock this
    # very thread is holding: 30 seconds of nothing, during which every other write (sign-ins, agent check-ins)
    # times out with "database is locked". Only the outermost commit seals.
    if session.in_nested_transaction():
        return
    if session.info.pop("audit_pending", False):
        try:
            seal(session.get_bind())
        except Exception:
            log.exception("could not seal audit entries; they will be sealed on the next attempt")


def verify_chain(db: Session) -> tuple[bool, int | None]:
    """Return (intact, first_bad_id) over sealed entries, sealing anything committed but unsealed first."""
    seal(db.get_bind())
    return _chain_intact(db)


def head(db: Session) -> tuple[int, str]:
    """(latest sequence number, its hash): note these down to detect later truncation."""
    last = db.execute(select(AuditEntry).where(AuditEntry.seq.is_not(None))
                      .order_by(AuditEntry.seq.desc()).limit(1)).scalar_one_or_none()
    return (last.seq or 0, last.hash) if last else (0, GENESIS)


def unsealed_count(db: Session) -> int:
    return db.execute(select(func.count(AuditEntry.id)).where(AuditEntry.seq.is_(None))).scalar_one()


# --------------------------------------------------------------------------- signatures and export


@dataclass
class SignatureStatus:
    # ok | unsigned_tail | no_signatures | invalid | other_key | anchor_mismatch | unanchored | untagged_entries
    state: str
    key_id: str
    signatures: int
    signed_through: int  # highest sequence number covered by a signature that verifies with the current key
    latest_seq: int
    detail: str

    @property
    def ok(self) -> bool:
        return self.state == "ok"


def verify_signatures(db: Session) -> SignatureStatus:
    """Check every stored signature against the chain and the current signing key."""
    seal(db.get_bind())
    latest_seq, _ = head(db)
    key_id, public_key = audit_signing.key_id(), audit_signing.public_key_b64()
    rows = list(db.execute(select(AuditSignature).order_by(AuditSignature.seq)).scalars())
    hashes = {seq: digest for seq, digest in db.execute(
        select(AuditEntry.seq, AuditEntry.hash).where(AuditEntry.seq.in_([r.seq for r in rows] or [0])))}
    signed_through, other_key = 0, 0

    def status(state: str, detail: str) -> SignatureStatus:
        return SignatureStatus(state, key_id, len(rows), signed_through, latest_seq, detail)

    for row in rows:
        if hashes.get(row.seq) != row.entry_hash:
            return status("invalid", f"The signature at entry {row.seq} does not match the entry now stored there: "
                                     "the log was changed after it was signed.")
        if row.key_id != key_id:
            other_key += 1
            continue
        if not signature_valid(public_key, row.seq, row.entry_hash, row.signature):
            return status("invalid", f"The signature at entry {row.seq} is not valid.")
        signed_through = max(signed_through, row.seq)
    # The anchor is checked before anything that could be satisfied by rows an attacker controls.
    anchor = audit_signing.load_anchor(audit_signing.database_key(db.get_bind()))
    if anchor is not None:
        at_anchor = db.execute(select(AuditEntry.hash).where(AuditEntry.seq == anchor["seq"])).scalar_one_or_none()
        if latest_seq != anchor["seq"] or at_anchor != anchor["hash"]:
            return status("anchor_mismatch",
                          f"This server last sealed entry {anchor['seq']}, but the database now ends at entry "
                          f"{latest_seq} or holds a different entry there. The log was changed or shortened outside "
                          "Sentinel, or an older backup was restored (then run `sentinel-server reanchor-audit`).")
    elif latest_seq > 0:
        return status("unanchored", "This log has entries but no anchor in the credential store, so it cannot be "
                                    "told apart from a rebuilt copy. If you moved the database to this machine, "
                                    "run `sentinel-server reanchor-audit`.")
    untagged = sum(1 for e in db.execute(select(AuditEntry).where(AuditEntry.seq.is_(None))).scalars()
                   if not _tagged(e))
    if untagged:
        return status("untagged_entries", f"{untagged} unsealed entr{'y was' if untagged == 1 else 'ies were'} not "
                                          "written by this server (no valid authentication tag). They have not "
                                          "been added to the chain.")
    if latest_seq == 0:
        return status("ok", "The audit log is empty.")
    if other_key and signed_through < latest_seq:
        return status("other_key", f"{other_key} signature(s) were made with a signing key that is no longer in the "
                                   "credential store, so they cannot be checked here. If you did not reset the "
                                   "key, treat the log as unverified.")
    if not rows:
        return status("no_signatures", "No signatures are stored for this log.")
    if signed_through < latest_seq:
        return status("unsigned_tail", f"Entries after {signed_through} are not covered by a signature.")
    return status("ok", f"Every entry up to {latest_seq} is covered by a valid signature from key {key_id}.")


def export_bundle(db: Session) -> dict[str, Any]:
    """Everything needed to verify the log elsewhere: sealed entries, signatures, and the public key."""
    seal(db.get_bind())
    entries = [
        {"seq": e.seq, "ts": e.ts.isoformat(), "actor": e.actor, "action": e.action, "target_type": e.target_type,
         "target_id": e.target_id, "detail": e.detail, "prev_hash": e.prev_hash, "hash": e.hash}
        for e in db.execute(select(AuditEntry).where(AuditEntry.seq.is_not(None)).order_by(AuditEntry.seq)).scalars()
    ]
    signatures = [
        {"seq": s.seq, "entry_hash": s.entry_hash, "key_id": s.key_id, "signature": s.signature,
         "signed_at": s.signed_at.isoformat()}
        for s in db.execute(select(AuditSignature).order_by(AuditSignature.seq)).scalars()
    ]
    return {"format": FORMAT, "version": VERSION, "exported_at": now().isoformat(),
            "key_id": audit_signing.key_id(), "public_key": audit_signing.public_key_b64(),
            "entries": entries, "signatures": signatures}

