"""The audit log against someone who can write the database but cannot read the credential store.

Each test performs the attack with plain SQL, the way a tampered backup or another account would, and then
runs the product's own verification. Before the anchor existed every one of these came back "verified",
because verification itself sealed and signed whatever it found.
"""

from __future__ import annotations

import pytest
from sentinel_server import audit, audit_signing, cli
from sentinel_server.audit_verify import GENESIS, entry_digest
from sentinel_server.db import get_engine, session_scope
from sentinel_server.models import AuditEntry, AuditSignature
from sqlalchemy import delete, select, text, update


def _activity(browser, n: int = 4) -> None:
    for i in range(n):
        assert browser.post("/api/assistant/conversations", json={"title": f"c{i}"}).status_code == 201


def _rebuild_chain(db) -> None:
    prev = GENESIS
    for e in db.execute(select(AuditEntry).where(AuditEntry.seq.is_not(None)).order_by(AuditEntry.seq)).scalars():
        e.prev_hash = prev
        e.hash = prev = entry_digest(prev, e.seq, e.ts.isoformat(), e.actor, e.action, e.target_type, e.target_id,
                                     e.detail)


def _state() -> audit.SignatureStatus:
    with session_scope() as db:
        return audit.verify_signatures(db)


def test_rewritten_history_with_signatures_deleted_is_not_resigned(browser):
    _activity(browser)
    with session_scope() as db:
        db.execute(select(AuditEntry).where(AuditEntry.seq == 2)).scalar_one().actor = "user:mallory"
        _rebuild_chain(db)
        db.execute(delete(AuditSignature))
    status = _state()
    assert status.state == "anchor_mismatch" and not status.ok
    with session_scope() as db:
        assert db.execute(select(AuditSignature)).first() is None  # nothing was signed on the attacker's behalf
    assert cli.main(["verify-audit"]) == 1
    assert browser.get("/api/audit/verify").json()["signature_state"] == "anchor_mismatch"


def test_unsealing_rows_does_not_get_them_resealed(browser):
    _activity(browser)
    with session_scope() as db:
        before, _ = audit.head(db)
        db.execute(update(AuditEntry).where(AuditEntry.seq == 3).values(actor="user:mallory"))
        db.execute(delete(AuditEntry).where(AuditEntry.seq == 4))
        db.execute(delete(AuditSignature).where(AuditSignature.seq >= 3))
        db.execute(update(AuditEntry).where(AuditEntry.seq >= 3).values(seq=None, hash="", prev_hash=""))
    assert _state().state == "anchor_mismatch"
    with session_scope() as db:
        after, _ = audit.head(db)
        assert after == 2 < before  # the unsealed rows stayed unsealed
        assert audit.unsealed_count(db) > 0


def test_row_inserted_straight_into_the_table_is_never_sealed(browser):
    _activity(browser)
    with session_scope() as db:
        before, _ = audit.head(db)
        db.execute(text("INSERT INTO audit_log (ts, actor, action, detail, prev_hash, hash) "
                        "VALUES ('2020-01-01 00:00:00.000000', 'user:ryan', 'device.revoked', '{}', '', '')"))
    status = _state()
    assert status.state == "untagged_entries" and "not written by this server" in status.detail
    with session_scope() as db:
        forged = db.execute(select(AuditEntry).where(AuditEntry.action == "device.revoked")).scalar_one()
        assert forged.seq is None and audit.head(db)[0] == before
    # genuine activity keeps being sealed around it
    _activity(browser, 1)
    with session_scope() as db:
        assert audit.head(db)[0] == before + 1
        assert db.execute(select(AuditEntry).where(AuditEntry.action == "device.revoked")).scalar_one().seq is None


def test_copying_a_real_tag_onto_a_forged_row_does_not_work(browser):
    _activity(browser)
    with session_scope() as db:
        real = db.execute(select(AuditEntry).where(AuditEntry.seq == 1)).scalar_one()
        db.add(AuditEntry(ts=real.ts, actor="user:mallory", action=real.action, target_type=real.target_type,
                          target_id=real.target_id, detail=real.detail, prev_hash="", hash="", seq=None,
                          auth=real.auth))
    assert _state().state == "untagged_entries"


def test_removing_the_newest_entries_with_their_signatures_is_now_detected(browser):
    # Previously the documented limit: a shorter log that is internally consistent. The anchor closes it.
    _activity(browser)
    with session_scope() as db:
        seq, _ = audit.head(db)
        db.execute(delete(AuditEntry).where(AuditEntry.seq > seq - 2))
        db.execute(delete(AuditSignature).where(AuditSignature.seq > seq - 2))
    status = _state()
    assert status.state == "anchor_mismatch" and "shortened" in status.detail


def test_nothing_new_is_sealed_while_the_log_disagrees_with_the_anchor(browser):
    _activity(browser)
    with session_scope() as db:
        seq, _ = audit.head(db)
        db.execute(delete(AuditEntry).where(AuditEntry.seq == seq))
        db.execute(delete(AuditSignature).where(AuditSignature.seq == seq))
    _activity(browser, 2)  # the server keeps working and keeps recording ...
    with session_scope() as db:
        assert audit.head(db)[0] == seq - 1  # ... but will not extend a log it cannot vouch for
        assert audit.unsealed_count(db) >= 2
    assert _state().state == "anchor_mismatch"


def test_deleting_only_the_signature_rows_is_repaired_because_the_head_is_still_the_anchored_one(browser):
    _activity(browser)
    with session_scope() as db:
        db.execute(delete(AuditSignature))
    status = _state()  # verification seals first; the head equals the anchor, so signing it again is safe
    assert status.ok and status.signed_through == status.latest_seq


def test_restored_backup_needs_an_explicit_reanchor(browser, capsys):
    _activity(browser, 2)
    with session_scope() as db:
        keep, _ = audit.head(db)
    _activity(browser, 3)
    with session_scope() as db:  # "restore": the database goes back to the earlier, genuinely signed state
        db.execute(delete(AuditEntry).where(AuditEntry.seq > keep))
        db.execute(delete(AuditSignature).where(AuditSignature.seq > keep))
    assert _state().state == "anchor_mismatch"
    assert cli.main(["reanchor-audit"]) == 0
    assert f"continues from entry {keep}" in capsys.readouterr().out
    status = _state()
    assert status.ok and status.latest_seq == keep + 1  # the re-anchoring is itself recorded and sealed
    with session_scope() as db:
        last = db.execute(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1)).scalar_one()
        assert last.action == "audit.reanchored" and last.detail == {"at_seq": keep, "forced": False}


def test_reanchor_refuses_a_log_that_is_broken_or_unsigned(browser, capsys):
    _activity(browser)
    with session_scope() as db:
        db.execute(select(AuditEntry).where(AuditEntry.seq == 2)).scalar_one().actor = "user:mallory"
        _rebuild_chain(db)
        db.execute(delete(AuditSignature))
    assert cli.main(["reanchor-audit"]) == 1  # whole chain, but nothing vouches for its head
    assert "--force" in capsys.readouterr().err
    with session_scope() as db:
        db.execute(update(AuditEntry).where(AuditEntry.seq == 3).values(actor="user:edited"))  # now break the chain
    assert cli.main(["reanchor-audit", "--force"]) == 1
    assert "broken" in capsys.readouterr().err


def test_seal_interrupted_between_anchor_and_commit_resumes(browser, monkeypatch):
    _activity(browser, 2)
    with session_scope() as db:
        seq, digest = audit.head(db)
        audit.record(db, "user:ryan", "test.pending")
        db.info.pop("audit_pending")  # commit without the automatic seal: as if the process died right here
    with session_scope() as db:
        pending = db.execute(select(AuditEntry).where(AuditEntry.seq.is_(None))).scalar_one()
        expected = entry_digest(digest, seq + 1, pending.ts.isoformat(), pending.actor, pending.action,
                                pending.target_type, pending.target_id, pending.detail)
    db_key = audit_signing.database_key(get_engine())
    audit_signing.save_anchor(db_key, seq + 1, expected, seq, digest)  # the anchor moved, the commit never happened
    assert audit.seal() == 1
    assert _state().ok

    # but if the pending entries are no longer the ones that were being sealed, nothing is sealed
    with session_scope() as db:
        seq, digest = audit.head(db)
        audit.record(db, "user:ryan", "test.pending2")
        db.info.pop("audit_pending")
    audit_signing.save_anchor(db_key, seq + 1, "f" * 64, seq, digest)
    assert audit.seal() == 0
    assert _state().state == "anchor_mismatch"


def test_log_from_before_anchors_is_adopted_only_if_signed(browser):
    from sentinel_server.services import secrets

    _activity(browser)
    db_key = audit_signing.database_key(get_engine())
    secrets.delete_secret(audit_signing.ANCHOR_PREFIX + db_key)  # as on the first start after upgrading
    assert _state().ok  # whole chain, signed head: adopted
    assert audit_signing.load_anchor(db_key) is not None

    secrets.delete_secret(audit_signing.ANCHOR_PREFIX + db_key)
    with session_scope() as db:
        db.execute(delete(AuditSignature))
    status = _state()
    assert status.state == "unanchored" and not status.ok
    assert audit_signing.load_anchor(db_key) is None


@pytest.mark.parametrize("threads", [8])
def test_concurrent_commits_still_produce_one_gapless_chain(browser, threads):
    import threading

    def work() -> None:
        for _ in range(10):
            with session_scope() as db:
                audit.record(db, "user:ryan", "test.concurrent")

    workers = [threading.Thread(target=work) for _ in range(threads)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    with session_scope() as db:
        intact, bad = audit.verify_chain(db)
        seqs = [s for (s,) in db.execute(select(AuditEntry.seq).order_by(AuditEntry.seq))]
    assert intact and bad is None and seqs == list(range(1, len(seqs) + 1))
    assert _state().ok
