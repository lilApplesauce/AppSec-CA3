"""Append security events to the caller's database transaction."""

from datetime import datetime, timezone
from hashlib import sha256
import json

from flask import g, request

from .db import get_db


GENESIS = "0" * 64
EVENTS = frozenset({
    "login_success", "login_failure", "account_lockout", "role_changed",
    "account_enabled", "account_disabled", "order_status_changed",
    "order_cancelled", "product_deleted",
})


def _digest(fields):
    payload = json.dumps(fields, ensure_ascii=True, separators=(",", ":"))
    return sha256(payload.encode("utf-8")).hexdigest()


def audit(action, target=None, *, actor=None):
    if action not in EVENTS:
        raise ValueError("Unknown audit action")
    if target is not None and type(target) is not int:
        raise ValueError("Audit target must be an internal record ID")
    user = getattr(g, "user", None)
    if actor is None and user is not None:
        actor = user["id"]
    if actor is not None and type(actor) is not int:
        raise ValueError("Audit actor must be an internal user ID")

    db = get_db()
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")
    tail = db.execute(
        "SELECT id, entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
    ).fetchone()
    entry_id, previous = (tail["id"] + 1, tail["entry_hash"]) if tail else (1, GENESIS)
    fields = (
        entry_id, datetime.now(timezone.utc).isoformat(timespec="microseconds"),
        actor, request.remote_addr or "", action, target, previous,
    )
    db.execute(
        "INSERT INTO audit_log (id, timestamp, actor, ip_address, action, target, previous_hash, entry_hash) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (*fields, _digest(fields)),
    )


def verify_chain(rows):
    previous = GENESIS
    for expected_id, row in enumerate(rows, start=1):
        fields = tuple(row[key] for key in (
            "id", "timestamp", "actor", "ip_address", "action", "target", "previous_hash"
        ))
        if row["id"] != expected_id or row["previous_hash"] != previous or row["entry_hash"] != _digest(fields):
            return False
        previous = row["entry_hash"]
    return True
