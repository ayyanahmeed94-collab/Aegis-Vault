import json
import threading
from pathlib import Path

import config
from models import AuditEntry, db
from .crypto import sign

GENESIS = "0" * 64
_lock = threading.Lock()


def _head():
    path = Path(config.AUDIT_HEAD)
    return path.read_text() if path.exists() else GENESIS


def _digest(entry):
    vault = entry.vault.hex() if entry.vault else ""
    fields = [
        entry.prev_hash,
        entry.created,
        entry.role,
        entry.status,
        entry.prompt,
        entry.response,
        vault,
    ]
    if entry.user_id is not None:
        fields.append(entry.user_id)
    payload = json.dumps(fields)
    return sign(payload)


def record(**fields):
    with _lock:
        entry = AuditEntry(prev_hash=_head(), entry_hash="", **fields)
        db.session.add(entry)
        db.session.flush()
        entry.entry_hash = _digest(entry)
        db.session.commit()
        Path(config.AUDIT_HEAD).write_text(entry.entry_hash)
    return entry


def first_broken():
    prev = GENESIS
    for entry in AuditEntry.query.order_by(AuditEntry.id):
        if entry.prev_hash != prev or entry.entry_hash != _digest(entry):
            return f"entry {entry.id}"
        prev = entry.entry_hash
    return None if prev == _head() else "the end of the log"

