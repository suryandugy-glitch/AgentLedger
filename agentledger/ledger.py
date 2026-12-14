import hashlib
import json
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from agentledger.db import LedgerEvent, LedgerHead

ZERO_HASH = "0" * 64


def canonical_event(sequence: int, event_id: str, kind: str, payload: dict, previous_hash: str, created_at: datetime) -> bytes:
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    return json.dumps(
        {
            "sequence": sequence,
            "event_id": event_id,
            "kind": kind,
            "payload": payload,
            "previous_hash": previous_hash,
            "created_at": created_at.astimezone(timezone.utc).isoformat(),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode()


def append_event(db: Session, kind: str, payload: dict) -> LedgerEvent:
    head = db.scalar(select(LedgerHead).where(LedgerHead.id == 1).with_for_update())
    if head is None:
        head = LedgerHead(id=1, next_sequence=1, last_hash=ZERO_HASH)
        db.add(head)
        db.flush()

    sequence = head.next_sequence
    event_id = str(uuid4())
    created_at = datetime.now(timezone.utc)
    previous_hash = head.last_hash
    event_hash = hashlib.sha256(
        canonical_event(sequence, event_id, kind, payload, previous_hash, created_at)
    ).hexdigest()
    event = LedgerEvent(
        sequence=sequence,
        event_id=event_id,
        kind=kind,
        payload=payload,
        previous_hash=previous_hash,
        event_hash=event_hash,
        created_at=created_at,
    )
    db.add(event)
    head.next_sequence += 1
    head.last_hash = event_hash
    db.commit()
    db.refresh(event)
    return event


def verify_chain(db: Session) -> tuple[bool, int, str | None]:
    events = db.scalars(select(LedgerEvent).order_by(LedgerEvent.sequence)).all()
    previous_hash = ZERO_HASH
    expected_sequence = 1
    for event in events:
        if event.sequence != expected_sequence or event.previous_hash != previous_hash:
            return False, len(events), f"chain discontinuity at sequence {event.sequence}"
        calculated = hashlib.sha256(
            canonical_event(
                event.sequence,
                event.event_id,
                event.kind,
                event.payload,
                event.previous_hash,
                event.created_at,
            )
        ).hexdigest()
        if calculated != event.event_hash:
            return False, len(events), f"hash mismatch at sequence {event.sequence}"
        expected_sequence += 1
        previous_hash = event.event_hash

    head = db.get(LedgerHead, 1)
    if head and (head.last_hash != previous_hash or head.next_sequence != expected_sequence):
        return False, len(events), "ledger head does not match event chain"
    return True, len(events), None
