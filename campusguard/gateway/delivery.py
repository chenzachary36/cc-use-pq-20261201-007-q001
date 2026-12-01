from __future__ import annotations

import hmac

from .. import codec as c, wire
from ..storage import Tx, unpack
from . import booking

MAX_PENDING = 5000
MAX_EXPORT = 100


def appliance(tx: Tx):
    row = tx.one("SELECT * FROM appliance WHERE id=1")
    if row is None:
        raise c.Rejected("not_enrolled", "网关未登记")
    return row


def verify_appliance(tx: Tx, key: bytes):
    row = appliance(tx)
    if not hmac.compare_digest(row["key_id"], wire.key_id(key, row["code"])):
        raise c.Rejected("wrong_key", "密钥与本地网关不匹配")
    return row


def view(row) -> dict:
    return {item: row[item] for item in ("code", "generation", "stream_head", "acknowledged", "hold")}


def enroll(tx: Tx, code: str, key: bytes) -> dict:
    marker = wire.key_id(key, code)
    existing = tx.one("SELECT * FROM appliance WHERE id=1")
    if existing:
        if existing["code"] != code or not hmac.compare_digest(existing["key_id"], marker):
            raise c.Rejected("enrollment_conflict", "已登记为不同的网关")
        return view(existing)
    tx.run("INSERT INTO appliance(id,code,key_id) VALUES (1,?,?)", (code, marker))
    return view(appliance(tx))


def append(tx: Tx, node, key: bytes, kind: str, fields: dict) -> dict:
    capacity = MAX_PENDING + int(kind == "heartbeat" and fields.get("state") == "local_hold")
    if node["stream_head"] - node["acknowledged"] >= capacity:
        raise c.Rejected("outbox_full", "本地报文待上传已满，请先同步")
    sequence = c.seq(node["stream_head"] + 1)
    packet = {"kind": kind, "gateway": node["code"], "sequence": sequence, "at": tx.now, **fields}
    envelope = wire.send(packet, "gateway", key)
    tx.run("INSERT INTO outbox VALUES (?,?,?,?,?)", (sequence, kind, tx.now, c.dump(envelope), c.digest(envelope)))
    tx.run("UPDATE appliance SET stream_head=? WHERE id=1", (sequence,))
    return envelope


def manifest_packet(message, key: bytes) -> tuple[dict, str]:
    body, fingerprint, _ = booking.manifest_packet(message, key)
    return body, fingerprint


def current(tx: Tx, node):
    if node["generation"] == 0:
        return None
    return tx.one("SELECT * FROM installed WHERE generation=?", (node["generation"],))


def apply(tx: Tx, signed, key: bytes, *, refuse: bool = False) -> dict:
    return booking.receive_manifest(tx, signed, key, refuse=refuse)


def outbox(tx: Tx, key: bytes, limit: int) -> dict:
    node = verify_appliance(tx, key)
    queued = tx.rows("SELECT envelope,sequence FROM outbox ORDER BY sequence LIMIT ?", (limit + 1,))
    sent = [unpack(row["envelope"]) for row in queued[:limit]]
    return {"gateway": node["code"], "after": node["acknowledged"], "packets": sent, "more": len(queued) > limit}


def receipt_item(value):
    return c.object_of(value, {"sequence": c.seq, "fingerprint": c.hexdigest})


def synchronize(tx: Tx, signed, key: bytes) -> dict:
    node = verify_appliance(tx, key)
    envelope = wire.receive(signed, "controller", key)
    batch = c.object_of(envelope, {
        "kind": c.choice("upload_confirmation"), "gateway": c.identifier,
        "receipts": c.many(receipt_item, 1, MAX_EXPORT, distinct=True),
    })
    if batch["gateway"] != node["code"]:
        raise c.Rejected("wrong_gateway", "收录凭证不属于此网关")
    confirmed = node["acknowledged"]
    for item in batch["receipts"]:
        sequence = item["sequence"]
        if sequence <= confirmed:
            continue
        if sequence != confirmed + 1:
            raise c.Rejected("confirmation_gap", "收录凭证未覆盖前面的待同步报文")
        expected = tx.one("SELECT fingerprint FROM outbox WHERE sequence=?", (sequence,))
        if expected is None or not hmac.compare_digest(expected["fingerprint"], item["fingerprint"]):
            raise c.Rejected("confirmation_mismatch", "收录凭证与本地报文内容不匹配")
        confirmed = sequence
    tx.run("DELETE FROM outbox WHERE sequence<=?", (confirmed,))
    tx.run("UPDATE appliance SET acknowledged=? WHERE id=1", (confirmed,))
    return {"gateway": node["code"], "acknowledged": confirmed, "remaining": node["stream_head"] - confirmed}
