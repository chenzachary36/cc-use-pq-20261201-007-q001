from __future__ import annotations

import hmac

from .. import codec as c, wire
from ..storage import Tx, unpack
from . import inventory, ledger, releases


def require_open_delivery(tx: Tx, code: str, generation: int):
    row = releases.deployment(tx, code, generation)
    if row is None:
        raise c.missing("发布代际")
    if row["state"] not in releases.OPEN_STATES:
        raise c.Rejected("delivery_settled", "该代际已结束，不能再变更预约")
    return row


def next_directive_id(tx: Tx, code: str) -> int:
    return c.seq(tx.one(
        "SELECT coalesce(max(directive_id),0)+1 AS n FROM schedule_directive WHERE gateway=?", (code,),
    )["n"])


def write_directive(tx: Tx, code: str, payload: dict, kind: str, generation: int,
                    activate_at: int | None) -> dict:
    directive_id = next_directive_id(tx, code)
    payload = {**payload, "directive_id": directive_id}
    fingerprint = c.digest(payload)
    tx.run(
        "INSERT INTO schedule_directive(gateway,directive_id,kind,generation,activate_at,fingerprint,state,created_at) "
        "VALUES (?,?,?,?,?,?, 'issued', ?)",
        (code, directive_id, kind, generation, activate_at, fingerprint, tx.now),
    )
    return {"directive_id": directive_id, "fingerprint": fingerprint, "payload": payload}


def cancel(tx: Tx, code: str, generation: int, key: bytes) -> dict:
    inventory.verified_gateway(tx, code, key)
    row = require_open_delivery(tx, code, generation)
    pending = tx.one(
        "SELECT * FROM schedule_directive WHERE gateway=? AND generation=? AND state='issued' "
        "ORDER BY directive_id DESC LIMIT 1",
        (code, generation),
    )
    if pending is not None:
        raise c.Rejected("directive_pending", "上一条预约指令的网关结果尚未确认")
    record = write_directive(tx, code, {
        "kind": "cancel", "gateway": code,
        "generation": generation, "digest": row["digest"],
    }, "cancel", generation, None)
    packet = wire.send(record["payload"], "controller", key)
    tx.run(
        "UPDATE deployment SET state='cancelling' WHERE gateway=? AND generation=? "
        "AND state IN ('pending','armed')",
        (code, generation),
    )
    ledger.write(tx, "schedule_cancel_sent", code, {"generation": generation, "directive_id": record["directive_id"]})
    return {
        "gateway": code, "generation": generation, "directive_id": record["directive_id"],
        "state": releases.deployment(tx, code, generation)["state"], "packet": packet,
    }


def reschedule(tx: Tx, code: str, generation: int, activate_at: int, key: bytes) -> dict:
    inventory.verified_gateway(tx, code, key)
    row = require_open_delivery(tx, code, generation)
    if row["activate_at"] is None:
        raise c.Rejected("not_scheduled", "即时交付的策略没有预约边界，不能改期")
    body = unpack(row["body"])
    if not body["from"] <= activate_at < body["until"] or activate_at <= tx.now:
        raise c.Rejected("activate_outside_window", "新的接替时刻必须在当前时间之后且位于策略有效期内")
    pending = tx.one(
        "SELECT 1 FROM schedule_directive WHERE gateway=? AND generation=? AND state='issued'",
        (code, generation),
    )
    if pending is not None:
        raise c.Rejected("directive_pending", "上一条预约指令的网关结果尚未确认")
    record = write_directive(tx, code, {
        "kind": "reschedule", "gateway": code,
        "generation": generation, "digest": row["digest"], "activate_at": activate_at,
    }, "reschedule", generation, activate_at)
    packet = wire.send(record["payload"], "controller", key)
    tx.run(
        "UPDATE deployment SET state='cancelling' WHERE gateway=? AND generation=? "
        "AND state IN ('pending','armed')",
        (code, generation),
    )
    ledger.write(tx, "schedule_reschedule_sent", code, {
        "generation": generation, "directive_id": record["directive_id"], "activate_at": activate_at,
    })
    return {
        "gateway": code, "generation": generation, "directive_id": record["directive_id"],
        "state": releases.deployment(tx, code, generation)["state"],
        "activate_at": activate_at, "packet": packet,
    }


def directive_packet(tx: Tx, code: str, directive_id: int, key: bytes) -> dict:
    inventory.verified_gateway(tx, code, key)
    row = tx.one("SELECT * FROM schedule_directive WHERE gateway=? AND directive_id=?", (code, directive_id))
    if row is None:
        raise c.missing("预约指令")
    packet = {
        "kind": row["kind"], "gateway": code, "directive_id": directive_id,
        "generation": row["generation"], "digest": releases.deployment(tx, code, row["generation"])["digest"],
    }
    if row["kind"] == "reschedule":
        packet["activate_at"] = row["activate_at"]
    return wire.send(packet, "controller", key)


def require_directive(tx: Tx, code: str, event: dict):
    row = tx.one(
        "SELECT * FROM schedule_directive WHERE gateway=? AND directive_id=?",
        (code, event["directive_id"]),
    )
    if row is None:
        raise c.Rejected("unknown_directive", "网关确认的预约指令在控制端没有记录")
    if row["generation"] != event["generation"]:
        raise c.Rejected("directive_mismatch", "预约指令确认与签发内容不一致")
    payload = {
        "kind": row["kind"], "gateway": code, "directive_id": row["directive_id"],
        "generation": row["generation"], "digest": event["digest"],
    }
    if row["kind"] == "reschedule":
        payload["activate_at"] = row["activate_at"]
    if not hmac.compare_digest(row["fingerprint"], c.digest(payload)):
        raise c.Rejected("directive_mismatch", "预约指令确认与签发内容不一致")
    return row


def receive_armed(tx: Tx, gateway, event: dict) -> dict:
    code = gateway["code"]
    row = releases.deployment(tx, code, event["generation"])
    if row is None or row["state"] not in ("pending", "armed", "cancelling"):
        raise c.Rejected("not_pending", "没有对应待确认的预约代际")
    if not hmac.compare_digest(row["digest"], event["digest"]):
        raise c.Rejected("manifest_mismatch", "备妥策略的摘要与原下发不同")
    if event["parent"] != row["parent"]:
        raise c.Rejected("bad_ack_order", "备妥确认引用的父代际与下发记录不同")
    if row["activate_at"] is None or event["activate_at"] != row["activate_at"]:
        raise c.Rejected("activate_mismatch", "备妥确认的接替时刻与预约记录不同")
    claimed = event["at"]
    if claimed < row["planned_at"]:
        raise c.Rejected("bad_ack_order", "确认时间早于排程时间")
    if event["result"] == "rejected":
        tx.run(
            "UPDATE deployment SET state='rejected',settled_at=?,receipt_sequence=? WHERE gateway=? AND generation=?",
            (claimed, event["sequence"], code, row["generation"]),
        )
        ledger.write(tx, "delivery_rejected", code, {"generation": row["generation"], "reason": event["reason"]})
        return {"state": "rejected", "generation": row["generation"]}
    tx.run(
        "UPDATE deployment SET state='armed',receipt_sequence=? WHERE gateway=? AND generation=? AND state='pending'",
        (event["sequence"], code, row["generation"]),
    )
    ledger.write(tx, "schedule_armed", code, {
        "generation": row["generation"], "activate_at": event["activate_at"],
    })
    return {"state": releases.deployment(tx, code, row["generation"])["state"],
            "generation": row["generation"], "activate_at": event["activate_at"]}


def close_previous(tx: Tx, code: str, generation: int, at: int) -> None:
    if tx.one("SELECT 1 FROM deployment WHERE gateway=? AND generation=? AND state='applied'", (code, generation)):
        tx.run("UPDATE deployment SET state='closed',settled_at=? WHERE gateway=? AND generation=?",
               (at, code, generation))


def receive_switch(tx: Tx, gateway, event: dict) -> dict:
    code = gateway["code"]
    row = releases.deployment(tx, code, event["generation"])
    if row is None or row["state"] not in ("armed", "cancelling"):
        raise c.Rejected("not_armed", "没有对应已备妥的预约代际")
    if not hmac.compare_digest(row["digest"], event["digest"]):
        raise c.Rejected("manifest_mismatch", "接替策略的摘要与预约记录不同")
    if event["parent"] != row["parent"]:
        raise c.Rejected("bad_ack_order", "接替证据引用的父代际与下发记录不同")
    if row["activate_at"] != event["activate_at"]:
        raise c.Rejected("activate_mismatch", "接替证据的边界与已确认预约不同")
    body = unpack(row["body"])
    if not row["activate_at"] <= event["at"] < body["until"]:
        raise c.Rejected("late_switch", "接替发生时策略已经超期")
    close_previous(tx, code, row["parent"], event["at"])
    tx.run(
        "UPDATE deployment SET state='applied',applied_at=?,receipt_sequence=? WHERE gateway=? AND generation=?",
        (event["at"], event["sequence"], code, row["generation"]),
    )
    tx.run("UPDATE schedule_directive SET state='refused',settled_at=?,reason='already_switched' "
           "WHERE gateway=? AND generation=? AND state='issued'",
           (event["at"], code, row["generation"]))
    tx.run("UPDATE gateway SET active_plan=?,reconcile=0 WHERE code=?", (row["generation"], code))
    ledger.write(tx, "schedule_switched", code, {
        "generation": row["generation"], "applied_at": event["at"], "activate_at": event["activate_at"],
    })
    return {"state": "applied", "generation": row["generation"], "applied_at": event["at"]}


def receive_lapse(tx: Tx, gateway, event: dict) -> dict:
    code = gateway["code"]
    row = releases.deployment(tx, code, event["generation"])
    if row is None or row["state"] not in ("armed", "cancelling"):
        raise c.Rejected("not_armed", "没有对应已备妥的预约代际")
    if not hmac.compare_digest(row["digest"], event["digest"]):
        raise c.Rejected("manifest_mismatch", "超期策略的摘要与预约记录不同")
    if event["parent"] != row["parent"] or row["activate_at"] != event["activate_at"]:
        raise c.Rejected("activate_mismatch", "超期证据与预约记录不一致")
    tx.run(
        "UPDATE deployment SET state='rejected',settled_at=?,receipt_sequence=? WHERE gateway=? AND generation=?",
        (event["at"], event["sequence"], code, row["generation"]),
    )
    tx.run("UPDATE schedule_directive SET state='refused',settled_at=?,reason=? "
           "WHERE gateway=? AND generation=? AND state='issued'",
           (event["at"], event["reason"], code, row["generation"]))
    ledger.write(tx, "schedule_lapsed", code, {
        "generation": row["generation"], "reason": event["reason"], "at": event["at"],
    })
    return {"state": "rejected", "generation": row["generation"], "reason": event["reason"]}


def receive_directive_ack(tx: Tx, gateway, event: dict) -> dict:
    code = gateway["code"]
    directive = require_directive(tx, code, event)
    row = releases.deployment(tx, code, event["generation"])
    if row is None or not hmac.compare_digest(row["digest"], event["digest"]):
        raise c.Rejected("manifest_mismatch", "指令确认引用的策略摘要不匹配")
    if directive["state"] != "issued":
        return {"state": directive["state"], "generation": event["generation"],
                "directive_id": event["directive_id"], "replayed": True}
    claimed = event["at"]
    if claimed < directive["created_at"]:
        raise c.Rejected("bad_ack_order", "指令确认时间早于签发时间")
    if event["result"] == "cancelled":
        new_state = "cancelled"
        tx.run(
            "UPDATE deployment SET state='cancelled',settled_at=? WHERE gateway=? AND generation=?",
            (claimed, code, event["generation"]),
        )
    elif event["result"] == "rescheduled":
        new_state = "rescheduled"
        tx.run(
            "UPDATE deployment SET state='armed',activate_at=? WHERE gateway=? AND generation=?",
            (event["activate_at"], code, event["generation"]),
        )
    else:
        new_state = "refused"
        tx.run(
            "UPDATE deployment SET state='armed' WHERE gateway=? AND generation=? AND state='cancelling'",
            (code, event["generation"]),
        )
    tx.run(
        "UPDATE schedule_directive SET state=?,settled_at=?,reason=?,receipt_sequence=?,activate_at=? "
        "WHERE gateway=? AND directive_id=?",
        (new_state, claimed, event["reason"], event["sequence"], event["activate_at"],
         code, event["directive_id"]),
    )
    ledger.write(tx, "schedule_directive_settled", code, {
        "directive_id": event["directive_id"], "generation": event["generation"],
        "result": event["result"], "reason": event["reason"],
    })
    return {"state": new_state, "generation": event["generation"], "directive_id": event["directive_id"],
            "activate_at": event["activate_at"]}
