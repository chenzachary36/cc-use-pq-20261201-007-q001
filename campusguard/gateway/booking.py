from __future__ import annotations

import hmac

from .. import codec as c, policy, wire
from ..storage import Tx, unpack
from . import delivery


def open_armed(tx: Tx, generation: int):
    return tx.one("SELECT * FROM armed WHERE generation=? AND state='armed'", (generation,))


def find_generation(tx: Tx, generation: int):
    installed = tx.one("SELECT * FROM installed WHERE generation=?", (generation,))
    if installed is not None:
        return installed, "installed"
    refusal = tx.one("SELECT * FROM refusal WHERE generation=?", (generation,))
    if refusal is not None:
        return refusal, "refused"
    armed = tx.one("SELECT * FROM armed WHERE generation=?", (generation,))
    if armed is not None:
        return armed, "armed"
    return None, None


def check_boundary(body: dict, activate_at: int) -> None:
    if not body["created_at"] < activate_at < body["until"]:
        raise c.Rejected("activate_outside_window", "预约接替时刻必须在签发之后、策略到期之前")
    if not body["from"] <= activate_at:
        raise c.Rejected("activate_outside_window", "预约接替时刻不能早于策略起点")


def manifest_packet(message, key: bytes) -> tuple[dict, str, int | None]:
    signed = wire.receive(message, "controller", key)
    packet = c.object_of(signed, {
        "kind": c.choice("manifest"), "manifest": policy.manifest, "digest": c.hexdigest,
        "activate_at": c.Optional(c.nullable(c.stamp), None),
    })
    body = packet["manifest"]
    if c.canonical({k: v for k, v in packet.items() if k != "activate_at"}) != c.canonical(
        {k: v for k, v in signed.items() if k != "activate_at"},
    ) or not hmac.compare_digest(c.digest(body), packet["digest"]):
        raise c.Rejected("manifest_mismatch", "策略内容与随附摘要不一致")
    return body, packet["digest"], packet["activate_at"]


def receive_manifest(tx: Tx, signed, key: bytes, *, refuse: bool = False) -> dict:
    node = delivery.verify_appliance(tx, key)
    body, fingerprint, activate_at = manifest_packet(signed, key)
    if body["gateway"] != node["code"]:
        raise c.Rejected("wrong_gateway", "策略不属于该网关")
    generation = body["generation"]
    previous, stage = find_generation(tx, generation)
    if previous is not None:
        if previous["digest"] != fingerprint:
            raise c.Rejected("generation_conflict", "该代际已经收到不同策略内容")
        if stage == "armed":
            return {
                "generation": generation, "result": previous["state"], "replayed": True,
                "activate_at": previous["activate_at"], "current_generation": node["generation"],
            }
        return {
            "generation": generation, "result": "applied" if stage == "installed" else "rejected",
            "replayed": True, "current_generation": node["generation"],
        }
    if body["created_at"] > tx.now:
        raise c.Rejected("manifest_in_future", "策略的签发时间晚于本机当前时间")
    if body["parent"] != node["generation"] or generation <= node["generation"]:
        raise c.Rejected("parent_mismatch", "策略不衔接本机已经应用的代际")
    newest_refusal = tx.one("SELECT coalesce(max(generation),0) as n FROM refusal")["n"]
    if generation < newest_refusal:
        raise c.Rejected("generation_regression", "网关已有更新的交付裁决")
    if open_armed(tx, generation) is not None or tx.one("SELECT 1 FROM armed WHERE state='armed'"):
        raise c.Rejected("switch_pending", "网关已有备妥待接替的预约策略，请先完成或撤回")
    if activate_at is None:
        if refuse or tx.now >= body["until"]:
            result, reason = "rejected", "operator_refusal" if refuse else "expired"
            tx.run("INSERT INTO refusal VALUES (?,?,?,?)", (generation, fingerprint, reason, tx.now))
            ack = delivery.append(tx, node, key, "ack", {
                "generation": generation, "parent": body["parent"], "digest": fingerprint,
                "result": result, "reason": reason,
            })
            return {
                "generation": generation, "result": result, "replayed": False,
                "current_generation": node["generation"], "outbox_sequence": ack["payload"]["sequence"],
            }
        tx.run("INSERT INTO installed VALUES (?,?,?,?,?)",
               (generation, body["parent"], c.dump(body), fingerprint, tx.now))
        tx.run("UPDATE appliance SET generation=?,hold=0 WHERE id=1", (generation,))
        ack = delivery.append(tx, node, key, "ack", {
            "generation": generation, "parent": body["parent"], "digest": fingerprint,
            "result": "applied", "reason": "installed",
        })
        return {
            "generation": generation, "result": "applied", "replayed": False,
            "current_generation": generation, "outbox_sequence": ack["payload"]["sequence"],
        }
    check_boundary(body, activate_at)
    if refuse:
        result, reason = "rejected", "operator_refusal"
        tx.run("INSERT INTO refusal VALUES (?,?,?,?)", (generation, fingerprint, reason, tx.now))
        packet = delivery.append(tx, node, key, "armed", {
            "generation": generation, "parent": body["parent"], "digest": fingerprint,
            "activate_at": activate_at, "result": result, "reason": reason,
        })
        return {
            "generation": generation, "result": result, "replayed": False, "activate_at": activate_at,
            "current_generation": node["generation"], "outbox_sequence": packet["payload"]["sequence"],
        }
    tx.run(
        "INSERT INTO armed(generation,expected_parent,activate_at,body,digest,state,created_at) "
        "VALUES (?,?,?,?,?, 'armed', ?)",
        (generation, body["parent"], activate_at, c.dump(body), fingerprint, tx.now),
    )
    packet = delivery.append(tx, node, key, "armed", {
        "generation": generation, "parent": body["parent"], "digest": fingerprint,
        "activate_at": activate_at, "result": "armed", "reason": "armed",
    })
    return {
        "generation": generation, "result": "armed", "replayed": False, "activate_at": activate_at,
        "current_generation": node["generation"], "outbox_sequence": packet["payload"]["sequence"],
    }


def promote_due(tx: Tx, node, key: bytes) -> list[dict]:
    outcomes = []
    due = tx.one(
        "SELECT * FROM armed WHERE state='armed' AND activate_at<=? ORDER BY activate_at,generation LIMIT 1",
        (tx.now,),
    )
    if due is None:
        return outcomes
    body = unpack(due["body"])
    if tx.now >= body["until"]:
        tx.run(
            "UPDATE armed SET state='refused',settled_at=?,reason='expired' WHERE generation=?",
            (tx.now, due["generation"]),
        )
        packet = delivery.append(tx, node, key, "lapse", {
            "generation": due["generation"], "parent": due["expected_parent"], "digest": due["digest"],
            "activate_at": due["activate_at"], "reason": "expired",
        })
        outcomes.append({"generation": due["generation"], "result": "lapse", "reason": "expired",
                        "outbox_sequence": packet["payload"]["sequence"]})
        return outcomes
    if due["expected_parent"] != node["generation"]:
        tx.run(
            "UPDATE armed SET state='refused',settled_at=?,reason='operator_refusal' WHERE generation=?",
            (tx.now, due["generation"]),
        )
        packet = delivery.append(tx, node, key, "lapse", {
            "generation": due["generation"], "parent": due["expected_parent"], "digest": due["digest"],
            "activate_at": due["activate_at"], "reason": "operator_refusal",
        })
        outcomes.append({"generation": due["generation"], "result": "lapse", "reason": "operator_refusal",
                        "outbox_sequence": packet["payload"]["sequence"]})
        return outcomes
    tx.run("INSERT INTO installed VALUES (?,?,?,?,?)",
           (due["generation"], due["expected_parent"], due["body"], due["digest"], tx.now))
    tx.run(
        "UPDATE armed SET state='active',settled_at=? WHERE generation=?",
        (tx.now, due["generation"]),
    )
    tx.run("UPDATE appliance SET generation=?,hold=0 WHERE id=1", (due["generation"],))
    packet = delivery.append(tx, node, key, "switch", {
        "generation": due["generation"], "parent": due["expected_parent"], "digest": due["digest"],
        "activate_at": due["activate_at"],
    })
    outcomes.append({"generation": due["generation"], "result": "switched",
                    "outbox_sequence": packet["payload"]["sequence"]})
    return outcomes


def settle(tx: Tx, node, key: bytes) -> list[dict]:
    outcomes = promote_due(tx, node, key)
    if outcomes:
        node = delivery.appliance(tx)
    return outcomes


def directive_packet(message, key: bytes, expected: str) -> dict:
    signed = wire.receive(message, "controller", key)
    schema = {
        "kind": c.choice(expected), "gateway": c.identifier, "directive_id": c.seq,
        "generation": c.seq, "digest": c.hexdigest,
    }
    if expected == "reschedule":
        schema["activate_at"] = c.stamp
    packet = c.object_of(signed, schema)
    if c.canonical(packet) != c.canonical(signed):
        raise c.bad("预约指令须使用规范格式")
    return packet


def directive_record(tx: Tx, packet: dict, fingerprint: str) -> dict | None:
    return tx.one("SELECT * FROM directive WHERE directive_id=? AND fingerprint=?",
                  (packet["directive_id"], fingerprint))


def refuse_directive(tx: Tx, node, key: bytes, packet: dict, fingerprint: str, reason: str) -> dict:
    saved = directive_record(tx, packet, fingerprint)
    ack = delivery.append(tx, node, key, "directive_ack", {
        "directive_id": packet["directive_id"], "generation": packet["generation"],
        "digest": packet["digest"], "result": "refused", "reason": reason,
        "activate_at": None,
    })
    if saved is None:
        tx.run(
            "INSERT INTO directive(directive_id,kind,generation,activate_at,fingerprint,state,created_at,settled_at) "
            "VALUES (?,?,?,?,?, 'refused', ?, ?)",
            (packet["directive_id"], packet["kind"], packet["generation"], packet.get("activate_at"),
             fingerprint, tx.now, tx.now),
        )
    elif saved["state"] == "open":
        tx.run("UPDATE directive SET state='refused',settled_at=? WHERE directive_id=?",
               (tx.now, packet["directive_id"]))
    return {"directive_id": packet["directive_id"], "result": "refused", "reason": reason,
            "outbox_sequence": ack["payload"]["sequence"]}


def receive_directive(tx: Tx, signed, key: bytes, kind: str) -> dict:
    node = delivery.verify_appliance(tx, key)
    packet = directive_packet(signed, key, kind)
    if packet["gateway"] != node["code"]:
        raise c.Rejected("wrong_gateway", "预约指令不属于该网关")
    fingerprint = c.digest(signed)
    saved = directive_record(tx, packet, fingerprint)
    if saved is not None:
        return {"directive_id": packet["directive_id"], "result": saved["state"], "replayed": True}
    if tx.one("SELECT 1 FROM directive WHERE directive_id=?", (packet["directive_id"],)):
        raise c.Rejected("directive_conflict", "同一指令序号已用于不同内容")
    generation = packet["generation"]
    armed_row = open_armed(tx, generation)
    installed = tx.one("SELECT 1 FROM installed WHERE generation=?", (generation,))
    if installed is not None:
        outcome = refuse_directive(tx, node, key, packet, fingerprint, "already_switched")
    elif armed_row is None:
        if tx.one("SELECT 1 FROM armed WHERE generation=?", (generation,)):
            outcome = refuse_directive(tx, node, key, packet, fingerprint, "cancelled_generation")
        else:
            outcome = refuse_directive(tx, node, key, packet, fingerprint, "unknown_generation")
    elif not hmac.compare_digest(armed_row["digest"], packet["digest"]):
        raise c.Rejected("manifest_mismatch", "预约指令引用的策略摘要与备妥内容不同")
    elif kind == "cancel":
        tx.run(
            "UPDATE armed SET state='cancelled',settled_at=? WHERE generation=?",
            (tx.now, generation),
        )
        tx.run(
            "INSERT INTO directive(directive_id,kind,generation,activate_at,fingerprint,state,created_at,settled_at) "
            "VALUES (?,?,?,?,?, 'settled', ?, ?)",
            (packet["directive_id"], kind, generation, armed_row["activate_at"], fingerprint, tx.now, tx.now),
        )
        ack = delivery.append(tx, node, key, "directive_ack", {
            "directive_id": packet["directive_id"], "generation": generation, "digest": packet["digest"],
            "result": "cancelled", "reason": "cancelled", "activate_at": None,
        })
        outcome = {"directive_id": packet["directive_id"], "result": "cancelled",
                   "outbox_sequence": ack["payload"]["sequence"]}
    else:
        new_boundary = packet["activate_at"]
        body = unpack(armed_row["body"])
        if tx.now >= new_boundary or not body["created_at"] < new_boundary < body["until"] \
                or not body["from"] <= new_boundary:
            outcome = refuse_directive(tx, node, key, packet, fingerprint, "expired")
        else:
            tx.run("UPDATE armed SET activate_at=? WHERE generation=?", (new_boundary, generation))
            tx.run(
                "INSERT INTO directive(directive_id,kind,generation,activate_at,fingerprint,state,created_at,settled_at) "
                "VALUES (?,?,?,?,?, 'settled', ?, ?)",
                (packet["directive_id"], kind, generation, new_boundary, fingerprint, tx.now, tx.now),
            )
            ack = delivery.append(tx, node, key, "directive_ack", {
                "directive_id": packet["directive_id"], "generation": generation, "digest": packet["digest"],
                "result": "rescheduled", "reason": "rescheduled", "activate_at": new_boundary,
            })
            outcome = {"directive_id": packet["directive_id"], "result": "rescheduled",
                       "activate_at": new_boundary, "outbox_sequence": ack["payload"]["sequence"]}
    return outcome


def activate_now(tx: Tx, key: bytes) -> dict:
    node = delivery.verify_appliance(tx, key)
    outcomes = settle(tx, node, key)
    node = delivery.appliance(tx)
    return {"gateway": node["code"], "generation": node["generation"], "activated": outcomes}
