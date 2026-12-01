from __future__ import annotations

from .. import codec as c, policy

ACK_REASONS = ("installed", "operator_refusal", "expired")
HEARTBEAT_STATES = ("healthy", "local_hold")
DIRECTIVE_RESULTS = ("cancelled", "rescheduled", "refused")
DIRECTIVE_REASONS = (
    "cancelled", "rescheduled", "already_switched", "cancelled_generation",
    "unknown_generation", "expired", "operator_refusal",
)


def ack(value):
    result = c.object_of(value, {
        "kind": c.choice("ack"),
        "gateway": c.identifier,
        "sequence": c.seq,
        "at": c.stamp,
        "generation": c.seq,
        "parent": c.integer(0, c.MAX_INT),
        "digest": c.hexdigest,
        "result": c.choice("applied", "rejected"),
        "reason": c.choice(*ACK_REASONS),
    })
    if (result["result"] == "applied") != (result["reason"] == "installed"):
        raise c.bad("确认结果与原因不一致")
    return result


def armed(value):
    result = c.object_of(value, {
        "kind": c.choice("armed"),
        "gateway": c.identifier,
        "sequence": c.seq,
        "at": c.stamp,
        "generation": c.seq,
        "parent": c.integer(0, c.MAX_INT),
        "digest": c.hexdigest,
        "activate_at": c.stamp,
        "result": c.choice("armed", "rejected"),
        "reason": c.choice("armed", "operator_refusal", "expired"),
    })
    if (result["result"] == "armed") != (result["reason"] == "armed"):
        raise c.bad("备妥结果与原因不一致")
    return result


def switch(value):
    result = c.object_of(value, {
        "kind": c.choice("switch"),
        "gateway": c.identifier,
        "sequence": c.seq,
        "at": c.stamp,
        "generation": c.seq,
        "parent": c.integer(0, c.MAX_INT),
        "digest": c.hexdigest,
        "activate_at": c.stamp,
    })
    if result["at"] < result["activate_at"]:
        raise c.bad("接替证据不能早于预约边界")
    return result


def lapse(value):
    result = c.object_of(value, {
        "kind": c.choice("lapse"),
        "gateway": c.identifier,
        "sequence": c.seq,
        "at": c.stamp,
        "generation": c.seq,
        "parent": c.integer(0, c.MAX_INT),
        "digest": c.hexdigest,
        "activate_at": c.stamp,
        "reason": c.choice("expired", "operator_refusal"),
    })
    if result["at"] < result["activate_at"]:
        raise c.bad("超期证据不能早于预约边界")
    return result


def directive_ack(value):
    result = c.object_of(value, {
        "kind": c.choice("directive_ack"),
        "gateway": c.identifier,
        "sequence": c.seq,
        "at": c.stamp,
        "directive_id": c.seq,
        "generation": c.seq,
        "digest": c.hexdigest,
        "result": c.choice(*DIRECTIVE_RESULTS),
        "reason": c.choice(*DIRECTIVE_REASONS),
        "activate_at": c.Optional(c.nullable(c.stamp), None),
    })
    if result["result"] == "rescheduled":
        if result["reason"] != "rescheduled" or result["activate_at"] is None:
            raise c.bad("改期确认缺少新的接替时刻")
    elif result["activate_at"] is not None:
        raise c.bad("非改期确认不能携带接替时刻")
    if result["result"] == "cancelled" and result["reason"] != "cancelled":
        raise c.bad("撤回结果与原因不一致")
    if result["result"] == "refused" and result["reason"] not in (
        "already_switched", "cancelled_generation", "unknown_generation", "expired", "operator_refusal",
    ):
        raise c.bad("拒绝原因与指令结果不一致")
    return result


def observed(value):
    result = c.object_of(value, {
        "kind": c.choice("flow"),
        "gateway": c.identifier,
        "sequence": c.seq,
        "at": c.stamp,
        "generation": c.integer(0, c.MAX_INT),
        "digest": c.nullable(c.hexdigest),
        "actual": c.choice("allow", "deny"),
        "flow": policy.flow,
    })
    verify_generation(result)
    return result


def heartbeat(value):
    result = c.object_of(value, {
        "kind": c.choice("heartbeat"),
        "gateway": c.identifier,
        "sequence": c.seq,
        "at": c.stamp,
        "generation": c.integer(0, c.MAX_INT),
        "digest": c.nullable(c.hexdigest),
        "state": c.choice(*HEARTBEAT_STATES),
    })
    verify_generation(result)
    return result


def verify_generation(result):
    if (result["generation"] == 0) != (result["digest"] is None):
        raise c.bad("策略代际与摘要缺省状态不一致")


def parse(payload):
    kind = payload.get("kind")
    if type(kind) is not str:
        raise c.bad("需要网关报文类型")
    variants = {
        "ack": ack, "armed": armed, "switch": switch, "lapse": lapse,
        "directive_ack": directive_ack, "flow": observed, "heartbeat": heartbeat,
    }
    if kind not in variants:
        raise c.bad("无法识别的网关报文类型")
    validated = variants[kind](payload)
    if c.canonical(validated) != c.canonical(payload):
        raise c.bad("网关正文须使用规范格式")
    return validated
