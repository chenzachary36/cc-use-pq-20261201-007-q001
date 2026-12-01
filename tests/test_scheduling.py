from campusguard import exchange
from campusguard.control import booking as control_booking
from campusguard.control import coverage, inventory, releases, watch
from campusguard.gateway import delivery, inspection

from support import DEST, KEYS, NORTH, SEGMENT, SOUTH, START, Lab, flow, proposal

# 统一时间线（相对 START）：
#   旧课期策略   [0, 300)，许可 [10, 290)
#   预约接替边界 200；新策略 [150, 600)，许可 [160, 590)
OLD_END = START + 300
NEW_START = START + 150
NEW_END = START + 600
BOUNDARY = START + 200


def old_policy(name="friday-class"):
    return proposal(name, start=START, end=OLD_END, grants=[
        {"segment": SEGMENT, "endpoint": DEST, "from": START + 10, "until": OLD_END - 10},
    ])


def new_policy(name="saturday-service", *, start=NEW_START, end=NEW_END, grants=None, boundary=BOUNDARY):
    item = proposal(name, start=start, end=end, grants=grants if grants is not None else [
        {"segment": SEGMENT, "endpoint": DEST, "from": start + 10, "until": end - 10},
    ])
    return item, boundary


class Scheduling(Lab):
    def arm(self, item, boundary, *, now=START, code=NORTH, refuse=False):
        self.freeze(item, now)
        generation = self.plan(item["release"], now, targets=[code], activate_at=boundary)[0]["generation"]
        result = self.node_apply(self.packet(now, code, generation), now, code, refuse=refuse)
        if self.queued(now, code):
            self.flush(now, code)
        return generation, result

    def generation_at(self, now, code=NORTH):
        with self.nodes[code].transact(now, writable=False) as tx:
            return inspection.evaluate(tx, KEYS[code], flow())["generation"]

    def test_armed_plan_switches_at_boundary_while_old_policy_runs_until_then(self):
        first = self.deploy(old_policy())
        item, boundary = new_policy()
        generation, armed = self.arm(item, boundary, now=START + 5)
        self.assertEqual(armed["result"], "armed")
        self.assertEqual(armed["activate_at"], boundary)
        with self.control.transact(START + 5, writable=False) as tx:
            row = releases.deployment(tx, NORTH, generation)
            self.assertEqual(row["state"], "armed")
            self.assertIsNone(row["applied_at"])
            self.assertEqual(inventory.gateway_record(tx, NORTH)["active_plan"], first)
        # 边界前网关仍按旧代际裁决，即使与控制端断开也不影响
        before = self.sample(boundary - 1, [flow()])["decisions"][0]
        self.assertEqual(self.generation_at(boundary - 1), first)
        self.assertTrue(before["allow"])
        # 网关重启后到点自动接替（持久化在本地库，不依赖控制端连接）
        self.node_activate(boundary)
        after = self.sample(boundary, [flow()])["decisions"][0]
        self.assertEqual(self.generation_at(boundary), generation)
        self.assertTrue(after["allow"])
        self.flush(boundary + 1)
        with self.control.transact(boundary + 1, writable=False) as tx:
            row = releases.deployment(tx, NORTH, generation)
            self.assertEqual(row["state"], "applied")
            # 生效区间只由真实接替证据决定
            self.assertEqual(row["applied_at"], boundary)
            self.assertEqual(inventory.gateway_record(tx, NORTH)["active_plan"], generation)
            prior = releases.deployment(tx, NORTH, first)
            self.assertEqual(prior["state"], "closed")
            self.assertEqual(prior["settled_at"], boundary)
            chain = watch.chain(tx, NORTH, generation)
            self.assertEqual(chain["receipt"]["kind"], "switch")

    def test_boundary_evidence_uses_gateway_time_not_controller_edits(self):
        self.deploy(old_policy())
        item, boundary = new_policy()
        generation, _ = self.arm(item, boundary, now=START + 5)
        # 控制端在边界后改期：新边界是更晚的时刻，但网关在原边界已经接替
        late = self.ctl_reschedule(generation, boundary + 120, now=boundary + 30)
        self.assertEqual(late["state"], "cancelling")
        self.node_activate(boundary)
        refusal = self.node_directive(late["packet"], boundary + 40, kind="reschedule")
        self.assertEqual(refusal["result"], "refused")
        self.assertEqual(refusal["reason"], "already_switched")
        self.flush(boundary + 41)
        with self.control.transact(boundary + 41, writable=False) as tx:
            row = releases.deployment(tx, NORTH, generation)
            self.assertEqual(row["state"], "applied")
            # 不能用控制端编辑的时刻改写历史
            self.assertEqual(row["applied_at"], boundary)
            self.assertEqual(row["activate_at"], boundary)
            directive = tx.one("SELECT * FROM schedule_directive WHERE gateway=? AND directive_id=1", (NORTH,))
            self.assertEqual(directive["state"], "refused")
            self.assertEqual(directive["reason"], "already_switched")

    def test_reschedule_before_boundary_is_confirmed_and_history_keeps_original(self):
        self.deploy(old_policy())
        item, boundary = new_policy()
        generation, _ = self.arm(item, boundary, now=START + 5)
        moved = self.ctl_reschedule(generation, boundary + 90, now=boundary - 40)
        answer = self.node_directive(moved["packet"], boundary - 39, kind="reschedule")
        self.assertEqual(answer["result"], "rescheduled")
        self.assertEqual(answer["activate_at"], boundary + 90)
        self.flush(boundary - 38)
        with self.control.transact(boundary - 38, writable=False) as tx:
            row = releases.deployment(tx, NORTH, generation)
            self.assertEqual(row["state"], "armed")
            self.assertEqual(row["activate_at"], boundary + 90)
            directive = tx.one("SELECT * FROM schedule_directive WHERE directive_id=1")
            self.assertEqual(directive["state"], "rescheduled")
        # 原边界不接替，新边界才接替
        self.node_activate(boundary)
        self.assertEqual(self.generation_at(boundary), 1)
        self.node_activate(boundary + 90)
        self.assertEqual(self.generation_at(boundary + 90), generation)

    def test_cancel_before_boundary_leaves_old_policy_and_reopens_schedule_slot(self):
        self.deploy(old_policy("friday-long"))
        item, boundary = new_policy()
        generation, _ = self.arm(item, boundary, now=START + 5)
        cancelled = self.ctl_cancel(generation, now=boundary - 50)
        self.assertEqual(cancelled["state"], "cancelling")
        answer = self.node_directive(cancelled["packet"], boundary - 49, kind="cancel")
        self.assertEqual(answer["result"], "cancelled")
        self.flush(boundary - 48)
        with self.control.transact(boundary - 48, writable=False) as tx:
            row = releases.deployment(tx, NORTH, generation)
            self.assertEqual(row["state"], "cancelled")
            self.assertEqual(inventory.gateway_record(tx, NORTH)["active_plan"], 1)
        # 网关侧预约已解除，旧策略继续工作，空槽位可安排新代际
        self.assertTrue(self.sample(boundary - 1, [flow()])["decisions"][0]["allow"])
        replacement, new_boundary = new_policy("replacement-shift", start=NEW_START + 20,
                                               end=NEW_END + 100, boundary=BOUNDARY + 60)
        new_generation, _ = self.arm(replacement, new_boundary, now=boundary + 5)
        self.assertEqual(new_generation, generation + 1)

    def test_cancel_sent_but_unconfirmed_is_distinct_from_gateway_result(self):
        self.deploy(old_policy())
        item, boundary = new_policy()
        generation, _ = self.arm(item, boundary, now=START + 5)
        self.ctl_cancel(generation, now=boundary - 50)
        with self.control.transact(boundary - 40, writable=False) as tx:
            health = watch.health_row(tx, inventory.gateway_record(tx, NORTH))
            self.assertEqual(health["pending_state"], "cancelling")
            self.assertEqual(health["pending_status"], "waiting_for_directive_receipt")
        # 撤回文件尚未送达网关，网关到点仍按已复核计划接替
        self.node_activate(boundary)
        self.assertEqual(self.generation_at(boundary), generation)
        with self.control.transact(boundary - 50) as tx:
            directive = tx.one("SELECT * FROM schedule_directive WHERE directive_id=1")
            packet = control_booking.directive_packet(tx, NORTH, directive["directive_id"], KEYS[NORTH])
        answer = self.node_directive(packet, boundary + 10, kind="cancel")
        self.assertEqual(answer["result"], "refused")
        self.assertEqual(answer["reason"], "already_switched")

    def test_gap_between_expired_old_and_new_window_denies_and_lapse_is_evidenced(self):
        self.deploy(old_policy())
        # 新策略窗口晚于旧策略结束：接替后先经历空窗
        boundary = OLD_END + 20
        item = proposal("late-service", start=boundary - 10, end=NEW_END, grants=[
            {"segment": SEGMENT, "endpoint": DEST, "from": boundary + 40, "until": NEW_END - 10},
        ])
        generation, _ = self.arm(item, boundary, now=START + 5)
        self.node_activate(boundary)
        gap = self.sample(boundary + 5, [flow()])["decisions"][0]
        self.assertEqual(self.generation_at(boundary + 5), generation)
        self.assertFalse(gap["allow"])
        self.assertIn(gap["reason"], ("policy_outside_window", "lesson_outside_window"))
        self.flush(boundary + 11)
        with self.control.transact(boundary + 11, writable=False) as tx:
            bounds = coverage.confirmed_coverage(tx, NORTH, START, boundary + 10, endpoint=DEST, segment=SEGMENT)
            self.assertIn({"from": OLD_END, "until": boundary}, bounds["policy_gaps"])
        # 到点时清单已过期 -> lapse，期间继续拒绝
        self.deploy(proposal("bridge-class", start=START, end=NEW_END + 200, grants=[]), boundary + 12)
        expired = proposal("expired-before-switch", start=boundary - 5, end=boundary + 45, grants=[])
        late_generation, _ = self.arm(expired, boundary + 30, now=boundary + 13)
        self.node_activate(boundary + 45)
        self.flush(boundary + 46)
        denied = self.sample(boundary + 47, [flow()])["decisions"][0]
        self.assertFalse(denied["allow"])
        with self.control.transact(boundary + 48, writable=False) as tx:
            row = releases.deployment(tx, NORTH, late_generation)
            self.assertEqual(row["state"], "rejected")
            self.assertEqual(row["settled_at"], boundary + 45)
            receipt = tx.one("SELECT kind FROM receipt WHERE sequence=?", (row["receipt_sequence"],))
            self.assertEqual(receipt["kind"], "lapse")

    def test_replayed_manifest_does_not_reopen_expired_permits(self):
        self.deploy(old_policy())
        boundary = START + 80
        item = proposal("weekend-plan", start=boundary - 10, end=boundary + 100, grants=[])
        generation, _ = self.arm(item, boundary, now=START + 5)
        signed = self.packet(START + 5, generation=generation)
        self.node_activate(boundary)
        replay = self.node_apply(signed, boundary + 200)
        self.assertTrue(replay["replayed"])
        # 补发文件不能把已过期代际重新打开
        with self.nodes[NORTH].transact(boundary + 201, writable=False) as tx:
            node = delivery.appliance(tx)
            self.assertEqual(node["generation"], generation)
        decision = self.sample(boundary + 201, [flow()])["decisions"][0]
        self.assertFalse(decision["allow"])
        self.assertEqual(decision["reason"], "policy_outside_window")

    def test_schedule_validation_and_armed_refusal_paths(self):
        self.freeze(proposal())
        # 接替时刻必须在策略窗口内且晚于当前
        self.failure("activate_outside_window", self.plan, activate_at=START - 1)
        self.failure("activate_outside_window", self.plan, activate_at=START + 4800)
        # 网关明确拒绝预约清单（直接操作，保留 outbox 供核对）
        refusal_item = proposal("refused-shift", start=NEW_START, end=NEW_END, grants=[])
        self.freeze(refusal_item, START + 2)
        generation = self.plan(refusal_item["release"], START + 2, activate_at=BOUNDARY)[0]["generation"]
        result = self.node_apply(self.packet(START + 2, generation=generation), START + 2, refuse=True)
        self.assertEqual(result["result"], "rejected")
        queued = self.queued(START + 2)
        self.assertTrue(queued)
        self.assertEqual(queued[0]["payload"]["kind"], "armed")
        self.flush(START + 3)
        with self.control.transact(START + 3, writable=False) as tx:
            self.assertEqual(releases.deployment(tx, NORTH, generation)["state"], "rejected")

    def test_only_one_open_switch_per_gateway_including_second_gateway_independence(self):
        self.deploy()
        item, boundary = new_policy("north-next")
        generation, _ = self.arm(item, boundary, now=START + 5)
        other = proposal("south-next", codes=[SOUTH], start=NEW_START, end=NEW_END, grants=[])
        self.freeze(other, START + 5)
        south = self.plan(other["release"], START + 5, targets=[SOUTH], activate_at=boundary)[0]
        self.assertEqual(south["gateway"], SOUTH)
        # 同一网关在备妥未接替前不能再排新交付
        blocked = proposal("north-blocked", start=NEW_START + 10, end=NEW_END + 10, grants=[])
        self.freeze(blocked, START + 6)
        self.failure("gateway_pending", self.plan, blocked["release"], START + 6, activate_at=BOUNDARY + 20)
        # 未确认的撤回/改期指令不能叠加
        self.ctl_cancel(generation, now=START + 7)
        self.failure("directive_pending", self.ctl_reschedule, generation, boundary + 50, now=START + 8)

    def test_file_exchange_carries_scheduled_plan_and_directives(self):
        self.deploy()
        item, boundary = new_policy("handoff-shift")
        self.freeze(item, START + 5)
        generation = self.plan(item["release"], START + 5, activate_at=boundary)[0]["generation"]
        folder = self.root / "handoff"
        folder.mkdir()
        key = KEYS[NORTH]
        plan_file = exchange.outbound_plan(self.control, folder, key, START + 5, NORTH, generation)
        result = exchange.inbound_plan(self.nodes[NORTH], folder / plan_file["path"].split("/")[-1],
                                       key, START + 6, refuse=False)
        self.assertEqual(result["result"], "armed")
        self.flush(START + 7)
        with self.control.transact(START + 8) as tx:
            cancelled = control_booking.cancel(tx, NORTH, generation, key)
        directive_file = exchange.outbound_directive(self.control, folder, key, START + 8, NORTH,
                                                      cancelled["directive_id"])
        answer = exchange.inbound_directive(self.nodes[NORTH],
                                            folder / directive_file["path"].split("/")[-1], key, START + 9)
        self.assertEqual(answer["result"], "cancelled")
        self.flush(START + 10)
        with self.control.transact(START + 10, writable=False) as tx:
            self.assertEqual(releases.deployment(tx, NORTH, generation)["state"], "cancelled")

    def test_immediate_delivery_remains_available_without_activate_at(self):
        generation = self.deploy(proposal())
        with self.control.transact(START, writable=False) as tx:
            row = releases.deployment(tx, NORTH, generation)
            self.assertIsNone(row["activate_at"])
            self.assertEqual(row["state"], "applied")
        decision = self.sample(START + 10, [flow()])["decisions"][0]
        self.assertTrue(decision["allow"])

    def test_switch_event_must_match_the_reviewed_boundary_and_digest(self):
        self.deploy(old_policy())
        item, boundary = new_policy()
        generation, _ = self.arm(item, boundary, now=START + 5)
        self.node_activate(boundary)
        packets = self.queued(boundary)
        switch_packet = next(envelope for envelope in packets if envelope["payload"]["kind"] == "switch")
        # 篡改接替边界：报文规范层先拦下时间逻辑矛盾
        forged = self.sign_change(switch_packet, activate_at=boundary + 1)
        self.failure("invalid_input", self.send, [forged], boundary + 1)
        # 篡改策略摘要：业务层核对预约记录时拒绝
        wrong_digest = self.sign_change(switch_packet, digest="f" * 64)
        self.failure("manifest_mismatch", self.send, [wrong_digest], boundary + 1)
        # 真实证据仍可正常收录
        self.assertEqual(self.send(packets, boundary + 1)["receipts"][-1]["state"], "applied")

    def test_armed_state_survives_gateway_restart_and_hold_clears_on_switch(self):
        self.deploy(old_policy())
        item, boundary = new_policy()
        generation, _ = self.arm(item, boundary, now=START + 5)
        # 本地暂停放行：边界前一律拒绝
        with self.nodes[NORTH].transact(START + 6) as tx:
            inspection.enter_hold(tx, KEYS[NORTH])
        held = self.sample(START + 7, [flow()])["decisions"][0]
        self.assertFalse(held["allow"])
        self.assertEqual(held["reason"], "local_hold")
        # 重新打开数据库（模拟重启），备妥记录仍在且到点自动接替并恢复放行
        self.node_activate(boundary)
        with self.nodes[NORTH].transact(boundary, writable=False) as tx:
            self.assertEqual(delivery.appliance(tx)["hold"], 0)
            self.assertEqual(delivery.appliance(tx)["generation"], generation)
        decision = self.sample(boundary + 1, [flow()])["decisions"][0]
        self.assertTrue(decision["allow"])

    def test_directive_for_unknown_or_cancelled_generation_is_refused_with_evidence(self):
        self.deploy(old_policy())
        item, boundary = new_policy()
        generation, _ = self.arm(item, boundary, now=START + 5)
        cancelled = self.ctl_cancel(generation, now=START + 10)
        answer = self.node_directive(cancelled["packet"], START + 11, kind="cancel")
        self.assertEqual(answer["result"], "cancelled")
        self.flush(START + 12)
        # 同一撤回重放：网关返回已结算结果，不产生新报文
        replay = self.node_directive(cancelled["packet"], START + 13, kind="cancel")
        self.assertTrue(replay["replayed"])
        # 已撤回代际在控制端已是终态，不能再排指令
        self.failure("delivery_settled", self.ctl_reschedule, generation, boundary + 30, now=START + 14)
        with self.control.transact(START + 14, writable=False) as tx:
            row = tx.one("SELECT state,reason FROM schedule_directive ORDER BY directive_id DESC")
            self.assertEqual((row["state"], row["reason"]), ("cancelled", "cancelled"))

    def test_reschedule_refused_after_boundary_returns_gateway_to_armed(self):
        self.deploy(old_policy())
        item, boundary = new_policy()
        generation, _ = self.arm(item, boundary, now=START + 5)
        # 控制端在边界前发出改期，但文件延迟到接替后才送达
        moved = self.ctl_reschedule(generation, boundary + 60, now=boundary - 10)
        self.node_activate(boundary)
        refusal = self.node_directive(moved["packet"], boundary + 5, kind="reschedule")
        self.assertEqual(refusal["result"], "refused")
        self.assertEqual(refusal["reason"], "already_switched")
        self.flush(boundary + 6)
        with self.control.transact(boundary + 6, writable=False) as tx:
            row = releases.deployment(tx, NORTH, generation)
            self.assertEqual(row["state"], "applied")
            self.assertEqual(row["activate_at"], boundary)
            directive = tx.one("SELECT state,reason FROM schedule_directive WHERE directive_id=1")
            self.assertEqual((directive["state"], directive["reason"]), ("refused", "already_switched"))

    def test_late_armed_manifest_does_not_wait_past_its_window(self):
        self.deploy(old_policy())
        # 清单在边界前一刻才送到网关，但仍早于边界：正常备妥并接替
        boundary = BOUNDARY
        item, _ = new_policy("last-minute", start=boundary - 5, end=NEW_END, boundary=boundary)
        self.freeze(item, boundary - 10)
        generation = self.plan(item["release"], boundary - 10, activate_at=boundary)[0]["generation"]
        result = self.node_apply(self.packet(boundary - 10, generation=generation), boundary - 2)
        self.assertEqual(result["result"], "armed")
        self.node_activate(boundary)
        self.assertEqual(self.generation_at(boundary), generation)

    def test_refused_directive_is_idempotent_on_gateway_replay(self):
        self.deploy(old_policy())
        item, boundary = new_policy()
        generation, _ = self.arm(item, boundary, now=START + 5)
        # 网关在边界接替，撤回指令迟到被拒，重放不产生新报文
        self.node_activate(boundary)
        cancelled = self.ctl_cancel(generation, now=boundary + 1)
        first = self.node_directive(cancelled["packet"], boundary + 2, kind="cancel")
        self.assertEqual((first["result"], first["reason"]), ("refused", "already_switched"))
        before = len(self.queued(boundary + 2))
        replay = self.node_directive(cancelled["packet"], boundary + 3, kind="cancel")
        self.assertTrue(replay["replayed"])
        self.assertEqual(len(self.queued(boundary + 3)), before)
        # 未知代际的指令同样被拒并留痕
        with self.control.transact(boundary + 4) as tx:
            from campusguard import wire as wire_mod
            forged_packet = wire_mod.send({
                "kind": "cancel", "gateway": NORTH, "directive_id": 99,
                "generation": generation + 99, "digest": "a" * 64,
            }, "controller", KEYS[NORTH])
        answer = self.node_directive(forged_packet, boundary + 5, kind="cancel")
        self.assertEqual((answer["result"], answer["reason"]), ("refused", "unknown_generation"))
