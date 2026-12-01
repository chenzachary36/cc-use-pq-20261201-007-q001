from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from support import FIXTURE, NORTH, flow


def check(flag, message):
    if not flag:
        raise RuntimeError(message)


class Exercise:
    def __init__(self, root):
        self.root = root
        self.control = root / "control.sqlite"
        self.edge = root / "gateway.sqlite"
        self.keys = root / "keys"
        self.keys.mkdir()
        self.sandbox = root / "exchange"
        self.sandbox.mkdir()
        self.key = self.keys / "north-edge.secret"

    def call(self, *args):
        result = subprocess.run([sys.executable, "-B", "-m", "campusguard", *map(str, args)],
                                check=True, capture_output=True, text=True, timeout=8)
        return json.loads(result.stdout)

    def dump(self, filename, value):
        path = self.root / filename
        path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
        return path

    def ctl(self, *args):
        return self.call("control", "--db", self.control, *args)

    def node(self, *args):
        return self.call("gateway", "--db", self.edge, *args, "--key", self.key)

    def exchange(self, action, role, *args):
        return self.call("exchange", action, "--db", self.control if role == "control" else self.edge,
                         "--key", self.key, *args)

    def setup(self):
        self.ctl("init")
        self.call("gateway", "--db", self.edge, "init")
        self.call("new-key", self.key)
        self.call("new-key", self.keys / "south-edge.secret")
        ready = self.ctl("catalog-import", "--input", FIXTURE, "--keys", self.keys)
        check(len(ready["gateways"]) == 2, "课程目录缺少校区网关")
        check(self.node("enroll", NORTH)["generation"] == 0, "网关初始状态有未授权策略")

    def release(self):
        now = int(time.time())
        item = {
            "release": "training-week", "note": "校企课程当日通讯",
            "from": now - 30, "until": now + 300,
            "targets": [NORTH],
            "grants": [{"segment": "north-lab", "endpoint": "render-service", "from": now - 5, "until": now + 240}],
        }
        self.ctl("draft", "--input", self.dump("training.json", item))
        review = self.ctl("review", item["release"], NORTH)
        approved = {"release": item["release"], "gateway": NORTH, "reviewer": "网安值班", "rationale": "已核对课期",
                    "approval_digest": review["approval_digest"]}
        self.ctl("approve", "--input", self.dump("approve.json", approved))
        plan = self.ctl("schedule", item["release"])["deliveries"][0]
        check(plan["state"] == "pending", "策略未经网关收录已确认")
        exported = self.exchange("send-plan", "control", NORTH, plan["generation"], "--folder", self.sandbox)
        self.exchange("take-plan", "gateway", "--input", exported["path"])
        status = self.ctl("status", NORTH)
        check(status["deployments"][0]["state"] == "pending", "控制端未收到有效确认")
        return plan

    def transfer(self):
        permitted = self.node("sample", "--input", self.dump("samples.json", [flow(), flow(tls_verified=False)]))
        check([x["allow"] for x in permitted["decisions"]] == [True, False], "未区分已核实的 TLS 会话与未核实的会话")
        self.node("record", "--input", self.dump("outside.json", [
            {"actual": "allow", "flow": flow(address="198.51.100.190")},
        ]))
        self.node("heartbeat")
        batch = self.exchange("send-reports", "gateway", "--folder", self.sandbox)
        sent = self.exchange("take-reports", "control", "--input", batch["path"], "--folder", self.sandbox)
        sent_again = self.exchange("take-reports", "control", "--input", batch["path"], "--folder", self.sandbox)
        check(sent_again["replayed"] == batch["count"], "重复上传添加了新证据")
        finished = self.exchange("take-confirmation", "gateway", "--input", sent["path"])
        check(finished["remaining"] == 0, "收录证明未清理本地缓存")
        return finished

    def verify(self, plan, synchronization):
        chain = self.ctl("delivery-chain", NORTH, plan["generation"])
        check(chain["delivery"]["state"] == "applied" and chain["receipt"]["sequence"] == 1, "缺少关联的真实收录")
        findings = self.ctl("triage", "--site", "north-school")["open"]
        check(len(findings) == 1 and findings[0]["code"] == "unexpected_allow", "未发现实际裁决偏差")
        check(findings[0]["context"]["source_prefix"] == "192.0.2.0/24", "报告中的源地址未做网段化")
        self.ctl("resolve", findings[0]["id"], "已对照课程访问策略")
        check(not self.ctl("triage")["open"], "已处理异常仍显示在开放队列")
        archive = self.root / "before-backup.sqlite"
        report = self.ctl("backup", "--output", archive)
        inspected = self.call("control", "--db", archive, "inspect-archive")
        check(report["counts"] == inspected["counts"], "备份内容与一致性检查结果不符")
        return {
            "confirmed_generation": chain["delivery"]["generation"],
            "accepted_packets": synchronization["acknowledged"],
            "finding": findings[0]["code"],
            "source_prefix": findings[0]["context"]["source_prefix"],
            "archive_evidence_count": inspected["counts"]["receipt"],
        }


    def scheduled_switch(self):
        now = int(time.time())
        boundary = now + 4
        first = {
            "release": "weekday-plan", "note": "周五下午课程",
            "from": now - 30, "until": boundary + 60,
            "targets": [NORTH],
            "grants": [{"segment": "north-lab", "endpoint": "render-service",
                        "from": now - 20, "until": boundary + 50}],
        }
        second = {
            "release": "weekend-plan", "note": "周六清早另一组服务",
            "from": boundary - 2, "until": now + 400,
            "targets": [NORTH],
            "grants": [{"segment": "north-lab", "endpoint": "render-service",
                        "from": boundary - 1, "until": now + 380}],
        }
        self.ctl("draft", "--input", self.dump(first["release"] + ".json", first))
        review = self.ctl("review", first["release"], NORTH)
        self.ctl("approve", "--input", self.dump(first["release"] + "-approval.json", {
            "release": first["release"], "gateway": NORTH, "reviewer": "网安值班",
            "rationale": "已核对课期边界", "approval_digest": review["approval_digest"],
        }))
        self.ctl("draft", "--input", self.dump(second["release"] + ".json", second))
        gen1 = self.ctl("schedule", first["release"])["deliveries"][0]["generation"]
        plan_file = self.exchange("send-plan", "control", NORTH, gen1, "--folder", self.sandbox)
        self.exchange("take-plan", "gateway", "--input", plan_file["path"])
        batch = self.exchange("send-reports", "gateway", "--folder", self.sandbox)
        receipts = self.exchange("take-reports", "control", "--input", batch["path"], "--folder", self.sandbox)
        self.node("confirm", "--input", receipts["path"])
        check(self.ctl("status", NORTH)["deployments"][-1]["state"] == "applied", "首版策略确认未入账")
        # 第二版基于新父代际重新复核后，再提前收取：控制端只确认备妥，生效区间不变
        review2 = self.ctl("review", second["release"], NORTH)
        self.ctl("approve", "--input", self.dump(second["release"] + "-approval.json", {
            "release": second["release"], "gateway": NORTH, "reviewer": "网安值班",
            "rationale": "已核对周六服务接替边界", "approval_digest": review2["approval_digest"],
        }))
        gen2 = self.ctl("schedule", second["release"], "--activate-at", boundary)["deliveries"][0]["generation"]
        staged = self.exchange("send-plan", "control", NORTH, gen2, "--folder", self.sandbox)
        armed = self.exchange("take-plan", "gateway", "--input", staged["path"])
        check(armed["result"] == "armed" and armed["activate_at"] == boundary, "网关未进入预约备妥状态")
        reports = self.exchange("send-reports", "gateway", "--folder", self.sandbox)
        self.exchange("take-reports", "control", "--input", reports["path"], "--folder", self.sandbox)
        before = self.ctl("status", NORTH)["deployments"]
        check([row["state"] for row in before] == ["applied", "armed"], "备妥确认不应改变当前生效代际")
        # 边界两侧用同一通讯比对
        permitted = self.node("evaluate", "--input", self.dump("probe.json", flow()))
        check(permitted["generation"] == gen1, "边界前不应提前接替")
        time.sleep(5)
        # 模拟网关中途重启：重新打开数据库后到点自动接替
        self.node("activate")
        switched = self.node("evaluate", "--input", self.dump("probe-after.json", flow()))
        check(switched["generation"] == gen2 and switched["allow"], "预约边界未按已复核计划接替")
        # 迟到的撤回：切换已发生，网关拒绝且控制端保留真实历史
        cancel = self.ctl("cancel-switch", NORTH, gen2, "--key", self.key)
        directive_file = self.exchange("send-directive", "control", NORTH,
                                       cancel["directive_id"], "--folder", self.sandbox)
        late_answer = self.exchange("take-directive", "gateway", "--input", directive_file["path"])
        check(late_answer["result"] == "refused" and late_answer["reason"] == "already_switched",
              "迟到的撤回不应改写已发生的接替")
        tail = self.exchange("send-reports", "gateway", "--folder", self.sandbox)
        self.exchange("take-reports", "control", "--input", tail["path"], "--folder", self.sandbox)
        chain = self.ctl("delivery-chain", NORTH, gen2)
        check(chain["delivery"]["state"] == "applied"
              and chain["delivery"]["applied_at"] >= boundary
              and chain["delivery"]["activate_at"] == boundary,
              "控制端生效区间必须来自真实接替证据，预约边界保持不变")
        check(chain["receipt"]["kind"] == "switch", "缺少边界接替证据")
        check(chain["receipt"]["claimed_at"] == chain["delivery"]["applied_at"], "生效时刻必须取自网关证据")
        check(chain["directives"][0]["state"] == "refused", "迟到撤回的实际结果未如实入账")
        coverage = self.ctl("coverage", NORTH, str(now - 30), str(boundary),
                            "--endpoint", "render-service", "--segment", "north-lab")
        check(any(row["generation"] == gen1 for row in coverage["coverage"]), "覆盖统计缺少旧代际区间")
        return {"boundary": boundary, "switched_generation": gen2,
                "late_cancel": late_answer["reason"], "receipt_kind": chain["receipt"]["kind"]}


def main():
    with tempfile.TemporaryDirectory() as folder:
        scenario = Exercise(Path(folder))
        scenario.setup()
        release = scenario.release()
        synchronization = scenario.transfer()
        summary = scenario.verify(release, synchronization)
        summary["scheduled_switch"] = scenario.scheduled_switch()
        print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()
