"""Audit 扩展回归测试（totals.md §10 / 阶段 8）。

守住的语义：

1. 复用唯一审计出口 PolicyAudit（不建第二套，§10.1）；
2. 资产变更审计（§10.2）：NEW/UPDATED/CONFLICT/DISABLED，字段含
   asset_id/discovery_source/method/path/confidence/schema_hash；
3. 请求构造留痕（§10.3）：asset_request 落 asset_request 事件，带
   asset_id/template_id/request_fingerprint；
4. 台账变更审计（§10.4）：创建/上传落账时记 object_id 与生命周期；
5. 敏感数据不进审计（§10.5）：密码/Token/Authorization/Cookie 先脱敏
   后落盘，与历史归档同一套规则；
6. 审计不可持久化时敏感写操作拒绝执行（§10.6，P1-⑤ 既有语义回归）。

运行：.venv/Scripts/python.exe scripts/asset_audit_test.py
"""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from acceptance.mocknet import MockNet  # noqa: E402

from core.session import Session  # noqa: E402
from core.tools.runner import ToolRunner  # noqa: E402
from core.state.api_registry import ApiAssetRegistry, make_api_asset  # noqa: E402
from core.state.discovery import discover_assets  # noqa: E402
from policy.audit_logger import PolicyAudit  # noqa: E402


def main() -> int:
    ok = total = 0

    def check(cond, label, extra=""):
        nonlocal ok, total
        total += 1
        ok += bool(cond)
        print(f"  {'OK  ' if cond else 'FAIL'} {label}")
        if not cond and extra:
            print(f"        {extra}")

    def read_events(audit: PolicyAudit) -> list[dict]:
        if not audit.path.exists():
            return []
        return [json.loads(l) for l in
                audit.path.read_text(encoding="utf-8").splitlines() if l.strip()]

    # ── 1. 资产变更审计（§10.2）──────────────────────────────────
    print("[1] 资产变更审计")
    with tempfile.TemporaryDirectory() as td:
        audit = PolicyAudit(td)
        from core.state.models import ScanResult

        result = ScanResult(target="http://127.0.0.1", target_id="t1")
        reg = ApiAssetRegistry(result.assets, target_id="t1")

        class FakeOp:
            def __init__(self, method, path, summary="", params=None,
                         body_fields=None):
                self.method = method
                self.path = path
                self.summary = summary
                self.tags = []
                self.auth = True
                self.params = params or []
                self.body_fields = body_fields or []

        rep = discover_assets(reg, target_id="t1", environment="isolated_test",
                              openapi_ops=[FakeOp("GET", "/api/users/{id}"),
                                           FakeOp("POST", "/api/users",
                                                  body_fields=["username"])],
                              audit=audit)
        check(rep.new_count == 2, "两个 NEW 资产")
        evs = [e for e in read_events(audit) if e["event"] == "asset"]
        check(len(evs) == 2, f"两条 asset 审计（实 {len(evs)}）")
        e0 = evs[0]["extra"]
        for f in ("asset_id", "discovery_source", "method", "path",
                  "normalized_path", "confidence", "schema_hash", "change_type"):
            check(f in e0, f"字段 {f} 在审计 extra 中")
        check(e0["change_type"] == "NEW" and e0["discovery_source"] == "openapi",
              "NEW + 来源 openapi")
        # 同来源重复登记不产生审计（无变化）
        discover_assets(reg, target_id="t1", environment="isolated_test",
                        openapi_ops=[FakeOp("GET", "/api/users/{id}")],
                        audit=audit)
        evs2 = [e for e in read_events(audit) if e["event"] == "asset"]
        check(len(evs2) == 2, "重复登记（无变化）不刷审计")

        # ── 2. 敏感数据不进审计（§10.5）───────────────────────────
        print("[2] 敏感数据脱敏")
        audit2 = PolicyAudit(Path(td) / "d2")
        audit2.log(
            "allow", command="创建测试数据", url="http://t.test/api/users",
            reason="放行；password=admin123456",
            extra={"note": 'Authorization: Bearer sk-abcdef1234567890',
                   "nested": {"header": "Cookie: session=secret-cookie-value"}},
        )
        raw = (Path(td) / "d2" / "policy" / "audit.jsonl").read_text(encoding="utf-8")
        check("admin123456" not in raw, "明文密码不落盘")
        check("sk-abcdef1234567890" not in raw, "Bearer Token 不落盘")
        check("secret-cookie-value" not in raw, "Cookie 值不落盘")
        check("***" in raw, "脱敏掩码存在")

        # ── 3. 请求构造留痕 + 台账审计（§10.3/§10.4）───────────────
        print("[3] 请求与台账审计")
        net = MockNet()
        try:
            from core.config_loader import Config

            cfg = Config()
            cfg.data_dir = str(Path(td) / "d3")
            cfg.output_dir = str(Path(td) / "out3")
            cfg.llm.enabled = False
            cfg.rag.enabled = False
            cfg.policy.default_environment = "isolated_test"
            cfg.policy.environments = {"127.0.0.1": "isolated_test"}
            s = Session(target=net.target)
            runner = ToolRunner(cfg, root=Path(td))
            asyncio.run(runner.execute("set_target", {"url": net.target}, s))
            reg3 = ApiAssetRegistry(s.result.assets,
                                    target_id=str(s.result.target_id or ""))
            reg3.register(make_api_asset(
                method="POST", path="/api/users",
                target_id=str(s.result.target_id or ""), source="openapi",
                operation_type="CREATE", confidence="MEDIUM",
                body_schema={"username": "str", "password": "str"},
                response_id_paths=["id"],
            ))
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": reg3.find("POST", "/api/users").asset_id,
                "body": {"username": "u", "password": "pw123456"},
            }, s))
            check("状态码：201" in out, "创建成功")
            a3 = PolicyAudit(cfg.data_dir)
            evs3 = read_events(a3)
            req_evs = [e for e in evs3 if e["event"] == "asset_request"]
            check(bool(req_evs), "asset_request 构造留痕落盘")
            req_extra = req_evs[0]["extra"]
            for f in ("asset_id", "template_id", "request_fingerprint"):
                check(f in req_extra, f"请求留痕字段 {f}")
            led_evs = [e for e in evs3 if e["event"] == "ledger"]
            check(bool(led_evs), "台账变更审计落盘")
            check(any(e["extra"].get("object_id") == "4321"
                      and e["extra"].get("lifecycle") == "CREATED"
                      for e in led_evs),
                  "对象 ID 提取结果与生命周期入审计")
            # 密码不进任何审计文本
            all_text = json.dumps(evs3, ensure_ascii=False)
            check("pw123456" not in all_text, "请求体密码不进审计")
        finally:
            net.close()

    # ── 4. 审计不可持久化 → 敏感写拒绝（§10.6 回归）──────────────
    print("[4] 审计失败拒绝写")
    net = MockNet()
    try:
        with tempfile.TemporaryDirectory() as td:
            from core.config_loader import Config

            cfg = Config()
            cfg.data_dir = str(Path(td) / "d4")
            cfg.output_dir = str(Path(td) / "out4")
            cfg.llm.enabled = False
            cfg.rag.enabled = False
            cfg.policy.default_environment = "isolated_test"
            cfg.policy.environments = {"127.0.0.1": "isolated_test"}
            cfg.policy.audit = False  # 关审计 = 不可持久化
            s = Session(target=net.target)
            runner = ToolRunner(cfg, root=Path(td))
            asyncio.run(runner.execute("set_target", {"url": net.target}, s))
            out = asyncio.run(runner.execute("http_request", {
                "url": f"{net.target}/api/users", "method": "POST",
                "body": '{"username": "u"}',
            }, s))
            check("已拦截" in out,
                  f"审计关闭时创建拒绝（{out.splitlines()[0][:40]}）")
    finally:
        net.close()

    print(f"\n结论：{ok}/{total} 通过")
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
