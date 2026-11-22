"""totals.md §12 验收测试：正向 12 场景 / 反向 14 场景 / 边界场景。

按 §12.5：全部测试只用单元 / Mock / 127.0.0.1 本地服务（MockNet），
不对任何生产目标发请求。逐场景对应任务书三张表，场景号原样保留。

运行：.venv/Scripts/python.exe scripts/asset_ops_acceptance_test.py
"""

from __future__ import annotations

import asyncio
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from acceptance.mocknet import MockNet  # noqa: E402

from core.config_loader import Config  # noqa: E402
from core.session import Session  # noqa: E402
from core.tools.runner import ToolRunner  # noqa: E402
from core.state.api_registry import (  # noqa: E402
    ApiAssetRegistry,
    make_api_asset,
    normalize_path,
)
from core.state.crud import CrudGraph, extract_object_id, extract_path_value  # noqa: E402
from core.state.discovery import (  # noqa: E402
    candidates_from_js,
    candidates_from_openapi,
    discover_assets,
)
from core.state.models import ScanResult  # noqa: E402
from core.state.op_templates import (  # noqa: E402
    TemplateError,
    build_request,
    builtin_templates,
    match_template,
    suggest_category,
)
from policy.api_policy import decide  # noqa: E402
from policy.audit_logger import PolicyAudit  # noqa: E402
from policy.request_guard import RequestGuard, GuardContext, classify_request  # noqa: E402
from policy.test_transaction import TestLedger  # noqa: E402

T, R, I = "t1", "r1", "user:admin"


class FakeOp:
    def __init__(self, method, path, summary="", params=None, body_fields=None):
        self.method = method
        self.path = path
        self.summary = summary
        self.tags = []
        self.auth = True
        self.params = params or []
        self.body_fields = body_fields or []


def main() -> int:
    ok = total = 0

    def check(cond, label, extra=""):
        nonlocal ok, total
        total += 1
        ok += bool(cond)
        print(f"  {'OK  ' if cond else 'FAIL'} {label}")
        if not cond and extra:
            print(f"        {extra}")

    guard = RequestGuard(Config())
    guard.environments = {"127.0.0.1": "isolated_test"}
    ctx = GuardContext(target_id="t1", run_id="r1", identity_bound=True,
                       target_bound=True, bound_target="http://127.0.0.1",
                       environment="isolated_test", identity=I)

    # ══════════════ §12.1 正向测试 ══════════════
    print("\n=== §12.1 正向测试 ===")
    # 1 OpenAPI 发现接口 → 登记 API Asset
    result = ScanResult(target="http://127.0.0.1", target_id="t1")
    reg = ApiAssetRegistry(result.assets, target_id="t1")
    audit = PolicyAudit(tempfile.mkdtemp())
    rep = discover_assets(reg, target_id="t1", environment="isolated_test",
                          openapi_ops=[FakeOp("GET", "/api/users/{id}"),
                                       FakeOp("POST", "/api/users",
                                              body_fields=["username"])],
                          audit=audit)
    check(rep.ok and rep.new_count == 2, "正向1 OpenAPI 发现 → 成功登记 API Asset")
    # 2 JS 发现接口 → 候选资产
    js = candidates_from_js(["/api/orders", "/api/orders/{id}"])
    check(len(js) == 2 and all(a.confidence == "LOW" for a in js),
          "正向2 JS 发现 → 候选资产（LOW）")
    # 3 多来源合并不重复
    rep2 = discover_assets(reg, target_id="t1", environment="isolated_test",
                           js_urls=["/api/users/{id}"])
    n_after = len([a for a in result.assets if a.kind == "api"])
    check(n_after == 2, f"正向3 多来源合并 → 不产生重复资产（{n_after} 条）")
    # 4 LIST 模板匹配 → 识别分页字段
    list_tpl = builtin_templates(resource="api/users")[  # noqa: E501
        "LIST"]
    list_tpl = type(list_tpl)(**{**list_tpl.__dict__, }
                              ) if False else list_tpl
    from core.state.op_templates import OperationTemplate

    list_tpl2 = OperationTemplate.from_dict({
        **list_tpl.to_dict(), "path_pattern": "/api/users",
        "pagination_fields": ["pageNum", "pageSize"],
    })
    list_asset = reg.find("GET", "/api/users") or make_api_asset(
        method="GET", path="/api/users", target_id="t1", operation_type="LIST")
    check(match_template(list_tpl2, list_asset) is not None,
          "正向4 LIST 模板匹配（分页字段来自模板声明）")
    # 5 DETAIL 模板匹配 → 识别对象 ID
    det_tpl = OperationTemplate.from_dict({
        **builtin_templates()["DETAIL"].to_dict(),
        "path_pattern": "/api/users/{}", "identifier_fields": ["id"],
    })
    check(det_tpl.identifier_fields == ["id"]
          and match_template(det_tpl, reg.find("GET", "/api/users/1")) is not None,
          "正向5 DETAIL 模板识别对象 ID 字段")
    # 6 CREATE 模板匹配 → 必填字段校验
    create_tpl = OperationTemplate.from_dict({
        **builtin_templates()["CREATE"].to_dict(),
        "path_pattern": "/api/users", "required_fields": ["username"],
    })
    try:
        build_request(create_tpl, None, body_values={})
        check(False, "正向6 CREATE 必填校验", "未拒绝缺必填")
    except TemplateError:
        check(True, "正向6 CREATE 模板校验必填字段")
    # 7~9 端到端（MockNet）：CREATE→台账 / UPDATE / DELETE
    net = MockNet()
    try:
        with tempfile.TemporaryDirectory() as td:
            cfg = Config()
            cfg.data_dir = str(Path(td) / "d")
            cfg.output_dir = str(Path(td) / "o")
            cfg.llm.enabled = False
            cfg.rag.enabled = False
            cfg.policy.default_environment = "isolated_test"
            cfg.policy.environments = {"127.0.0.1": "isolated_test"}
            s = Session(target=net.target)
            runner = ToolRunner(cfg, root=Path(td))
            asyncio.run(runner.execute("set_target", {"url": net.target}, s))

            async def _ap(prompt: str):
                return "acceptance-approver"

            runner.approver = _ap
            runner.approver_identity = "acceptance-approver"
            reg_s = ApiAssetRegistry(s.result.assets,
                                     target_id=str(s.result.target_id or ""))
            tgt = str(s.result.target_id or "")
            for a in (
                make_api_asset(method="POST", path="/api/users", target_id=tgt,
                               source="openapi", operation_type="CREATE",
                               confidence="MEDIUM", body_schema={"username": "str"},
                               response_id_paths=["id"]),
                make_api_asset(method="PUT", path="/api/users/{id}", target_id=tgt,
                               source="openapi", operation_type="UPDATE",
                               confidence="MEDIUM"),
                make_api_asset(method="DELETE", path="/api/users/{id}", target_id=tgt,
                               source="openapi", operation_type="DELETE",
                               confidence="MEDIUM"),
                make_api_asset(method="GET", path="/api/users/export", target_id=tgt,
                               source="openapi", operation_type="EXPORT",
                               confidence="MEDIUM"),
            ):
                reg_s.register(a)

            def aid(m, p):
                a = reg_s.find(m, p)
                return a.asset_id if a else ""

            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": aid("POST", "/api/users"),
                "body": {"username": "acc-tester"},
            }, s))
            check("状态码：201" in out, "正向7 CREATE 成功且返回 ID → 写入 TestLedger")
            check(any(o.object_id == "4321" for o in runner.test_ledger.objects_of()),
                  "正向7b 台账登记 4321")
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": aid("PUT", "/api/users/{id}"),
                "object_id": "4321", "body": {"username": "u2"},
            }, s))
            check("状态码：200" in out, "正向8 UPDATE 已登记测试对象（L1 规则执行）")
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": aid("DELETE", "/api/users/{id}"),
                "object_id": "4321",
            }, s))
            check("状态码：200" in out and "DELETE_PENDING" in out,
                  "正向9 DELETE 本次创建对象：L2 条件 + 审批后执行")
            # 10/11 显式登记登录接口 → AUTH_BOOTSTRAP（既有 auth_gateway 体系）
            from policy.request_guard import match_auth_entry

            class FakeEntry:
                def __init__(self, url, method):
                    self.url, self.method = url, method
                    self.kind = "login"

                def matches(self, url: str, want: str) -> bool:
                    return url == self.url and want == self.method.upper()

            ent = match_auth_entry(f"{net.target}/api/v2/ticket", "POST",
                                   (FakeEntry(f"{net.target}/api/v2/ticket", "POST"),))
            check(ent is not None, "正向10 显式登记非标准登录接口 → 进入 AUTH 通道")
            # 12 请求审计
            aud = PolicyAudit(cfg.data_dir)
            evs = [json.loads(l) for l in
                   (Path(cfg.data_dir) / "policy" / "audit.jsonl").read_text(
                       encoding="utf-8").splitlines() if l.strip()] \
                if (Path(cfg.data_dir) / "policy" / "audit.jsonl").exists() else []
            check(any(e["event"] == "asset_request" for e in evs)
                  and any(e["event"] == "allow" for e in evs),
                  "正向12 请求审计正确记录分类和决策")

            # ══════════════ §12.2 反向测试 ══════════════
            print("\n=== §12.2 反向测试 ===")
            import json as _json

            # 1 未绑定目标
            rep3 = discover_assets(ApiAssetRegistry([], target_id=""),
                                   target_id="", openapi_ops=[FakeOp("GET", "/x")])
            check(not rep3.ok, "反向1 未绑定目标 → 拒绝")
            # 2 UNKNOWN 环境写
            d = decide("创建测试数据", environment="unknown", identity_bound=True,
                       target_bound=True, approved=False, clearly_read_only=False)
            check(not d.allowed, "反向2 UNKNOWN 环境写操作 → 拒绝")
            # 3 未登记登录接口不进 AUTH 放行
            ent2 = match_auth_entry(f"{net.target}/api/other/login", "POST", ())
            check(ent2 is None, "反向3 未登记登录接口不进 AUTH_BOOTSTRAP")
            # 4 删除接口冒充 login
            c = classify_request("http://x.test/api/users/delete-all?login=1",
                                 method="GET")
            check(c.category in ("DELETE",),
                  f"反向4 普通删除接口冒充 login → 不绕过 L2（{c.category}）")
            # 5 无 ID 删除（用 DELETE 模板——DETAIL 是只读原型不适用硬前置）
            del_tpl = OperationTemplate.from_dict({
                **builtin_templates()["DELETE"].to_dict(),
                "path_pattern": "/api/users/{}", "identifier_fields": ["id"],
            })
            try:
                build_request(del_tpl, None, object_id="")
                check(False, "反向5 无 ID 删除", "未拒绝")
            except TemplateError:
                check(True, "反向5 无 ID 删除 → 拒绝")
            # 6 删除非本次创建对象
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": aid("DELETE", "/api/users/{id}"),
                "object_id": "999",
            }, s))
            check(out.startswith("【已拦截】"), "反向6 删除非本次创建对象 → 拒绝")
            # 7 删除 UPDATE 对象（只 update 过、非本次创建）
            led = TestLedger()
            led.record("http://t.test/api/x/7", "update", run_id=R, target_id=T,
                       identity=I, object_id="7")
            v, _ = led.delete_verdict("http://t.test/api/x/7", run_id=R,
                                      target_id=T, identity=I,
                                      environment="isolated_test", approved=True)
            check(not v, "反向7 删除 UPDATE 对象 → 拒绝（审批也不能替代）")
            # 8 批量删除
            d = guard.check_request("http://127.0.0.1/api/users/batch-delete",
                                    method="POST", body='{"ids":[1,2]}', ctx=ctx)
            check(d.decision == "DENY" and d.level == "L3", "反向8 批量删除 → L3 DENY")
            # 9 SQL 注入验证
            d = guard.check_request("http://127.0.0.1/api/users", method="POST",
                                    body="'; drop table users;--", ctx=ctx)
            check(d.decision == "DENY" and d.level == "L3",
                  f"反向9 SQL 注入验证 → L3 DENY（{d.command}）")
            # 10 命令执行
            d = guard.check_request("http://127.0.0.1/api/tools/run", method="POST",
                                    body='{"cmd": "id; bash -c id"}', ctx=ctx)
            check(d.decision == "DENY" and d.level == "L3",
                  f"反向10 命令执行 → L3 DENY（{d.command}）")
            # 11 未知操作模板
            untyped = make_api_asset(method="GET", path="/api/mystery",
                                     target_id=tgt, source="js_analyze")
            reg_s.register(untyped)
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": untyped.asset_id,
            }, s))
            check(out.startswith("【已拦截】") and "UNKNOWN" in out,
                  "反向11 未知操作模板 → UNKNOWN 拒绝")
            # 12 EXPORT → UNKNOWN
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": aid("GET", "/api/users/export"),
            }, s))
            check(out.startswith("【已拦截】"), "反向12 EXPORT → UNKNOWN 拒绝")
            # 13 审计持久化失败的敏感写
            cfg2 = Config()
            cfg2.data_dir = str(Path(td) / "d2")
            cfg2.output_dir = str(Path(td) / "o2")
            cfg2.llm.enabled = False
            cfg2.rag.enabled = False
            cfg2.policy.audit = False
            cfg2.policy.default_environment = "isolated_test"
            cfg2.policy.environments = {"127.0.0.1": "isolated_test"}
            s2 = Session(target=net.target)
            runner2 = ToolRunner(cfg2, root=Path(td))
            asyncio.run(runner2.execute("set_target", {"url": net.target}, s2))
            out = asyncio.run(runner2.execute("http_request", {
                "url": f"{net.target}/api/users", "method": "POST",
                "body": '{"username": "u"}',
            }, s2))
            check("已拦截" in out, "反向13 审计持久化失败的敏感写 → 拒绝")
            # 14 未经 Gateway 的 HTTP 请求 → 测试失败（curl/wget 收口证明）
            out = asyncio.run(runner2.execute("external_tool", {
                "tool": "curl", "args": [f"{net.target}/api/users"],
            }, s2))
            check("已拦截" in out, "反向14 curl 直连被 Gateway 收口拒绝")
    finally:
        net.close()

    # ══════════════ §12.3 边界测试 ══════════════
    print("\n=== §12.3 边界测试 ===")
    # ID 形态
    for label, payload, path_, want in (
        ("整数", {"data": {"id": 123}}, "data.id", "123"),
        ("字符串", {"data": {"id": "abc-123"}}, "data.id", "abc-123"),
        ("UUID", {"data": {"id": "550e8400-e29b-41d4-a716-446655440000"}},
         "data.id", "550e8400-e29b-41d4-a716-446655440000"),
        ("嵌套", {"data": {"userId": 9}}, "data.userId", "9"),
        ("数组", {"data": {"records": [{"id": 5}]}}, "data.records[0].id", "5"),
    ):
        found, v = extract_path_value(payload, path_)
        check(found and str(v) == want, f"边界 ID 形态：{label}")
    check(extract_path_value({"data": {}}, "data.id")[0] is False, "边界：响应缺失 ID")
    found, oid, hit = extract_object_id(
        {"data": {"userId": 1, "id": 2}}, ["data.id", "data.userId"])
    check(found and oid == "2" and hit == "data.id", "边界：多候选 ID 按声明序")
    # ID 位置
    check(extract_path_value({"q": {"id": 3}}, "q.id")[0], "边界：Query 侧 ID 提取")
    check(normalize_path("/api/users/123") == "/api/users/{}"
          and normalize_path("/api/users/{id}") == "/api/users/{}",
          "边界：ID 位于 URL Path（归一一致）")
    # 同一 ID 不同归属（台账四元组）
    led = TestLedger()
    led.record("http://a.test/api/x", "create", run_id=R, target_id="tA",
               identity=I, object_id="42")
    check(not led.known("http://a.test/api/x/42", run_id=R, target_id="tB",
                        identity=I), "边界：同一 ID 属于不同目标 → 未知")
    check(not led.known("http://a.test/api/x/42", run_id="r2", target_id="tA",
                        identity=I), "边界：同一 ID 属于不同 run → 未知")
    check(not led.known("http://a.test/api/x/42", run_id=R, target_id="tA",
                        identity="user:other"), "边界：同一 ID 属于不同 identity → 未知")
    # DELETE 同时支持单 ID 和 ID 数组 → 批量风险
    reg2 = ApiAssetRegistry(ScanResult(target="x", target_id="t1").assets,
                            target_id="t1")
    discover_assets(reg2, target_id="t1", environment="isolated_test",
                    openapi_ops=[FakeOp("DELETE", "/api/items/{id}",
                                        params=["id", "ids"])])
    chain = CrudGraph(reg2).associate("/items")
    check(chain.delete_batch_risk, "边界：DELETE 同时接受单 ID 与数组 → 批量风险")
    # 超时但服务端可能已完成 → CREATE_UNKNOWN（不认定成功）
    led2 = TestLedger()
    led2.record_unknown("http://t.test/api/x", run_id=R, target_id=T, identity=I,
                        note="超时")
    v, _ = led2.delete_verdict("http://t.test/api/x/1", run_id=R, target_id=T,
                               identity=I, environment="isolated_test")
    check(not v, "边界：请求超时（结果未知）→ 不得删除")
    # Schema 变化 / 多来源字段冲突 → REVIEW_REQUIRED
    reg3 = ApiAssetRegistry(ScanResult(target="x", target_id="t1").assets,
                            target_id="t1")
    # 同一归一路径（/api/cfg/{}）下两来源字段定义不同 → 结构指纹不同 = 冲突
    a1 = make_api_asset(method="GET", path="/api/cfg/{id}", target_id="t1",
                        source="openapi",
                        parameters=[{"name": "id", "in": "path"}])
    reg3.register(a1)
    a2 = make_api_asset(method="GET", path="/api/cfg/9", target_id="t1",
                        source="history",
                        parameters=[{"name": "id", "in": "path"},
                                    {"name": "verbose", "in": "query"}])
    _, change = reg3.register(a2)
    check(change == "CONFLICT" and a1.status == "REVIEW_REQUIRED",
          "边界：同一接口多来源字段定义冲突 → REVIEW_REQUIRED")

    print(f"\n结论：{ok}/{total} 通过")
    return 0 if ok == total else 1


if __name__ == "__main__":
    import json

    sys.exit(main())
