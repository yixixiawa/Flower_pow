"""Request Execution 回归测试（totals.md §8 / 阶段 6）。

全部走真实 ToolRunner + MockNet（127.0.0.1，离线），验证：

1. asset_request 是**构造器不是新发送路径**：实际发送回 http_request
   主链，逐请求过分类/矩阵/审批/台账/Gateway（未经主链的请求=测试失败）；
2. 只能打已登记资产：未登记的 method+path 拒绝（§8.3）；
3. DELETE/UPDATE 缺对象 ID 拒绝构造；批量键拒绝（§8.6/§6.6）；
4. §8.6 端到端：POST /api/users 创建 → 取得 4321 → DELETE /api/users/4321
   （台账放行）→ DELETE /api/users/999（未登记对象拒绝）；
5. EXPORT 无授权依据 → UNKNOWN 拒绝（矩阵无行，映射空串）；
6. 删除生命周期：2xx → DELETE_PENDING；只读核查非 404 → CREATE_UNKNOWN
   禁止继续删除（§7.7 fail-closed）；
7. LOW 置信度 CRUD 关系的写操作拒绝自动执行（§6.5）。

运行：.venv/Scripts/python.exe scripts/asset_ops_test.py
"""

from __future__ import annotations

import asyncio
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from acceptance.mocknet import MockNet  # noqa: E402

from core.session import Session  # noqa: E402
from core.tools.builtins import BUILTINS  # noqa: E402
from core.tools.runner import ToolRunner  # noqa: E402
from core.state.api_registry import (  # noqa: E402
    ApiAssetRegistry,
    make_api_asset,
)


def cfg_for(tmp: Path, binding: str) -> object:
    from core.config_loader import Config

    cfg = Config()
    cfg.data_dir = str(tmp / "data")
    cfg.output_dir = str(tmp / "output")
    cfg.llm.enabled = False
    cfg.rag.enabled = False
    cfg.policy.default_environment = "isolated_test"
    cfg.policy.environments = {binding: "isolated_test"}
    return cfg


def register_assets(session, base: str) -> None:
    """手工登记测试资产（discovery 流程已在阶段 3 单独测过）。"""
    reg = ApiAssetRegistry(session.result.assets, target_id="t1")
    for a in (
        make_api_asset(method="POST", path="/api/users", target_id="t1",
                       source="openapi", operation_type="CREATE",
                       body_schema={"username": "str", "password": "str"},
                       response_id_paths=["id"], confidence="MEDIUM"),
        make_api_asset(method="GET", path="/api/users/{id}", target_id="t1",
                       source="openapi", operation_type="DETAIL",
                       confidence="MEDIUM"),
        make_api_asset(method="PUT", path="/api/users/{id}", target_id="t1",
                       source="openapi", operation_type="UPDATE",
                       confidence="MEDIUM"),
        make_api_asset(method="DELETE", path="/api/users/{id}", target_id="t1",
                       source="openapi", operation_type="DELETE",
                       confidence="MEDIUM"),
        make_api_asset(method="GET", path="/export", target_id="t1",
                       source="openapi", operation_type="EXPORT",
                       confidence="MEDIUM"),
    ):
        reg.register(a)


def main() -> int:
    ok = total = 0

    def check(cond, label, extra=""):
        nonlocal ok, total
        total += 1
        ok += bool(cond)
        print(f"  {'OK  ' if cond else 'FAIL'} {label}")
        if not cond and extra:
            print(f"        {extra}")

    net = MockNet()
    try:
        with tempfile.TemporaryDirectory() as td:
            cfg = cfg_for(Path(td), "127.0.0.1")
            s = Session(target=net.target)
            runner = ToolRunner(cfg, root=Path(td))
            # 绑定目标（与真实 REPL 相同的入口）
            out = asyncio.run(runner.execute(
                "set_target", {"url": net.target}, s))
            check("目标" in out, f"目标绑定：{out[:30]}")
            # 注入审批通道（与 REPL 同一机制）：L2 删除类 REVIEW 逐请求审批
            async def _approve(prompt: str):
                return "test-approver"

            runner.approver = _approve
            runner.approver_identity = "test-approver"
            register_assets(s, net.target)
            base = net.target

            # ── 1. 工具注册 ──────────────────────────────────────
            print("[1] 工具注册")
            check(any(t.name == "asset_request" for t in BUILTINS),
                  "asset_request 在工具清单里")
            check(hasattr(runner, "_h_asset_request"), "handler 已组装进 runner")

            # ── 2. 只能打已登记资产 ─────────────────────────────
            print("[2] 资产寻址")
            out = asyncio.run(runner.execute("asset_request", {
                "method": "GET", "path": "/api/not_registered",
            }, s))
            check(out.startswith("【已拦截】"), "未登记接口拒绝")
            out = asyncio.run(runner.execute("asset_request", {}, s))
            check(out.startswith("【已拦截】") and "asset_id" in out,
                  "缺寻址参数拒绝并给出指引")
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": "nope-123",
            }, s))
            check(out.startswith("【已拦截】"), "未知 asset_id 拒绝")

            # ── 3. EXPORT：矩阵无行 → UNKNOWN 拒绝（主链拦）───────
            print("[3] EXPORT 语义")
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": _aid(s, "GET /export"),
            }, s))
            check(out.startswith("【已拦截】"),
                  f"EXPORT 无授权依据拒绝（实得 {out.splitlines()[0][:40]}）")

            # ── 4. DETAIL 读取 ───────────────────────────────────
            print("[4] DETAIL")
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": _aid(s, "GET /api/users/{id}"),
                "object_id": "4321",
            }, s))
            check(out.startswith("[asset_request]") and "状态码：200" in out,
                  f"详情读取成功：{out.splitlines()[0][:60]}")

            # ── 5. §8.6 端到端：CREATE → 台账登记 ─────────────────
            print("[5] CREATE 与台账")
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": _aid(s, "POST /api/users"),
                "body": {"username": "tester", "password": "pw123456"},
            }, s))
            check(out.startswith("[asset_request]") and "状态码：201" in out,
                  f"创建成功：{out.splitlines()[0][:60]}")
            objs = runner.test_ledger.objects_of()
            check(any(o.object_id == "4321" and o.action == "create"
                      for o in objs),
                  f"创建对象 4321 自动登记台账（{[o.object_id for o in objs]}）")

            # ── 6. UPDATE：缺 ID 拒绝、带 ID 放行（PUT 资产）────────
            print("[6] UPDATE")
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": _aid(s, "PUT /api/users/{id}"),
                "body": {"username": "new"},
            }, s))
            check(out.startswith("【已拦截】") and "对象 ID" in out,
                  "UPDATE 缺对象 ID 拒绝构造")
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": _aid(s, "PUT /api/users/{id}"),
                "object_id": "4321",
                "body": {"username": "new"},
            }, s))
            check(out.startswith("[asset_request]") and "状态码：200" in out,
                  "UPDATE 带对象 ID 成功")

            # ── 7. 批量键拒绝 ────────────────────────────────────
            print("[7] 批量语义")
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": _aid(s, "DELETE /api/users/{id}"),
                "object_id": "4321",
                "query": {"ids": "1,2,3"},
            }, s))
            check(out.startswith("【已拦截】") and "批量" in out,
                  "query 携带 ids 拒绝")

            # ── 8. 删除未登记对象 → 台账拒绝（§12.2）──────────────
            print("[8] 删除范围")
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": _aid(s, "DELETE /api/users/{id}"),
                "object_id": "999",
            }, s))
            check(out.startswith("【已拦截】"),
                  "删除非本次创建对象拒绝（台账）")

            # ── 9. §8.6 端到端：DELETE 本次创建对象 ────────────────
            print("[9] DELETE 生命周期")
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": _aid(s, "DELETE /api/users/{id}"),
                "object_id": "4321",
            }, s))
            check(out.startswith("[asset_request]") and "状态码：200" in out,
                  "删除本次创建对象：台账放行 + 2xx")
            check("DELETE_PENDING" in out, "删除后置 DELETE_PENDING（不认定成功）")
            pend = runner.test_ledger.pending_deletes()
            check(len(pend) == 1 and pend[0].lifecycle == "DELETE_PENDING",
                  "pending_deletes 可查")
            # 只读核查：mock 对 4321 返回 200（非 404）→ CREATE_UNKNOWN
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": _aid(s, "DELETE /api/users/{id}"),
                "object_id": "4321",
                "confirm_deleted": True,
            }, s))
            check("CREATE_UNKNOWN" in out and "禁止继续删除" in out,
                  "只读核查非 404 → CREATE_UNKNOWN（fail-closed）")
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": _aid(s, "DELETE /api/users/{id}"),
                "object_id": "4321",
            }, s))
            check(out.startswith("【已拦截】"),
                  "CREATE_UNKNOWN 状态禁止叠加删除")

            # ── 10. LOW 置信度关联的写操作拒绝 ────────────────────
            print("[10] LOW 置信度")
            reg = ApiAssetRegistry(s.result.assets, target_id="t1")
            js_del = make_api_asset(method="DELETE", path="/api/orders/{id}",
                                    target_id="t1", source="js_analyze",
                                    operation_type="DELETE")
            reg.register(js_del)
            out = asyncio.run(runner.execute("asset_request", {
                "asset_id": js_del.asset_id,
                "object_id": "1",
            }, s))
            check(out.startswith("【已拦截】") and "LOW" in out,
                  "LOW 关联的 DELETE 拒绝自动执行")

            # ── 11. 请求确实走了主链（有工具调用记录）─────────────
            print("[11] 主链回执")
            http_calls = [c for c in runner.calls if c["tool"] == "http_request"]
            check(len(http_calls) >= 6,
                  f"asset_request 均经由 http_request 主链（{len(http_calls)} 次）")

    finally:
        net.close()

    print(f"\n结论：{ok}/{total} 通过")
    return 0 if ok == total else 1


def _aid(session, value: str) -> str:
    """按 'METHOD /path' 找资产 ID。"""
    m, _, p = value.partition(" ")
    reg = ApiAssetRegistry(session.result.assets, target_id="t1")
    a = reg.find(m, p)
    return a.asset_id if a else ""


if __name__ == "__main__":
    sys.exit(main())
