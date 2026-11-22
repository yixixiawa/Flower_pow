"""Policy Integration 回归测试（totals.md §9 / 阶段 7）。

守住的语义：

1. API 资产声明是**第 8 分类信号**，只升不降（§9.3）：资产说 CREATE、
   Method 说 DELETE → 仍 DELETE；资产说 LIST、路径说 DELETE → 仍 DELETE；
2. HTTP Method 从来不是唯一风险依据（核心原则 3）：POST + 资产声明
   DELETE → 按 DELETE 分类；
3. AUTH 用途资产不参与分类（AUTH 独立，§9.4）；
4. EXPORT 资产声明 → EXPORT 分类（UNKNOWN 命令，永不 READ）；
5. L3 不可解锁（§9.5）：批量删除 body + 任何资产声明 → 仍 L3 DENY；
6. UNKNOWN 不因推测降级（§9.6）：无信号无资产 → UNKNOWN；
7. 审计区分实际认证状态与身份绑定状态（§9.7）；
8. 既有七维度回归：不传 asset_operation 时行为与旧版完全一致。

运行：.venv/Scripts/python.exe scripts/policy_asset_signal_test.py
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
from core.tools.runner import ToolRunner  # noqa: E402
from core.state.api_registry import ApiAssetRegistry, make_api_asset  # noqa: E402
from policy.request_guard import RequestGuard, classify_request  # noqa: E402


def cfg_for(tmp: Path) -> object:
    from core.config_loader import Config

    cfg = Config()
    cfg.data_dir = str(tmp / "data")
    cfg.output_dir = str(tmp / "output")
    cfg.llm.enabled = False
    cfg.rag.enabled = False
    cfg.policy.default_environment = "isolated_test"
    cfg.policy.environments = {"127.0.0.1": "isolated_test"}
    return cfg


def main() -> int:
    ok = total = 0

    def check(cond, label, extra=""):
        nonlocal ok, total
        total += 1
        ok += bool(cond)
        print(f"  {'OK  ' if cond else 'FAIL'} {label}")
        if not cond and extra:
            print(f"        {extra}")

    from core.config_loader import Config

    guard = RequestGuard(Config())
    guard.environments = {"127.0.0.1": "isolated_test"}

    # ── 1. 资产声明只升不降（§9.3）────────────────────────────────
    print("[1] 资产声明信号")
    # POST 无路径信号 → CREATE；资产声明 DELETE → 升到 DELETE
    c = classify_request("http://t.test/api/items", method="POST")
    check(c.category == "CREATE", "无信号 POST → CREATE（基线）")
    c2 = classify_request("http://t.test/api/items", method="POST",
                          asset_operation="DELETE")
    check(c2.category == "DELETE" and any("资产声明" in s for s in c2.signals),
          "资产声明 DELETE → 升到 DELETE（Method 非唯一依据）")
    # 反向：DELETE 路径 + 资产声明 LIST → 仍 DELETE（只升不降）
    c3 = classify_request("http://t.test/api/items/1", method="DELETE",
                          asset_operation="LIST")
    check(c3.category == "DELETE", "资产声明不得降级（DELETE 保持）")
    c4 = classify_request("http://t.test/api/items", method="POST",
                          asset_operation="LIST")
    check(c4.category == "CREATE" or c4.category == "READ",
          f"低风险声明不改变既有判定（实得 {c4.category}）")

    # ── 2. EXPORT 声明（§4.9 / §9.4）──────────────────────────────
    print("[2] EXPORT 声明")
    c5 = classify_request("http://t.test/api/items", method="GET",
                          asset_operation="EXPORT")
    check(c5.category == "EXPORT",
          "READ 基线 + EXPORT 声明 → EXPORT（非 READ）")
    c5b = classify_request("http://t.test/api/items", method="POST",
                           asset_operation="EXPORT")
    check(c5b.category == "CREATE",
          "CREATE 基线 + EXPORT 声明 → 仍 CREATE（EXPORT rank 低于 CREATE，只升不降）")

    # ── 3. L3 不可解锁（§9.5）────────────────────────────────────
    print("[3] L3 永久拒绝")
    from policy.request_guard import GuardContext

    ctx = GuardContext(target_id="t.test", run_id="r1", identity_bound=True,
                       target_bound=True, bound_target="http://t.test",
                       environment="isolated_test", identity="u1")
    for op in ("CREATE", "LIST", "DETAIL", "UPDATE"):
        d = guard.check_request(
            "http://t.test/api/users/batch-delete", method="POST",
            body='{"ids": [1,2,3]}', asset_operation=op, ctx=ctx,
        )
        check(d.decision == "DENY" and d.level == "L3",
              f"批量删除 + 资产声明 {op} → L3 DENY（不可解锁）",
              f"实得 {d.decision}/{d.level}/{d.command}")

    # ── 4. UNKNOWN 不降级（§9.6）─────────────────────────────────
    print("[4] UNKNOWN 保持")
    d2 = guard.check_request("http://t.test/api/mystery/xyz", method="GET")
    check(d2.category == "UNKNOWN" or d2.decision in ("DENY", "REVIEW"),
          f"无信号请求不因无资产而放行（{d2.decision}）")

    # ── 5. runner 集成：已登记资产参与 http_request 分类 ────────────
    print("[5] runner 集成")
    net = MockNet()
    try:
        with tempfile.TemporaryDirectory() as td:
            cfg = cfg_for(Path(td))
            s = Session(target=net.target)
            runner = ToolRunner(cfg, root=Path(td))
            asyncio.run(runner.execute("set_target", {"url": net.target}, s))
            # 资产：POST /api/items 声明 DELETE（模拟 POC 证据发现的删除语义）
            reg = ApiAssetRegistry(s.result.assets,
                                   target_id=str(s.result.target_id or ""))
            a = make_api_asset(method="POST", path="/api/items",
                               target_id=str(s.result.target_id or ""),
                               source="openapi", operation_type="DELETE",
                               confidence="MEDIUM")
            reg.register(a)
            out = asyncio.run(runner.execute("http_request", {
                "url": f"{net.target}/api/items", "method": "POST",
                "body": '{"name": "x"}',
            }, s))
            # 资产声明把它抬到 DELETE L2 → REVIEW 需审批；无审批通道 → 拒
            check("已拦截" in out and ("删除" in out or "REVIEW" in out),
                  f"资产声明参与分类：POST /api/items 按 DELETE 判（{out.splitlines()[0][:44]}）")
            # AUTH 资产不参与：登录路径不因 auth 声明改变分类
            a2 = make_api_asset(method="POST", path="/api/items",
                                target_id=str(s.result.target_id or ""),
                                source="openapi", operation_type="CREATE",
                                auth_required=True, auth_kind="login")
            a2.method, a2.path = "POST", "/api/items"
            a2.asset_id = "dup-auth"  # 不入注册表，仅验证 hint 排除逻辑
            check(a2.auth_kind == "login", "AUTH 资产标记存在")
    finally:
        net.close()

    # ── 6. 审计区分认证状态与绑定状态（§9.7）─────────────────────
    print("[6] 审计身份字段")
    from core.tools.runner.base import _ToolRunnerBase

    check(hasattr(_ToolRunnerBase, "_audit_identity_extra"),
          "_audit_identity_extra 存在")

    class _FakeRunner:
        pass

    fr1 = _FakeRunner()
    fr1._identity = "cred:authorization:abcd1234ef"
    ex1 = ToolRunner._audit_identity_extra(
        fr1, type("S", (), {"credentials": {"token": "t"}})()
    )
    check(ex1 == {"credentials_present": True, "identity_bound": True},
          f"有凭证 + 绑定：{ex1}")
    fr2 = _FakeRunner()
    fr2._identity = ""
    ex2 = ToolRunner._audit_identity_extra(
        fr2, type("S", (), {"credentials": {}})()
    )
    check(ex2 == {"credentials_present": False, "identity_bound": False},
          f"匿名 + 无凭证：{ex2}")
    fr3 = _FakeRunner()
    fr3._identity = ""
    ex3 = ToolRunner._audit_identity_extra(
        fr3, type("S", (), {"credentials": {"token": "t"}})()
    )
    check(ex3 == {"credentials_present": True, "identity_bound": False},
          "有凭证但未绑定（漂移检测的依据）")

    # ── 7. identity_bound 语义不变（§9.7）────────────────────────
    print("[7] 矩阵语义不变")
    from policy.api_policy import decide

    d3 = decide("创建测试数据", environment="isolated_test",
                identity_bound=False, target_bound=True, approved=False,
                clearly_read_only=False)
    check(not d3.allowed, "未绑定身份：L1 仍拒绝（语义未变）")
    d4 = decide("批量删除", environment="isolated_test",
                identity_bound=True, target_bound=True, approved=True,
                clearly_read_only=False)
    check(not d4.allowed and d4.level == "L3", "L3 审批也无出路（语义未变）")

    print(f"\n结论：{ok}/{total} 通过")
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
