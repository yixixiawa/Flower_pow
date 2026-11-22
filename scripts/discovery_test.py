"""Asset Discovery 回归测试（totals.md §5 / 阶段 3）。

守住的语义：

1. 预制候选字段只是发现索引，不代表可执行（§5.2）；
2. OpenAPI 发现 → 成功登记 API Asset（MEDIUM 置信度，§12.1）；
3. JS 发现 → 候选资产（method 弱假设 GET、LOW 置信度，§12.1）；
4. 同一接口多来源 → 合并不重复（§12.1）；
5. 推断规则保守：AUTH 独立、EXPORT 不因 GET 降级、无 ID 的 DELETE 不给类型
   （核心原则 3：不根据 Method 单独决定权限）；
6. 主动发现门禁：未绑定目标 / production / unknown 全拒（§5.5）；
7. ``ScanResult.add_assets`` 是资产入库唯一收口：去重 + 归属打标；
8. 批量参数提示只加信号不改类型（§6.6）。

运行：.venv/Scripts/python.exe scripts/discovery_test.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.state.api_registry import (  # noqa: E402
    CONF_LOW,
    CONF_MEDIUM,
    ApiAssetRegistry,
)
from core.state.discovery import (  # noqa: E402
    PATH_CANDIDATES,
    PARAM_CANDIDATES,
    RESOURCE_CANDIDATES,
    candidates_from_history,
    candidates_from_js,
    candidates_from_openapi,
    check_active_discovery_allowed,
    discover_assets,
    infer_operation_type,
)
from core.state.models import Asset, ScanResult  # noqa: E402


class FakeOp:
    """模拟 collectors.openapi.Operation（鸭子类型同字段）。"""

    def __init__(self, method, path, summary="", tags=None, auth=True,
                 params=None, body_fields=None):
        self.method = method
        self.path = path
        self.summary = summary
        self.tags = tags or []
        self.auth = auth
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

    # ── 1. 预制候选字段（§5.2）────────────────────────────────────
    print("[1] 预制发现字段")
    check("/api/" in PATH_CANDIDATES and "/upload" in PATH_CANDIDATES, "路径候选")
    check("userId" in PARAM_CANDIDATES and "fileId" in PARAM_CANDIDATES, "参数候选")
    check("user" in RESOURCE_CANDIDATES and "permission" in RESOURCE_CANDIDATES,
          "资源候选")
    check(all(isinstance(x, tuple) for x in (PATH_CANDIDATES, PARAM_CANDIDATES,
                                             RESOURCE_CANDIDATES)), "候选字段均为元组")

    # ── 2. 推断规则的保守性（核心原则 3 / §4.9 / AUTH 独立）──────────
    print("[2] 操作类型推断")
    cases = [
        ("GET", "/api/users/{id}", OP_DETAIL if False else "DETAIL", CONF_MEDIUM),
        ("GET", "/api/users", "LIST", CONF_LOW),
        ("POST", "/api/users", "CREATE", CONF_LOW),
        ("DELETE", "/api/users/{id}", "DELETE", CONF_MEDIUM),
        ("PUT", "/api/users/{id}", "UPDATE", CONF_MEDIUM),
        ("PATCH", "/api/users/{id}", "UPDATE", CONF_MEDIUM),
    ]
    for m, p, want_op, want_conf in cases:
        got_op, got_conf = infer_operation_type(m, p)
        check((got_op, got_conf) == (want_op, want_conf),
              f"{m} {p} → {want_op}/{want_conf}", f"实得 {got_op}/{got_conf}")
    check(infer_operation_type("POST", "/api/users/{id}") == ("", CONF_LOW),
          "带路径 ID 的 POST 语义不清 → 不给类型")
    check(infer_operation_type("DELETE", "/api/users/delete") == ("", CONF_LOW),
          "无 ID 的 DELETE 不给 DELETE 类型（可疑路径）")
    check(infer_operation_type("GET", "/api/auth/login")[0] == "",
          "认证路径独立分类，不进七类")
    check(infer_operation_type("GET", "/api/users/export") == ("EXPORT", CONF_MEDIUM),
          "EXPORT 关键词优先于 GET（永不降成 LIST）")
    check(infer_operation_type("POST", "/api/file/upload") == ("UPLOAD", CONF_MEDIUM),
          "上传路径 → UPLOAD")

    # ── 3. OpenAPI 候选（§12.1 第 1 行）───────────────────────────
    print("[3] OpenAPI 发现")
    ops = [
        FakeOp("GET", "/api/users/{id}", summary="用户详情",
               params=["id"]),
        FakeOp("POST", "/api/users", summary="创建用户",
               body_fields=["username", "password"]),
        FakeOp("DELETE", "/api/roles/{id}", summary="删除角色"),
        FakeOp("GET", "/api/auth/login", auth=True),
        FakeOp("GET", "/api/logs/export"),
        FakeOp("DELETE", "/api/users", params=["ids"]),  # 批量删除提示
    ]
    cands = candidates_from_openapi(ops)
    check(len(cands) == 6, f"六个候选（实得 {len(cands)}）")
    by_key = {f"{c.method} {c.normalized_path}": c for c in cands}
    detail = by_key["GET /api/users/{}"]
    check(detail.operation_type == "DETAIL" and detail.confidence == CONF_MEDIUM,
          "详情资产 DETAIL/MEDIUM")
    check(detail.parameters and detail.parameters[0]["name"] == "id",
          "路径参数提取")
    create = by_key["POST /api/users"]
    check(create.operation_type == "CREATE" and "username" in create.body_schema,
          "创建资产含请求体结构")
    check(create.resource == "/users", "resource 推导")
    login = by_key["GET /api/auth/login"]
    check(login.operation_type == "" and login.auth_kind == "login",
          "登录接口：AUTH 独立 + auth_kind 标记")
    check(by_key["GET /api/logs/export"].operation_type == "EXPORT", "导出资产")
    batch = by_key["DELETE /api/users"]
    check(batch.meta.get("batch_delete_hint") is True,
          "批量参数只加提示信号，不改类型")
    check(batch.operation_type == "", "无 ID 的批量 DELETE 保持无类型")

    # ── 4. JS 候选（§12.1 第 2 行）────────────────────────────────
    print("[4] JS 发现")
    js_cands = candidates_from_js(["/api/orders", "/api/orders/{id}", "not-a-url"])
    check(len(js_cands) == 3, "三个 JS 候选")
    check(all(c.confidence == CONF_LOW for c in js_cands), "JS 候选 LOW 置信度")
    check(js_cands[0].method == "GET", "method 弱假设 GET（仅描述）")

    # ── 5. 历史流量候选 ───────────────────────────────────────────
    print("[5] 历史流量")
    hist = candidates_from_history([
        {"method": "post", "path": "/api/users", "query": {},
         "body_fields": ["username"]},
        {"method": "DELETE", "path": "/api/users/99"},
    ])
    check(hist[0].method == "POST" and "username" in hist[0].body_schema,
          "历史流量带真实 method 与请求体")
    check(hist[1].operation_type == "DELETE" and hist[1].confidence == CONF_MEDIUM,
          "DELETE /users/99 → DELETE/MEDIUM（有 ID 路径按 §2 同一规则）")

    # ── 6. 编排登记（§12.1 第 3 行：多来源合并不重复）────────────────
    print("[6] 发现编排")
    result = ScanResult(target="http://127.0.0.1", target_id="t1")
    reg = ApiAssetRegistry(result.assets, target_id="t1")
    rep = discover_assets(reg, target_id="t1", environment="isolated_test",
                          openapi_ops=ops)
    check(rep.ok and rep.new_count == 6 and rep.conflict_count == 0,
          f"首轮全 NEW：{rep.summary()}")
    rep2 = discover_assets(reg, target_id="t1", environment="isolated_test",
                           js_urls=["/api/users/{id}", "/api/orders"],
                           openapi_ops=ops)
    check(rep2.new_count == 1 and rep2.updated_count == 1,
          f"二轮：JS 新增 orders、合并 users 详情 1 次更新；"
          f"openapi 重复来源不再刷 UPDATED：{rep2.summary()}")
    api_assets = [a for a in result.assets if a.kind == "api"]
    check(len(api_assets) == 7, "注册表只落 7 条唯一资产")
    merged = next(a for a in api_assets
                  if a.normalized_path == "/api/users/{}" and a.method == "GET")
    check("openapi" in {e["source"] for e in merged.evidence}
          and "js_analyze" in {e["source"] for e in merged.evidence},
          "同接口多来源证据合并")

    # 未绑定目标拒绝
    rep3 = discover_assets(reg, target_id="", openapi_ops=ops)
    check(not rep3.ok and "目标" in rep3.refused, "未绑定目标 → 发现拒绝")

    # ── 7. 主动发现门禁（§5.5）───────────────────────────────────
    print("[7] 主动发现门禁")
    g1 = check_active_discovery_allowed(target_id="", environment="isolated_test")
    check(not g1[0] and "目标" in g1[1], "未绑定目标拒绝")
    g2 = check_active_discovery_allowed(target_id="t1", environment="production")
    check(not g2[0] and "production" in g2[1], "production 拒绝批量路径爆破")
    g3 = check_active_discovery_allowed(target_id="t1", environment="")
    check(not g3[0] and "未知环境" in g3[1], "unknown 默认拒绝")
    g4 = check_active_discovery_allowed(target_id="t1", environment="isolated_test")
    check(g4[0], "isolated_test 允许（仍逐请求过 Gateway）")
    g5 = check_active_discovery_allowed(target_id="t1", environment="dedicated_test")
    check(g5[0], "dedicated_test 允许")

    # ── 8. add_assets 唯一收口 ───────────────────────────────────
    print("[8] add_assets 收口")
    r2 = ScanResult(target="http://127.0.0.1", target_id="t1")
    r2.new_run("测试轮次")
    # 非 API 资产按 (kind, value) 去重
    a_path = Asset(kind="path", value="/admin", source="path_scan")
    a_path2 = Asset(kind="path", value="/admin", source="path_scan")
    check(r2.add_assets([a_path]) == 1, "首条入库")
    check(r2.add_assets([a_path2]) == 0, "同 (kind, value) 去重")
    # API 资产按 (target, method, normalized_path) 去重并打标
    from core.state.api_registry import make_api_asset

    api1 = make_api_asset(method="GET", path="/api/x/{id}", target_id="t1",
                          source="openapi")
    api2 = make_api_asset(method="GET", path="/api/x/123", target_id="t1",
                          source="js_analyze")
    check(r2.add_assets([api1]) == 1, "API 资产入库")
    check(r2.add_assets([api2]) == 0,
          "同 target+method+normalized_path 去重（123 归一为 {}）")
    stored = r2.assets[-1]
    check(stored.target_id == "t1" and stored.run_id == r2.current_run_id,
          "归属打标（target/run）")
    check(stored.asset_id != "", "入库时补 asset_id")
    # restamp 场景
    r3 = ScanResult(target="http://127.0.0.1", target_id="t9")
    r3.new_run("新轮次")
    api3 = make_api_asset(method="POST", path="/api/y", target_id="other",
                          run_id="old_run", source="openapi")
    check(r3.add_assets([api3], restamp=True) == 1, "restamp 并入外部结果")
    check(r3.assets[-1].target_id == "t9" and r3.assets[-1].run_id == r3.current_run_id,
          "restamp 改判归属")

    # ── 9. 资产快照兼容：收口后的资产经 save/load 可回注册表 ─────────
    print("[9] 快照往返")
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        r2.save(td)
        snap = next(Path(td).glob("session_*.json"))
        loaded = ScanResult.load(snap)
    reg2 = ApiAssetRegistry(loaded.assets, target_id="t1")
    check(reg2.find("GET", "/api/x/1") is not None, "load 后注册表可查")
    check(reg2.find("GET", "/api/x/1").target_id == "t1", "归属字段恢复")

    print(f"\n结论：{ok}/{total} 通过")
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
