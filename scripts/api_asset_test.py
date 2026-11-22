"""API Asset Registry 回归测试（totals.md §3 / 阶段 1）。

守住的语义：

1. ``normalize_path`` 确定性：占位段 / 数字 ID / UUID / 长 hex 归一为 ``{}``，
   query 与大小写与尾斜杠不产生第二条资产；
2. 唯一性 ``target_id + METHOD + normalized_path``：同接口多来源合并不重复，
   结构冲突不覆盖旧结构 → REVIEW_REQUIRED；
3. 登记不等于授权：registry 没有 decide / authorize 入口，授权永远在 policy；
4. 状态机只在 registry 内流转：verify / bind_template / disable；
5. 快照兼容：旧 4 字段快照照常加载；新快照带 API 字段往返无损；
   from_dict 丢弃未知键（前向兼容）；
6. ScanResult.assets 复用同一份列表，save/load 后注册表仍可查询。

运行：.venv/Scripts/python.exe scripts/api_asset_test.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.state.api_registry import (  # noqa: E402
    STATUS_DISABLED,
    STATUS_DISCOVERED,
    STATUS_REVIEW_REQUIRED,
    STATUS_VERIFIED,
    ApiAssetRegistry,
    asset_id_for,
    derive_resource,
    make_api_asset,
    normalize_path,
    schema_fingerprint,
)
from core.state.models import Asset, ScanResult  # noqa: E402


def main() -> int:
    ok = total = 0

    def check(cond, label, extra=""):
        nonlocal ok, total
        total += 1
        ok += bool(cond)
        print(f"  {'OK  ' if cond else 'FAIL'} {label}")
        if not cond and extra:
            print(f"        {extra}")

    # ── 1. normalize_path 确定性 ──────────────────────────────────
    print("[1] 路径规范化")
    check(normalize_path("/api/users/123") == "/api/users/{}", "纯数字段归一")
    check(
        normalize_path("/api/users/550e8400-e29b-41d4-a716-446655440000")
        == "/api/users/{}",
        "UUID 段归一",
    )
    check(normalize_path("/api/users/abcdef0123456789") == "/api/users/{}", "≥16位 hex 归一")
    check(normalize_path("/API/Users/") == "/api/users", "大小写与尾斜杠")
    check(normalize_path("/api/users?page=2&size=10") == "/api/users", "query 不影响")
    check(normalize_path("/api/v1/users/{userId}") == "/api/v1/users/{}", "占位段归一")
    check(normalize_path("/api/users/:id") == "/api/users/{}", ":param 归一")
    check(
        normalize_path("/api/users") != normalize_path("/api/users/123"),
        "LIST(/api/users) 与 DETAIL(/api/users/{id}) 归一后不同——合并它们才是错的",
    )
    check(normalize_path("") == "/", "空路径兜底")

    # ── 2. asset_id / resource / schema_fingerprint ──────────────
    print("[2] 唯一 ID 与资源推导")
    aid1 = asset_id_for("t1", "GET", "/api/users")
    aid2 = asset_id_for("t1", "POST", "/api/users")
    aid3 = asset_id_for("t2", "GET", "/api/users")
    check(aid1 != aid2 and aid1 != aid3 and aid2 != aid3, "target/method 任一不同则 ID 不同")
    check(asset_id_for("t1", "get", "/api/users") == aid1, "method 大小写归一")
    check(derive_resource("/api/v1/users/123/orders") == "/users", "跳过通用前缀取实义段")
    check(derive_resource("/api/users") == "/users", "常规资源")
    check(derive_resource("/api/v1/{}") == "", "无实义段不硬凑")
    h1 = schema_fingerprint([{"name": "id", "in": "path"}], None, None)
    h2 = schema_fingerprint([{"name": "id", "in": "path", "required": True}], None, None)
    h3 = schema_fingerprint([{"name": "id", "in": "path"}], None, None)
    check(h1 == h3, "指纹确定性")
    check(h1 != h2, "required 差异反映在指纹里")

    # ── 3. 登记：NEW / 合并 UPDATED / 冲突 CONFLICT ────────────────
    print("[3] 登记与合并")
    assets: list[Asset] = []
    reg = ApiAssetRegistry(assets, target_id="t1")
    a1 = make_api_asset(
        method="GET", path="/api/users/{id}", target_id="t1",
        source="openapi", summary="用户详情", confidence="LOW",
        parameters=[{"name": "id", "in": "path", "required": True}],
        evidence_ref="swagger.json",
    )
    asset, change = reg.register(a1)
    check(change == "NEW" and asset.status == STATUS_DISCOVERED, "首次登记 NEW + DISCOVERED")
    check(asset.asset_id == asset_id_for("t1", "GET", asset.normalized_path), "asset_id 唯一约束")
    check(asset.resource == "/users", "resource 自动推导")
    check(len(assets) == 1, "只创建一条资产")

    # 同一接口，另一来源（JS 分析）再发现：合并不重复
    a2 = make_api_asset(
        method="GET", path="/api/users/999", target_id="t1",
        source="js_analyze", confidence="HIGH", auth_required=True,
        evidence_ref="app.js",
    )
    asset, change = reg.register(a2)
    check(change == "UPDATED", "同接口再发现 UPDATED")
    check(len(assets) == 1, "不创建重复资产")
    check({e["source"] for e in asset.evidence} == {"openapi", "js_analyze"}, "来源证据合并保留")
    check(asset.confidence == "HIGH", "可信度只升不降")
    check(asset.auth_required is True, "auth_required 取或（fail-safe）")

    # 结构冲突：同一接口另一来源声明不同结构 → 不覆盖，REVIEW_REQUIRED
    a3 = make_api_asset(
        method="GET", path="/api/users/1", target_id="t1",
        source="历史流量",
        parameters=[
            {"name": "id", "in": "path", "required": True},
            {"name": "verbose", "in": "query", "required": False},
        ],
    )
    asset, change = reg.register(a3)
    check(change == "CONFLICT" and asset.status == STATUS_REVIEW_REQUIRED,
          "结构冲突 → CONFLICT + REVIEW_REQUIRED")
    names = {p.get("name") for p in asset.parameters}
    check("verbose" not in names, "冲突结构不覆盖旧参数")
    check(reg.conflicts() and reg.conflicts()[0].asset_id == asset.asset_id, "conflicts() 可查")

    # 禁用后重新发现不解禁
    check(reg.disable(asset.asset_id, "人工禁用"), "disable 成功")
    a4 = make_api_asset(method="GET", path="/api/users/2", target_id="t1", source="openapi")
    asset, change = reg.register(a4)
    check(change == "DISABLED" and asset.status == STATUS_DISABLED, "DISABLED 不因再发现解禁")
    check(len(reg.all_api()) == 1, "禁用资产不重复登记")

    # ── 4. 状态机（严格 §3.4：DISCOVERED → VERIFIED → TEMPLATE_BOUND）──
    print("[4] 状态机")
    assets2: list[Asset] = []
    reg2 = ApiAssetRegistry(assets2, target_id="t1")
    b = make_api_asset(method="POST", path="/api/users", target_id="t1", source="openapi")
    b_asset, _ = reg2.register(b)
    check(b_asset.status == STATUS_DISCOVERED, "初始 DISCOVERED")
    check(reg2.bind_template(b_asset.asset_id, "tpl_create_user") is False,
          "DISCOVERED 不允许跳级绑定模板")
    check(b_asset.status == STATUS_DISCOVERED, "跳级被拒后状态不变")
    check(reg2.verify(b_asset.asset_id) and b_asset.status == STATUS_VERIFIED, "verify 流转")
    check(reg2.bind_template(b_asset.asset_id, "tpl_create_user"), "VERIFIED 可绑定模板")
    check(b_asset.status == "TEMPLATE_BOUND" and b_asset.meta.get("template_id") == "tpl_create_user",
          "TEMPLATE_BOUND + template_id 记录在 meta")
    c = make_api_asset(method="DELETE", path="/api/users/{id}", target_id="t1",
                       source="openapi", operation_type="DELETE")
    c_asset, _ = reg2.register(c)
    check(reg2.verify(c_asset.asset_id) and c_asset.status == STATUS_VERIFIED, "verify 流转")

    # ── 5. 查询 ──────────────────────────────────────────────────
    print("[5] 查询")
    check(reg2.find("POST", "/api/users") is b_asset, "find 按规范化路径命中")
    check(reg2.find("post", "/api/users") is b_asset, "method 大小写不敏感")
    check(reg2.find("POST", "/api/users/123") is None, "不同归一路径不误命中")
    check(reg2.get(b_asset.asset_id) is b_asset, "get by asset_id")
    check(len(reg2.by_resource("/users")) == 2, "by_resource")
    check(reg2.by_operation_type("DELETE") and reg2.by_operation_type("DELETE")[0] is c_asset,
          "by_operation_type")
    st = reg2.stats()
    check(st["TEMPLATE_BOUND"] == 1 and st["VERIFIED"] == 1, f"stats 计数正确：{st}")

    # ── 6. 登记不等于授权 ────────────────────────────────────────
    print("[6] 登记不等于授权")
    for name in ("decide", "authorize", "allow", "check_request", "approve"):
        check(not hasattr(reg2, name), f"registry 无 {name} 入口")

    # ── 7. 快照兼容 ──────────────────────────────────────────────
    print("[7] 快照兼容")
    legacy = {"kind": "api", "value": "GET /api/x", "meta": {"a": 1}, "source": "openapi"}
    la = Asset.from_dict(legacy)
    check(la.kind == "api" and la.asset_id == "" and la.status == "",
          "旧 4 字段快照加载，扩展字段取默认")
    snap = b_asset.to_dict()
    check("asset_id" in snap and "normalized_path" in snap, "新字段落盘")
    check("run_id" not in snap and "environment" not in snap, "缺省字段不落盘（体积一致）")
    ra = Asset.from_dict(snap)
    check(ra.asset_id == b_asset.asset_id and ra.normalized_path == b_asset.normalized_path
          and ra.status == b_asset.status and ra.parameters == b_asset.parameters,
          "新快照往返无损")
    fut = dict(snap)
    fut["unknown_future_field"] = 123
    check(Asset.from_dict(fut).asset_id == b_asset.asset_id, "未知键被丢弃（前向兼容）")

    # ── 8. ScanResult 集成：save/load 后注册表仍可用 ─────────────
    print("[8] ScanResult 集成")
    result = ScanResult(target="http://127.0.0.1", target_id="t1")
    reg3 = ApiAssetRegistry(result.assets, target_id="t1")
    d = make_api_asset(method="PUT", path="/api/users/{id}", target_id="t1", source="openapi",
                       body_schema={"username": "str"})
    d_asset, _ = reg3.register(d)  # register 自动追加进 result.assets，无需手动 append
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        result.save(td)  # save 接收目录，内部写 session_<target>_<sid>.json
        snap_file = next(p for p in Path(td).glob("session_*.json"))
        loaded = ScanResult.load(snap_file)
    check(len(loaded.assets) == 1, "资产随会话快照持久化")
    reg4 = ApiAssetRegistry(loaded.assets, target_id="t1")
    back = reg4.find("PUT", "/api/users/42")
    check(back is not None and back.body_schema == {"username": "str"},
          "load 后注册表可查询且结构完整")
    check(back.schema_hash == d_asset.schema_hash, "schema_hash 往返一致")
    check(back.status == STATUS_DISCOVERED, "状态随快照恢复")

    # ── 9. 旧快照整卷加载（models.py from_dict 走 Asset.from_dict）──
    print("[9] 旧 ScanResult 快照")
    old_scan = {
        "target": "http://old",
        "assets": [
            {"kind": "path", "value": "/admin", "meta": {}, "source": "path_scan"},
        ],
    }
    loaded_old = ScanResult.from_dict(old_scan)
    check(len(loaded_old.assets) == 1 and loaded_old.assets[0].kind == "path",
          "旧快照资产加载不受影响")

    print(f"\n结论：{ok}/{total} 通过")
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
