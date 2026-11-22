"""CRUD Association 回归测试（totals.md §6 / 阶段 4）。

守住的语义：

1. Resource → LIST → DETAIL → CREATE → UPDATE → DELETE 关联成链；
   UPLOAD/EXPORT 独立（§6.2）；
2. ID 提取路径必须来自资产声明（不猜 data.id），支持嵌套与数组（§6.4）；
3. 置信度分级：HIGH=验证过、MEDIUM=结构明确、LOW=仅关键词（§6.5）；
   **LOW 禁止自动写操作**；
4. DELETE 批量语义（ids/idList/userIds）→ 更高风险、禁止自动执行（§6.6）；
5. URL 名称相似不产生高置信度关联（§6.3）。

运行：.venv/Scripts/python.exe/scripts/crud_test.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.state.api_registry import (  # noqa: E402
    ApiAssetRegistry,
    make_api_asset,
)
from core.state.crud import (  # noqa: E402
    CrudGraph,
    extract_object_id,
    extract_path_value,
)
from core.state.discovery import discover_assets  # noqa: E402


class FakeOp:
    def __init__(self, method, path, summary="", tags=None, auth=True,
                 params=None, body_fields=None):
        self.method = method
        self.path = path
        self.summary = summary
        self.tags = tags or []
        self.auth = auth
        self.params = params or []
        self.body_fields = body_fields or []


def build_registry() -> tuple[ApiAssetRegistry, object]:
    result = _mk_result()
    reg = ApiAssetRegistry(result.assets, target_id="t1")
    ops = [
        FakeOp("GET", "/api/users", summary="用户列表"),
        FakeOp("GET", "/api/users/{id}", summary="用户详情"),
        FakeOp("POST", "/api/users", summary="创建用户",
               body_fields=["username", "password"]),
        FakeOp("PUT", "/api/users/{id}", summary="修改用户"),
        FakeOp("DELETE", "/api/users/{id}", summary="删除用户"),
        FakeOp("POST", "/api/files/upload", summary="上传附件"),
        FakeOp("GET", "/api/users/export", summary="导出用户"),
    ]
    discover_assets(reg, target_id="t1", environment="isolated_test",
                    openapi_ops=ops)
    return reg, result


def _mk_result():
    from core.state.models import ScanResult

    return ScanResult(target="http://127.0.0.1", target_id="t1")


def main() -> int:
    ok = total = 0

    def check(cond, label, extra=""):
        nonlocal ok, total
        total += 1
        ok += bool(cond)
        print(f"  {'OK  ' if cond else 'FAIL'} {label}")
        if not cond and extra:
            print(f"        {extra}")

    # ── 1. ID 提取（§6.4 全形态）─────────────────────────────────
    print("[1] 对象 ID 提取")
    p = {"code": 200, "data": {"id": 123}}
    check(extract_path_value(p, "data.id") == (True, 123), "data.id 整数")
    check(extract_path_value({"data": {"id": "abc-uuid"}}.copy(), "data.id")[1]
          == "abc-uuid", "字符串 ID")
    check(extract_path_value(
        {"data": {"id": "550e8400-e29b-41d4-a716-446655440000"}}, "data.id")[0],
        "UUID ID")
    check(extract_path_value({"data": {"userId": 7}}, "data.userId") == (True, 7),
          "data.userId")
    check(extract_path_value({"result": {"id": 9}}, "result.id") == (True, 9),
          "result.id")
    check(extract_path_value(
        {"data": {"records": [{"id": 1}, {"id": 2}]}}, "data.records[].id")[1]
        in (1, 2), "data.records[].id 数组")
    check(extract_path_value(
        {"data": {"records": [{"id": 5}]}}, "data.records[0].id") == (True, 5),
        "显式下标 data.records[0].id")
    check(extract_path_value({"code": 200}, "data.id") == (False, None),
          "缺失 ID → 不猜")
    check(extract_path_value({"data": {"id": None}}, "data.id")[0] is False,
          "null ID 不算找到")
    check(extract_path_value({"data": {"id": ""}})[0] is False if False else
          extract_path_value({"data": {"id": ""}}, "data.id")[0] is False,
          "空串 ID 不算找到")
    found, oid, hit = extract_object_id(p, ["data.userId", "data.id"])
    check(found and oid == "123" and hit == "data.id", "多候选路径按序回退")
    found2, oid2, _ = extract_object_id({"data": {"id": 1}}, [])
    check(not found2, "无声明路径不提取（不发明 data.id）")

    # ── 2. 关联成链（§6.2）───────────────────────────────────────
    print("[2] CRUD 关联")
    reg, result = build_registry()
    graph = CrudGraph(reg)
    chain = graph.associate("/users")
    m = chain.members()
    check(set(m) == {"LIST", "DETAIL", "CREATE", "UPDATE", "DELETE", "EXPORT"},
          f"/users 链成员齐全（无 UPLOAD）：{sorted(m)}")
    check(chain.delete_asset_id != "" and chain.create_asset_id != "",
          "CREATE/DELETE 都有关联")
    check(chain.upload_asset_id == "", "UPLOAD 不自动归入 /users 链")
    files_chain = graph.associate("/files")
    check(files_chain.upload_asset_id != "", "UPLOAD 挂在 /files 资源下")
    check(files_chain.delete_asset_id == "", "/files 无 DELETE")
    check(chain.export_asset_id != "", "EXPORT 独立关联（不并入 LIST）")
    check(all(v != "" for k, v in m.items() if k in ("CREATE", "DELETE")),
          "关联依据记录")

    # ── 3. 置信度（§6.5）─────────────────────────────────────────
    print("[3] 关联置信度")
    check(chain.confidence == "MEDIUM",
          f"OpenAPI 来源、未响应验证 → MEDIUM（实得 {chain.confidence}）")
    # 同槽位多候选时取高置信者：js DETAIL 不会拉低已有 openapi 成员
    js = make_api_asset(method="GET", path="/api/users/abc", target_id="t1",
                        source="js_analyze", operation_type="DETAIL")
    reg.register(js)
    check(graph.associate("/users").confidence == "MEDIUM",
          "同槽位并存时取高置信成员（js 候选不冒充结构依据）")
    # 仅 JS 来源的资源：整链 LOW
    del_js = make_api_asset(method="DELETE", path="/api/orders/{id}",
                            target_id="t1", source="js_analyze",
                            operation_type="DELETE")
    reg.register(del_js)
    chain2 = graph.associate("/orders")
    check(chain2.confidence == "LOW", "仅关键词推测的资源 → 整链 LOW")
    allowed, reason = graph.can_auto_write(chain2, "DELETE")
    check(not allowed and "LOW" in reason, "LOW 置信度禁止自动写操作")
    # 验证全部成员 → HIGH（注意验证的是 /users 链的成员）
    for aid in chain.members().values():
        reg.verify(aid)
    chain3 = graph.associate("/users")
    check(chain3.confidence == "HIGH", "全员 VERIFIED → HIGH")
    ok_w, _ = graph.can_auto_write(chain3, "UPDATE")
    check(ok_w, "HIGH 允许进入自动化流程（仍需过 Policy/台账）")
    ok_d, r2 = graph.can_auto_write(chain3, "NOT_EXIST")
    check(not ok_d, "不存在的操作位拒绝")

    # ── 4. ID 流（§6.1：ID 从哪来）───────────────────────────────
    print("[4] CREATE→DELETE 的 ID 流")
    # 给 CREATE 资产声明响应 ID 路径（模拟 discovery 从 schema 提取到的证据）
    create_asset = reg.get(chain3.create_asset_id)
    create_asset.response_id_paths = ["data.id"]
    found, oid, hitpath = graph.id_flow(chain3, {"code": 200, "data": {"id": 123}})
    check(found and oid == "123" and hitpath == "data.id",
          "从声明的响应路径提取对象 ID")
    found_b, _, why = graph.id_flow(chain3, {"code": 500})
    check(not found_b and why, "响应无 ID → 如实报告原因")
    # 未声明路径的 CREATE：不猜
    create_asset.response_id_paths = []
    found_c, _, why2 = graph.id_flow(chain3, {"data": {"id": 1}})
    check(not found_c and "response_id_paths" in why2,
          "未声明路径 → 拒绝猜测")

    # ── 5. 批量语义（§6.6）───────────────────────────────────────
    print("[5] 批量删除语义")
    # §6.6 的真实场景：同一个 DELETE 端点同时接受 id 与 ids
    ops_batch = [
        FakeOp("DELETE", "/api/users/{id}", params=["id", "ids"]),
        FakeOp("DELETE", "/api/roles/{id}"),
        FakeOp("DELETE", "/api/files/{id}", body_fields=["idList"]),
    ]
    rb = ApiAssetRegistry(_mk_result().assets, target_id="t1")
    discover_assets(rb, target_id="t1", environment="isolated_test",
                    openapi_ops=ops_batch)
    gb = CrudGraph(rb)
    cb = gb.associate("/users")
    check(cb.delete_batch_risk is True, "同端点接受 id+ids → 批量风险")
    allowed_b, reason_b = gb.can_auto_write(cb, "DELETE")
    check(not allowed_b and "批量" in reason_b, "批量语义 DELETE 禁止自动执行")
    cr = gb.associate("/roles")
    check(cr.delete_batch_risk is False, "单对象 DELETE 无批量风险")
    # 请求体里的 idList 同样触发
    cf = gb.associate("/files")
    check(cf.delete_batch_risk is True, "body 里的 idList → 批量风险")
    # 无 ID 的批量 DELETE（DELETE /api/users + ids）拿不到操作类型，
    # 根本进不了链——fail-closed
    rb2 = ApiAssetRegistry(_mk_result().assets, target_id="t1")
    discover_assets(rb2, target_id="t1", environment="isolated_test",
                    openapi_ops=[FakeOp("DELETE", "/api/menus", params=["ids"])])
    gb2 = CrudGraph(rb2)
    check(gb2.associate("/menus").delete_asset_id == "",
          "无 ID 批量 DELETE 无操作类型 → 不进链（fail-closed）")

    # ── 6. URL 相似 ≠ 高置信度（§6.3）────────────────────────────
    print("[6] URL 相似不产生高置信度")
    # /users/{id} 与 /user/{id}（少一个 s）：仅路径关键词相似
    similar = make_api_asset(method="DELETE", path="/api/user/1", target_id="t1",
                             source="js_analyze", operation_type="DELETE")
    reg.register(similar)
    uc = graph.associate("/user")
    check(uc.confidence == "LOW", "仅 URL 相似的关联保持 LOW")
    ok_u, _ = graph.can_auto_write(uc, "DELETE")
    check(not ok_u, "LOW 关联的写操作不自动执行")

    # ── 7. 关联是事实不是授权 ────────────────────────────────────
    print("[7] 关联不等于授权")
    check(not hasattr(graph, "decide") and not hasattr(graph, "authorize"),
          "CrudGraph 无授权入口")

    print(f"\n结论：{ok}/{total} 通过")
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
