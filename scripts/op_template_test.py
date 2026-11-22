"""Operation Templates 回归测试（totals.md §4 / 阶段 2）。

守住的语义：

1. 七类模板原型齐全，默认风险与 §1.3 矩阵一致（LIST/DETAIL L0、
   CREATE/UPDATE L1、DELETE/UPLOAD L2、EXPORT UNKNOWN）；
2. **模板默认风险只是建议**：suggest_category 不产生任何授权行为；
3. EXPORT 永远不映射成 READ；
4. 分页字段默认为空——不得假定所有接口用同一组分页字段（§4.3）；
5. DELETE/UPDATE 无对象 ID 拒绝构造（§4.6/4.7/8.6）；批量键直接拒绝（§6.6）；
6. 模板匹配按 op_type + method + 段级 path_pattern；
7. PUT/PATCH 模板 side_effect=True（不得当无副作用探测，§4.6）。

运行：.venv/Scripts/python.exe scripts/op_template_test.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.state.api_registry import (  # noqa: E402
    OP_CREATE,
    OP_DELETE,
    OP_DETAIL,
    OP_EXPORT,
    OP_LIST,
    OP_UPDATE,
    OP_UPLOAD,
    make_api_asset,
)
from core.state.models import Asset  # noqa: E402
from core.state.op_templates import (  # noqa: E402
    BATCH_ID_KEYS,
    BuiltRequest,
    OperationTemplate,
    TemplateError,
    build_request,
    builtin_templates,
    looks_like_batch,
    match_template,
    suggest_category,
)


def main() -> int:
    ok = total = 0

    def check(cond, label, extra=""):
        nonlocal ok, total
        total += 1
        ok += bool(cond)
        print(f"  {'OK  ' if cond else 'FAIL'} {label}")
        if not cond and extra:
            print(f"        {extra}")

    def raises(fn, label):
        try:
            fn()
        except TemplateError as e:
            check(True, label)
            return str(e)
        except Exception as e:  # noqa: BLE001
            check(False, label, f"抛了错误的异常：{type(e).__name__}: {e}")
            return ""
        check(False, label, "没有抛 TemplateError")
        return ""

    tpls = builtin_templates()

    # ── 1. 七类原型与默认风险 ─────────────────────────────────────
    print("[1] 七类原型与默认风险（§4.1 / §1.3）")
    check(set(tpls) == {OP_LIST, OP_DETAIL, OP_CREATE, OP_UPDATE,
                        OP_DELETE, OP_UPLOAD, OP_EXPORT}, "七类齐全")
    expect = {
        OP_LIST: ("READ", "L0"),
        OP_DETAIL: ("READ", "L0"),
        OP_CREATE: ("CREATE", "L1"),
        OP_UPDATE: ("UPDATE", "L1"),
        OP_DELETE: ("DELETE", "L2"),
        OP_UPLOAD: ("UPLOAD", "L2"),
        OP_EXPORT: ("EXPORT", "UNKNOWN"),
    }
    for op, (cat, lvl) in expect.items():
        got = suggest_category(tpls[op])
        check(got == (cat, lvl), f"{op} → ({cat}, {lvl})", f"实得 {got}")
    check(tpls[OP_EXPORT].risk_signals and
          "unknown_by_default" in tpls[OP_EXPORT].risk_signals,
          "EXPORT 默认 UNKNOWN 有显式信号")
    for op in (OP_CREATE, OP_UPDATE, OP_DELETE, OP_UPLOAD):
        check(tpls[op].side_effect is True, f"{op} side_effect=True")
    for op in (OP_LIST, OP_DETAIL, OP_EXPORT):
        check(tpls[op].side_effect is False, f"{op} side_effect=False")

    # ── 2. 分页字段默认为空（§4.3）────────────────────────────────
    print("[2] 分页字段不得预设")
    check(tpls[OP_LIST].pagination_fields == [], "内置 LIST 模板分页字段为空")
    check(tpls[OP_LIST].pagination_response_paths == [], "分页响应路径为空")

    # ── 3. 模板匹配 ──────────────────────────────────────────────
    print("[3] 模板匹配")
    # 针对性模板：path_pattern 与资产 normalized_path 段级一致
    det_tpl = OperationTemplate.from_dict({
        **tpls[OP_DETAIL].to_dict(),
        "path_pattern": "/api/users/{}",
        "identifier_fields": ["id"],
    })
    asset_detail = make_api_asset(
        method="GET", path="/api/users/{id}", target_id="t1",
        source="openapi", operation_type=OP_DETAIL,
    )
    asset_detail.operation_type = OP_DETAIL
    score = match_template(det_tpl, asset_detail)
    check(score is not None and score >= 0.9, f"DETAIL 模板匹配详情资产（{score}）")
    asset_list = make_api_asset(
        method="GET", path="/api/users", target_id="t1",
        source="openapi", operation_type=OP_LIST,
    )
    check(match_template(det_tpl, asset_list) is None,
          "列表资产不匹配 DETAIL 模板（段数不同）")
    post_asset = make_api_asset(
        method="POST", path="/api/users/1", target_id="t1",
        source="openapi", operation_type=OP_DETAIL,
    )
    check(match_template(det_tpl, post_asset) is None, "method 不同不匹配（硬条件）")
    check(match_template(tpls[OP_DETAIL], post_asset) is None,
          "generic 原型（pattern 空）同样受 method 硬条件约束")
    non_api = Asset(kind="path", value="/admin")
    check(match_template(tpls[OP_LIST], non_api) is None, "非 API 资产不参与匹配")
    # operation_type 未标注的资产按结构匹配（不给 0.4 加成但结构吻合仍命中）
    untyped = make_api_asset(method="GET", path="/api/users/5", target_id="t1",
                             source="js_analyze")
    s2 = match_template(det_tpl, untyped)
    check(s2 is not None and 0 < s2 < 1.0, f"未标注类型按结构匹配（{s2}）")

    # ── 4. 请求构造：DELETE 必须有对象 ID（§8.6 示例逐字验证）───────
    print("[4] 请求构造")
    del_asset = make_api_asset(
        method="DELETE", path="/api/users/{id}", target_id="t1",
        source="openapi", operation_type=OP_DELETE,
    )
    del_asset.operation_type = OP_DELETE
    del_tpl = OperationTemplate.from_dict({
        **tpls[OP_DELETE].to_dict(),
        "path_pattern": "/api/users/{}",
        "identifier_fields": ["id"],
    })
    err = raises(
        lambda: build_request(del_tpl, del_asset),
        "无对象 ID 的 DELETE 拒绝构造",
    )
    check("ID" in (err or ""), "拒绝原因提到对象 ID")
    req = build_request(del_tpl, del_asset, object_id="123")
    check(isinstance(req, BuiltRequest), "返回 BuiltRequest")
    check(req.method == "DELETE" and req.path == "/api/users/123",
          "§8.6 示例：POST /api/users + DELETE /api/users/{id} → DELETE /api/users/123")
    check(req.template_id == del_tpl.template_id, "请求带模板 ID")
    check(req.asset_id == del_asset.asset_id, "请求带资产 ID")

    # 禁止直接发送 /api/users/delete 之类无 ID 路径——模板根本给不出这种构造
    check("/delete" not in del_tpl.path_pattern, "模板路径模式不含 /delete 字面量")

    # §8.6 尾段：实际接口是 Query 参数风格 → 按已验证模板构造 ?id=123
    q_del_tpl = OperationTemplate.from_dict({
        **tpls[OP_DELETE].to_dict(),
        "path_pattern": "/api/users/delete",
        "identifier_fields": ["id"],
        "query_parameters": ["id"],
    })
    q_asset = make_api_asset(method="DELETE", path="/api/users/delete",
                             target_id="t1", source="openapi",
                             operation_type=OP_DELETE)
    q_asset.operation_type = OP_DELETE
    q_err = raises(lambda: build_request(q_del_tpl, q_asset),
                   "query 风格 DELETE 同样无 ID 拒绝")
    check("ID" in (q_err or ""), "query 风格拒绝原因提到对象 ID")
    q_req = build_request(q_del_tpl, q_asset, object_id="123")
    check(q_req.path == "/api/users/delete" and q_req.query.get("id") == "123",
          "query 风格：DELETE /api/users/delete?id=123")

    # UPDATE 同样要求 ID
    upd_tpl = OperationTemplate.from_dict({**tpls[OP_UPDATE].to_dict(),
                                           "path_pattern": "/api/users/{}",
                                           "identifier_fields": ["id"]})
    raises(lambda: build_request(upd_tpl, del_asset, body_values={"name": "x"}),
           "UPDATE 缺对象 ID 拒绝")
    req2 = build_request(upd_tpl, del_asset, object_id="7", body_values={"name": "x"})
    check(req2.path == "/api/users/7" and req2.body == {"name": "x"}, "UPDATE 构造正确")

    # ── 5. 批量语义拒绝（§6.6）───────────────────────────────────
    print("[5] 批量语义")
    for key in ("ids", "idList", "userIds", "roleIds"):
        check(looks_like_batch({key: [1, 2]}) == key, f"批量键 {key} 被识别")
    check(looks_like_batch({"id": 1}) is None, "单数 id 不是批量")
    raises(lambda: build_request(tpls[OP_DELETE], del_asset, object_id="1",
                                 query_values={"ids": "1,2,3"}),
           "DELETE 携带 ids 拒绝构造")
    raises(lambda: build_request(upd_tpl, del_asset, object_id="1",
                                 body_values={"idList": [4, 5]}),
           "body 里的 idList 也拒绝")

    # ── 6. CREATE 必填字段校验（§4.5）─────────────────────────────
    print("[6] CREATE 必填字段")
    create_tpl = OperationTemplate(
        template_id="tpl_create_user_t", operation_type=OP_CREATE,
        method="POST", path_pattern="/api/users", resource="/users",
        required_fields=["username", "password"],
        response_id_paths=["data.id"],
        content_type="application/json", side_effect=True,
    )
    raises(lambda: build_request(create_tpl, None, body_values={"username": "a"}),
           "缺 password 拒绝构造")
    req3 = build_request(create_tpl, None,
                         body_values={"username": "a", "password": "b"})
    check(req3.path == "/api/users" and req3.content_type == "application/json",
          "必填齐全构造成功")

    # ── 7. 分页参数必须符合模板（§8.3）────────────────────────────
    print("[7] 分页参数")
    list_tpl = OperationTemplate(
        template_id="tpl_list_user_t", operation_type=OP_LIST,
        method="GET", path_pattern="/api/users", resource="/users",
        pagination_fields=["pageNum", "pageSize"],
    )
    req4 = build_request(list_tpl, asset_list, query_values={"pageNum": "2",
                                                             "pageSize": "10"})
    check(req4.query == {"pageNum": "2", "pageSize": "10"}, "声明的分页字段可用")
    raises(lambda: build_request(list_tpl, asset_list,
                                 query_values={"page": "2"}),
           "未声明的分页字段拒绝")
    # 内置模板未声明分页字段时不做限制（等 discovery 按证据填充）
    req5 = build_request(tpls[OP_LIST], asset_list, query_values={"page": "2"})
    check(req5.query == {"page": "2"}, "未声明分页字段时不限制")

    # ── 8. UPLOAD 模板（§4.8）────────────────────────────────────
    print("[8] UPLOAD")
    up = tpls[OP_UPLOAD]
    check("file" in up.required_fields and up.content_type == "multipart/form-data",
          "文件字段与 MIME 声明")
    check("data.fileId" in up.response_id_paths, "上传响应对象标识路径")
    check("dedicated_test_only" in up.risk_signals and
          "per_request_approval" in up.risk_signals,
          "仅专门测试环境 + 逐请求审批信号")

    # ── 9. 序列化往返 ────────────────────────────────────────────
    print("[9] 序列化")
    for op, tpl in tpls.items():
        d = tpl.to_dict()
        back = OperationTemplate.from_dict(d)
        check(back.template_id == tpl.template_id
              and back.operation_type == op
              and back.side_effect == tpl.side_effect
              and back.risk_signals == tpl.risk_signals,
              f"{op} to_dict/from_dict 往返无损")
    empty = OperationTemplate.from_dict({})
    check(empty.template_id == "" and empty.confidence == "LOW", "空字典容错")

    # ── 10. 模板不是授权 ─────────────────────────────────────────
    print("[10] 模板只是建议")
    check("L3" not in {v[1] for v in
                       {op: suggest_category(t) for op, t in tpls.items()}.values()},
          "七类建议无一升到 L3（L3 只在矩阵里）")
    check(len(BATCH_ID_KEYS) >= 4, "批量键清单非空")
    check("EXPORT" in suggest_category(tpls[OP_EXPORT])[0]
          and suggest_category(tpls[OP_EXPORT])[0] != "READ",
          "EXPORT 永不映射 READ")

    print(f"\n结论：{ok}/{total} 通过")
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
