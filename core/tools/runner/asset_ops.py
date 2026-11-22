"""asset_request——基于 API 资产与操作模板的精确请求构造（totals.md §8）。

定位（先读再改）
================
这是一个**构造器**，不是新的发送路径：构造出的请求通过
``self.execute("http_request", ...)`` 回到既有主链，逐请求过
RequestGuard 分类、ApiPolicy 矩阵、GUARD 审批与 TestLedger 台账校验，
经统一 Gateway 发送——**本模块不绕过任何一道闸门**（§11.4）。

§8.2 的构造顺序在本 handler 里的落点：

1. 选目标资产（asset_id 或 method+path）；
2. 确认操作模板（按资产 operation_type 匹配七类原型）；
3. 确认 CRUD 关系（CrudGraph：LOW 置信度/批量语义拒绝自动写）；
4~6. 解析参数 / 对象 ID / 类型校验（build_request：缺必填、缺 ID、
   批量键、未声明分页字段全部拒绝）；
7. 校验请求体结构（模板 body_schema 有声明时校验键）；
9. 提交 Policy —— 由内层 http_request 的 _policy_gate 完成；
10. GUARD 审批 —— 同上（L2 类 REVIEW 逐请求审批）；
11. 台账最终校验 —— 同上（_ledger_check）；
12. 统一 Gateway —— detectors.send_request；
13~14. 解析响应 / 更新台账 —— 内层既有机制（创建/上传登记、删除的
   DELETE_PENDING 生命周期由本 handler 补记）；
15. 审计 —— runner 既有 PolicyAudit 写点。
"""

from __future__ import annotations

import json as _json
from typing import Any
from urllib.parse import urlencode

from core.state.api_registry import (
    ApiAssetRegistry,
    OP_CREATE,
    OP_DELETE,
    OP_UPDATE,
    OP_UPLOAD,
    OPERATION_TYPES,
)
from core.state.crud import CrudGraph
from core.state.op_templates import (
    OperationTemplate,
    TemplateError,
    build_request,
    builtin_templates,
    match_template,
)


def _compose_url(base: str, path: str, query: dict[str, str]) -> str:
    base = (base or "").rstrip("/")
    if not path.startswith("/"):
        path = "/" + path
    url = f"{base}{path}"
    if query:
        url = f"{url}?{urlencode(query)}"
    return url


class AssetOpsMixin:
    """资产感知的请求构造 handler（见模块说明）。"""

    async def _h_asset_request(
        self, session,
        asset_id: str = "",
        method: str = "",
        path: str = "",
        operation_type: str = "",
        object_id: str = "",
        query: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        path_values: dict[str, str] | None = None,
        base_url: str = "",
        confirm_deleted: bool = False,
    ) -> str:
        """按 API 资产 + 操作模板构造精确请求并走主链发送。

        失败一律返回 ``【已拦截】``/指引文本（回灌模型），绝不降级成
        自由拼 URL 的 http_request。
        """
        from core.state.api_registry import make_api_asset  # noqa: F401 (一致性导入)

        result = getattr(session, "result", None)
        if result is None:
            return "【已拦截】没有活动会话，无法解析 API 资产。"
        reg = ApiAssetRegistry(
            result.assets, target_id=str(getattr(result, "target_id", "") or "")
        )
        # ── 1. 选目标资产 ────────────────────────────────────────────
        asset = None
        if asset_id:
            asset = reg.get(asset_id)
            if asset is None:
                return (
                    f"【已拦截】找不到资产 {asset_id}。"
                    f"请先运行 recon_openapi / recon_js 发现接口，"
                    f"或用 method+path 指定已发现接口。"
                )
        else:
            if not (method and path):
                n = len(reg.all_api())
                names = [a.value for a in reg.all_api()[:10]]
                return (
                    "【已拦截】asset_request 需要 asset_id 或 (method, path)。"
                    + (f"当前已登记 {n} 条接口资产，如：{ '；'.join(names) }"
                       if names else "当前没有任何 API 资产——先跑 recon_openapi 发现接口。")
                )
            asset = reg.find(method, path)
            if asset is None:
                return (
                    f"【已拦截】{method} {path} 不在已登记的 API 资产里："
                    f"请求只能打在已识别的接口上（§8.3），先用 recon_openapi 发现并登记。"
                )
        if asset.status == "DISABLED":
            return f"【已拦截】资产 {asset.asset_id} 已被用户禁用。"

        # ── 2. 确认操作模板 ─────────────────────────────────────────
        op = operation_type or asset.operation_type
        if op not in OPERATION_TYPES:
            return (
                f"【已拦截】接口 {asset.value} 的操作类型未识别（UNKNOWN）："
                f"不能凭推测构造请求（§9.6）。"
            )
        proto = builtin_templates(resource=asset.resource or "")[op]
        tpl = OperationTemplate.from_dict({
            **proto.to_dict(),
            "path_pattern": asset.normalized_path or "",
            "identifier_fields": asset.object_id_fields or ["id"],
            "response_id_paths": asset.response_id_paths,
        })
        if match_template(tpl, asset) is None:
            return (
                f"【已拦截】{op} 模板与资产 {asset.value} 结构不匹配"
                f"（method/路径段不符）。"
            )

        # ── 3. CRUD 关系校验（写操作）───────────────────────────────
        if op in (OP_CREATE, OP_UPDATE, OP_DELETE, OP_UPLOAD):
            graph = CrudGraph(reg)
            chain = graph.associate(asset.resource or "")
            ok, reason = graph.can_auto_write(chain, op)
            if not ok:
                return f"【已拦截】{reason}"

        # ── 4~7. 构造（缺必填 / 缺 ID / 批量键 / 未声明分页 → 拒绝）───
        try:
            req = build_request(
                tpl, asset,
                path_values=dict(path_values or {}),
                query_values=dict(query or {}),
                body_values=dict(body or {}),
                object_id=str(object_id or ""),
            )
        except TemplateError as exc:
            return f"【已拦截】（构造）{exc}"

        # ── 9~12. 回到主链发送（Policy/GUARD/台账/Gateway 全在内层）──
        base = base_url or str(getattr(session, "target", "") or "")
        if not base:
            return "【已拦截】没有可用的目标 base URL（未绑定目标）。"
        url = _compose_url(base, req.path, req.query)

        # 删除生命周期前置检查：结果未知（DELETE_PENDING）时**不重发
        # 删除**——confirm_deleted 走只读核查，否则要求先核查再操作。
        tid, rid = self._policy_scope(session)
        ident = self._current_identity(session, url)
        if op == OP_DELETE and self.test_ledger.lifecycle_of(
            url, run_id=rid, target_id=tid, identity=ident,
            object_id=str(object_id or ""),
        ) == "DELETE_PENDING":
            if confirm_deleted:
                probe_code = await self._readonly_probe(base, req.path, session)
                return self._settle_delete(
                    url, run_id=rid, target_id=tid, identity=ident,
                    object_id=str(object_id or ""), probe_code=probe_code,
                    pending_skip=True,
                )
            return (
                "【已拦截】该对象处于 DELETE_PENDING（上一次删除结果未知）："
                "禁止叠加删除。请先做只读核查（asset_request "
                "confirm_deleted=true 自动核查，或手动 GET 详情确认）。"
            )

        headers: dict[str, str] = {}
        if req.content_type and req.body:
            headers["Content-Type"] = req.content_type
        payload = _json.dumps(req.body, ensure_ascii=False) if req.body else ""
        # 构造留痕审计（totals.md §10.3）：asset_id / template_id / 请求指纹。
        try:
            tid0, rid0 = self._policy_scope(session)
            self.policy_audit.log_asset_request(
                method=req.method, url=url, asset_id=req.asset_id,
                template_id=req.template_id, object_id=str(object_id or ""),
                target_id=tid0, run_id=rid0,
                identity=self._current_identity(session, url),
            )
        except Exception:  # noqa: BLE001 —— 审计是旁路
            pass
        inner_args = {
            "url": url,
            "method": req.method,
            "headers": headers,
            "body": payload,
        }
        inner = await self.execute("http_request", dict(inner_args), session)

        # 内层被闸门拦下/请求失败：原样回灌（保留状态标记，不加前缀）
        if inner.startswith("【") or inner.startswith("请求失败"):
            return inner

        # ── 13~14. 删除生命周期补记（§7.6/§7.7）─────────────────────
        # http_request 固定输出"状态码：{code}  耗时：..."（recon.py）
        note_bits = [f"asset_request:{op}", f"template={req.template_id}"]
        if op == OP_DELETE:
            import re as _re

            m = _re.search(r"状态码：\s*(\d{3})", inner)
            code = m.group(1) if m else ""
            if code.startswith("2"):
                o = self.test_ledger.mark_delete_pending(
                    url, run_id=rid, target_id=tid, identity=ident,
                    object_id=str(object_id or ""),
                    note="；".join(note_bits + ["已收到 2xx，待只读核查"]),
                )
                if o is not None and confirm_deleted:
                    # 只读核查：GET 详情，404 → 确认删除
                    probe_code = await self._readonly_probe(base, req.path, session)
                    return self._settle_delete(
                        url, run_id=rid, target_id=tid, identity=ident,
                        object_id=str(object_id or ""),
                        probe_code=probe_code,
                        delete_reply=inner,
                    )
                elif o is not None:
                    inner += (
                        "\n[asset_request] 删除请求已发出（DELETE_PENDING）："
                        "请用只读 GET 核查对象是否已移除（asset_request "
                        "confirm_deleted=true 可自动核查）。"
                    )
            else:
                self.test_ledger.mark_delete_result(
                    url, run_id=rid, target_id=tid, identity=ident,
                    object_id=str(object_id or ""),
                    status="DELETE_FAILED",
                    note=f"删除响应 {code or '?'}",
                )
        # 成功：加一行构造说明（不改变首行，状态标记解析不受影响）
        return _head(req, url) + inner

    async def _readonly_probe(self, base: str, path: str, session) -> str:
        """只读核查：GET 详情，返回状态码字符串（异常返回空串）。"""
        import re as _re

        probe = await self.execute("http_request", {
            "url": _compose_url(base, path, {}),
            "method": "GET",
        }, session)
        m = _re.search(r"状态码：\s*(\d{3})", probe or "")
        return m.group(1) if m else ""

    def _settle_delete(
        self, url: str, *, run_id: str = "", target_id: str = "",
        identity: str = "", object_id: str, probe_code: str,
        pending_skip: bool = False, delete_reply: str = "",
    ) -> str:
        """根据只读核查结果结算删除状态（§7.7）。"""
        lines = [
            f"[asset_request] 只读核查 DELETE {url}"
            + ("（未重发删除：上一次结果未知）" if pending_skip else "")
        ]
        if probe_code == "404":
            self.test_ledger.confirm_deletion(
                url, run_id=run_id, target_id=target_id, identity=identity,
                object_id=object_id, note="只读核查 404",
            )
            lines.append("[asset_request] 只读核查 404：对象已确认删除（DELETED）。")
        else:
            self.test_ledger.mark_delete_result(
                url, run_id=run_id, target_id=target_id, identity=identity,
                object_id=object_id, status="CREATE_UNKNOWN",
                note=f"只读核查返回 {probe_code or '?'}",
            )
            lines.append(
                f"[asset_request] 只读核查返回 {probe_code or '?'}（非 404）："
                f"对象状态未知（CREATE_UNKNOWN），禁止继续删除，需人工复核。"
            )
        if delete_reply:
            lines.append(delete_reply)
        return "\n".join(lines) + "\n"


def _head(req, url: str) -> str:
    """成功输出的构造说明行（不改首行，状态标记解析不受影响）。"""
    return (
        f"[asset_request] {req.method} {url}"
        f"（模板 {req.template_id}"
        + (f"，资产 {req.asset_id}" if req.asset_id else "")
        + "）\n"
    )
