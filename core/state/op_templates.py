"""Operation Templates——七类预制操作模板（totals.md §4）。

定位（先读再改）
================
* 模板是接口操作的**标准描述**，让 Agent 不必每次从零推测请求结构。
* **模板的默认风险只是分类建议，不能直接代替最终 Policy 判定**（§4.1）。
  ``suggest_category()`` 的输出只能作为 RequestGuard 的一个输入信号，
  权限决策永远在 ``policy/api_policy`` 的十条矩阵里。
* EXPORT 独立分类，默认 UNKNOWN（§4.9）：**永远不映射成 READ**。
* 模板不落盘持久化：七类原型是代码内置的（``builtin_templates``），
  资产通过 ``ApiAssetRegistry.bind_template`` 关联模板（TEMPLATE_BOUND）。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from core.state.api_registry import (
    OP_CREATE,
    OP_DELETE,
    OP_DETAIL,
    OP_EXPORT,
    OP_LIST,
    OP_UPDATE,
    OP_UPLOAD,
    OPERATION_TYPES,
    Asset,
)

__all__ = [
    "OperationTemplate",
    "TemplateError",
    "BuiltRequest",
    "builtin_templates",
    "match_template",
    "build_request",
    "suggest_category",
    "looks_like_batch",
    "BATCH_ID_KEYS",
]

# 批量删除信号键（§6.6）：出现任一即视为批量语义 → 更高风险处理
BATCH_ID_KEYS = ("ids", "idList", "id_list", "userIds", "roleIds", "fileIds")


class TemplateError(ValueError):
    """模板匹配/构造失败（缺必填、缺对象 ID、批量语义等）。"""


@dataclass(slots=True)
class BuiltRequest:
    """模板构造出的精确请求规格——交给 runner 走统一闸门与 Gateway。"""

    method: str
    path: str                 # 已代入对象 ID 的具体路径
    query: dict[str, str] = field(default_factory=dict)
    body: dict[str, Any] = field(default_factory=dict)
    content_type: str = ""
    # 构造过程元信息（审计用）：模板 ID、资产 ID、代入了哪些字段
    template_id: str = ""
    asset_id: str = ""
    filled_fields: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "path": self.path,
            "query": self.query,
            "body": self.body,
            "content_type": self.content_type,
            "template_id": self.template_id,
            "asset_id": self.asset_id,
            "filled_fields": list(self.filled_fields),
        }


@dataclass(slots=True)
class OperationTemplate:
    """一条操作模板（§4.2 字段；按需填充，不硬凑）。"""

    template_id: str
    operation_type: str                     # 七类之一
    method: str = ""
    path_pattern: str = ""                  # /api/users/{id}；段级占位
    resource: str = ""
    path_parameters: list[str] = field(default_factory=list)
    query_parameters: list[str] = field(default_factory=list)
    body_schema: dict[str, Any] = field(default_factory=dict)
    required_fields: list[str] = field(default_factory=list)
    optional_fields: list[str] = field(default_factory=list)
    identifier_fields: list[str] = field(default_factory=list)
    response_id_paths: list[str] = field(default_factory=list)   # data.id 等
    response_data_paths: list[str] = field(default_factory=list)
    # LIST 分页：**默认空**——不得假定所有接口都用同一组分页字段（§4.3）
    pagination_fields: list[str] = field(default_factory=list)
    pagination_response_paths: list[str] = field(default_factory=list)
    auth_required: bool = False
    content_type: str = ""
    side_effect: bool = False               # True=写操作
    confidence: str = "LOW"
    evidence: list[str] = field(default_factory=list)
    risk_signals: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "template_id": self.template_id,
            "operation_type": self.operation_type,
            "method": self.method,
            "path_pattern": self.path_pattern,
            "resource": self.resource,
            "path_parameters": list(self.path_parameters),
            "query_parameters": list(self.query_parameters),
            "body_schema": dict(self.body_schema),
            "required_fields": list(self.required_fields),
            "optional_fields": list(self.optional_fields),
            "identifier_fields": list(self.identifier_fields),
            "response_id_paths": list(self.response_id_paths),
            "response_data_paths": list(self.response_data_paths),
            "pagination_fields": list(self.pagination_fields),
            "pagination_response_paths": list(self.pagination_response_paths),
            "auth_required": self.auth_required,
            "content_type": self.content_type,
            "side_effect": self.side_effect,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "risk_signals": list(self.risk_signals),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "OperationTemplate":
        d = d or {}
        return cls(
            template_id=str(d.get("template_id") or ""),
            operation_type=str(d.get("operation_type") or ""),
            method=str(d.get("method") or ""),
            path_pattern=str(d.get("path_pattern") or ""),
            resource=str(d.get("resource") or ""),
            path_parameters=[str(x) for x in (d.get("path_parameters") or [])],
            query_parameters=[str(x) for x in (d.get("query_parameters") or [])],
            body_schema=dict(d.get("body_schema") or {}),
            required_fields=[str(x) for x in (d.get("required_fields") or [])],
            optional_fields=[str(x) for x in (d.get("optional_fields") or [])],
            identifier_fields=[str(x) for x in (d.get("identifier_fields") or [])],
            response_id_paths=[str(x) for x in (d.get("response_id_paths") or [])],
            response_data_paths=[str(x) for x in (d.get("response_data_paths") or [])],
            pagination_fields=[str(x) for x in (d.get("pagination_fields") or [])],
            pagination_response_paths=[
                str(x) for x in (d.get("pagination_response_paths") or [])
            ],
            auth_required=bool(d.get("auth_required", False)),
            content_type=str(d.get("content_type") or ""),
            side_effect=bool(d.get("side_effect", False)),
            confidence=str(d.get("confidence") or "LOW"),
            evidence=[str(x) for x in (d.get("evidence") or [])],
            risk_signals=[str(x) for x in (d.get("risk_signals") or [])],
        )


# ── 七类内置原型（§4.1 默认风险 = 分类建议，不是授权）──────────────────


def builtin_templates(*, resource: str = "") -> dict[str, OperationTemplate]:
    """七类模板原型。``resource`` 为空时是通用原型，匹配任何资源。

    分页字段刻意留空：LIST 模板的分页参数必须以实际接口资产和证据为准，
    预制字段（pageNum/pageSize/page/limit/offset/sort/order/keyword/status）
    只是*候选参考*，由 discovery 阶段按 OpenAPI/JS 证据填充到具体模板实例。
    """
    common_evidence = ["builtin"]
    return {
        OP_LIST: OperationTemplate(
            template_id=f"tpl_list_{resource or 'any'}",
            operation_type=OP_LIST,
            method="GET",
            path_pattern=f"/{resource}" if resource else "",
            resource=resource,
            query_parameters=["page", "pageSize", "keyword", "status"],
            pagination_fields=[],           # 必须来自实际资产（§4.3）
            pagination_response_paths=[],
            content_type="",
            side_effect=False,
            confidence="LOW",
            evidence=list(common_evidence),
            risk_signals=[],
        ),
        OP_DETAIL: OperationTemplate(
            template_id=f"tpl_detail_{resource or 'any'}",
            operation_type=OP_DETAIL,
            method="GET",
            path_pattern=f"/{resource}/{{}}" if resource else "",
            resource=resource,
            path_parameters=["id"],
            identifier_fields=["id"],
            side_effect=False,
            confidence="LOW",
            evidence=list(common_evidence),
            risk_signals=[],
        ),
        OP_CREATE: OperationTemplate(
            template_id=f"tpl_create_{resource or 'any'}",
            operation_type=OP_CREATE,
            method="POST",
            path_pattern=f"/{resource}" if resource else "",
            resource=resource,
            body_schema={},
            required_fields=[],             # 必填字段必须来自资产结构（§4.5）
            optional_fields=[],
            identifier_fields=[],
            response_id_paths=[],           # 响应 ID 提取规则必须来自证据
            content_type="application/json",
            side_effect=True,
            confidence="LOW",
            evidence=list(common_evidence),
            risk_signals=["create"],
        ),
        OP_UPDATE: OperationTemplate(
            template_id=f"tpl_update_{resource or 'any'}",
            operation_type=OP_UPDATE,
            method="PUT",
            path_pattern=f"/{resource}/{{}}" if resource else "",
            resource=resource,
            path_parameters=["id"],
            identifier_fields=["id"],
            required_fields=[],
            content_type="application/json",
            side_effect=True,
            confidence="LOW",
            evidence=list(common_evidence),
            # §4.6：不得把 PUT/PATCH 当无副作用探测——side_effect=True 即明示
            risk_signals=["update", "requires_object_id"],
        ),
        OP_DELETE: OperationTemplate(
            template_id=f"tpl_delete_{resource or 'any'}",
            operation_type=OP_DELETE,
            method="DELETE",
            path_pattern=f"/{resource}/{{}}" if resource else "",
            resource=resource,
            path_parameters=["id"],
            identifier_fields=["id"],
            side_effect=True,
            confidence="LOW",
            evidence=list(common_evidence),
            # §4.7：单对象删除标志 + 批量可能提示；台账验证条件由 TestLedger 执行
            risk_signals=["delete", "requires_object_id", "single_object_only",
                          "ledger_verified"],
        ),
        OP_UPLOAD: OperationTemplate(
            template_id=f"tpl_upload_{resource or 'any'}",
            operation_type=OP_UPLOAD,
            method="POST",
            path_pattern=f"/{resource}/upload" if resource else "",
            resource=resource,
            query_parameters=[],
            body_schema={"file": "binary"},
            required_fields=["file"],
            identifier_fields=["fileId"],
            response_id_paths=["data.fileId", "data.id"],
            content_type="multipart/form-data",
            side_effect=True,
            confidence="LOW",
            evidence=list(common_evidence),
            # §4.8：仅专门测试环境 + 逐请求审批（由矩阵与 GUARD 执行）
            risk_signals=["upload", "dedicated_test_only", "per_request_approval"],
        ),
        OP_EXPORT: OperationTemplate(
            template_id=f"tpl_export_{resource or 'any'}",
            operation_type=OP_EXPORT,
            method="GET",
            path_pattern=f"/{resource}/export" if resource else "",
            resource=resource,
            query_parameters=["format"],
            content_type="",
            side_effect=False,
            confidence="LOW",
            evidence=list(common_evidence),
            # §4.9：EXPORT 独立分类；没有授权依据时保持 UNKNOWN 并拒绝
            risk_signals=["export", "unknown_by_default"],
        ),
    }


# ── 匹配：资产 ↔ 模板 ────────────────────────────────────────────────

_SEG_SPLIT = re.compile(r"/+")


def _pattern_segments(pattern: str) -> list[str]:
    return [s for s in _SEG_SPLIT.split(pattern.strip().lower()) if s]


def match_template(tpl: OperationTemplate, asset: Asset) -> float | None:
    """模板与资产的匹配度（0~1）；不匹配返回 None。

    依据（只描述结构关系，不做授权）：
    * operation_type 一致 +0.4；method 一致 +0.2；
    * path_pattern 段级吻合（字面段相等、占位段对占位段）+0.4。
    method 是硬条件——任何模板都不匹配 method 不同的资产（generic 原型
    path_pattern 为空也不能例外）。
    """
    if tpl.operation_type not in OPERATION_TYPES:
        return None
    if asset.kind != "api":
        return None
    if (
        asset.operation_type
        and asset.operation_type != tpl.operation_type
    ):
        return None
    if (
        asset.method
        and tpl.method
        and asset.method.upper() != tpl.method.upper()
    ):
        return None
    score = 0.0
    if asset.operation_type == tpl.operation_type:
        score += 0.4
    if asset.method and tpl.method:
        score += 0.2
    if not tpl.path_pattern:
        return score if score > 0 else None
    pat = _pattern_segments(tpl.path_pattern)
    norm = _pattern_segments(asset.normalized_path or "")
    if not norm or len(pat) != len(norm):
        return None
    for p, n in zip(pat, norm):
        if p == "{}" or n == "{}":
            continue
        if p != n:
            return None
    score += 0.4
    return min(score, 1.0)


# ── 请求构造（§8.2 的第 4~7 步：参数 → ID → 类型 → 结构）───────────────


def looks_like_batch(values: dict[str, Any]) -> str | None:
    """检测批量删除语义（§6.6）：命中 BATCH_ID_KEYS 即返回该键。

    无法区分单对象与批量对象时按更高风险处理——调用方应立即拒绝并
    交人工复核，而不是由本模块放行。
    """
    for k in values or {}:
        if str(k).lower() in {x.lower() for x in BATCH_ID_KEYS}:
            return str(k)
    return None


def build_request(
    tpl: OperationTemplate,
    asset: Asset | None,
    *,
    path_values: dict[str, str] | None = None,
    query_values: dict[str, Any] | None = None,
    body_values: dict[str, Any] | None = None,
    object_id: str = "",
) -> BuiltRequest:
    """按模板构造精确请求（§8.2 顺序）。

    失败即抛 ``TemplateError``，调用方不得吞掉后降级自行拼 URL。

    * DELETE / UPDATE **无条件要求对象 ID**（§4.6 / §4.7 / §8.6）——
      与模板路径是否有占位段无关；
    * 路径占位段：对象 ID 从 ``object_id`` 或 identifier 命名的
      ``path_values`` 代入；
    * 路径无占位段但模板把 identifier 声明在 query（§8.6 尾段的
      "DELETE /api/users/delete?id=123" 风格）→ ID 进 query；
    * 出现批量键直接拒绝（§6.6 → 更高风险）。
    """
    path_values = dict(path_values or {})
    query_values = {
        k: v for k, v in (query_values or {}).items() if v is not None
    }
    body_values = {
        k: v for k, v in (body_values or {}).items() if v is not None
    }

    batch_key = looks_like_batch({**path_values, **query_values, **body_values})
    if batch_key:
        raise TemplateError(
            f"检测到批量语义字段 {batch_key!r}：按更高风险处理，禁止自动构造"
        )

    ident_names = {f.lower() for f in tpl.identifier_fields} | {"id"}
    supplied = object_id or next(
        (
            str(v)
            for k, v in path_values.items()
            if str(k).lower() in ident_names and str(v)
        ),
        "",
    )
    filled: list[str] = []

    # ── 对象 ID 硬前置（写对象操作）───────────────────────────────
    # **无条件**：DELETE/UPDATE 必须有 ID，query 风格例外只决定 ID 放哪，
    # 不豁免"必须有 ID"——无 ID 的 DELETE /api/users/delete 正是 §8.6 明禁。
    pat = _pattern_segments(tpl.path_pattern)
    pattern_has_placeholder = "{}" in pat
    if tpl.operation_type in (OP_DELETE, OP_UPDATE) and not supplied:
        raise TemplateError(
            f"{tpl.operation_type} 模板需要对象 ID："
            f"禁止无 ID 构造 {tpl.method} 请求（§4.7/§8.6）"
        )

    # ── 路径构造 ────────────────────────────────────────────────
    if pat:
        asset_segs = (
            _pattern_segments(asset.normalized_path or "") if asset else []
        )
        if asset and asset_segs and len(asset_segs) == len(pat):
            segs: list[str] = []
            for p, n in zip(pat, asset_segs):
                if n == "{}":
                    v = supplied or path_values.get("id") or ""
                    if not v:
                        raise TemplateError(
                            f"路径段 {n!r} 需要对象 ID："
                            f"DELETE/UPDATE 模板禁止无 ID 构造（§4.7/§8.6）"
                        )
                    segs.append(str(v))
                    filled.append("path:id")
                else:
                    segs.append(n)
            path = "/" + "/".join(segs)
        else:
            path = tpl.path_pattern
    else:
        path = (asset.path if asset else "") or tpl.path_pattern

    # ── query 风格 ID（路径无占位段）────────────────────────────
    if (
        tpl.operation_type in (OP_DELETE, OP_UPDATE)
        and supplied
        and not pattern_has_placeholder
    ):
        qkey = tpl.identifier_fields[0] if tpl.identifier_fields else "id"
        query_values.setdefault(qkey, supplied)
        filled.append(f"query:{qkey}")

    # ── 必填字段校验（§4.5：CREATE 必须明确必填/可选）────────────
    missing = [
        f for f in tpl.required_fields
        if f not in body_values and f not in query_values and f not in path_values
    ]
    if missing:
        raise TemplateError(f"缺少必填字段：{missing}")

    # ── 分页字段只允许模板声明的（§4.3/§8.3：分页参数必须符合模板）──
    if tpl.pagination_fields:
        extra = [k for k in query_values if str(k) not in tpl.pagination_fields]
        if extra:
            raise TemplateError(
                f"分页参数 {extra} 不在模板声明的 {tpl.pagination_fields} 内"
            )

    return BuiltRequest(
        method=tpl.method,
        path=path,
        query={str(k): str(v) for k, v in query_values.items()},
        body=dict(body_values),
        content_type=tpl.content_type,
        template_id=tpl.template_id,
        asset_id=(asset.asset_id if asset else ""),
        filled_fields=filled,
    )


# ── 分类建议（只进 Policy 当信号，不是决策）──────────────────────────

#: 操作类型 → (建议 category, 默认风险等级)。与 §1.3 矩阵一致；
#: EXPORT 显式 UNKNOWN——永远不映射成 READ（§4.9 / §11.4）。
_SUGGESTIONS: dict[str, tuple[str, str]] = {
    OP_LIST: ("READ", "L0"),
    OP_DETAIL: ("READ", "L0"),
    OP_CREATE: ("CREATE", "L1"),
    OP_UPDATE: ("UPDATE", "L1"),
    OP_DELETE: ("DELETE", "L2"),
    OP_UPLOAD: ("UPLOAD", "L2"),
    OP_EXPORT: ("EXPORT", "UNKNOWN"),
}


def suggest_category(tpl: OperationTemplate) -> tuple[str, str]:
    """返回 (建议 category, 默认风险等级)。**仅建议，不代替 Policy 判定**。"""
    return _SUGGESTIONS.get(tpl.operation_type, ("UNKNOWN", "UNKNOWN"))
