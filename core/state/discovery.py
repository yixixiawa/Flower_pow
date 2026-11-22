"""Asset Discovery——API 资产发现的统一编排（totals.md §5）。

职责边界（先读再改）
====================
* 本模块**不做网络请求**：OpenAPI 拉取、JS 抓取、路径枚举仍由现有
  collectors 完成（复用其 Gateway/策略边界），这里只做"候选 → 规范化 →
  去重 → 登记"的结构编排（§5.4 的第 6~11 步）。
* **发现不等于授权**：登记进注册表的接口没有任何执行资格；
  资产发现永远不能自动升级为写操作（§5.5）。
* 预制字段（路径/参数/资源候选）只是**发现的辅助索引**，不代表发现后
  即可操作对应资源（§5.2）。
* 主动发现的门禁（§5.5）：未绑定目标拒绝；production 拒绝；
  unknown 环境默认拒绝。被动来源（OpenAPI/JS/历史流量）不主动碰目标，
  但仍要求目标已绑定。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from core.state.api_registry import (
    ApiAssetRegistry,
    Asset,
    CH_CONFLICT,
    CH_DISABLED,
    CH_NEW,
    CH_UPDATED,
    CONF_HIGH,
    CONF_LOW,
    CONF_MEDIUM,
    STATUS_DISABLED,
    OP_CREATE,
    OP_DELETE,
    OP_DETAIL,
    OP_EXPORT,
    OP_LIST,
    OP_UPDATE,
    OP_UPLOAD,
    derive_resource,
    make_api_asset,
    normalize_path,
)

__all__ = [
    "PATH_CANDIDATES",
    "PARAM_CANDIDATES",
    "RESOURCE_CANDIDATES",
    "DiscoveryReport",
    "infer_operation_type",
    "candidates_from_openapi",
    "candidates_from_js",
    "candidates_from_history",
    "discover_assets",
    "check_active_discovery_allowed",
]

# ── §5.2 预制发现字段（候选索引，不代表可执行）────────────────────────

PATH_CANDIDATES = (
    "/api/", "/admin-api/", "/system/", "/user/", "/auth/",
    "/login", "/logout", "/token", "/upload", "/export",
)

PARAM_CANDIDATES = (
    "id", "userId", "deptId", "roleId", "ids",
    "pageNum", "pageSize", "status", "type", "keyword",
    "file", "fileId",
)

RESOURCE_CANDIDATES = (
    "user", "role", "department", "menu", "config",
    "file", "order", "product", "permission",
)

# 批量删除语义参数（§6.6，发现阶段先打提示信号）
_BATCH_HINTS = {"ids", "idlist", "id_list", "userids", "roleids", "fileids"}

# 认证用途路径关键词（§9.4：AUTH 独立分类，不进七类）
_AUTH_PATH_RE = re.compile(
    r"(?i)(^|/)(login|logout|token|refresh|captcha|sso|oauth)(/|$|\.)"
)
_EXPORT_PATH_RE = re.compile(r"(?i)(^|/)(export|download|dump|backup)(/|$|\.)")
_UPLOAD_PATH_RE = re.compile(r"(?i)(^|/)(upload|import|attachment)(/|$|\.)")
_ID_PATH_RE = re.compile(r"(?i)(^|/)({}|\{\w*\}|\d+|[0-9a-f]{16,})(/|$)")


def infer_operation_type(
    method: str,
    path: str,
    summary: str = "",
    params: list[dict[str, Any]] | None = None,
) -> tuple[str, str]:
    """从 Method/路径/摘要/参数推断操作类型（描述性建议）。

    返回 ``(operation_type, confidence)``；认不出来返回 ``("", "")``。
    规则刻意保守：

    * **AUTH 优先**：路径命中认证关键词 → 操作类型为空（AUTH 独立分类）；
    * EXPORT 关键词 → EXPORT（永不因"是 GET"降成 LIST/READ，§4.9）；
    * 批量参数提示只加 ``batch`` 信号，不改变操作类型（§6.6 → 更高风险）；
    * method 只在路径无关键词时作弱依据（totals.md 核心原则 3：
      不根据 HTTP Method 单独决定权限——这里只是*描述*）。
    """
    m = (method or "").upper()
    p = normalize_path(path)
    raw_path = path or ""
    text = f"{p} {summary or ''}"

    if _AUTH_PATH_RE.search(raw_path) or _AUTH_PATH_RE.search(p):
        return "", CONF_MEDIUM

    if _EXPORT_PATH_RE.search(raw_path) or _EXPORT_PATH_RE.search(p):
        return OP_EXPORT, CONF_MEDIUM

    if _UPLOAD_PATH_RE.search(raw_path) or _UPLOAD_PATH_RE.search(p):
        return OP_UPLOAD, CONF_MEDIUM

    if _ID_PATH_RE.search(p):
        # 带对象 ID 的路径：DELETE/PUT/PATCH → 删除/修改；GET → 详情
        if m == "DELETE":
            return OP_DELETE, CONF_MEDIUM
        if m in ("PUT", "PATCH"):
            return OP_UPDATE, CONF_MEDIUM
        if m == "GET":
            return OP_DETAIL, CONF_MEDIUM
        if m == "POST":
            # 带路径 ID 的 POST 语义不清（可能是子资源创建或动作）
            return "", CONF_LOW

    # 无 ID 路径：DELETE 关键词在摘要里出现时不凭空给 DELETE
    if m == "POST":
        return OP_CREATE, CONF_LOW
    if m == "GET":
        return OP_LIST, CONF_LOW
    if m in ("PUT", "PATCH"):
        return OP_UPDATE, CONF_LOW
    if m == "DELETE":
        # 无 ID 的 DELETE（如 /api/users/delete）→ 语义可疑，不给模板类型
        return "", CONF_LOW
    return "", ""


# ── 候选提取（来源优先级 §5.3：OpenAPI > JS > 历史流量）─────────────────


def candidates_from_openapi(operations: list[Any]) -> list[Asset]:
    """把 OpenAPI 解析出的操作转成接口资产候选（置信度 MEDIUM）。

    ``operations`` 是 :class:`collectors.openapi.Operation` 列表
    （鸭子类型：有 method/path/summary/tags/auth/params/body_fields）。
    """
    out: list[Asset] = []
    for op in operations or []:
        method = str(getattr(op, "method", "") or "GET")
        path = str(getattr(op, "path", "") or "")
        if not path:
            continue
        op_type, conf = infer_operation_type(
            method, path,
            summary=str(getattr(op, "summary", "") or ""),
            params=list(getattr(op, "params", []) or []),
        )
        params_meta: list[dict[str, Any]] = []
        batch_hint = False
        for p in getattr(op, "params", []) or []:
            if isinstance(p, dict):
                name = str(p.get("name") or "")
                params_meta.append({
                    "name": name,
                    "in": str(p.get("in") or "query"),
                    "required": bool(p.get("required")),
                })
                if name.lower() in _BATCH_HINTS:
                    batch_hint = True
            else:
                params_meta.append({"name": str(p), "in": "query", "required": False})
                if str(p).lower() in _BATCH_HINTS:
                    batch_hint = True
        body_fields = list(getattr(op, "body_fields", []) or [])
        for bf in body_fields:
            if str(bf).lower() in _BATCH_HINTS:
                batch_hint = True
        asset = make_api_asset(
            method=method,
            path=path,
            source="openapi",
            summary=str(getattr(op, "summary", "") or ""),
            tags=[str(t) for t in (getattr(op, "tags", None) or [])],
            confidence=CONF_MEDIUM,
            auth_required=bool(getattr(op, "auth", False)),
            parameters=params_meta,
            body_schema=(
                {str(b): "" for b in body_fields} if body_fields else {}
            ),
            operation_type=op_type,
            environment="",  # 环境由 discover_assets 统一填充
            evidence_ref="openapi spec",
        )
        if getattr(op, "auth", False) and _AUTH_PATH_RE.search(path):
            asset.auth_kind = "login"
        if batch_hint:
            asset.meta["batch_delete_hint"] = True
        out.append(asset)
    return out


def candidates_from_js(urls: list[str]) -> list[Asset]:
    """JS 提取的端点转候选资产（method 未知 → GET 弱假设，置信度 LOW）。

    只登记 URL 结构；method 弱假设仅用于*描述*，任何写语义都不得由此
    推断出来（totals.md 核心原则 3）。
    """
    out: list[Asset] = []
    for u in urls or []:
        if not u or not isinstance(u, str):
            continue
        path = u if u.startswith("/") else "/" + u
        op_type, _ = infer_operation_type("GET", path)
        out.append(make_api_asset(
            method="GET", path=path, source="js_analyze",
            confidence=CONF_LOW, operation_type=op_type,
            evidence_ref="js endpoint",
        ))
    return out


def candidates_from_history(entries: list[dict[str, Any]]) -> list[Asset]:
    """历史 HTTP 流量转候选资产（method/参数都来自实际请求，MEDIUM）。

    ``entries`` 元素形如 ``{"method":..., "path":..., "query": {...},
    "body_fields": [...]}``。
    """
    out: list[Asset] = []
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        method = str(e.get("method") or "GET").upper()
        path = str(e.get("path") or "")
        if not path:
            continue
        op_type, conf = infer_operation_type(
            method, path, summary=str(e.get("summary") or "")
        )
        query = e.get("query") or {}
        params_meta = [
            {"name": str(k), "in": "query", "required": False}
            for k in (query if isinstance(query, dict) else {})
        ]
        body_fields = [str(b) for b in (e.get("body_fields") or [])]
        out.append(make_api_asset(
            method=method, path=path, source="history",
            confidence=CONF_MEDIUM, operation_type=op_type,
            parameters=params_meta,
            body_schema={b: "" for b in body_fields},
            evidence_ref="history traffic",
        ))
    return out


# ── 主动发现门禁（§5.5）─────────────────────────────────────────────


def check_active_discovery_allowed(
    *, target_id: str, environment: str
) -> tuple[bool, str]:
    """主动发现（路径枚举/端口探测类碰目标的请求）的门禁。

    * 未绑定目标 → 拒绝；
    * production → 拒绝（不允许对生产执行批量路径爆破）；
    * unknown / 未声明环境 → 默认拒绝；
    * 明确的测试环境 → 允许（逐请求仍要过统一 Gateway）。
    """
    if not (target_id or "").strip():
        return False, "未绑定目标：禁止主动发现（§5.5）"
    env = (environment or "").strip().lower()
    if env == "production":
        return False, "production 环境：禁止批量路径爆破（§5.5）"
    if env in ("isolated_test", "dedicated_test"):
        return True, ""
    return False, f"未知环境（{env or '未声明'}）：默认拒绝（§5.5）"


# ── 编排（§5.4 十一步）──────────────────────────────────────────────


@dataclass
class DiscoveryReport:
    """一次资产发现的产出（§5.4 第 11 步：新增/更新/冲突）。"""

    target_id: str = ""
    environment: str = ""
    registered: list[tuple[str, str, str]] = field(default_factory=list)  # (asset_id, change, value)
    new_count: int = 0
    updated_count: int = 0
    conflict_count: int = 0
    skipped: list[str] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)
    refused: str = ""

    @property
    def ok(self) -> bool:
        return not self.refused

    def summary(self) -> str:
        if self.refused:
            return f"发现被拒绝：{self.refused}"
        return (
            f"新增 {self.new_count}、更新 {self.updated_count}、"
            f"冲突 {self.conflict_count}、跳过 {len(self.skipped)}"
        )


def discover_assets(
    registry: ApiAssetRegistry,
    *,
    target_id: str,
    environment: str = "",
    openapi_ops: list[Any] | None = None,
    js_urls: list[str] | None = None,
    history_entries: list[dict[str, Any]] | None = None,
    source: str = "",
    audit: Any = None,
) -> DiscoveryReport:
    """按 §5.4 流程把各来源候选登记进注册表。

    步骤映射：
    1. 确认目标绑定（缺失直接拒绝）；
    2. 记录目标环境；
    3. 已有资产 = registry 构造时的列表（``ScanResult.assets``）；
    4~6. 各来源候选提取（本函数只接收已提取的候选）；
    7~8. 规范化与结构提取在 ``make_api_asset`` / 候选函数内完成；
    9~10. 去重与写入 = ``ApiAssetRegistry.register``；
    11. 输出 DiscoveryReport。

    ``audit``：可选 :class:`policy.audit_logger.PolicyAudit`——每次登记
    落一条资产变更审计（§10.2：NEW/UPDATED/CONFLICT/DISABLED）；
    传 None 则只登记不审计（单元测试场景）。

    注意：这里**没有**任何主动网络行为，也没有任何执行授权。
    """
    report = DiscoveryReport(target_id=target_id, environment=environment)
    if not (target_id or "").strip():
        report.refused = "未绑定目标：禁止资产发现（§5.4 第 1 步）"
        return report

    sources: list[tuple[str, list[Asset]]] = []
    if openapi_ops:
        sources.append((source or "openapi", candidates_from_openapi(openapi_ops)))
    if js_urls:
        sources.append((source or "js_analyze", candidates_from_js(js_urls)))
    if history_entries:
        sources.append((source or "history", candidates_from_history(history_entries)))

    for src_name, cands in sources:
        for asset in cands:
            asset.target_id = target_id
            asset.environment = environment
            # 已禁用资产跳过（register 也会挡，这里显式记账）
            existing = registry.find(asset.method, asset.path, target_id)
            if existing is not None and existing.status == STATUS_DISABLED:
                report.skipped.append(f"{asset.value}（已禁用）")
                continue
            registered, change = registry.register(asset)
            if change == CH_NEW:
                report.new_count += 1
            elif change == CH_UPDATED:
                report.updated_count += 1
            elif change == CH_CONFLICT:
                report.conflict_count += 1
                report.conflicts.append(
                    f"{registered.value}（{registered.schema_hash}）"
                )
            elif change == CH_DISABLED:
                report.skipped.append(registered.value)
                continue
            # change == ""：同来源无变化重复登记，不计入任何计数
            report.registered.append(
                (registered.asset_id, change, registered.value)
            )
            if audit is not None and change:
                try:
                    audit.log_asset_change(
                        registered, change, target_id=target_id,
                    )
                except Exception:  # noqa: BLE001 —— 审计是旁路
                    pass
        _ = src_name  # 来源已在候选资产的 source/evidence 里
    return report
