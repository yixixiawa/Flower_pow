"""API Asset Registry——接口资产的登记、唯一性与查询（totals.md §3）。

职责边界（先读再改）
====================
* **只描述接口，不做授权**：本模块回答"有哪些接口、从哪发现、什么参数、
  是否关联模板"，能不能执行由 ``policy/request_guard`` + ``policy/api_policy``
  按实际请求判定。本模块没有 decide / authorize 之类的入口，将来也不该有。
* **唯一存储是 ``ScanResult.assets``**：注册表只是这层列表之上的索引与
  合并逻辑，不建第二套落盘。会话快照天然带上资产（models.Asset.to_dict）。
* **唯一性** ``target_id + METHOD + normalized_path``：不同来源发现同一
  接口时合并来源证据，**不创建重复资产**；请求结构冲突时不覆盖旧结构，
  置 ``REVIEW_REQUIRED`` 留给人工复核（§3.3）。
* **状态机**（§3.4）：DISCOVERED → VERIFIED → TEMPLATE_BOUND；
  冲突 → REVIEW_REQUIRED；用户禁用 → DISABLED。状态只在本模块流转。

权限映射速查（描述性建议，不代替 Policy 判定，§4.1）
LIST/DETAIL→L0、CREATE/UPDATE→L1、DELETE/UPLOAD→L2、EXPORT→UNKNOWN。
"""

from __future__ import annotations

import hashlib
import re
import time
from typing import Any

from core.state.models import Asset

# ── 常量（§3.2 / §3.4 / §4.1）──────────────────────────────────────

#: 资产状态。登记 ≠ 授权；DISABLED 由用户显式触发。
STATUS_DISCOVERED = "DISCOVERED"
STATUS_VERIFIED = "VERIFIED"
STATUS_TEMPLATE_BOUND = "TEMPLATE_BOUND"
STATUS_REVIEW_REQUIRED = "REVIEW_REQUIRED"
STATUS_DISABLED = "DISABLED"
ASSET_STATUSES = (
    STATUS_DISCOVERED,
    STATUS_VERIFIED,
    STATUS_TEMPLATE_BOUND,
    STATUS_REVIEW_REQUIRED,
    STATUS_DISABLED,
)

#: 资产可信度（§6.5 的资产侧取值）
CONF_HIGH = "HIGH"
CONF_MEDIUM = "MEDIUM"
CONF_LOW = "LOW"
_CONF_RANK = {CONF_LOW: 1, CONF_MEDIUM: 2, CONF_HIGH: 3}

#: 操作类型（七类模板 §4.1；空串 = 语义未识别，保持 UNKNOWN）
OP_LIST = "LIST"
OP_DETAIL = "DETAIL"
OP_CREATE = "CREATE"
OP_UPDATE = "UPDATE"
OP_DELETE = "DELETE"
OP_UPLOAD = "UPLOAD"
OP_EXPORT = "EXPORT"
OPERATION_TYPES = (
    OP_LIST, OP_DETAIL, OP_CREATE, OP_UPDATE, OP_DELETE, OP_UPLOAD, OP_EXPORT,
)

#: 审计 change_type（totals.md §10.2）
CH_NEW = "NEW"
CH_UPDATED = "UPDATED"
CH_CONFLICT = "CONFLICT"
CH_DISABLED = "DISABLED"

#: 资源名推导时跳过的通用前缀段（不计入 resource）
_GENERIC_SEGMENTS = {
    "api", "admin-api", "adminapi", "rest", "v1", "v2", "v3",
    "system", "manage", "management", "svc", "service",
}

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_LONG_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")


# ── 纯函数：路径规范化 / ID 推导 / 资源归属 ─────────────────────────


def normalize_path(path: str) -> str:
    """路径规范化：唯一性约束的基础。

    规则（确定性、可重放，同样的输入永远得到同样的输出）：
    * 去掉 query 与 fragment、去尾部斜杠；
    * ``{param}`` / ``:param`` / ``<param>`` 占位段 → 统一 ``{}``；
    * 纯数字段、UUID 段、≥16 位十六进制段 → ``{}``（真实响应里的对象 ID
      出现在路径时，同一接口的不同 ID 必须归到同一条资产）。
    """
    p = (path or "").strip()
    p = p.split("?", 1)[0].split("#", 1)[0]
    if not p.startswith("/"):
        p = "/" + p
    p = p.rstrip("/") or "/"
    segs: list[str] = []
    for seg in p.split("/"):
        if not seg:
            continue
        if (
            seg.startswith("{") and seg.endswith("}")
            or seg.startswith(":") or (seg.startswith("<") and seg.endswith(">"))
            or seg.isdigit()
            or _UUID_RE.match(seg)
            or _LONG_HEX_RE.match(seg)
        ):
            segs.append("{}")
        else:
            segs.append(seg.lower())
    return "/" + "/".join(segs) if segs else "/"


def derive_resource(path: str) -> str:
    """从路径推导业务资源：跳过通用前缀与占位段，取前两个实义段。

    ``/api/v1/users/{id}/orders`` → ``/users``（资源归属以第一实义段为主，
    第二段只在第一段缺位时兜底）。推导失败返回空串，不硬凑。
    """
    p = normalize_path(path)
    segs = [s for s in p.split("/") if s and s != "{}"]
    named = [s for s in segs if s not in _GENERIC_SEGMENTS]
    if not named:
        return ""
    return "/" + named[0]


def asset_id_for(target_id: str, method: str, normalized_path: str) -> str:
    """接口资产唯一 ID：sha256(target|METHOD|normalized_path)[:16]。"""
    raw = f"{target_id}|{(method or '').upper()}|{normalized_path}"
    return hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest()[:16]


def schema_fingerprint(
    parameters: list[dict[str, Any]] | None,
    body_schema: dict[str, Any] | None,
    response_schema: dict[str, Any] | None,
) -> str:
    """参数 + 请求体 + 响应结构的稳定指纹，用于冲突检测（不覆盖旧结构）。"""
    def _norm_params(ps: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
        return sorted(
            (
                {
                    "name": str(p.get("name") or ""),
                    "in": str(p.get("in") or ""),
                    "required": bool(p.get("required")),
                }
                for p in (ps or [])
                if isinstance(p, dict)
            ),
            key=lambda x: (x["in"], x["name"]),
        )

    payload = {
        "params": _norm_params(parameters),
        "body": body_schema or {},
        "response": response_schema or {},
    }
    import json

    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest()[:16]


def make_api_asset(
    *,
    method: str,
    path: str,
    target_id: str = "",
    run_id: str = "",
    source: str = "",
    summary: str = "",
    tags: list[str] | None = None,
    confidence: str = CONF_LOW,
    auth_required: bool = False,
    auth_kind: str = "",
    parameters: list[dict[str, Any]] | None = None,
    body_schema: dict[str, Any] | None = None,
    response_schema: dict[str, Any] | None = None,
    response_id_paths: list[str] | None = None,
    operation_type: str = "",
    object_id_fields: list[str] | None = None,
    environment: str = "",
    evidence_ref: str = "",
    meta: dict[str, Any] | None = None,
) -> Asset:
    """构造一条 kind="api" 的接口资产（只填描述，不做任何授权判断）。"""
    norm = normalize_path(path)
    return Asset(
        kind="api",
        value=f"{method.upper()} {path}",
        meta=dict(meta or {}),
        source=source or "unknown",
        asset_id=asset_id_for(target_id, method, norm),
        target_id=target_id,
        run_id=run_id,
        method=method.upper(),
        path=path,
        normalized_path=norm,
        summary=summary,
        tags=[str(t) for t in (tags or [])],
        confidence=confidence if confidence in _CONF_RANK else CONF_LOW,
        auth_required=bool(auth_required),
        auth_kind=auth_kind,
        parameters=list(parameters or []),
        body_schema=dict(body_schema or {}),
        response_schema=dict(response_schema or {}),
        response_id_paths=[str(x) for x in (response_id_paths or [])],
        resource=derive_resource(path),
        operation_type=operation_type if operation_type in OPERATION_TYPES else "",
        object_id_fields=[str(x) for x in (object_id_fields or [])],
        environment=environment,
        discovered_at=time.time(),
        evidence=[{"source": source or "unknown", "at": round(time.time(), 3),
                   "ref": evidence_ref}] if (source or evidence_ref) else [],
        status=STATUS_DISCOVERED,
        schema_hash=schema_fingerprint(parameters, body_schema, response_schema),
    )


# ── 注册表：ScanResult.assets 之上的索引与合并 ───────────────────────


class ApiAssetRegistry:
    """接口资产登记与查询。

    ``assets`` 直接传 ``ScanResult.assets``（同一份列表），登记结果随
    会话快照持久化，不需要单独保存注册表。
    """

    def __init__(self, assets: list[Asset], *, target_id: str = "") -> None:
        self._assets = assets
        self._default_target = target_id

    # ── 登记（§3.3 合并规则）─────────────────────────────────────
    def register(self, candidate: Asset) -> tuple[Asset, str]:
        """登记一条接口资产，返回 ``(asset, change_type)``。

        * 新接口 → 新建，``NEW``；
        * 同一 ``(target_id, METHOD, normalized_path)`` → 合并来源证据，
          ``UPDATED``；结构冲突（schema_hash 不同且双方都有结构）→
          **不覆盖**旧结构，置 REVIEW_REQUIRED，``CONFLICT``；
        * 已 DISABLED 的资产保持禁用（重新发现不解禁）。
        """
        tgt = candidate.target_id or self._default_target
        norm = candidate.normalized_path or normalize_path(candidate.path)
        key_method = (candidate.method or "").upper()
        existing = self._find_raw(tgt, key_method, norm)
        if existing is None:
            if not candidate.asset_id:
                candidate.asset_id = asset_id_for(tgt, key_method, norm)
            candidate.target_id = tgt
            candidate.method = key_method
            candidate.normalized_path = norm
            candidate.status = candidate.status or STATUS_DISCOVERED
            if not candidate.resource and candidate.path:
                candidate.resource = derive_resource(candidate.path)
            if not candidate.discovered_at:
                candidate.discovered_at = time.time()
            self._assets.append(candidate)
            return candidate, CH_NEW

        if existing.status == STATUS_DISABLED:
            return existing, CH_DISABLED

        changed = False
        # 来源证据合并（不覆盖：各来源的原始信息都保留）
        for ev in candidate.evidence:
            src = str(ev.get("source") or "")
            if src and src not in {
                str(x.get("source") or "") for x in existing.evidence
            }:
                existing.evidence.append(dict(ev))
                changed = True
        if candidate.source and candidate.source not in {
            str(x.get("source") or "") for x in existing.evidence
        }:
            existing.evidence.append(
                {"source": candidate.source, "at": round(time.time(), 3),
                 "ref": candidate.value}
            )
            changed = True
        for t in candidate.tags:
            if t not in existing.tags:
                existing.tags.append(t)
                changed = True
        if candidate.summary and not existing.summary:
            existing.summary = candidate.summary
            changed = True

        # 结构冲突检测：**双方都有实际结构**且指纹不同 → 不覆盖，人工复核。
        # 只有一方声明结构（信息补充）不算冲突——那是合并，不是矛盾；
        # schema_fingerprint 对空结构也产出哈希，直接比对会把"补充参数"
        # 误判成冲突。
        cand_struct = bool(
            candidate.parameters or candidate.body_schema or candidate.response_schema
        )
        exist_struct = bool(
            existing.parameters or existing.body_schema or existing.response_schema
        )
        if (
            cand_struct
            and exist_struct
            and existing.schema_hash
            and candidate.schema_hash
            and existing.schema_hash != candidate.schema_hash
        ):
            existing.status = STATUS_REVIEW_REQUIRED
            existing.evidence.append({
                "source": candidate.source or "unknown",
                "at": round(time.time(), 3),
                "ref": f"schema conflict: {existing.schema_hash} vs "
                       f"{candidate.schema_hash}（保留旧结构，未覆盖）",
            })
            return existing, CH_CONFLICT

        # 可信度只升不降；auth_required 取或（fail-safe）
        new_rank = _CONF_RANK.get(candidate.confidence or "", 1)
        old_rank = _CONF_RANK.get(existing.confidence or "", 1)
        if new_rank > old_rank:
            existing.confidence = candidate.confidence
            changed = True
        if candidate.auth_required and not existing.auth_required:
            existing.auth_required = True
            changed = True
        if candidate.auth_kind and not existing.auth_kind:
            existing.auth_kind = candidate.auth_kind
            changed = True
        if candidate.operation_type and not existing.operation_type:
            existing.operation_type = candidate.operation_type
            changed = True
        for p in candidate.parameters:
            names = {str(x.get("name") or "") for x in existing.parameters}
            if str(p.get("name") or "") not in names:
                existing.parameters.append(dict(p))
                changed = True
        for fld in ("body_schema", "response_schema"):
            cval = getattr(candidate, fld)
            if cval and not getattr(existing, fld):
                setattr(existing, fld, dict(cval))
                changed = True
        for f in candidate.object_id_fields:
            if f not in existing.object_id_fields:
                existing.object_id_fields.append(f)
                changed = True
        for pth in candidate.response_id_paths:
            if pth not in existing.response_id_paths:
                existing.response_id_paths.append(pth)
                changed = True
        if changed:
            # 合并后结构变了：指纹跟着刷新，后续同结构来源不会误判冲突，
            # 不同结构来源仍能被检出
            existing.schema_hash = schema_fingerprint(
                existing.parameters, existing.body_schema, existing.response_schema
            )
        # 什么都没变（同来源重复登记）→ 空串：审计不应把无变化刷成 UPDATED
        return existing, (CH_UPDATED if changed else "")

    # ── 状态流转（仅本模块可改）─────────────────────────────────
    def verify(self, asset_id: str) -> bool:
        """DISCOVERED → VERIFIED（结构已验证，如响应实测核对过）。"""
        a = self.get(asset_id)
        if a is None or a.status != STATUS_DISCOVERED:
            return False
        a.status = STATUS_VERIFIED
        return True

    def bind_template(self, asset_id: str, template_id: str) -> bool:
        """VERIFIED → TEMPLATE_BOUND（阶段 2 接线；只记录关联）。

        严格按状态机：未验证结构（DISCOVERED）不允许直接绑定模板——
        模板参数建立在"结构已验证"之上，跳级等于让推测进模板。
        """
        a = self.get(asset_id)
        if a is None or a.status != STATUS_VERIFIED:
            return False
        a.status = STATUS_TEMPLATE_BOUND
        a.meta["template_id"] = template_id
        return True

    def disable(self, asset_id: str, reason: str = "") -> bool:
        """用户显式禁用（唯一进入 DISABLED 的入口）。"""
        a = self.get(asset_id)
        if a is None:
            return False
        a.status = STATUS_DISABLED
        if reason:
            a.meta["disabled_reason"] = reason
        return True

    # ── 查询（只回答"有什么"，不回答"能不能执行"）────────────────
    def _find_raw(self, target_id: str, method: str, norm: str) -> Asset | None:
        for a in self._assets:
            if a.kind != "api":
                continue
            if (
                (a.target_id or self._default_target) == target_id
                and (a.method or "").upper() == method
                and a.normalized_path == norm
            ):
                return a
        return None

    def get(self, asset_id: str) -> Asset | None:
        for a in self._assets:
            if a.kind == "api" and a.asset_id == asset_id:
                return a
        return None

    def find(self, method: str, path: str, target_id: str | None = None) -> Asset | None:
        """按 METHOD + 原始路径找资产（内部做同样的规范化）。"""
        norm = normalize_path(path)
        tgt = self._default_target if target_id is None else target_id
        return self._find_raw(tgt or "", method.upper(), norm)

    def by_resource(self, resource: str) -> list[Asset]:
        return [
            a for a in self._assets
            if a.kind == "api" and a.resource == resource
            and a.status != STATUS_DISABLED
        ]

    def by_operation_type(self, op: str) -> list[Asset]:
        return [
            a for a in self._assets
            if a.kind == "api" and a.operation_type == op
            and a.status != STATUS_DISABLED
        ]

    def conflicts(self) -> list[Asset]:
        return [
            a for a in self._assets
            if a.kind == "api" and a.status == STATUS_REVIEW_REQUIRED
        ]

    def all_api(self) -> list[Asset]:
        return [a for a in self._assets if a.kind == "api"]

    def stats(self) -> dict[str, int]:
        out = {s: 0 for s in ASSET_STATUSES}
        for a in self.all_api():
            out[a.status or STATUS_DISCOVERED] = out.get(a.status or STATUS_DISCOVERED, 0) + 1
        return out
