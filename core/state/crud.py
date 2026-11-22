"""CRUD Association——接口间的资源级操作关联（totals.md §6）。

这是 totals.md 的核心（§6.1）：Agent 不能只知道"存在一个 DELETE 接口"，
必须知道它删什么资源、需要哪个 ID、ID 从哪来、与哪个 CREATE 对应、
是否只能删本次创建的对象。

职责边界
========
* 关联只是**结构事实**，不是授权：``can_auto_write`` 为 True 也只代表
  "允许提交 Policy/GUARD 走流程"，真正的决策在矩阵与台账（§9.2）。
* **LOW 置信度的 CRUD 关系不得自动执行写操作**（§6.5）——写操作必须
  走人工路径。
* ID 提取路径必须来自响应结构或已验证模板（§6.4）：不假定所有接口都
  返回 ``data.id``。
* 一个 DELETE 同时接受 ``id`` / ``ids`` / ``idList`` / ``userIds`` 时
  按批量语义处理（更高风险，§6.6）。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from core.state.api_registry import (
    ApiAssetRegistry,
    Asset,
    CONF_HIGH,
    CONF_LOW,
    CONF_MEDIUM,
    OP_CREATE,
    OP_DELETE,
    OP_DETAIL,
    OP_EXPORT,
    OP_LIST,
    OP_UPDATE,
    OP_UPLOAD,
    STATUS_TEMPLATE_BOUND,
    STATUS_VERIFIED,
    derive_resource,
)

__all__ = [
    "CrudChain",
    "CrudGraph",
    "extract_path_value",
    "extract_object_id",
    "assoc_confidence",
]

_ID_PATH_RE = re.compile(r"(?i)(^|/)({}|\{\w*\}|\d+|[0-9a-f]{16,})(/|$)")

#: §6.4 支持的 ID 字段名（资产 identifier 候选）
ID_FIELD_NAMES = ("id", "userId", "roleId", "fileId", "orderId", "deptId")

#: §6.6 批量删除语义参数（更高风险）
BATCH_FIELDS = ("ids", "idList", "id_list", "userIds", "roleIds", "fileIds")


def extract_path_value(payload: Any, path: str) -> tuple[bool, Any]:
    """按点路径提取响应中的值，支持数组下标与 ``[]``（取首个非空元素）。

    ``data.id`` / ``data.userId`` / ``result.id`` / ``data.records[].id``。
    返回 ``(是否找到, 值)``。**不猜**：路径不存在就是不存在。
    """
    if payload is None or not path:
        return False, None
    cur: Any = payload
    for seg in path.split("."):
        m = re.fullmatch(r"([^\[\]]+)\[(\d*)\]", seg)
        if m:
            key, idx = m.group(1), m.group(2)
            if not isinstance(cur, dict) or key not in cur:
                return False, None
            cur = cur[key]
            if not isinstance(cur, list):
                return False, None
            if idx == "":
                for item in cur:
                    if item not in (None, "", {}, []):
                        cur = item
                        break
                else:
                    return False, None
            else:
                i = int(idx)
                if i >= len(cur):
                    return False, None
                cur = cur[i]
        else:
            if not isinstance(cur, dict) or seg not in cur:
                return False, None
            cur = cur[seg]
        if cur is None:
            return False, None
    if cur in (None, "", {}, []):
        return False, None
    return True, cur


def extract_object_id(
    response_payload: Any, id_paths: list[str]
) -> tuple[bool, str, str]:
    """按候选路径依次提取对象 ID（§6.4 / §7.4 第 3 条）。

    返回 ``(是否找到, object_id, 命中的路径)``。候选路径必须来自
    资产声明的 ``response_id_paths`` 或已验证模板——调用方保证来源，
    本函数不发明路径。
    """
    for p in id_paths or []:
        found, v = extract_path_value(response_payload, p)
        if found:
            return True, str(v), p
    return False, "", ""


def _asset_structured(a: Asset) -> bool:
    """资产是否有"明确结构"（来自 OpenAPI/历史等结构化来源）。"""
    return a.confidence in (CONF_MEDIUM, CONF_HIGH)


def assoc_confidence(members: list[Asset]) -> str:
    """CRUD 关联的置信度（§6.5）：

    * HIGH：每个成员都完成结构验证（VERIFIED / TEMPLATE_BOUND）；
    * MEDIUM：成员来自结构化来源（OpenAPI/历史流量），尚未响应验证；
    * LOW：任一成员只凭路径/关键词推测（JS 端点等）。
    """
    if not members:
        return CONF_LOW
    if all(a.status in (STATUS_VERIFIED, STATUS_TEMPLATE_BOUND) for a in members):
        return CONF_HIGH
    if any(a.confidence == CONF_LOW for a in members):
        return CONF_LOW
    if all(_asset_structured(a) for a in members):
        return CONF_MEDIUM
    return CONF_LOW


@dataclass
class CrudChain:
    """一个资源的完整操作链（§6.2）。

    ``Resource → LIST → DETAIL → CREATE → UPDATE → DELETE``；
    UPLOAD 独立；EXPORT 独立、不自动归入 LIST。
    """

    resource: str
    list_asset_id: str = ""
    detail_asset_id: str = ""
    create_asset_id: str = ""
    update_asset_id: str = ""
    delete_asset_id: str = ""
    upload_asset_id: str = ""      # 独立对象创建操作（可与业务资源关联）
    export_asset_id: str = ""      # 独立存在
    confidence: str = CONF_LOW
    evidence: list[str] = field(default_factory=list)
    # DELETE 的批量语义提示（§6.6）：True 时按更高风险处理
    delete_batch_risk: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource": self.resource,
            "list_asset_id": self.list_asset_id,
            "detail_asset_id": self.detail_asset_id,
            "create_asset_id": self.create_asset_id,
            "update_asset_id": self.update_asset_id,
            "delete_asset_id": self.delete_asset_id,
            "upload_asset_id": self.upload_asset_id,
            "export_asset_id": self.export_asset_id,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "delete_batch_risk": self.delete_batch_risk,
        }

    def members(self) -> dict[str, str]:
        """非空成员的 ``{op: asset_id}``（供审计与展示）。"""
        return {
            op: aid
            for op, aid in (
                ("LIST", self.list_asset_id),
                ("DETAIL", self.detail_asset_id),
                ("CREATE", self.create_asset_id),
                ("UPDATE", self.update_asset_id),
                ("DELETE", self.delete_asset_id),
                ("UPLOAD", self.upload_asset_id),
                ("EXPORT", self.export_asset_id),
            )
            if aid
        }


def _batch_risk(asset: Asset | None) -> bool:
    if asset is None:
        return False
    if asset.meta.get("batch_delete_hint"):
        return True
    names = {str(p.get("name") or "").lower() for p in asset.parameters}
    names |= {str(k).lower() for k in (asset.body_schema or {})}
    return any(n in {x.lower() for x in BATCH_FIELDS} for n in names)


class CrudGraph:
    """资源级 CRUD 关联图（建立在 :class:`ApiAssetRegistry` 之上）。

    只依据资产声明的结构（OpenAPI 参数 / 响应 schema / 实际 ID 证据），
    **不能只凭 URL 名称相似就建立高置信度关联**（§6.3）——
    URL 相似只给 LOW。
    """

    def __init__(self, registry: ApiAssetRegistry) -> None:
        self._registry = registry

    def associate(self, resource: str) -> CrudChain:
        """把同一资源的接口串成操作链。"""
        chain = CrudChain(resource=resource)
        slots = {
            OP_LIST: "list_asset_id",
            OP_DETAIL: "detail_asset_id",
            OP_CREATE: "create_asset_id",
            OP_UPDATE: "update_asset_id",
            OP_DELETE: "delete_asset_id",
            OP_UPLOAD: "upload_asset_id",
            OP_EXPORT: "export_asset_id",
        }
        members: list[Asset] = []
        for op, slot in slots.items():
            assets = self._registry.by_operation_type(op)
            same = [a for a in assets if a.resource == resource]
            if not same:
                continue
            # 同一操作多条资产时取置信度最高者（并列取最早发现）
            same.sort(key=lambda a: (-({"HIGH": 3, "MEDIUM": 2}.get(a.confidence, 1)),
                                     a.discovered_at))
            best = same[0]
            setattr(chain, slot, best.asset_id)
            members.append(best)
            # §6.3 关联依据入证据（可追溯）
            basis = []
            if best.parameters:
                basis.append("params")
            if best.body_schema:
                basis.append("body_schema")
            if best.response_schema:
                basis.append("response_schema")
            if not basis:
                basis.append("path_keywords")
            chain.evidence.append(f"{op}:{best.asset_id} via {'+'.join(basis)}")
        chain.delete_batch_risk = _batch_risk(
            next((a for a in members if a.operation_type == OP_DELETE), None)
        )
        chain.confidence = assoc_confidence(members)
        return chain

    def all_chains(self) -> list[CrudChain]:
        """全资源的操作链（按 resource 名排序，输出稳定）。"""
        resources = sorted({a.resource for a in self._registry.all_api() if a.resource})
        return [self.associate(r) for r in resources]

    def id_flow(self, chain: CrudChain, response_payload: Any) -> tuple[bool, str, str]:
        """CREATE → DELETE 的 ID 流（§6.1：这个 ID 从哪里取得）。

        用 CREATE 资产声明的 ``response_id_paths`` 从响应提取对象 ID；
        没声明路径就不猜——返回未找到。
        """
        create = self._registry.get(chain.create_asset_id) if chain.create_asset_id else None
        if create is None:
            return False, "", "无 CREATE 资产"
        paths = create.response_id_paths or [
            p for p in (create.response_schema or {})
        ]
        if not paths:
            return False, "", "CREATE 资产未声明 response_id_paths（不猜测）"
        found, oid, hit = extract_object_id(response_payload, paths)
        if not found:
            return False, "", "响应中未提取到对象 ID"
        return True, oid, hit

    def can_auto_write(self, chain: CrudChain, op: str) -> tuple[bool, str]:
        """LOW 置信度关联不得自动执行写操作（§6.5）。

        返回 ``(是否允许进入自动化流程, 原因)``。**"允许"≠"放行"**：
        请求仍要过 Policy/GUARD/TestLedger（§9.2），这里只拦"结构依据
        不足就自动化"这一层。
        """
        aid = chain.members().get(op, "")
        if not aid:
            return False, f"资源 {chain.resource} 无 {op} 资产"
        if chain.confidence == CONF_LOW:
            return False, f"关联置信度 LOW（依据不足）：禁止自动写操作（§6.5）"
        if op == OP_DELETE and chain.delete_batch_risk:
            return False, "DELETE 存在批量删除语义：按更高风险处理（§6.6）"
        return True, ""
