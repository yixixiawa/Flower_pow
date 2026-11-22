"""Object Ledger 生命周期扩展回归测试（totals.md §7 / 阶段 5）。

守住的语义：

1. 登记五条件（§7.4）：Policy 上游把关 + 执行成功 + 取得 ID + 归属绑定
   ——record() 维持既有纪律（缺维度拒绝、无 ID 拒绝）；
2. update 只记事件（§7.5）：lifecycle=UPDATED，不获得删除资格；
3. 生命周期六态流转（§7.7）：CREATED → DELETE_PENDING →
   DELETED（只读核查确认）/ DELETE_FAILED（恢复 CREATED）/ CREATE_UNKNOWN；
4. **删除超时不能直接认定成功**：mark_delete_result 传 DELETED 被拒，
   必须 confirm_deletion（只读核查）；
5. 结果未知的删除期间禁止叠加删除（_deletable 拒绝）；
6. 结果未知的创建（record_unknown）不入可删除名单；
7. 审批不能替代对象身份验证（delete_verdict 原语义不变）；
8. 既有四元组/跨端点匹配语义零回归。

运行：.venv/Scripts/python.exe scripts/ledger_lifecycle_test.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from policy.test_transaction import (  # noqa: E402
    LIFECYCLE_CREATE_UNKNOWN,
    LIFECYCLE_CREATED,
    LIFECYCLE_DELETED,
    LIFECYCLE_DELETE_FAILED,
    LIFECYCLE_DELETE_PENDING,
    LIFECYCLE_UPDATED,
    TestLedger,
)

URL = "http://t.test/api/users"
CREATE_URL = "http://t.test/api/users"
DEL_URL = "http://t.test/api/users/33"
T, R, I = "t1", "r1", "user:admin"


def main() -> int:
    ok = total = 0

    def check(cond, label, extra=""):
        nonlocal ok, total
        total += 1
        ok += bool(cond)
        print(f"  {'OK  ' if cond else 'FAIL'} {label}")
        if not cond and extra:
            print(f"        {extra}")

    # ── 1. 登记纪律（§7.4，既有语义回归）──────────────────────────
    print("[1] 登记纪律")
    led = TestLedger()
    check(led.record(CREATE_URL, "create", run_id=R, target_id=T) is None,
          "创建无对象 ID 不登记")
    check(led.record(CREATE_URL, "create", run_id="", target_id=T,
                     object_id="33") is None, "缺 run 拒绝")
    check(led.record(CREATE_URL, "create", run_id=R, target_id="",
                     object_id="33") is None, "缺 target 拒绝")
    obj = led.record(CREATE_URL, "create", run_id=R, target_id=T,
                     identity=I, object_id="33",
                     environment="isolated_test", session_id="s1",
                     source="asset_op", create_asset_id="aid1")
    check(obj is not None and obj.lifecycle == LIFECYCLE_CREATED,
          "创建成功 + ID → CREATED")
    check(obj.environment == "isolated_test" and obj.create_asset_id == "aid1",
          "扩展字段（环境/资产 ID）落条目")

    # ── 2. update 只记事件（§7.5）─────────────────────────────────
    print("[2] 修改规则")
    led2 = TestLedger()
    led2.record("http://t.test/api/users/33", "update", run_id=R, target_id=T,
                identity=I, object_id="33")
    check(led2.lifecycle_of(DEL_URL, run_id=R, target_id=T, identity=I)
          == LIFECYCLE_UPDATED, "update 条目 lifecycle=UPDATED")
    v, why = led2.delete_verdict(DEL_URL, run_id=R, target_id=T, identity=I,
                                 environment="isolated_test", approved=True)
    check(not v and "台账" in why, "update 对象不得删除（审批也不能替代）")

    # ── 3. 删除放行（既有语义）───────────────────────────────────
    print("[3] 删除判定基线")
    v, _ = led.delete_verdict(DEL_URL, run_id=R, target_id=T, identity=I,
                              environment="isolated_test")
    check(v, "本次创建对象：四元组匹配放行")
    v, why2 = led.delete_verdict(DEL_URL, run_id=R, target_id=T, identity=I,
                                 environment="production", approved=True)
    check(not v, "production 拒绝")
    v, _ = led.delete_verdict("http://t.test/api/users/44", run_id=R,
                              target_id=T, identity=I,
                              environment="isolated_test")
    check(not v, "未登记对象拒绝")

    # ── 4. 删除生命周期流转（§7.7）───────────────────────────────
    print("[4] 删除生命周期")
    p = led.mark_delete_pending(DEL_URL, run_id=R, target_id=T, identity=I)
    check(p is not None and p.lifecycle == LIFECYCLE_DELETE_PENDING,
          "删除请求发出 → DELETE_PENDING")
    check(led.lifecycle_of(DEL_URL, run_id=R, target_id=T, identity=I)
          == LIFECYCLE_DELETE_PENDING, "状态可查")
    v, why3 = led.delete_verdict(DEL_URL, run_id=R, target_id=T, identity=I,
                                 environment="isolated_test")
    check(not v, "结果未知期间禁止叠加删除")
    # 超时：不能直接认定成功
    check(led.mark_delete_result(DEL_URL, run_id=R, target_id=T, identity=I,
                                 status=LIFECYCLE_DELETED) is True,
          "直接声称 DELETED 被接管（不认定成功）")
    check(led.lifecycle_of(DEL_URL, run_id=R, target_id=T, identity=I)
          == LIFECYCLE_CREATE_UNKNOWN,
          "未核查的删除 → CREATE_UNKNOWN（fail-closed）")
    v, _ = led.delete_verdict(DEL_URL, run_id=R, target_id=T, identity=I,
                              environment="isolated_test")
    check(not v, "CREATE_UNKNOWN 状态拒绝删除")
    check(any(o.lifecycle == LIFECYCLE_CREATE_UNKNOWN
              for o in led.pending_deletes(R)), "pending_deletes 提示只读核查")
    # 只读核查确认
    check(led.confirm_deletion(DEL_URL, run_id=R, target_id=T, identity=I),
          "只读核查确认删除")
    check(led.lifecycle_of(DEL_URL, run_id=R, target_id=T, identity=I)
          == LIFECYCLE_DELETED, "→ DELETED")
    v, _ = led.delete_verdict(DEL_URL, run_id=R, target_id=T, identity=I,
                              environment="isolated_test")
    check(not v, "已删除对象不再可删")
    check(led.confirm_deletion(DEL_URL, run_id=R, target_id=T, identity=I) is False,
          "DELETED 不能重复确认")

    # ── 5. 删除失败恢复 ──────────────────────────────────────────
    print("[5] 删除失败恢复")
    led3 = TestLedger()
    led3.record(CREATE_URL, "create", run_id=R, target_id=T, identity=I,
                object_id="55")
    led3.mark_delete_pending(DEL_URL.replace("33", "55"), run_id=R,
                             target_id=T, identity=I)
    check(led3.mark_delete_result(DEL_URL.replace("33", "55"), run_id=R,
                                  target_id=T, identity=I,
                                  status=LIFECYCLE_DELETE_FAILED,
                                  note="500 错误"),
          "删除失败登记")
    check(led3.lifecycle_of(DEL_URL.replace("33", "55"), run_id=R,
                            target_id=T, identity=I) == LIFECYCLE_CREATED,
          "对象还在 → 恢复 CREATED")
    v, _ = led3.delete_verdict(DEL_URL.replace("33", "55"), run_id=R,
                               target_id=T, identity=I,
                               environment="isolated_test")
    check(v, "恢复后仍可删除（重新走审批）")

    # ── 6. 结果未知的创建（§7.4/§8.9）────────────────────────────
    print("[6] CREATE_UNKNOWN")
    led4 = TestLedger()
    u = led4.record_unknown(CREATE_URL, run_id=R, target_id=T, identity=I,
                            note="创建超时", environment="isolated_test")
    check(u is not None and u.lifecycle == LIFECYCLE_CREATE_UNKNOWN,
          "未知创建留痕")
    check(led4.record_unknown(CREATE_URL, run_id="", target_id=T) is None,
          "缺维度拒绝")
    v, _ = led4.delete_verdict(DEL_URL, run_id=R, target_id=T, identity=I,
                               environment="isolated_test")
    check(not v, "未知创建对象不得删除")
    check(len(led4.pending_deletes()) == 1, "纳入 pending_deletes")
    # 只读核查发现对象其实创建了：确认后仍不可删（不是本次确认创建的
    # 完整对象——没有 object_id 无法匹配），但状态可流转
    check(led4.confirm_deletion(CREATE_URL, run_id=R, target_id=T, identity=I),
          "只读核查可确认状态流转")
    check(u.lifecycle == LIFECYCLE_DELETED, "CREATE_UNKNOWN → DELETED")

    # ── 7. 生命周期不改变既有匹配语义 ────────────────────────────
    print("[7] 既有语义零回归")
    led5 = TestLedger()
    led5.record("http://t.test/api/users", "create", run_id=R, target_id=T,
                identity=I, object_id="77")
    check(led5.known(DEL_URL.replace("33", "77"), run_id=R, target_id=T,
                     identity=I),
          "跨端点 id 匹配仍有效")
    check(not led5.known(DEL_URL.replace("33", "77"), run_id="r2", target_id=T,
                         identity=I),
          "换轮次不可复用")
    check(not led5.known(DEL_URL.replace("33", "77"), run_id=R, target_id="t2",
                         identity=I),
          "换目标不可复用")
    check(not led5.known(DEL_URL.replace("33", "77"), run_id=R, target_id=T,
                         identity=""),
          "身份缺失判未知")
    v, why7 = led5.delete_verdict(DEL_URL.replace("33", "77"), run_id=R,
                                  target_id=T, identity=I,
                                  environment="unknown", approved=True)
    check(not v and "环境" in why7, "非测试环境拒绝（审批不替代）")

    print(f"\n结论：{ok}/{total} 通过")
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
