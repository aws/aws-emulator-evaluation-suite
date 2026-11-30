"""auto-commit-batch-reports-failed-but-keeps-the-rows-committed-before-the-failure."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "auto-commit-batch-reports-failed-but-keeps-the-rows-committed-before-the-failure"
GROUP = "batch-execution-mode"
SERVICES = ["redshift-data"]

_DB = "warehouse"
_RPU = 8
_WORKGROUP_DEADLINE_S = 900.0
_SQL_DEADLINE_S = 300.0
_DONE = {"FINISHED", "FAILED", "ABORTED"}


_UNFINISHED = ("SUBMITTED", "PICKED", "STARTED")


def _cancel_unfinished(rd, workgroup: str) -> None:
    """Cancel the statements this check left running on its workgroup, so none outlives it."""
    pages = rd.get_paginator("list_statements").paginate(WorkgroupName=workgroup, Status="ALL")
    for page in pages:
        for st in page.get("Statements", []):
            if st.get("Status") in _UNFINISHED:
                try:
                    rd.cancel_statement(Id=st["Id"])
                except ClientError as exc:
                    # A statement that ends between the listing and the cancel is refused
                    # ValidationException; only that one, re-read as ended, has nothing left to stop.
                    code = exc.response["Error"]["Code"]
                    if code == "ResourceNotFoundException":
                        continue
                    if code != "ValidationException":
                        raise
                    if rd.describe_statement(Id=st["Id"])["Status"] in _UNFINISHED:
                        raise


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _wait_for(read, done, label, budget_s, pause_s=2.0):
    """Re-read until done(value) holds; raise naming the last value when budget_s runs out."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: still not there after {budget_s:.0f}s, last {value!r}")
        time.sleep(pause_s)


def _gone_or_raise(call, *codes):
    """Run a delete; True when it went through or the target was already gone."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in codes:
            return True
        raise
    return True


def _drop_workgroup(rss, name):
    """Delete the workgroup, waiting out a busy state, then wait until it no longer resolves."""
    for attempt in range(10):
        try:
            rss.delete_workgroup(workgroupName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))

    def absent():
        try:
            rss.get_workgroup(workgroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_for(absent, bool, f"workgroup {name} deletion", _WORKGROUP_DEADLINE_S)


def _drop_namespace(rss, name):
    """Delete the namespace once no workgroup holds it; ConflictException means one still does."""
    for attempt in range(10):
        try:
            _gone_or_raise(lambda: rss.delete_namespace(namespaceName=name),
                           "ResourceNotFoundException")
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))


def _warehouse(ctx):
    """A private serverless namespace and 8-RPU workgroup of this check's own; returns its name."""
    rss = ctx.client("redshift-serverless")
    ns = ctx.unique_name("sim2real-rsd-ac-ns-")
    wg = ctx.unique_name("sim2real-rsd-ac-wg-")
    label = [{"key": "sim2real", "value": CHECK}]
    rss.create_namespace(namespaceName=ns, dbName=_DB, tags=label)
    ctx.on_cleanup(lambda n=ns: _drop_namespace(rss, n))
    rss.create_workgroup(
        workgroupName=wg, namespaceName=ns, baseCapacity=_RPU, publiclyAccessible=False,
        subnetIds=ctx.network().subnet_ids, tags=label,
    )
    ctx.on_cleanup(lambda w=wg: _drop_workgroup(rss, w))
    _wait_for(
        lambda: rss.get_workgroup(workgroupName=wg)["workgroup"]["status"],
        lambda s: s == "AVAILABLE", f"workgroup {wg} becoming AVAILABLE",
        min(_WORKGROUP_DEADLINE_S, _wait_budget(ctx, 120)),
    )
    return wg


def _settled(rsd, statement_id, ctx):
    """DescribeStatement once the statement has reached a terminal status."""
    return _wait_for(
        lambda: rsd.describe_statement(Id=statement_id),
        lambda d: d["Status"] in _DONE, f"statement {statement_id} finishing",
        min(_SQL_DEADLINE_S, _wait_budget(ctx, 60)), 1.0,
    )


def _sql(rsd, wg, ctx, text):
    """Run one setup statement and require it to finish."""
    out = _settled(rsd, rsd.execute_statement(WorkgroupName=wg, Database=_DB, Sql=text)["Id"], ctx)
    assert out["Status"] == "FINISHED", (
        f"setup {text!r} ended {out['Status']!r}: {out.get('Error')!r}"
    )
    return out


def _values(rsd, wg, ctx, table):
    """The n column of table, ascending."""
    done = _sql(rsd, wg, ctx, f"select n from {table} order by n")
    rows = rsd.get_statement_result(Id=done["Id"])["Records"]
    return [row[0]["longValue"] for row in rows]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An AUTO_COMMIT batch with one failing statement ends FAILED naming it, yet the statements
    before and after it stay committed, while a TRANSACTION twin leaves its table empty.
    """
    wg = _warehouse(ctx)
    rsd = ctx.client("redshift-data")
    stem = ctx.unique_name("sim2real_ac_").replace("-", "_")
    auto_table, txn_table, missing = f"{stem}_auto", f"{stem}_txn", f"{stem}_absent"
    ctx.on_cleanup(lambda: _cancel_unfinished(rsd, wg))
    _sql(rsd, wg, ctx, f"create table {auto_table} (n int)")
    _sql(rsd, wg, ctx, f"create table {txn_table} (n int)")

    def batch(table, mode):
        sqls = [
            f"insert into {table} values (11)",
            f"insert into {missing} values (12)",
            f"insert into {table} values (13)",
        ]
        sent = rsd.batch_execute_statement(
            WorkgroupName=wg, Database=_DB, Sqls=sqls, ExecutionMode=mode,
        )
        return _settled(rsd, sent["Id"], ctx)

    auto = batch(auto_table, "AUTO_COMMIT")
    assert auto["Status"] == "FAILED", (
        f"an AUTO_COMMIT batch with a failing statement must end FAILED, got {auto['Status']!r}"
    )
    statuses = [s["Status"] for s in auto["SubStatements"]]
    assert statuses == ["FINISHED", "FAILED", "FINISHED"], (
        f"AUTO_COMMIT runs every statement in turn, so only the second fails; got {statuses!r}"
    )
    expected_error = f'ERROR: relation "{missing}" does not exist'
    assert auto["SubStatements"][1].get("Error") == expected_error, (
        f"the failing statement must carry {expected_error!r}, got "
        f"{auto['SubStatements'][1].get('Error')!r}"
    )
    assert auto.get("Error") == "Failed SubQueries: [2]", (
        f"the batch must name its one failed sub-statement, got {auto.get('Error')!r}"
    )
    kept = _values(rsd, wg, ctx, auto_table)
    assert kept == [11, 13], (
        f"AUTO_COMMIT commits each statement on its own, so the rows around the failure stay; "
        f"the table holds {kept!r}, expected [11, 13]"
    )

    txn = batch(txn_table, "TRANSACTION")
    assert txn["Status"] == "FAILED", (
        f"the TRANSACTION twin must end FAILED too, got {txn['Status']!r}"
    )
    rolled_back = _values(rsd, wg, ctx, txn_table)
    assert rolled_back == [], (
        f"a failed TRANSACTION batch rolls back every statement; its table holds {rolled_back!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
