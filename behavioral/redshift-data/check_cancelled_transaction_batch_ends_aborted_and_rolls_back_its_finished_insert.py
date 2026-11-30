"""cancelled-transaction-batch-ends-aborted-and-rolls-back-its-finished-insert."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancelled-transaction-batch-ends-aborted-and-rolls-back-its-finished-insert"
GROUP = "batch-cancel"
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
    ns = ctx.unique_name("sim2real-rsd-cx-ns-")
    wg = ctx.unique_name("sim2real-rsd-cx-wg-")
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


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Cancelling a TRANSACTION batch mid-flight ends it ABORTED and rolls back the insert its first
    statement already ran, while the same batch left to finish commits that insert.
    """
    wg = _warehouse(ctx)
    rsd = ctx.client("redshift-data")
    stem = ctx.unique_name("sim2real_cx_").replace("-", "_")
    big, marks = f"{stem}_big", f"{stem}_marks"
    ctx.on_cleanup(lambda: _cancel_unfinished(rsd, wg))
    _sql(rsd, wg, ctx, f"create table {big} (n int)")
    _sql(rsd, wg, ctx, f"create table {marks} (n int)")
    _sql(rsd, wg, ctx, f"insert into {big} values (0),(1),(2),(3),(4),(5),(6),(7),(8),(9)")
    _sql(rsd, wg, ctx, f"insert into {big} select x.n from {big} x, {big} y, {big} z")
    # 1010 rows, so a four-way self join counts about 10^12 rows: it runs until cancelled.
    slow = f"select count(*) from {big} a, {big} b, {big} c, {big} d"

    sent = rsd.batch_execute_statement(
        WorkgroupName=wg, Database=_DB, ExecutionMode="TRANSACTION",
        Sqls=[f"insert into {marks} values (41)", slow],
    )
    batch_id = sent["Id"]
    running = _wait_for(
        lambda: rsd.describe_statement(Id=batch_id),
        lambda d: d["Status"] in _DONE or d["SubStatements"][1]["Status"] == "STARTED",
        f"batch {batch_id} reaching its slow statement", min(_SQL_DEADLINE_S, _wait_budget(ctx, 60)),
        1.0,
    )
    assert running["Status"] not in _DONE, (
        f"the batch must still be running its slow statement when cancelled, got "
        f"{running['Status']!r}: {running.get('Error')!r}"
    )
    assert running["SubStatements"][0]["Status"] == "FINISHED", (
        f"the insert ahead of the slow statement must have finished, got "
        f"{running['SubStatements'][0]['Status']!r}"
    )

    answer = rsd.cancel_statement(Id=batch_id)
    assert answer["Status"] is True, f"CancelStatement on a running batch answered {answer!r}"
    ended = _settled(rsd, batch_id, ctx)
    assert ended["Status"] == "ABORTED", (
        f"a cancelled batch must end ABORTED, got {ended['Status']!r}: {ended.get('Error')!r}"
    )
    subs = [s["Status"] for s in ended["SubStatements"]]
    assert subs == ["FINISHED", "ABORTED"], (
        f"the cancelled batch's sub-statements must read FINISHED then ABORTED, got {subs!r}"
    )
    after_cancel = _values(rsd, wg, ctx, marks)
    assert after_cancel == [], (
        f"the cancelled transaction must roll back its finished insert; the table holds "
        f"{after_cancel!r}"
    )

    control = rsd.batch_execute_statement(
        WorkgroupName=wg, Database=_DB, ExecutionMode="TRANSACTION",
        Sqls=[f"insert into {marks} values (41)", f"select count(*) from {big}"],
    )
    finished = _settled(rsd, control["Id"], ctx)
    assert finished["Status"] == "FINISHED", (
        f"the same batch with a quick second statement must finish, got {finished['Status']!r}: "
        f"{finished.get('Error')!r}"
    )
    committed = _values(rsd, wg, ctx, marks)
    assert committed == [41], (
        f"a finished TRANSACTION batch commits its insert; the table holds {committed!r}, expected [41]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
