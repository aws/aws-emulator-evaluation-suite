"""batch-on-a-busy-session-rejected-until-the-session-frees."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-on-a-busy-session-rejected-until-the-session-frees"
GROUP = "session-busy-rejected"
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
    ns = ctx.unique_name("sim2real-rsd-bs-ns-")
    wg = ctx.unique_name("sim2real-rsd-bs-wg-")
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


def _refusal(call):
    """(code, message) of the error call() raises; a call that succeeds fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with {got!r}")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A session runs one statement at a time: a batch naming a session whose statement is still
    running is refused, a batch outside the session runs, and the session takes it once free.
    """
    wg = _warehouse(ctx)
    rsd = ctx.client("redshift-data")
    big = ctx.unique_name("sim2real_bs_").replace("-", "_")
    ctx.on_cleanup(lambda: _cancel_unfinished(rsd, wg))
    _sql(rsd, wg, ctx, f"create table {big} (n int)")
    _sql(rsd, wg, ctx, f"insert into {big} values (0),(1),(2),(3),(4),(5),(6),(7),(8),(9)")
    _sql(rsd, wg, ctx, f"insert into {big} select x.n from {big} x, {big} y, {big} z")

    opened = rsd.execute_statement(
        WorkgroupName=wg, Database=_DB, Sql="select 1", SessionKeepAliveSeconds=300,
    )
    session = opened["SessionId"]
    first = _settled(rsd, opened["Id"], ctx)
    assert first["Status"] == "FINISHED", f"the session's first statement ended {first!r}"

    free = rsd.batch_execute_statement(Sqls=["select 2", "select 3"], SessionId=session)
    assert _settled(rsd, free["Id"], ctx)["Status"] == "FINISHED", (
        "a batch on an idle session must finish"
    )

    # About 10^12 joined rows: the statement keeps the session busy until it is cancelled.
    slow = rsd.execute_statement(
        Sql=f"select count(*) from {big} a, {big} b, {big} c, {big} d", SessionId=session,
    )
    began = _wait_for(
        lambda: rsd.describe_statement(Id=slow["Id"])["Status"],
        lambda s: s in _DONE or s == "STARTED", f"statement {slow['Id']} starting",
        min(_SQL_DEADLINE_S, _wait_budget(ctx, 60)), 1.0,
    )
    assert began not in _DONE, f"the slow statement must still be running, it ended {began!r}"

    label = ctx.unique_name("sim2real-rsd-bs-batch-")

    def named_batch():
        return rsd.batch_execute_statement(
            Sqls=["select 4"], SessionId=session, StatementName=label,
        )

    refused = _refusal(named_batch)
    assert refused == ("ValidationException", "Session is not available"), (
        f"a batch on a busy session must be refused, got {refused!r}"
    )

    outside = rsd.batch_execute_statement(WorkgroupName=wg, Database=_DB, Sqls=["select 5"])
    assert _settled(rsd, outside["Id"], ctx)["Status"] == "FINISHED", (
        "a batch outside the busy session must finish"
    )

    rsd.cancel_statement(Id=slow["Id"])
    assert _settled(rsd, slow["Id"], ctx)["Status"] == "ABORTED", "the slow statement must abort"
    again = named_batch()
    resumed = _settled(rsd, again["Id"], ctx)
    assert resumed["Status"] == "FINISHED", (
        f"the freed session must run the refused batch, got {resumed['Status']!r}: "
        f"{resumed.get('Error')!r}"
    )
    assert resumed["SessionId"] == session, "the resumed batch must run in the same session"

    def listed():
        pages = rsd.get_paginator("list_statements").paginate(StatementName=label, Status="ALL")
        return sorted(st["Id"] for page in pages for st in page["Statements"])

    seen = _wait_for(listed, lambda ids: again["Id"] in ids, f"statement {label} listed",
                     min(_SQL_DEADLINE_S, _wait_budget(ctx, 60)), 1.0)
    assert seen == [again["Id"]], (
        f"the refused batch must have left no statement behind: {len(seen)} statements carry the "
        f"batch's name, expected only the one that ran"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
