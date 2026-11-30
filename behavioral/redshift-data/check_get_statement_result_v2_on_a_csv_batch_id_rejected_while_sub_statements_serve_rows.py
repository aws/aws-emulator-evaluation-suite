"""get-statement-result-v2-on-a-csv-batch-id-rejected-while-sub-statements-serve-rows."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-statement-result-v2-on-a-csv-batch-id-rejected-while-sub-statements-serve-rows"
GROUP = "result-v2-rejected"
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
    ns = ctx.unique_name("sim2real-rsd-v2-ns-")
    wg = ctx.unique_name("sim2real-rsd-v2-wg-")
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
    """GetStatementResultV2 refuses a CSV batch's own id, which holds no result of its own, and
    serves each sub-statement id's CSV rows.
    """
    wg = _warehouse(ctx)
    rsd = ctx.client("redshift-data")
    ctx.on_cleanup(lambda: _cancel_unfinished(rsd, wg))
    sent = rsd.batch_execute_statement(
        WorkgroupName=wg, Database=_DB, ResultFormat="CSV",
        Sqls=["select 7 as seven", "select 'x' || 'y' as joined"],
    )
    batch = _settled(rsd, sent["Id"], ctx)
    assert batch["Status"] == "FINISHED", (
        f"the CSV batch ended {batch['Status']!r}: {batch.get('Error')!r}"
    )

    refused = _refusal(lambda: rsd.get_statement_result_v2(Id=sent["Id"]))
    assert refused == (
        "ValidationException",
        "BatchExecuteStatement result can only be retrieved with sub-statement id.",
    ), (
        f"GetStatementResultV2 on the batch's own id must be refused, got {refused!r}"
    )

    second = rsd.get_statement_result_v2(Id=f"{sent['Id']}:2")
    assert second["ResultFormat"] == "csv", (
        f"sub-statement 2 reported {second.get('ResultFormat')!r}"
    )
    rows = [r["CSVRecords"] for r in second["Records"]]
    assert rows == ["joined\r\nxy\r\n"], (
        f"sub-statement 2's CSV must be its header and row, CRLF-terminated, got {rows!r}"
    )
    first = rsd.get_statement_result_v2(Id=f"{sent['Id']}:1")
    rows = [r["CSVRecords"] for r in first["Records"]]
    assert rows == ["seven\r\n7\r\n"], (
        f"sub-statement 1's CSV must be its header and row, CRLF-terminated, got {rows!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
