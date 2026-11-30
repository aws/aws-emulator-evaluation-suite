"""get-statement-result-v2-long-poll-on-running-statement-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-statement-result-v2-long-poll-on-running-statement-rejected"
GROUP = "long-poll-rejected"
SERVICES = ["redshift-data"]

_DATABASE = "polldb"
_BASE_RPU = 8
_AVAILABLE_DEADLINE_S = 900.0
_TEARDOWN_DEADLINE_S = 600.0
_SQL_DEADLINE_S = 240.0
_DONE = ("FINISHED", "FAILED", "ABORTED")
_NO_RESULT = "Query does not have result. Please check query status with DescribeStatement."
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _refusal(call):
    """(code, HTTP status, message) of the ClientError ``call()`` raises; success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"].get("Message"),
        )
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _submit(rd, wg, text, **extra):
    """ExecuteStatement on the workgroup; its Id must be a lowercase UUID."""
    sid = rd.execute_statement(WorkgroupName=wg, Database=_DATABASE, Sql=text, **extra)["Id"]
    assert isinstance(sid, str) and _UUID.fullmatch(sid), (
        f"ExecuteStatement must return a lowercase UUID Id, got one of length {len(str(sid))}"
    )
    return sid


def _until(read, done, what, budget_s):
    """Read until ``done`` holds; raise naming ``what`` and the last read after ``budget_s``."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {seen!r}")
        time.sleep(1)


def _workgroup_absent(rss, name):
    try:
        rss.get_workgroup(workgroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_workgroup(rss, name):
    """Delete the workgroup and wait until it is gone, so its namespace can be deleted after it."""
    stop = time.monotonic() + _TEARDOWN_DEADLINE_S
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
        time.sleep(min(2 ** attempt, 20))
    _until(lambda: _workgroup_absent(rss, name), bool, f"workgroup {name} deletion",
           max(1.0, stop - time.monotonic()))


def _drop_namespace(rss, name):
    """Delete the namespace once no workgroup holds it; ConflictException means one still does."""
    for attempt in range(10):
        try:
            rss.delete_namespace(namespaceName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))


def _warehouse(ctx):
    """A namespace and the smallest workgroup over it, both deleted at the end."""
    rss = ctx.client("redshift-serverless")
    ns = ctx.unique_name("sim2real-lp-ns-")
    wg = ctx.unique_name("sim2real-lp-wg-")
    label = [{"key": "sim2real", "value": CHECK}]
    rss.create_namespace(namespaceName=ns, dbName=_DATABASE, tags=label)
    ctx.on_cleanup(lambda: _drop_namespace(rss, ns))
    rss.create_workgroup(
        workgroupName=wg, namespaceName=ns, baseCapacity=_BASE_RPU, publiclyAccessible=False,
        subnetIds=ctx.network().subnet_ids, tags=label,
    )
    ctx.on_cleanup(lambda: _drop_workgroup(rss, wg))
    _until(lambda: rss.get_workgroup(workgroupName=wg)["workgroup"]["status"],
           lambda s: s == "AVAILABLE", f"workgroup {wg} becoming AVAILABLE", _AVAILABLE_DEADLINE_S)
    return wg


def _sql(rd, wg, text):
    sid = _submit(rd, wg, text)
    final = _until(lambda: rd.describe_statement(Id=sid), lambda d: d["Status"] in _DONE,
                   f"statement {text!r} ending", _SQL_DEADLINE_S)
    assert final["Status"] == "FINISHED", (
        f"setup statement {text!r} ended {final['Status']!r}: {final.get('Error')!r}"
    )


def _stop_if_running(rd, sid):
    """Cancel the statement unless it has already ended, then wait for its terminal state."""
    if rd.describe_statement(Id=sid)["Status"] not in _DONE:
        rd.cancel_statement(Id=sid)
    _until(lambda: rd.describe_statement(Id=sid)["Status"], lambda s: s in _DONE,
           f"statement {sid} ending", _SQL_DEADLINE_S)


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetStatementResultV2 with WaitTimeSeconds returns a finished CSV query's rows, but on a query
    still running when the wait ends it is a ResourceNotFoundException, and that query keeps
    running until it is cancelled, then ends ABORTED with no result set.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/data-api-calling-considerations-long-polling.html
    """
    wg = _warehouse(ctx)
    rd = ctx.client("redshift-data")
    table = ctx.unique_name("sim2real_lp_t_").replace("-", "_")
    ctx.on_cleanup(lambda: _cancel_unfinished(rd, wg))
    _sql(rd, wg, f"create table {table} (v int)")
    _sql(rd, wg, f"insert into {table} values (1),(2),(3),(4),(5),(6),(7),(8),(9),(10)")
    for _ in range(6):
        _sql(rd, wg, f"insert into {table} select v from {table}")

    quick = _submit(rd, wg, f"select count(*) as rows_held, max(v) as peak from {table}",
                    ResultFormat="CSV")
    finished = _until(lambda: rd.describe_statement(Id=quick), lambda d: d["Status"] in _DONE,
                      f"statement {quick} ending", _SQL_DEADLINE_S)
    assert finished["Status"] == "FINISHED", (
        f"the count query ended {finished['Status']!r}: {finished.get('Error')!r}"
    )
    held = rd.get_statement_result_v2(Id=quick, WaitTimeSeconds=30)
    csv = "".join(r["CSVRecords"] for r in held["Records"])
    assert csv == "rows_held,peak\r\n640,10\r\n", (
        f"the long poll on a finished query must return its rows, got {csv!r}"
    )

    five_way = f"select count(*) from {table} p, {table} q, {table} r, {table} s, {table} t"
    slow = _submit(rd, wg, five_way, ResultFormat="CSV")
    ctx.on_cleanup(lambda sid=slow: _stop_if_running(rd, sid))
    _until(lambda: rd.describe_statement(Id=slow)["Status"], lambda s: s in ("STARTED",) + _DONE,
           f"statement {slow} starting", _SQL_DEADLINE_S)

    got = _refusal(lambda: rd.get_statement_result_v2(Id=slow, WaitTimeSeconds=2))
    assert got == ("ResourceNotFoundException", 400, _NO_RESULT), (
        f"a long poll that ends before the 640^5-row query does answered {got!r}"
    )
    still = rd.describe_statement(Id=slow)
    assert still["Status"] == "STARTED", (
        f"the query must still be running after the refused long poll, got {still['Status']!r}"
    )

    rd.cancel_statement(Id=slow)
    ended = _until(lambda: rd.describe_statement(Id=slow), lambda d: d["Status"] in _DONE,
                   f"statement {slow} ending after its cancel", _SQL_DEADLINE_S)
    assert ended["Status"] == "ABORTED" and ended["HasResultSet"] is False, (
        f"the cancelled query must end ABORTED with no result set, got {ended['Status']!r} "
        f"HasResultSet={ended.get('HasResultSet')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
