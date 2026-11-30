"""get-statement-result-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-statement-result-unissued-next-token-rejected"
GROUP = "data-plane"
SERVICES = ["redshift-data"]

DB = "dev"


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


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetStatementResult refuses a NextToken it never issued with a ValidationException,
    while the same statement's result still reads in full without a token.

    Reference: https://docs.aws.amazon.com/redshift-data/latest/APIReference/API_GetStatementResult.html
    """
    wg = _serverless_target(ctx)
    rd = ctx.client("redshift-data")
    ctx.on_cleanup(lambda: _cancel_unfinished(rd, wg))
    sid = _run_sql(rd, wg, "SELECT 7 AS n UNION ALL SELECT 8")

    control = rd.get_statement_result(Id=sid)
    got = sorted(r[0]["longValue"] for r in control["Records"])
    assert got == [7, 8], f"tokenless read returned {got!r}, expected [7, 8]"
    assert "NextToken" not in control, "a two-row result reported a further page"

    made_up = base64.b64encode(b"sim2real-unissued-page-2").decode()
    err = _refusal(lambda: rd.get_statement_result(Id=sid, NextToken=made_up))
    assert err == ("ValidationException", _BAD_TOKEN), f"made-up token answered {err!r}"

    again = sorted(r[0]["longValue"] for r in rd.get_statement_result(Id=sid)["Records"])
    assert again == [7, 8], f"tokenless read after the refusal returned {again!r}, expected [7, 8]"


_BAD_TOKEN = "Failed to process fetch result token."


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success fails, quoting the response."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _await(read, done, *, budget_s: float, pause_s: float, what: str):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value on timeout."""
    limit = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > limit:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _namespace_status(rss, name):
    try:
        return rss.get_namespace(namespaceName=name)["namespace"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _workgroup_status(rss, name):
    try:
        return rss.get_workgroup(workgroupName=name)["workgroup"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _drop_namespace(rss, name):
    """Delete the namespace once it settles; a ConflictException means an operation still runs on it."""
    pause = 2.0
    for attempt in range(8):
        status = _await(lambda: _namespace_status(rss, name), lambda s: s in ("AVAILABLE", "GONE"),
                        budget_s=300, pause_s=2, what="namespace settled")
        if status == "GONE":
            return
        try:
            rss.delete_namespace(namespaceName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    _await(lambda: _namespace_status(rss, name), lambda s: s == "GONE",
           budget_s=600, pause_s=2, what="namespace deletion")


def _drop_workgroup(rss, name):
    if _workgroup_status(rss, name) == "GONE":
        return
    try:
        rss.delete_workgroup(workgroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _await(lambda: _workgroup_status(rss, name), lambda s: s == "GONE",
           budget_s=600, pause_s=2, what="workgroup deletion")


def _serverless_target(ctx) -> str:
    """A fresh namespace and smallest-capacity workgroup; returns the workgroup name once AVAILABLE."""
    rss = ctx.client("redshift-serverless")
    ns = ctx.unique_name("sim2real-rdns-")
    wg = ctx.unique_name("sim2real-rdwg-")
    label = [{"key": "sim2real", "value": CHECK}]
    rss.create_namespace(namespaceName=ns, dbName=DB, tags=label)
    ctx.on_cleanup(lambda n=ns: _drop_namespace(rss, n))
    _await(lambda: _namespace_status(rss, ns), lambda s: s == "AVAILABLE",
           budget_s=300, pause_s=2, what="namespace AVAILABLE")
    rss.create_workgroup(workgroupName=wg, namespaceName=ns, baseCapacity=8,
                         subnetIds=ctx.network().subnet_ids, tags=label)
    ctx.on_cleanup(lambda n=wg: _drop_workgroup(rss, n))
    _await(lambda: _workgroup_status(rss, wg), lambda s: s == "AVAILABLE",
           budget_s=900, pause_s=2, what="workgroup AVAILABLE")
    return wg


def _run_sql(rd, wg, sql, **extra) -> str:
    """Submit ``sql`` and return its id once it FINISHED; any other end state fails with its error."""
    sid = rd.execute_statement(WorkgroupName=wg, Database=DB, Sql=sql, **extra)["Id"]
    final = _await(lambda: rd.describe_statement(Id=sid),
                   lambda d: d["Status"] in ("FINISHED", "FAILED", "ABORTED"),
                   budget_s=180, pause_s=1, what=f"end state of {sql[:40]!r}")
    assert final["Status"] == "FINISHED", (
        f"{sql[:60]!r} ended {final['Status']!r}, expected 'FINISHED': {final.get('Error')!r}")
    return sid


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
