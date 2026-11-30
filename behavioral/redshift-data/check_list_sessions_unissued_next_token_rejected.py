"""list-sessions-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sessions-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["redshift-data"]

_WORKGROUP_WAIT_S = 900.0
_STATEMENT_WAIT_S = 120.0
_DATABASE = "dev"
_FINAL = ("FINISHED", "FAILED", "ABORTED")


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


def _until(read, done, what, budget_s, pause_s=2.0):
    """Re-read until ``done`` holds; raise naming the last value once ``budget_s`` is spent."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(pause_s)


def _status_or_none(get, key):
    """The resource's status, or None once the service reports it not found."""
    try:
        return get()[key]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _retry_conflict(call):
    """Run ``call``, waiting out a ConflictException while the resource settles (bounded)."""
    pause = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return None
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    return None


def _serverless_target(ctx) -> str:
    """A namespace and an 8-RPU workgroup of the check's own, torn down after use."""
    rss = ctx.client("redshift-serverless")
    namespace = ctx.unique_name()
    workgroup = ctx.unique_name()

    rss.create_namespace(namespaceName=namespace, dbName=_DATABASE)

    def _drop_namespace(ns=namespace):
        _retry_conflict(lambda: rss.delete_namespace(namespaceName=ns))
        _until(lambda: _status_or_none(lambda: rss.get_namespace(namespaceName=ns), "namespace"),
               lambda s: s is None, f"namespace {ns} deletion", _WORKGROUP_WAIT_S, 5.0)

    ctx.on_cleanup(_drop_namespace)

    rss.create_workgroup(workgroupName=workgroup, namespaceName=namespace, baseCapacity=8,
                         subnetIds=ctx.network().subnet_ids)

    def _drop_workgroup(wg=workgroup):
        _retry_conflict(lambda: rss.delete_workgroup(workgroupName=wg))
        _until(lambda: _status_or_none(lambda: rss.get_workgroup(workgroupName=wg), "workgroup"),
               lambda s: s is None, f"workgroup {wg} deletion", _WORKGROUP_WAIT_S, 5.0)

    ctx.on_cleanup(_drop_workgroup)
    _until(lambda: _status_or_none(lambda: rss.get_workgroup(workgroupName=workgroup), "workgroup"),
           lambda s: s == "AVAILABLE", f"workgroup {workgroup} AVAILABLE", _WORKGROUP_WAIT_S, 5.0)
    return workgroup


def _run_sql(rd, workgroup, sql, **extra):
    """Run one statement on the workgroup and return its start response once it FINISHED."""
    started = rd.execute_statement(WorkgroupName=workgroup, Database=_DATABASE, Sql=sql, **extra)
    final = _until(lambda: rd.describe_statement(Id=started["Id"]), lambda d: d["Status"] in _FINAL,
                   f"statement {sql!r} reaching a final status", _STATEMENT_WAIT_S, 1.0)
    assert final["Status"] == "FINISHED", (
        f"{sql!r} ended {final['Status']!r} with error {final.get('Error')!r}, expected FINISHED"
    )
    return started


# A NextToken in the shape of an opaque page marker that ListSessions never handed out.
_UNISSUED = base64.b64encode(b'{"marker":"never-issued","position":3}').decode()


def _refusal(call):
    """(code, HTTP status, message) of the error ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message"))
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _all_session_ids(rd, workgroup):
    """Every session id ListSessions reports on ``workgroup``, following each NextToken."""
    ids, token = [], None
    for _ in range(20):
        extra = {"NextToken": token} if token else {}
        answer = rd.list_sessions(WorkgroupName=workgroup, **extra)
        ids += [s["SessionId"] for s in answer["Sessions"]]
        token = answer.get("NextToken")
        if not token:
            return ids
    raise AssertionError(f"ListSessions was still issuing tokens after 20 pages; ids so far {ids!r}")


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ListSessions resumes from the NextToken it issued and refuses one it never issued with
    ValidationException, so a forged page position cannot read another slice of the session list.

    Reference: https://docs.aws.amazon.com/redshift-data/latest/APIReference/API_ListSessions.html
    """
    rd = ctx.client("redshift-data")
    workgroup = _serverless_target(ctx)
    ctx.on_cleanup(lambda: _cancel_unfinished(rd, workgroup))
    opened = [
        _run_sql(rd, workgroup, "SELECT 1", SessionKeepAliveSeconds=600)["SessionId"]
        for _ in range(2)
    ]
    _until(lambda: _all_session_ids(rd, workgroup), lambda ids: set(opened) <= set(ids),
           "both opened sessions listed", 40.0)

    page = {"WorkgroupName": workgroup, "MaxResults": 1}
    first = rd.list_sessions(**page)
    first_ids = [s["SessionId"] for s in first["Sessions"]]
    assert len(first_ids) == 1 and first_ids[0] in opened, (
        f"MaxResults=1 listed {len(first_ids)} session(s), own={[i in opened for i in first_ids]}"
    )
    issued = first.get("NextToken")
    assert issued, f"a first page of one session out of two carried no NextToken: {first!r}"
    second_ids = [s["SessionId"] for s in rd.list_sessions(**page, NextToken=issued)["Sessions"]]
    assert second_ids and set(second_ids) == set(opened) - set(first_ids), (
        f"the issued token led to {len(second_ids)} session(s), not the other opened session"
    )

    got = _refusal(lambda: rd.list_sessions(**page, NextToken=_UNISSUED))
    want = ("ValidationException", 400, "Invalid token value")
    assert got == want, f"an unissued NextToken answered {got!r}, expected {want!r}"

    again = [s["SessionId"] for s in rd.list_sessions(**page, NextToken=issued)["Sessions"]]
    assert again == second_ids, "after the refusal the issued token no longer led to the same page"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
