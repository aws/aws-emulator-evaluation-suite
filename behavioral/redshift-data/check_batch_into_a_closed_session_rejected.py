"""batch-into-a-closed-session-rejected."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "batch-into-a-closed-session-rejected"
GROUP = "sessions"
SERVICES = ["redshift-data"]

_DB = "dev"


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


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A session idle past its SessionKeepAliveSeconds is listed CLOSED, and a batch sent into it is
    refused and never recorded, while a batch into a session still kept alive runs in that session.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/data-api.html
    """
    rd = ctx.client("redshift-data")
    workgroup = _serverless_target(ctx)

    ctx.on_cleanup(lambda: _cancel_unfinished(rd, workgroup))
    short = rd.batch_execute_statement(
        WorkgroupName=workgroup, Database=_DB, SessionKeepAliveSeconds=1, Sqls=["SELECT 1"])
    lapsed = _uuid(short["SessionId"], "short-lived SessionId")
    _uuid(short["Id"], "short-lived batch Id")
    first = _settle(rd, short["Id"])
    assert first["Status"] == "FINISHED", f"the short-lived batch ended {first['Status']!r}"

    long = rd.batch_execute_statement(
        WorkgroupName=workgroup, Database=_DB, SessionKeepAliveSeconds=600,
        Sqls=["CREATE TEMP TABLE kept_rows (n INT)", "INSERT INTO kept_rows VALUES (5)"])
    alive = _uuid(long["SessionId"], "kept-alive SessionId")
    _uuid(long["Id"], "kept-alive batch Id")
    second = _settle(rd, long["Id"])
    assert second["Status"] == "FINISHED", f"the kept-alive batch ended {second['Status']!r}"
    assert alive != lapsed, "two batches opened without SessionId shared one session"

    _wait_for(lambda: _closed_ids(rd, workgroup), lambda ids: lapsed in ids, budget_s=300,
              what="the one-second session listed CLOSED")

    refused_name = ctx.unique_name("sim2real-closed-refused-")
    try:
        accepted = rd.batch_execute_statement(
            SessionId=lapsed, Sqls=["SELECT 2"], StatementName=refused_name)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"a batch sent into a closed session was accepted: {accepted!r}")
    assert got == ("ValidationException", "Session is not available"), got

    control_name = ctx.unique_name("sim2real-closed-control-")
    control = rd.batch_execute_statement(
        SessionId=alive, Sqls=["SELECT n FROM kept_rows"], StatementName=control_name)
    assert control["SessionId"] == alive, f"the control ran in {control.get('SessionId')!r}"
    _uuid(control["Id"], "control batch Id")
    done = _settle(rd, control["Id"])
    assert done["Status"] == "FINISHED", f"the control ended {done['Status']!r}: {done.get('Error')!r}"
    rows = rd.get_statement_result(Id=done["SubStatements"][0]["Id"])["Records"]
    assert rows == [[{"longValue": 5}]], f"the session's temp table read back {rows!r}"

    listed = _wait_for(
        lambda: _named(rd, control_name), lambda ids: bool(ids), budget_s=120,
        what="the control batch listed")
    assert listed == [control["Id"]], f"ListStatements by the control's name gave {listed!r}"
    assert _named(rd, refused_name) == [], "the refused batch was recorded under its name"


def _closed_ids(rd, workgroup):
    """Ids of the CLOSED sessions this caller opened on ``workgroup``."""
    ids = set()
    for page in rd.get_paginator("list_sessions").paginate(WorkgroupName=workgroup, Status="CLOSED"):
        ids.update(s["SessionId"] for s in page["Sessions"])
    return ids


def _named(rd, name):
    """Ids of every statement this caller ran under ``name``."""
    ids = []
    for page in rd.get_paginator("list_statements").paginate(StatementName=name, Status="ALL"):
        ids.extend(s["Id"] for s in page["Statements"])
    return ids


_TERMINAL = {"FINISHED", "FAILED", "ABORTED"}
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _uuid(value, what):
    """Return ``value`` after asserting it is a lowercase UUID."""
    assert isinstance(value, str) and _UUID.fullmatch(value), f"{what} is not a UUID: {value!r}"
    return value


def _wait_for(read, done, *, budget_s, what):
    """Re-read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _teardown(undo, *not_found):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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
    _wait_for(lambda: _namespace_status(rss, name), lambda s: s in ("AVAILABLE", "GONE"),
              budget_s=600, what=f"namespace {name} settled")
    rss.delete_namespace(namespaceName=name)
    _wait_for(lambda: _namespace_status(rss, name), lambda s: s == "GONE",
              budget_s=600, what=f"namespace {name} deleted")


def _drop_workgroup(rss, name):
    _wait_for(lambda: _workgroup_status(rss, name), lambda s: s in ("AVAILABLE", "GONE"),
              budget_s=900, what=f"workgroup {name} settled")
    rss.delete_workgroup(workgroupName=name)
    _wait_for(lambda: _workgroup_status(rss, name), lambda s: s == "GONE",
              budget_s=900, what=f"workgroup {name} deleted")


def _serverless_target(ctx):
    """A fresh namespace and the smallest workgroup on it, both removed at the end."""
    rss = ctx.client("redshift-serverless")
    namespace = ctx.unique_name("sim2real-rsd-ns-")
    workgroup = ctx.unique_name("sim2real-rsd-wg-")
    label = [{"key": "sim2real", "value": CHECK}]
    rss.create_namespace(namespaceName=namespace, dbName=_DB, tags=label)
    ctx.on_cleanup(_teardown(lambda: _drop_namespace(rss, namespace), "ResourceNotFoundException"))
    _wait_for(lambda: _namespace_status(rss, namespace), lambda s: s == "AVAILABLE",
              budget_s=300, what=f"namespace {namespace} AVAILABLE")
    rss.create_workgroup(
        workgroupName=workgroup,
        namespaceName=namespace,
        baseCapacity=8,
        subnetIds=ctx.network().subnet_ids,
        publiclyAccessible=False,
        tags=label,
    )
    ctx.on_cleanup(_teardown(lambda: _drop_workgroup(rss, workgroup), "ResourceNotFoundException"))
    _wait_for(lambda: _workgroup_status(rss, workgroup), lambda s: s == "AVAILABLE",
              budget_s=1200, what=f"workgroup {workgroup} AVAILABLE")
    return workgroup


def _settle(rd, statement_id):
    """The statement's description once it reaches a terminal status."""
    return _wait_for(lambda: rd.describe_statement(Id=statement_id),
                     lambda d: d["Status"] in _TERMINAL, budget_s=300,
                     what=f"statement {statement_id} terminal")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
