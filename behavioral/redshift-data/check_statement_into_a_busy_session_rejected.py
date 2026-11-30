"""statement-into-a-busy-session-rejected."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "statement-into-a-busy-session-rejected"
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
    """A session runs one query at a time: a second statement sent into a session whose query is
    still running is refused and never recorded, and the same call succeeds once the query ends.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/data-api.html
    """
    rd = ctx.client("redshift-data")
    workgroup = _serverless_target(ctx)
    table = ctx.unique_name("sim2real_busy_").replace("-", "_")

    ctx.on_cleanup(lambda: _cancel_unfinished(rd, workgroup))
    create_id = rd.execute_statement(
        WorkgroupName=workgroup, Database=_DB, Sql=f"CREATE TABLE {table} (n INT)")["Id"]
    _uuid(create_id, "CREATE TABLE Id")
    made = _settle(rd, create_id)
    assert made["Status"] == "FINISHED", f"CREATE TABLE ended {made['Status']!r}: {made.get('Error')!r}"

    # A second session holds an exclusive lock, so a read of the table in the probed
    # session cannot finish until that lock is released.
    holder = rd.execute_statement(
        WorkgroupName=workgroup, Database=_DB, SessionKeepAliveSeconds=600,
        Sql=f"BEGIN; LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE;")
    _uuid(holder["Id"], "lock holder Id")
    _uuid(holder["SessionId"], "lock holder SessionId")
    locked = _settle(rd, holder["Id"])
    assert locked["Status"] == "FINISHED", f"lock holder ended {locked['Status']!r}: {locked.get('Error')!r}"

    opener = rd.execute_statement(
        WorkgroupName=workgroup, Database=_DB, SessionKeepAliveSeconds=600, Sql="SELECT 7")
    session = _uuid(opener["SessionId"], "opener SessionId")
    _uuid(opener["Id"], "opener Id")
    opened = _settle(rd, opener["Id"])
    assert opened["Status"] == "FINISHED", f"session opener ended {opened['Status']!r}"

    waiting = rd.execute_statement(SessionId=session, Sql=f"SELECT COUNT(*) FROM {table}")
    _uuid(waiting["Id"], "blocked read Id")

    refused_name = ctx.unique_name("sim2real-busy-refused-")
    try:
        accepted = rd.execute_statement(SessionId=session, Sql="SELECT 8", StatementName=refused_name)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"a statement sent into a busy session was accepted: {accepted!r}")
    assert got == ("ValidationException", "Session is not available"), got

    # Releasing the lock lets the waiting read finish, which frees the session.
    release = rd.execute_statement(SessionId=holder["SessionId"], Sql="ROLLBACK;")
    _uuid(release["Id"], "ROLLBACK Id")
    released = _settle(rd, release["Id"])
    assert released["Status"] == "FINISHED", f"ROLLBACK ended {released['Status']!r}"
    finished = _settle(rd, waiting["Id"])
    assert finished["Status"] == "FINISHED", f"the waiting read ended {finished['Status']!r}"
    counted = rd.get_statement_result(Id=waiting["Id"])["Records"]
    assert counted == [[{"longValue": 0}]], f"the empty table counted {counted!r}"

    control_name = ctx.unique_name("sim2real-busy-control-")
    control = rd.execute_statement(SessionId=session, Sql="SELECT 8", StatementName=control_name)
    assert control["SessionId"] == session, f"the control ran in {control.get('SessionId')!r}"
    _uuid(control["Id"], "control Id")
    done = _settle(rd, control["Id"])
    assert done["Status"] == "FINISHED", f"the control ended {done['Status']!r}: {done.get('Error')!r}"
    rows = rd.get_statement_result(Id=control["Id"])["Records"]
    assert rows == [[{"longValue": 8}]], f"the control returned {rows!r}"

    listed = _wait_for(
        lambda: _named(rd, control_name), lambda ids: bool(ids), budget_s=120,
        what="the control statement listed")
    assert listed == [control["Id"]], f"ListStatements by the control's name gave {listed!r}"
    assert _named(rd, refused_name) == [], "the refused statement was recorded under its name"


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
