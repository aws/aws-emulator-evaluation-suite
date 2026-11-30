"""auto-commit-batch-keeps-statements-before-a-failure."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "auto-commit-batch-keeps-statements-before-a-failure"
GROUP = "transactions"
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


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch in AUTO_COMMIT mode commits each statement on its own, so rows inserted before a
    failing statement stay, while the same batch in TRANSACTION mode leaves no row at all."""
    rd = ctx.client("redshift-data")
    workgroup = _serverless_target(ctx)
    base = ctx.unique_name("sim2real_ac_").replace("-", "_")
    kept, undone, missing = f"{base}_auto", f"{base}_txn", f"{base}_absent"

    ctx.on_cleanup(lambda: _cancel_unfinished(rd, workgroup))
    setup_id = rd.batch_execute_statement(
        WorkgroupName=workgroup, Database=_DB,
        Sqls=[f"CREATE TABLE {kept} (n INT)", f"CREATE TABLE {undone} (n INT)"])["Id"]
    assert _UUID.fullmatch(setup_id), f"setup batch Id is not a UUID: {setup_id!r}"
    made = _settle(rd, setup_id)
    assert made["Status"] == "FINISHED", f"table setup ended {made['Status']!r}: {made.get('Error')!r}"

    outcomes = {}
    for mode, table in (("AUTO_COMMIT", kept), ("TRANSACTION", undone)):
        batch = rd.batch_execute_statement(
            WorkgroupName=workgroup, Database=_DB, ExecutionMode=mode,
            Sqls=[
                f"INSERT INTO {table} VALUES (1)",
                f"INSERT INTO {table} VALUES (2)",
                f"INSERT INTO {missing} VALUES (3)",
            ])
        assert _UUID.fullmatch(batch["Id"]), f"{mode} batch Id is not a UUID: {batch['Id']!r}"
        final = _settle(rd, batch["Id"])
        sub_ids = [s["Id"] for s in final["SubStatements"]]
        assert all(
            i.startswith(batch["Id"] + ":") and i.rsplit(":", 1)[1].isdigit() for i in sub_ids
        ), f"{mode} sub-statement Ids are not '<batch Id>:<n>': {sub_ids!r}"
        subs = sorted(final["SubStatements"], key=lambda s: int(s["Id"].rsplit(":", 1)[1]))
        outcomes[mode] = (final["Status"], [s["Status"] for s in subs])
        assert final["Status"] == "FAILED", f"{mode} batch ended {final['Status']!r}"
        assert subs[2]["Status"] == "FAILED", f"{mode} third statement ended {subs[2]['Status']!r}"
        assert "does not exist" in subs[2].get("Error", ""), (
            f"{mode} third statement error {subs[2].get('Error')!r}"
        )

    assert outcomes["AUTO_COMMIT"][1][:3] == ["FINISHED", "FINISHED", "FAILED"], outcomes

    def rows(table):
        sid = rd.execute_statement(
            WorkgroupName=workgroup, Database=_DB, Sql=f"SELECT n FROM {table} ORDER BY n")["Id"]
        assert _UUID.fullmatch(sid), f"SELECT statement Id is not a UUID: {sid!r}"
        read = _settle(rd, sid)
        assert read["Status"] == "FINISHED", f"reading {table} ended {read['Status']!r}"
        records = rd.get_statement_result(Id=sid)["Records"]
        return [r[0]["longValue"] for r in records]

    committed, rolled_back = rows(kept), rows(undone)
    assert committed == [1, 2], f"AUTO_COMMIT table holds {committed!r}"
    assert rolled_back == [], f"TRANSACTION table holds {rolled_back!r}"


_TERMINAL = {"FINISHED", "FAILED", "ABORTED"}
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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
