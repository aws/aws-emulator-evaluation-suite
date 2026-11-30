"""list-tables-reflects-created-and-dropped-relations."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tables-reflects-created-and-dropped-relations"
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


def _listed(rd, workgroup, schema):
    """(name, type, schema) rows and page sizes of the ListTables walk of ``schema``, one per page."""
    rows, sizes, token = [], [], None
    for _ in range(20):
        extra = {"NextToken": token} if token else {}
        answer = rd.list_tables(WorkgroupName=workgroup, Database=_DATABASE, SchemaPattern=schema,
                                MaxResults=1, **extra)
        rows += [(t["name"], t.get("type"), t.get("schema")) for t in answer["Tables"]]
        sizes.append(len(answer["Tables"]))
        token = answer.get("NextToken")
        if not token:
            return rows, sizes
    raise AssertionError(f"ListTables still issued a NextToken after 20 pages; rows {rows!r}")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Tables and a view created by SQL each appear once, with their type, in the paged ListTables
    walk of their schema, and a dropped table leaves it while the others stay.

    Reference: https://docs.aws.amazon.com/redshift-data/latest/APIReference/API_ListTables.html
    """
    rd = ctx.client("redshift-data")
    workgroup = _serverless_target(ctx)
    schema = ctx.unique_name("tabs_")
    ctx.on_cleanup(lambda: _cancel_unfinished(rd, workgroup))
    _run_sql(rd, workgroup, f"CREATE SCHEMA {schema}")
    _run_sql(rd, workgroup, f"CREATE TABLE {schema}.orders (id INT, total DECIMAL(9,2))")
    _run_sql(rd, workgroup, f"CREATE TABLE {schema}.scratch (note VARCHAR(16))")
    _run_sql(rd, workgroup, f"CREATE VIEW {schema}.big_orders AS SELECT id FROM {schema}.orders"
                            " WHERE total > 100")

    want = {("orders", "TABLE", schema), ("scratch", "TABLE", schema),
            ("big_orders", "VIEW", schema)}
    rows, sizes = _until(lambda: _listed(rd, workgroup, schema),
                         lambda w: {r[0] for r in w[0]} >= {r[0] for r in want},
                         "the created relations listed", 40.0)
    assert all(n <= 1 for n in sizes) and len(sizes) > 1, (
        f"a MaxResults=1 walk of three relations returned pages of {sizes!r}"
    )
    assert len(rows) == len(set(rows)), f"the paged walk repeated a relation: {rows!r}"
    assert set(rows) == want, f"ListTables listed {sorted(rows)!r}, expected {sorted(want)!r}"

    _run_sql(rd, workgroup, f"DROP TABLE {schema}.scratch")
    after, _ = _until(lambda: _listed(rd, workgroup, schema),
                      lambda w: "scratch" not in {r[0] for r in w[0]},
                      "the dropped table leaving the listing", 40.0)
    assert set(after) == want - {("scratch", "TABLE", schema)}, (
        f"after the drop ListTables listed {sorted(after)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
