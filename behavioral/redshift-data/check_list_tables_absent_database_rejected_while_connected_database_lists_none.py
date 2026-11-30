"""list-tables-absent-database-rejected-while-connected-database-lists-none."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tables-absent-database-rejected-while-connected-database-lists-none"
GROUP = "catalogue-rejected"
SERVICES = ["redshift-data"]

_DATABASE = "catdb"
_ABSENT_DATABASE = "nodb_absent"
_BASE_RPU = 8
_AVAILABLE_DEADLINE_S = 900.0
_TEARDOWN_DEADLINE_S = 600.0
_SQL_DEADLINE_S = 240.0
_DONE = ("FINISHED", "FAILED", "ABORTED")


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


def _until(read, done, what, budget_s):
    """Read until ``done`` holds; raise naming ``what`` and the last read after ``budget_s``."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {seen!r}")
        time.sleep(2)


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
    ns = ctx.unique_name("sim2real-ltdb-ns-")
    wg = ctx.unique_name("sim2real-ltdb-wg-")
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
    sid = rd.execute_statement(WorkgroupName=wg, Database=_DATABASE, Sql=text)["Id"]
    final = _until(lambda: rd.describe_statement(Id=sid), lambda d: d["Status"] in _DONE,
                   f"statement {text!r} ending", _SQL_DEADLINE_S)
    assert final["Status"] == "FINISHED", (
        f"setup statement {text!r} ended {final['Status']!r}: {final.get('Error')!r}"
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListTables naming a database that does not exist is a 400 ValidationException carrying the
    engine's FATAL message, while the same Database read through an existing ConnectedDatabase is
    an empty listing; the real database still lists the table the check created.
    """
    wg = _warehouse(ctx)
    rd = ctx.client("redshift-data")
    table = ctx.unique_name("sim2real_ltdb_t_").replace("-", "_")
    absent = _ABSENT_DATABASE
    ctx.on_cleanup(lambda: _cancel_unfinished(rd, wg))
    _sql(rd, wg, f"create table {table} (k int)")

    listed = rd.list_tables(WorkgroupName=wg, Database=_DATABASE, TablePattern=table)["Tables"]
    assert listed == [{"name": table, "schema": "public", "type": "TABLE"}], (
        f"the created table must be listed in its own database, got {listed!r}"
    )

    got = _refusal(lambda: rd.list_tables(WorkgroupName=wg, Database=absent, TablePattern=table))
    assert got == ("ValidationException", 400, 'FATAL: database "nodb_absent" does not exist'), (
        f"ListTables on a database that does not exist answered {got!r}"
    )

    through = rd.list_tables(
        WorkgroupName=wg, Database=absent, ConnectedDatabase=_DATABASE, TablePattern=table,
    )["Tables"]
    assert through == [], (
        f"listing an absent database through an existing connection must be empty, got {through!r}"
    )

    same = rd.list_tables(
        WorkgroupName=wg, Database=_DATABASE, ConnectedDatabase=_DATABASE, TablePattern=table,
    )["Tables"]
    assert same == listed, (
        f"naming the database as its own connection must list the same table, got {same!r}"
    )

    pages = rd.get_paginator("list_databases").paginate(WorkgroupName=wg, Database=_DATABASE)
    databases = [name for page in pages for name in page["Databases"]]
    assert _DATABASE in databases and absent not in databases, (
        f"ListDatabases must hold {_DATABASE!r} and not the refused name, got {databases!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
