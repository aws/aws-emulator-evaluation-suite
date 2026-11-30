"""list-schemas-on-a-never-created-database-rejected-until-created."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-schemas-on-a-never-created-database-rejected-until-created"
GROUP = "absent-database-rejected"
SERVICES = ["redshift-data"]

_HOME_DB = "ledgerhome"
_RPU = 8
_WG_BUDGET_S = 600.0
_SQL_BUDGET_S = 240.0


def _refusal(call):
    """(code, HTTP status, message) of the ClientError call() raises; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Message"],
        )
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until(read, done, what, budget_s):
    """read() until done(value) holds; fail naming the last value once budget_s is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last saw {value!r}")
        time.sleep(2)


def _workgroup_absent(rss, name):
    try:
        rss.get_workgroup(workgroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _remove_workgroup(rss, name):
    """Delete the workgroup, waiting through ConflictException, then until it reads as gone."""
    deadline = time.monotonic() + _WG_BUDGET_S
    while True:
        try:
            rss.delete_workgroup(workgroupName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    _until(lambda: _workgroup_absent(rss, name), bool, f"workgroup {name} gone",
           max(1.0, deadline - time.monotonic()))


def _remove_namespace(rss, name):
    """Delete the namespace once no workgroup holds it; only not-found counts as gone."""
    deadline = time.monotonic() + 150.0
    while True:
        try:
            rss.delete_namespace(namespaceName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or time.monotonic() > deadline:
                raise
            time.sleep(2)


def _warehouse(ctx):
    """A fresh serverless namespace and workgroup at the smallest base capacity."""
    rss = ctx.client("redshift-serverless")
    namespace = ctx.unique_name("sim2real-rsd-lsns-")
    workgroup = ctx.unique_name("sim2real-rsd-lswg-")
    rss.create_namespace(
        namespaceName=namespace, dbName=_HOME_DB, adminUsername="warehouseowner",
        adminUserPassword="Zq9" + ctx.unique_name("pw"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_namespace(rss, namespace))
    rss.create_workgroup(
        workgroupName=workgroup, namespaceName=namespace, baseCapacity=_RPU,
        publiclyAccessible=False, subnetIds=ctx.network().subnet_ids,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_workgroup(rss, workgroup))
    _until(lambda: rss.get_workgroup(workgroupName=workgroup)["workgroup"]["status"],
           lambda s: s == "AVAILABLE", f"workgroup {workgroup} AVAILABLE", _WG_BUDGET_S)
    return workgroup


def _sql_finished(rsd, workgroup, sql):
    """Run sql in the home database and require it to FINISH."""
    sid = rsd.execute_statement(WorkgroupName=workgroup, Database=_HOME_DB, Sql=sql)["Id"]
    final = _until(lambda: rsd.describe_statement(Id=sid),
                   lambda d: d["Status"] in ("FINISHED", "FAILED", "ABORTED"),
                   f"statement for {sql!r} terminal", _SQL_BUDGET_S)
    assert final["Status"] == "FINISHED", (
        f"{sql!r} ended {final['Status']!r} with error {final.get('Error')!r}"
    )


def _schemas(rsd, workgroup, database):
    names, token = [], None
    while True:
        page = rsd.list_schemas(WorkgroupName=workgroup, Database=database,
                                **({"NextToken": token} if token else {}))
        names.extend(page.get("Schemas", []))
        token = page.get("NextToken")
        if not token:
            return names


def _databases(rsd, workgroup):
    names, token = [], None
    while True:
        page = rsd.list_databases(WorkgroupName=workgroup, Database=_HOME_DB,
                                  **({"NextToken": token} if token else {}))
        names.extend(page.get("Databases", []))
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListSchemas naming a database the workgroup never created is refused with the engine's
    FATAL does-not-exist message, and the same call lists that database's schemas once
    CREATE DATABASE has run.
    """
    workgroup = _warehouse(ctx)
    rsd = ctx.client("redshift-data")
    # Redshift folds unquoted identifiers to lower case, and the refusal quotes the folded name.
    missing = ctx.unique_name("sim2real_lsdb_").lower().replace("-", "_")

    home = _schemas(rsd, workgroup, _HOME_DB)
    assert "public" in home, f"the home database must list a public schema, listed {home!r}"

    refused = _refusal(lambda: rsd.list_schemas(WorkgroupName=workgroup, Database=missing))
    assert refused == (
        "ValidationException", 400, f'FATAL: database "{missing}" does not exist'
    ), f"ListSchemas on a never-created database answered {refused!r}"

    before = _databases(rsd, workgroup)
    assert _HOME_DB in before and missing not in before, (
        f"the database list must hold the home database and not the refused one, got {before!r}"
    )

    _sql_finished(rsd, workgroup, f"create database {missing}")

    listed = _until(lambda: _databases(rsd, workgroup), lambda names: missing in names,
                    f"database {missing} listed", 60.0)
    assert _HOME_DB in listed, f"the home database left the list after CREATE: {listed!r}"

    created = _schemas(rsd, workgroup, missing)
    assert "public" in created and "information_schema" in created, (
        f"a newly created database must list public and information_schema, listed {created!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
