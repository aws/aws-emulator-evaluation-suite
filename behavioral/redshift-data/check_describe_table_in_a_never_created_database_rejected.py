"""describe-table-in-a-never-created-database-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-table-in-a-never-created-database-rejected"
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
    namespace = ctx.unique_name("sim2real-rsd-dtns-")
    workgroup = ctx.unique_name("sim2real-rsd-dtwg-")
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


def _columns(rsd, workgroup, database, table):
    """[(name, typeName)] of every column DescribeTable reports for public.table."""
    cols, token = [], None
    while True:
        page = rsd.describe_table(WorkgroupName=workgroup, Database=database, Schema="public",
                                  Table=table, **({"NextToken": token} if token else {}))
        cols.extend((c["name"], c["typeName"]) for c in page.get("ColumnList", []))
        token = page.get("NextToken")
        if not token:
            return cols


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DescribeTable reports the columns of a table the SQL created, and the same request naming a
    database the workgroup never created is refused with the engine's FATAL does-not-exist message.
    """
    workgroup = _warehouse(ctx)
    rsd = ctx.client("redshift-data")
    # Redshift folds unquoted identifiers to lower case, and the refusal quotes the folded name.
    missing = ctx.unique_name("sim2real_dtdb_").lower().replace("-", "_")
    table = ctx.unique_name("sim2real_dtt_").lower().replace("-", "_")

    _sql_finished(rsd, workgroup,
                  f"create table public.{table}(sku varchar(12), qty integer, price numeric(9,2))")
    described = _columns(rsd, workgroup, _HOME_DB, table)
    assert sorted(name for name, _ in described) == ["price", "qty", "sku"], (
        f"DescribeTable must report exactly the created columns, got {described!r}"
    )
    assert dict(described) == {"sku": "varchar", "qty": "int4", "price": "numeric"}, (
        f"DescribeTable must report each column's engine type, got {described!r}"
    )

    refused = _refusal(lambda: rsd.describe_table(
        WorkgroupName=workgroup, Database=missing, Schema="public", Table=table))
    assert refused == (
        "ValidationException", 400, f'FATAL: database "{missing}" does not exist'
    ), f"DescribeTable in a never-created database answered {refused!r}"

    again = _columns(rsd, workgroup, _HOME_DB, table)
    assert sorted(again) == sorted(described), (
        f"the refused request must leave the home table as it was, now {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
