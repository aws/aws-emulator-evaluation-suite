"""athena-ddl-real-column-rejected-and-no-glue-table-while-float-registers."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "athena-ddl-real-column-rejected-and-no-glue-table-while-float-registers"
GROUP = "catalog-types"
SERVICES = ["athena", "glue"]


def _db_name(ctx) -> str:
    return ctx.unique_name("sim2real_xsvc_ddl_").replace("-", "_")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _purge(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        listed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if listed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": listed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _remove_workgroup(athena, workgroup: str) -> None:
    """Delete ``workgroup``; only Athena's not-found answer to a read counts as already gone."""
    try:
        athena.get_work_group(WorkGroup=workgroup)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "InvalidRequestException" and "not found" in err["Message"].lower():
            return
        raise
    athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)


def _execute(ctx, athena, workgroup: str, db: str, statement: str) -> dict:
    """Submit ``statement`` and return its QueryExecution once terminal."""
    qid = athena.start_query_execution(
        QueryString=statement, WorkGroup=workgroup,
        QueryExecutionContext={"Catalog": "AwsDataCatalog", "Database": db},
    )["QueryExecutionId"]
    left = ctx.time_left()
    limit = time.monotonic() + (min(180.0, left - 20) if left else 180.0)
    while True:
        qe = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if qe["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return qe
        if time.monotonic() > limit:
            raise AssertionError(f"{statement!r} stayed {qe['Status']['State']!r} to its limit")
        time.sleep(1)


def _glue_error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises too."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected Glue to refuse the read, it returned {got!r}")


def _ddl(table: str, col_type: str, location: str) -> str:
    return (f"CREATE EXTERNAL TABLE {table} (reading {col_type}) "
            f"ROW FORMAT DELIMITED FIELDS TERMINATED BY ',' LOCATION '{location}'")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Athena DDL takes Hive type names: CREATE TABLE with a REAL column fails and registers no
    Glue table, while the same statement with FLOAT creates a Glue column of type float."""
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    athena = ctx.client("athena")

    bucket = ctx.unique_name("sim2real-xsvc-ddl-")
    req = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_teardown(lambda b=bucket: _purge(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-xsvc-ddl-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/q/"},
                       "EnforceWorkGroupConfiguration": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda w=workgroup: _remove_workgroup(athena, w))

    db = _db_name(ctx)
    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda d=db: glue.delete_database(Name=d), "EntityNotFoundException"))
    # Registered before either statement, so a wrongly accepted REAL table is removed too.
    for name in ("gauge_real", "gauge_float"):
        ctx.on_cleanup(_teardown(lambda d=db, t=name: glue.delete_table(DatabaseName=d, Name=t),
                                 "EntityNotFoundException"))

    refused = _execute(ctx, athena, workgroup, db,
                       _ddl("gauge_real", "real", f"s3://{bucket}/real/"))
    assert refused["Status"]["State"] == "FAILED", (
        f"CREATE TABLE with a REAL column ended {refused['Status']['State']!r}, expected FAILED"
    )
    err = refused["Status"].get("AthenaError", {})
    assert (err.get("ErrorCategory"), err.get("ErrorType")) == (2, 1006), (
        f"the REAL column DDL failed with {err!r}, expected user error category 2, type 1006"
    )
    got = _glue_error(lambda: glue.get_table(DatabaseName=db, Name="gauge_real"))
    assert got == ("EntityNotFoundException", "Entity Not Found"), (
        f"Glue answered {got!r} for the table the refused DDL named"
    )

    accepted = _execute(ctx, athena, workgroup, db,
                        _ddl("gauge_float", "float", f"s3://{bucket}/float/"))
    assert accepted["Status"]["State"] == "SUCCEEDED", (
        f"CREATE TABLE with a FLOAT column ended {accepted['Status']['State']!r}: "
        f"{accepted['Status'].get('AthenaError')!r}"
    )
    table = glue.get_table(DatabaseName=db, Name="gauge_float")["Table"]
    cols = [(c["Name"], c["Type"]) for c in table["StorageDescriptor"]["Columns"]]
    assert cols == [("reading", "float")], f"Glue registered columns {cols!r}, expected reading float"
    assert table["StorageDescriptor"]["Location"] == f"s3://{bucket}/float", (
        f"Glue registered location {table['StorageDescriptor']['Location']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
