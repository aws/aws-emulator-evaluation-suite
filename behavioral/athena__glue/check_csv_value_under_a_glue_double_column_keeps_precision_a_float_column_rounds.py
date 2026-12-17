"""csv-value-under-a-glue-double-column-keeps-precision-a-float-column-rounds."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "csv-value-under-a-glue-double-column-keeps-precision-a-float-column-rounds"
GROUP = "catalog-types"
SERVICES = ["athena", "glue"]

# One text value read twice, once through each column type.
_LINE = "0.1,0.1,16777217,16777217\n"


def _name(ctx, prefix: str) -> str:
    return ctx.unique_name(prefix).replace("-", "_")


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


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _retire_workgroup(athena, workgroup: str) -> None:
    """Delete ``workgroup``; only Athena's not-found answer to a read counts as already gone."""
    try:
        athena.get_work_group(WorkGroup=workgroup)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "InvalidRequestException" and "not found" in err["Message"].lower():
            return
        raise
    athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)


def _finished(ctx, athena, workgroup: str, db: str, sql: str) -> dict:
    """The QueryExecution of ``sql`` once it reaches a terminal state."""
    qid = athena.start_query_execution(
        QueryString=sql, WorkGroup=workgroup,
        QueryExecutionContext={"Catalog": "AwsDataCatalog", "Database": db},
    )["QueryExecutionId"]
    left = ctx.time_left()
    stop = time.monotonic() + (min(180.0, left - 20) if left else 180.0)
    while True:
        qe = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if qe["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return qe
        if time.monotonic() > stop:
            raise AssertionError(f"{sql!r} did not finish; last state {qe['Status']['State']!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A CSV value read through a Glue column typed double keeps 64-bit precision, while the same
    text under a float column is rounded to a 32-bit real."""
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    athena = ctx.client("athena")

    bucket = ctx.unique_name("sim2real-xsvc-fp-")
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_teardown(lambda b=bucket: _remove_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="csv/values.csv", Body=_LINE.encode())

    workgroup = ctx.unique_name("sim2real-xsvc-fp-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/res/"},
                       "EnforceWorkGroupConfiguration": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda w=workgroup: _retire_workgroup(athena, w))

    db = _name(ctx, "sim2real_xsvc_fp_")
    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda d=db: glue.delete_database(Name=d), "EntityNotFoundException"))
    glue.create_table(DatabaseName=db, TableInput={
        "Name": "readings",
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv"},
        "StorageDescriptor": {
            "Columns": [{"Name": "dcol", "Type": "double"}, {"Name": "fcol", "Type": "float"},
                        {"Name": "dbig", "Type": "double"}, {"Name": "fbig", "Type": "float"}],
            "Location": f"s3://{bucket}/csv/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {
                "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                "Parameters": {"field.delim": ","},
            },
        },
    })
    ctx.on_cleanup(_teardown(lambda d=db: glue.delete_table(DatabaseName=d, Name="readings"),
                             "EntityNotFoundException"))

    sql = ("SELECT typeof(dcol), typeof(fcol), dcol = 0.1, CAST(fcol AS double) = 0.1, "
           "CAST(dbig AS bigint), CAST(fbig AS bigint) FROM readings")
    qe = _finished(ctx, athena, workgroup, db, sql)
    assert qe["Status"]["State"] == "SUCCEEDED", (
        f"the typed read ended {qe['Status']['State']!r}: {qe['Status'].get('AthenaError')!r}"
    )
    result = athena.get_query_results(QueryExecutionId=qe["QueryExecutionId"])["ResultSet"]
    rows = [[c.get("VarCharValue") for c in r["Data"]] for r in result["Rows"]]
    assert len(rows) == 2, f"Athena returned {len(rows)} rows (header included), expected 2"
    got = rows[1]
    assert got[:2] == ["double", "real"], (
        f"Athena typed the double and float columns as {got[:2]!r}, expected double and real"
    )
    assert got[2:4] == ["true", "false"], (
        f"0.1 compared equal to the literal as {got[2:4]!r} (double, float); a 32-bit real "
        "cannot hold 0.1 exactly"
    )
    assert got[4:] == ["16777217", "16777216"], (
        f"2^24+1 read back as {got[4:]!r} (double, float); a 32-bit real rounds it to 2^24"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
