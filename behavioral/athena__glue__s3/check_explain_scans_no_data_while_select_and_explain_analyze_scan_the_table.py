"""explain-scans-no-data-while-select-and-explain-analyze-scan-the-table."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "explain-scans-no-data-while-select-and-explain-analyze-scan-the-table"
GROUP = "query-statistics"
SERVICES = ["athena", "glue", "s3"]

_ROWS = [(n, f"item{n}", n * 3) for n in range(1, 8)]
_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELLED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ident(ctx, prefix: str) -> str:
    """A catalog identifier: lowercase with underscores."""
    return ctx.unique_name(prefix).replace("-", "_").lower()


def _drain_bucket(s3, bucket: str) -> None:
    """Delete every object the bucket holds, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _finish(ctx, athena, sql: str, workgroup: str) -> dict:
    """Start ``sql`` and return its QueryExecution once it reaches a terminal state."""
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup)["QueryExecutionId"]
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 60)))
    while True:
        execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if execution["Status"]["State"] in _TERMINAL:
            return execution
        if time.monotonic() > deadline:
            raise AssertionError(f"query {sql!r} still {execution['Status']!r} when the wait ran out")
        time.sleep(1.0)


def _rows(athena, qid: str) -> list:
    out = []
    for page in athena.get_paginator("get_query_results").paginate(QueryExecutionId=qid):
        out += [[d.get("VarCharValue") for d in r["Data"]] for r in page["ResultSet"]["Rows"]]
    return out


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """EXPLAIN of a SELECT plans it without reading the table, so it reports zero bytes scanned,
    while the SELECT itself and EXPLAIN ANALYZE of it both read the table's S3 data.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/athena-explain-statement.html
    """
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    athena = ctx.client("athena")
    bucket = ctx.unique_name("sim2real-xsvc-explain-").lower()
    workgroup = ctx.unique_name("sim2real-xsvc-explain-wg-")
    database = _ident(ctx, "sim2real_xsvc_explain_db_")
    table = "readings"

    location = {}
    # us-east-1 is the one Region that refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drain_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    body = "".join(f"{i},{name},{v}\n" for i, name, v in _ROWS).encode()
    s3.put_object(Bucket=bucket, Key="readings/part-0.csv", Body=body)

    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/results/"},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(
        lambda w=workgroup: athena.delete_work_group(WorkGroup=w, RecursiveDeleteOption=True),
        "InvalidRequestException",
    ))

    glue.create_database(DatabaseInput={"Name": database, "Description": f"sim2real {CHECK}"})
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_database(Name=d),
                             "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"classification": "csv"},
            "StorageDescriptor": {
                "Columns": [{"Name": "id", "Type": "int"}, {"Name": "label", "Type": "string"},
                            {"Name": "reading", "Type": "int"}],
                "Location": f"s3://{bucket}/readings/",
                "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                "SerdeInfo": {
                    "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                    "Parameters": {"field.delim": ","},
                },
            },
        },
    )
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_table(DatabaseName=d, Name=table),
                             "EntityNotFoundException"))

    select = f"SELECT sum(reading) FROM {database}.{table} WHERE id > 2"
    expected_sum = sum(v for i, _, v in _ROWS if i > 2)

    ran = _finish(ctx, athena, select, workgroup)
    assert ran["Status"]["State"] == "SUCCEEDED", f"the SELECT ended {ran['Status']!r}"
    got = _rows(athena, ran["QueryExecutionId"])
    assert got[1:] == [[str(expected_sum)]], (
        f"the SELECT returned {got!r}, expected one row holding {expected_sum}"
    )
    scanned = ran["Statistics"]["DataScannedInBytes"]
    assert scanned > 0, f"the SELECT that read {len(body)} bytes of CSV reported {scanned!r} scanned"

    planned = _finish(ctx, athena, f"EXPLAIN {select}", workgroup)
    assert planned["Status"]["State"] == "SUCCEEDED", f"EXPLAIN ended {planned['Status']!r}"
    plan = "\n".join(r[0] or "" for r in _rows(athena, planned["QueryExecutionId"])[1:])
    assert table in plan, f"the EXPLAIN plan does not name the table {table!r}: {plan[:400]!r}"
    assert planned["Statistics"]["DataScannedInBytes"] == 0, (
        f"EXPLAIN reported {planned['Statistics']['DataScannedInBytes']!r} bytes scanned, expected 0"
    )

    analyzed = _finish(ctx, athena, f"EXPLAIN ANALYZE {select}", workgroup)
    assert analyzed["Status"]["State"] == "SUCCEEDED", (
        f"EXPLAIN ANALYZE ended {analyzed['Status']!r}"
    )
    assert analyzed["Statistics"]["DataScannedInBytes"] > 0, (
        f"EXPLAIN ANALYZE, which runs the query, reported "
        f"{analyzed['Statistics']['DataScannedInBytes']!r} bytes scanned"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
