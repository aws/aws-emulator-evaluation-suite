"""explain-of-a-table-missing-from-the-catalog-is-rejected-and-scans-nothing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "explain-of-a-table-missing-from-the-catalog-is-rejected-and-scans-nothing"
GROUP = "query-statistics"
SERVICES = ["athena", "glue", "s3"]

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


def _settle(ctx, athena, sql: str, workgroup: str) -> dict:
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


def _create_table(glue, database: str, name: str, location: str) -> None:
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": name,
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"classification": "csv"},
            "StorageDescriptor": {
                "Columns": [{"Name": "code", "Type": "string"}, {"Name": "qty", "Type": "int"}],
                "Location": location,
                "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                "SerdeInfo": {
                    "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                    "Parameters": {"field.delim": ","},
                },
            },
        },
    )


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """EXPLAIN naming a table the Glue database lacks fails as a user error with no bytes scanned;
    once the table is defined over the same S3 data, the identical EXPLAIN succeeds.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/athena-explain-statement.html
    """
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    athena = ctx.client("athena")
    bucket = ctx.unique_name("sim2real-xsvc-explneg-").lower()
    workgroup = ctx.unique_name("sim2real-xsvc-explneg-wg-")
    database = _ident(ctx, "sim2real_xsvc_explneg_db_")
    present, absent = "stock", "stock_missing"

    location = {}
    # us-east-1 is the one Region that refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drain_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="stock/part-0.csv", Body=b"a1,4\nb2,9\nc3,1\n")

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
    _create_table(glue, database, present, f"s3://{bucket}/stock/")
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_table(DatabaseName=d, Name=present),
                             "EntityNotFoundException"))

    control = _settle(ctx, athena, f"EXPLAIN SELECT code FROM {database}.{present}", workgroup)
    assert control["Status"]["State"] == "SUCCEEDED", (
        f"EXPLAIN of the defined table ended {control['Status']!r}"
    )

    refused_sql = f"EXPLAIN SELECT code FROM {database}.{absent}"
    refused = _settle(ctx, athena, refused_sql, workgroup)
    status = refused["Status"]
    error = status.get("AthenaError", {})
    assert status["State"] == "FAILED", f"EXPLAIN of a missing table ended {status!r}"
    assert (error.get("ErrorCategory"), error.get("ErrorType"), error.get("Retryable")) == (
        2, 1301, False
    ), f"EXPLAIN of a missing table failed with {error!r}, expected a user TABLE_NOT_FOUND error"
    assert refused["Statistics"].get("DataScannedInBytes", 0) == 0, (
        f"the refused EXPLAIN reported {refused['Statistics']!r}"
    )
    missing = glue.get_tables(DatabaseName=database, Expression=absent)["TableList"]
    assert missing == [], f"the refused EXPLAIN left tables behind: {[t['Name'] for t in missing]!r}"

    _create_table(glue, database, absent, f"s3://{bucket}/stock/")
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_table(DatabaseName=d, Name=absent),
                             "EntityNotFoundException"))
    again = _settle(ctx, athena, refused_sql, workgroup)
    assert again["Status"]["State"] == "SUCCEEDED", (
        f"the identical EXPLAIN after defining the table ended {again['Status']!r}"
    )
    assert again["Statistics"]["DataScannedInBytes"] == 0, (
        f"the succeeding EXPLAIN reported {again['Statistics']['DataScannedInBytes']!r} bytes scanned"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
