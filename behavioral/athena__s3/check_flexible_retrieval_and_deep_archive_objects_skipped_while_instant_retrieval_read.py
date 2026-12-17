"""flexible-retrieval-and-deep-archive-objects-skipped-while-instant-retrieval-read."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flexible-retrieval-and-deep-archive-objects-skipped-while-instant-retrieval-read"
GROUP = "query-execution"
SERVICES = ["athena", "s3"]

_TAG = {"Key": "sim2real", "Value": "archive-storage-class-objects-skipped"}
_CLASSES = {
    "standard.csv": ("STANDARD", b"1\n"),
    "flexible.csv": ("GLACIER", b"2\n"),
    "instant.csv": ("GLACIER_IR", b"3\n"),
    "deep.csv": ("DEEP_ARCHIVE", b"4\n"),
}


def _missing_is_fine(undo, *codes: str):
    """Teardown that treats only the given not-found codes as success."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _purge(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for entry in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"])
    s3.delete_bucket(Bucket=bucket)


def _execute(athena, wg: str, sql: str) -> str:
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=wg)["QueryExecutionId"]
    until = time.monotonic() + 45
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            break
        if time.monotonic() > until:
            raise AssertionError(f"query still {status['State']!r} after 45 s")
        time.sleep(1)
    assert status["State"] == "SUCCEEDED", (
        f"{sql[:60]!r} ended {status['State']!r}: {status.get('StateChangeReason')!r}"
    )
    return qid


def _ids(athena, wg: str, table: str) -> list:
    qid = _execute(athena, wg, f"SELECT id FROM {table} ORDER BY id")
    got = []
    for page in athena.get_paginator("get_query_results").paginate(QueryExecutionId=qid):
        got.extend(row["Data"][0].get("VarCharValue") for row in page["ResultSet"]["Rows"])
    return got[1:]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Hive table skips objects in Glacier Flexible Retrieval and Deep Archive but reads Standard
    and Glacier Instant Retrieval ones; rewriting a skipped object as Standard makes it read.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/querying-glacier.html
    """
    s3 = ctx.client("s3")
    athena = ctx.client("athena")

    bucket = ctx.unique_name("sim2real-xsvc-gla-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_missing_is_fine(lambda: _purge(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})

    wg = ctx.unique_name("sim2real-xsvc-gla-wg-")
    athena.create_work_group(
        Name=wg,
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/query-output/"},
            "EnforceWorkGroupConfiguration": True,
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
        },
        Tags=[_TAG],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=wg, RecursiveDeleteOption=True))

    for name, (storage_class, body) in _CLASSES.items():
        s3.put_object(Bucket=bucket, Key=f"tbl/{name}", Body=body, StorageClass=storage_class)
    stored = {}
    for name in _CLASSES:
        head = s3.head_object(Bucket=bucket, Key=f"tbl/{name}")
        stored[name] = head.get("StorageClass", "STANDARD")
    assert stored == {n: c for n, (c, _) in _CLASSES.items()}, (
        f"S3 reports storage classes {stored!r}"
    )

    db = ctx.unique_name("sim2real_xsvc_gla_").replace("-", "_")
    _execute(athena, wg, f"CREATE DATABASE `{db}`")
    ctx.on_cleanup(lambda: _execute(athena, wg, f"DROP DATABASE IF EXISTS `{db}` CASCADE"))
    _execute(athena, wg, f"CREATE EXTERNAL TABLE `{db}`.`g` (id int) LOCATION 's3://{bucket}/tbl/'")
    table = f'"{db}"."g"'

    first = _ids(athena, wg, table)
    assert first == ["1", "3"], (
        f"expected rows from the STANDARD and GLACIER_IR objects only (['1', '3']), got {first!r}"
    )

    s3.put_object(Bucket=bucket, Key="tbl/flexible.csv", Body=b"2\n", StorageClass="STANDARD")
    rewritten = s3.head_object(Bucket=bucket, Key="tbl/flexible.csv").get("StorageClass", "STANDARD")
    assert rewritten == "STANDARD", f"the rewritten object is in {rewritten!r}"
    second = _ids(athena, wg, table)
    assert second == ["1", "2", "3"], (
        f"after rewriting the GLACIER object as STANDARD expected ['1', '2', '3'], got {second!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
