"""underscore-and-dot-objects-are-skipped-until-renamed."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "underscore-and-dot-objects-are-skipped-until-renamed"
GROUP = "query-execution"
SERVICES = ["athena", "s3"]

_TAG = {"Key": "sim2real", "Value": "underscore-and-dot-objects-skipped"}


def _swallow_missing(undo, *codes: str):
    """Teardown running ``undo()``; anything but the named not-found codes propagates."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _drain_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _wait_terminal(athena, qid: str) -> dict:
    limit = time.monotonic() + 45
    while True:
        execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if execution["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return execution
        if time.monotonic() > limit:
            raise AssertionError(f"query {execution['Status']['State']!r} after 45 s")
        time.sleep(1)


def _query(athena, wg: str, sql: str) -> str:
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=wg)["QueryExecutionId"]
    status = _wait_terminal(athena, qid)["Status"]
    assert status["State"] == "SUCCEEDED", (
        f"{sql[:60]!r} finished {status['State']!r}: {status.get('StateChangeReason')!r}"
    )
    return qid


def _ids_and_paths(athena, wg: str, table: str) -> list:
    qid = _query(athena, wg, f'SELECT id, "$path" FROM {table} ORDER BY id')
    found = []
    for page in athena.get_paginator("get_query_results").paginate(QueryExecutionId=qid):
        for row in page["ResultSet"]["Rows"]:
            found.append(tuple(cell.get("VarCharValue") for cell in row["Data"]))
    return found[1:]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A table skips objects under its location whose names start with '_' or '.', while reading
    a visible sibling; the same bytes are read once copied to a name without that prefix.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/troubleshooting-athena.html
    """
    s3 = ctx.client("s3")
    athena = ctx.client("athena")

    bucket = ctx.unique_name("sim2real-xsvc-hid-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_swallow_missing(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})

    wg = ctx.unique_name("sim2real-xsvc-hid-wg-")
    athena.create_work_group(
        Name=wg,
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/out/"},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=[_TAG],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=wg, RecursiveDeleteOption=True))

    s3.put_object(Bucket=bucket, Key="rows/visible.csv", Body=b"1\n")
    s3.put_object(Bucket=bucket, Key="rows/_underscore.csv", Body=b"2\n")
    s3.put_object(Bucket=bucket, Key="rows/.dot.csv", Body=b"3\n")
    listed = sorted(
        o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix="rows/").get("Contents", [])
    )
    assert listed == ["rows/.dot.csv", "rows/_underscore.csv", "rows/visible.csv"], (
        f"the three source objects are not all stored under the table location: {listed!r}"
    )

    db = ctx.unique_name("sim2real_xsvc_hid_").replace("-", "_")
    _query(athena, wg, f"CREATE DATABASE `{db}`")
    ctx.on_cleanup(lambda: _query(athena, wg, f"DROP DATABASE IF EXISTS `{db}` CASCADE"))
    _query(
        athena, wg,
        f"CREATE EXTERNAL TABLE `{db}`.`r` (id int) LOCATION 's3://{bucket}/rows/'",
    )
    table = f'"{db}"."r"'

    visible = f"s3://{bucket}/rows/visible.csv"
    before = _ids_and_paths(athena, wg, table)
    assert before == [("1", visible)], (
        f"expected only the visible object's row, got {before!r}"
    )

    s3.copy_object(
        Bucket=bucket, Key="rows/renamed.csv",
        CopySource={"Bucket": bucket, "Key": "rows/_underscore.csv"},
    )
    s3.delete_object(Bucket=bucket, Key="rows/_underscore.csv")
    after = _ids_and_paths(athena, wg, table)
    assert after == [("1", visible), ("2", f"s3://{bucket}/rows/renamed.csv")], (
        f"after copying the underscore object to a visible name, rows were {after!r}"
    )

    s3.copy_object(
        Bucket=bucket, Key="rows/renamed-dot.csv",
        CopySource={"Bucket": bucket, "Key": "rows/.dot.csv"},
    )
    s3.delete_object(Bucket=bucket, Key="rows/.dot.csv")
    final = _ids_and_paths(athena, wg, table)
    assert final == [
        ("1", visible),
        ("2", f"s3://{bucket}/rows/renamed.csv"),
        ("3", f"s3://{bucket}/rows/renamed-dot.csv"),
    ], f"after copying the dot object to a visible name, rows were {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
