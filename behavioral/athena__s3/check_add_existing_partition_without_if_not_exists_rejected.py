"""add-existing-partition-without-if-not-exists-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-existing-partition-without-if-not-exists-rejected"
GROUP = "ddl"
SERVICES = ["athena", "s3"]

_FIRST = {"alder": 3, "birch": 5}
_SECOND = {"cedar": 7}
_FOLDER_SUFFIX = "_$folder$"
#: AthenaError of a duplicate partition: type 1006 in category 2 (user).
_REFUSAL = {"ErrorCategory": 2, "ErrorType": 1006, "Retryable": False,
            "ErrorMessage": "Partition already exists."}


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


def _all_keys(s3, bucket: str) -> list[str]:
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys += [o["Key"] for o in page.get("Contents", [])]
    return sorted(keys)


def _empty_and_delete(s3, bucket: str) -> None:
    for key in _all_keys(s3, bucket):
        s3.delete_object(Bucket=bucket, Key=key)
    s3.delete_bucket(Bucket=bucket)


def _run_sql(ctx, athena, workgroup: str, sql: str) -> dict:
    """The terminal Status of one statement run in ``workgroup``."""
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup)["QueryExecutionId"]
    deadline = time.monotonic() + min(240.0, max(30.0, (ctx.time_left() or 900.0) - 60))
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return {"id": qid, **status}
        if time.monotonic() > deadline:
            raise AssertionError(f"statement still {status['State']!r} at its deadline: {sql!r}")
        time.sleep(1)


def _must_succeed(ctx, athena, workgroup: str, sql: str) -> str:
    status = _run_sql(ctx, athena, workgroup, sql)
    assert status["State"] == "SUCCEEDED", (
        f"{sql!r} ended {status['State']!r}: {status.get('StateChangeReason')!r}"
    )
    return status["id"]


def _rows(athena, qid: str) -> list[list[str]]:
    """A SELECT's result rows, without its column header row."""
    rows = []
    for page in athena.get_paginator("get_query_results").paginate(QueryExecutionId=qid):
        rows += [[c.get("VarCharValue") for c in r["Data"]] for r in page["ResultSet"]["Rows"]]
    return rows[1:]


def _csv(rows: dict[str, int]) -> bytes:
    return "".join(f"{name},{n}\n" for name, n in rows.items()).encode()


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ADD PARTITION without IF NOT EXISTS for an existing partition fails with AthenaError 1006,
    leaves the partition on its first location with no _$folder$ object, and succeeds once dropped.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/alter-table-add-partition.html
    Reference: https://docs.aws.amazon.com/athena/latest/ug/alter-table-drop-partition.html
    """
    s3 = ctx.client("s3")
    athena = ctx.client("athena")

    bucket = ctx.unique_name("sim2real-xsvc-athdup-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="data/dt=1/part-0.csv", Body=_csv(_FIRST))
    s3.put_object(Bucket=bucket, Key="second/part-0.csv", Body=_csv(_SECOND))

    workgroup = ctx.unique_name("sim2real-xsvc-athdup-wg-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/results/"},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(
        lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)))

    db = ctx.unique_name("sim2real_xsvc_athdup_").replace("-", "_").lower()
    _must_succeed(ctx, athena, workgroup, f"CREATE DATABASE `{db}`")
    ctx.on_cleanup(lambda: _must_succeed(
        ctx, athena, workgroup, f"DROP DATABASE IF EXISTS `{db}` CASCADE"))
    table = f"`{db}`.`trees`"
    _must_succeed(ctx, athena, workgroup, (
        f"CREATE EXTERNAL TABLE {table} (name string, n int) PARTITIONED BY (dt string) "
        f"ROW FORMAT DELIMITED FIELDS TERMINATED BY ',' LOCATION 's3://{bucket}/data/'"
    ))
    _must_succeed(ctx, athena, workgroup, f"ALTER TABLE {table} ADD PARTITION (dt='1')")

    # Positive control: the same statement form adds a partition that does not exist yet.
    _must_succeed(ctx, athena, workgroup, (
        f"ALTER TABLE {table} ADD PARTITION (dt='2') LOCATION 's3://{bucket}/second/'"))
    readback = f'SELECT dt, name, n, "$path" FROM "{db}"."trees" ORDER BY dt, name'
    first_path = f"s3://{bucket}/data/dt=1/part-0.csv"
    second_path = f"s3://{bucket}/second/part-0.csv"
    want = ([["1", k, str(v), first_path] for k, v in sorted(_FIRST.items())]
            + [["2", k, str(v), second_path] for k, v in sorted(_SECOND.items())])
    seen = _rows(athena, _must_succeed(ctx, athena, workgroup, readback))
    assert seen == want, f"the two partitions read {seen!r}, expected {want!r}"
    data_before = [k for k in _all_keys(s3, bucket) if not k.startswith("results/")]

    duplicate = f"ALTER TABLE {table} ADD PARTITION (dt='1') LOCATION 's3://{bucket}/second/'"
    status = _run_sql(ctx, athena, workgroup, duplicate)
    assert status["State"] == "FAILED", (
        f"adding the existing partition dt=1 ended {status['State']!r}, expected FAILED"
    )
    assert status.get("AthenaError") == _REFUSAL, (
        f"AthenaError was {status.get('AthenaError')!r}, expected {_REFUSAL!r}"
    )

    seen = _rows(athena, _must_succeed(ctx, athena, workgroup, readback))
    assert seen == want, f"after the refused statement the table read {seen!r}, expected {want!r}"
    data_after = [k for k in _all_keys(s3, bucket) if not k.startswith("results/")]
    assert data_after == data_before, (
        f"the refused statement changed the data keys from {data_before!r} to {data_after!r}"
    )
    markers = [k for k in _all_keys(s3, bucket) if k.endswith(_FOLDER_SUFFIX)]
    assert markers == [], f"the refused statement left placeholder object(s) {markers!r}"

    # The legal neighbour: IF NOT EXISTS turns the same statement into a no-op.
    _must_succeed(ctx, athena, workgroup, duplicate.replace(" ADD ", " ADD IF NOT EXISTS ", 1))
    seen = _rows(athena, _must_succeed(ctx, athena, workgroup, readback))
    assert seen == want, f"after ADD IF NOT EXISTS the table read {seen!r}, expected {want!r}"

    # Restore: once dt=1 is dropped, the identical statement succeeds and dt=1 reads second/.
    _must_succeed(ctx, athena, workgroup, f"ALTER TABLE {table} DROP PARTITION (dt='1')")
    _must_succeed(ctx, athena, workgroup, duplicate)
    moved = ([["1", k, str(v), second_path] for k, v in sorted(_SECOND.items())]
             + [["2", k, str(v), second_path] for k, v in sorted(_SECOND.items())])
    seen = _rows(athena, _must_succeed(ctx, athena, workgroup, readback))
    assert seen == moved, f"re-added on second/, the table read {seen!r}, expected {moved!r}"
    kept = s3.get_object(Bucket=bucket, Key="data/dt=1/part-0.csv")["Body"].read()
    assert kept == _csv(_FIRST), f"the dropped partition's object now holds {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
