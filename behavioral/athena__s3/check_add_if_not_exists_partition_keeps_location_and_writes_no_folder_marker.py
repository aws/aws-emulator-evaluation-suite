"""add-if-not-exists-partition-keeps-location-and-writes-no-folder-marker."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-if-not-exists-partition-keeps-location-and-writes-no-folder-marker"
GROUP = "ddl"
SERVICES = ["athena", "s3"]

_ROWS = {"alder": 3, "birch": 5}
_FOLDER_SUFFIX = "_$folder$"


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


def _rows(athena, qid: str, header: bool = True) -> list[list[str]]:
    """Result rows; a SELECT's first row is its column header, a SHOW statement's is not."""
    rows = []
    for page in athena.get_paginator("get_query_results").paginate(QueryExecutionId=qid):
        rows += [[c.get("VarCharValue") for c in r["Data"]] for r in page["ResultSet"]["Rows"]]
    return rows[1:] if header else rows


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ADD IF NOT EXISTS PARTITION naming an existing partition and another S3 location succeeds,
    keeps the partition reading its original objects, and writes no _$folder$ placeholder object.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/alter-table-add-partition.html
    """
    s3 = ctx.client("s3")
    athena = ctx.client("athena")

    bucket = ctx.unique_name("sim2real-xsvc-athpart-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    body = "".join(f"{name},{n}\n" for name, n in _ROWS.items())
    s3.put_object(Bucket=bucket, Key="data/dt=1/part-0.csv", Body=body.encode())

    workgroup = ctx.unique_name("sim2real-xsvc-athpart-wg-")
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

    db = ctx.unique_name("sim2real_xsvc_athpart_").replace("-", "_").lower()
    _must_succeed(ctx, athena, workgroup, f"CREATE DATABASE `{db}`")
    ctx.on_cleanup(lambda: _must_succeed(
        ctx, athena, workgroup, f"DROP DATABASE IF EXISTS `{db}` CASCADE"))
    _must_succeed(ctx, athena, workgroup, (
        f"CREATE EXTERNAL TABLE `{db}`.`trees` (name string, n int) PARTITIONED BY (dt string) "
        f"ROW FORMAT DELIMITED FIELDS TERMINATED BY ',' LOCATION 's3://{bucket}/data/'"
    ))
    _must_succeed(ctx, athena, workgroup, f"ALTER TABLE `{db}`.`trees` ADD PARTITION (dt='1')")

    before = _all_keys(s3, bucket)
    readback = f'SELECT name, n, "$path" FROM "{db}"."trees" WHERE dt = \'1\' ORDER BY name'
    seen = _rows(athena, _must_succeed(ctx, athena, workgroup, readback))
    want_path = f"s3://{bucket}/data/dt=1/part-0.csv"
    want = [[name, str(n), want_path] for name, n in sorted(_ROWS.items())]
    assert seen == want, f"the new partition read {seen!r}, expected {want!r}"

    status = _run_sql(ctx, athena, workgroup, (
        f"ALTER TABLE `{db}`.`trees` ADD IF NOT EXISTS PARTITION (dt='1') "
        f"LOCATION 's3://{bucket}/elsewhere/'"
    ))
    assert status["State"] == "SUCCEEDED", (
        f"ADD IF NOT EXISTS on an existing partition ended {status['State']!r}: "
        f"{status.get('StateChangeReason')!r}"
    )

    after = _all_keys(s3, bucket)
    markers = [k for k in after if k.endswith(_FOLDER_SUFFIX)]
    assert markers == [], f"the statement left placeholder object(s) {markers!r}"
    stray = [k for k in after if k.startswith("elsewhere")]
    assert stray == [], f"objects appeared under the location the statement named: {stray!r}"
    data_keys = [k for k in after if not k.startswith("results/")]
    assert data_keys == [k for k in before if not k.startswith("results/")], (
        f"the bucket's data keys changed from {before!r} to {after!r}"
    )

    parts = _rows(athena, _must_succeed(ctx, athena, workgroup, f"SHOW PARTITIONS `{db}`.`trees`"),
                  header=False)
    assert parts == [["dt=1"]], f"SHOW PARTITIONS returned {parts!r}, expected only dt=1"

    again = _rows(athena, _must_succeed(ctx, athena, workgroup, readback))
    assert again == want, (
        f"after ADD IF NOT EXISTS the partition read {again!r}; it still reads {want!r} "
        "from its original location"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
