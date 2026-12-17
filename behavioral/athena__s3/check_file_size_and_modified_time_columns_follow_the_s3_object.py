"""file-size-and-modified-time-columns-follow-the-s3-object."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "file-size-and-modified-time-columns-follow-the-s3-object"
GROUP = "query-execution"
SERVICES = ["athena", "s3"]

_TAG = {"Key": "sim2real", "Value": "file-size-and-modified-time-columns"}
_ENGINE = "Athena engine version 3"


def _gone_ok(undo, *codes: str):
    """Cleanup calling ``undo()``; only the listed not-found codes are taken as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _empty_and_remove(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-fsz-")
    args = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_gone_ok(lambda: _empty_and_remove(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    return name


def _finish(athena, qid: str) -> dict:
    """Poll one query to a terminal state and return its QueryExecution."""
    deadline = time.monotonic() + 45
    while True:
        qe = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if qe["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return qe
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {qe['Status']['State']!r} after 45 s")
        time.sleep(1)


def _ok(athena, wg: str, sql: str) -> str:
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=wg)["QueryExecutionId"]
    qe = _finish(athena, qid)
    status = qe["Status"]
    assert status["State"] == "SUCCEEDED", (
        f"{sql[:60]!r} ended {status['State']!r}: {status.get('StateChangeReason')!r}"
    )
    return qid


def _rows(athena, qid: str) -> list:
    out = []
    for page in athena.get_paginator("get_query_results").paginate(QueryExecutionId=qid):
        for row in page["ResultSet"]["Rows"]:
            out.append([cell.get("VarCharValue") for cell in row["Data"]])
    return out[1:]


def _epoch_s(athena_ts: str) -> int:
    """Whole UTC seconds of a 'YYYY-MM-DD HH:MM:SS.fff UTC' timestamp."""
    stamp, zone = athena_ts.rsplit(" ", 1)
    assert zone == "UTC", f"$file_modified_time was not rendered in UTC: {athena_ts!r}"
    parsed = datetime.strptime(stamp[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return int(parsed.timestamp())


def _head(s3, bucket: str, key: str) -> tuple[str, int]:
    head = s3.head_object(Bucket=bucket, Key=key)
    return str(head["ContentLength"]), int(head["LastModified"].timestamp())


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The "$file_size" and "$file_modified_time" columns equal each source object's S3 size and
    last-modified second, per object, and follow the object when it is overwritten.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/select.html
    """
    s3 = ctx.client("s3")
    athena = ctx.client("athena")
    bucket = _bucket(ctx, s3)

    wg = ctx.unique_name("sim2real-xsvc-fsz-wg-")
    athena.create_work_group(
        Name=wg,
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/results/"},
            "EnforceWorkGroupConfiguration": True,
            "EngineVersion": {"SelectedEngineVersion": _ENGINE},
        },
        Tags=[_TAG],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=wg, RecursiveDeleteOption=True))

    s3.put_object(Bucket=bucket, Key="data/a.csv", Body=b"1,alpha\n2,beta\n")
    s3.put_object(Bucket=bucket, Key="data/b.csv", Body=b"3,gamma-gamma-gamma\n")

    db = ctx.unique_name("sim2real_xsvc_fsz_").replace("-", "_")
    _ok(athena, wg, f"CREATE DATABASE `{db}`")
    ctx.on_cleanup(lambda: _ok(athena, wg, f"DROP DATABASE IF EXISTS `{db}` CASCADE"))
    _ok(
        athena,
        wg,
        f"CREATE EXTERNAL TABLE `{db}`.`t` (id int, name string) "
        f"ROW FORMAT DELIMITED FIELDS TERMINATED BY ',' LOCATION 's3://{bucket}/data/'",
    )

    sql = (
        f'SELECT "$path", CAST("$file_size" AS varchar), CAST("$file_modified_time" AS varchar), '
        f'count(*) FROM "{db}"."t" GROUP BY 1, 2, 3 ORDER BY 1'
    )

    def _observed() -> dict:
        got = {}
        for path, size, mtime, count in _rows(athena, _ok(athena, wg, sql)):
            got[path] = (size, _epoch_s(mtime), count)
        return got

    expected = {}
    for key, count in (("data/a.csv", "2"), ("data/b.csv", "1")):
        size, mtime = _head(s3, bucket, key)
        expected[f"s3://{bucket}/{key}"] = (size, mtime, count)
    first = _observed()
    assert first == expected, (
        f"per-object (size, modified second, rows) from Athena {first!r} != S3 HeadObject {expected!r}"
    )

    s3.put_object(Bucket=bucket, Key="data/a.csv", Body=b"1,alpha\n2,beta\n4,delta-delta\n")
    size, mtime = _head(s3, bucket, "data/a.csv")
    assert int(size) > int(expected[f"s3://{bucket}/data/a.csv"][0]), (
        f"the overwritten object did not grow: {size!r}"
    )
    expected[f"s3://{bucket}/data/a.csv"] = (size, mtime, "3")
    second = _observed()
    assert second == expected, (
        f"after the overwrite Athena reported {second!r}, but S3 HeadObject says {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
