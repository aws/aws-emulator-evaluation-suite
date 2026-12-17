"""ctas-into-non-empty-external-location-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ctas-into-non-empty-external-location-rejected"
GROUP = "query-execution"
SERVICES = ["athena", "s3"]

_TAG = {"Key": "sim2real", "Value": "ctas-into-non-empty-location"}


def _tolerate(undo, *codes: str):
    """Cleanup for ``undo()``: the listed not-found codes mean done, every other error raises."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _clear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for o in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=o["Key"])
    s3.delete_bucket(Bucket=bucket)


def _terminal(athena, wg: str, sql: str) -> dict:
    """Start ``sql`` in ``wg`` and return its QueryExecution once it stops running."""
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=wg)["QueryExecutionId"]
    stop_at = time.monotonic() + 45
    while True:
        qe = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if qe["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return qe
        if time.monotonic() > stop_at:
            raise AssertionError(f"query still {qe['Status']['State']!r} after 45 s")
        time.sleep(1)


def _succeed(athena, wg: str, sql: str) -> str:
    qe = _terminal(athena, wg, sql)
    st = qe["Status"]
    assert st["State"] == "SUCCEEDED", f"{sql[:70]!r} ended {st['State']!r}: {st.get('StateChangeReason')!r}"
    return qe["QueryExecutionId"]


def _keys(s3, bucket: str, prefix: str) -> dict:
    found = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for o in page.get("Contents", []):
            found[o["Key"]] = o["ETag"]
    return found


def _table_names(athena, wg: str, db: str) -> list:
    qid = _succeed(athena, wg, f"SHOW TABLES IN `{db}`")
    names = []
    for page in athena.get_paginator("get_query_results").paginate(QueryExecutionId=qid):
        names.extend(r["Data"][0].get("VarCharValue") for r in page["ResultSet"]["Rows"])
    return sorted(names)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CTAS whose external_location already holds an object fails HIVE_PATH_ALREADY_EXISTS, leaves
    the object untouched and registers no table; once the prefix is empty the same CTAS succeeds.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/ctas-considerations-limitations.html
    """
    s3 = ctx.client("s3")
    athena = ctx.client("athena")

    bucket = ctx.unique_name("sim2real-xsvc-ctas-")
    spec = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_tolerate(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})

    wg = ctx.unique_name("sim2real-xsvc-ctas-wg-")
    athena.create_work_group(
        Name=wg,
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/athena-results/"},
            "EnforceWorkGroupConfiguration": False,
        },
        Tags=[_TAG],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=wg, RecursiveDeleteOption=True))

    db = ctx.unique_name("sim2real_xsvc_ctas_").replace("-", "_")
    _succeed(athena, wg, f"CREATE DATABASE `{db}`")
    ctx.on_cleanup(lambda: _succeed(athena, wg, f"DROP DATABASE IF EXISTS `{db}` CASCADE"))

    def _ctas(table: str, prefix: str) -> str:
        return (
            f'CREATE TABLE "{db}"."{table}" '
            f"WITH (format = 'TEXTFILE', external_location = 's3://{bucket}/{prefix}/') AS SELECT 7 AS id"
        )

    control_id = _succeed(athena, wg, _ctas("control", "empty-target"))
    control_keys = _keys(s3, bucket, "empty-target/")
    assert control_keys, f"the control CTAS ({control_id!r}) wrote nothing under its location"

    occupied = s3.put_object(Bucket=bucket, Key="occupied/existing.csv", Body=b"1\n")
    refused = _terminal(athena, wg, _ctas("blocked", "occupied"))
    status = refused["Status"]
    reason = status.get("StateChangeReason")
    assert status["State"] == "FAILED", (
        f"CTAS into an occupied prefix ended {status['State']!r}: {reason!r}"
    )
    assert (reason or "").startswith("HIVE_PATH_ALREADY_EXISTS:") and "already exists" in reason, (
        f"expected a HIVE_PATH_ALREADY_EXISTS reason, got {reason!r}"
    )
    err = status.get("AthenaError", {})
    assert (err.get("ErrorCategory"), err.get("ErrorType")) == (2, 1109), (
        f"expected AthenaError category 2 type 1109, got {err!r}"
    )

    assert _keys(s3, bucket, "occupied/") == {"occupied/existing.csv": occupied["ETag"]}, (
        f"the refused CTAS changed the occupied prefix: {_keys(s3, bucket, 'occupied/')!r}"
    )
    tables = _table_names(athena, wg, db)
    assert tables == ["control"], f"after the refusal the database lists {tables!r}"

    s3.delete_object(Bucket=bucket, Key="occupied/existing.csv")
    _succeed(athena, wg, _ctas("blocked", "occupied"))
    written = _keys(s3, bucket, "occupied/")
    assert written and "occupied/existing.csv" not in written, (
        f"the retried CTAS left the prefix as {sorted(written)!r}"
    )
    qid = _succeed(athena, wg, f'SELECT id FROM "{db}"."blocked"')
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    values = [r["Data"][0].get("VarCharValue") for r in rows[1:]]
    assert values == ["7"], f"the table CTAS created after the retry reads {values!r}"
    final = _table_names(athena, wg, db)
    assert final == ["blocked", "control"], f"after the retried CTAS the database lists {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
