"""ctas-with-no-data-into-a-non-empty-location-fails-without-a-table."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ctas-with-no-data-into-a-non-empty-location-fails-without-a-table"
GROUP = "data-plane"
SERVICES = ["athena", "glue", "s3"]


def _guarded(fn, *gone: str):
    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise
    return run_undo


def _drain_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _run_sql(ctx, athena, wg: str, sql: str) -> tuple[str, dict]:
    """Run ``sql`` in ``wg`` and return its id and terminal status."""
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=wg)["QueryExecutionId"]
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", qid), (
        f"QueryExecutionId {qid!r} is not a UUID"
    )
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, min(240.0, (left or 240.0) - 40.0))
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return qid, status
        if time.monotonic() > deadline:
            raise AssertionError(f"{sql!r} stayed {status['State']!r} past its wait")
        time.sleep(1.0)


def _error_code(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CTAS ... WITH NO DATA still requires an empty external_location: one object there fails
    the query and registers no table, and the identical statement succeeds once it is removed.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/create-table-as.html
    """
    athena = ctx.client("athena")
    glue = ctx.client("glue")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-ctasfull-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_guarded(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    db = ctx.unique_name("sim2real_ctasfull_")
    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_guarded(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))

    wg = ctx.unique_name("sim2real-ctasfull-")
    athena.create_work_group(
        Name=wg,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/results/"},
            "EnforceWorkGroupConfiguration": False,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guarded(
        lambda: athena.delete_work_group(WorkGroup=wg, RecursiveDeleteOption=True),
        "InvalidRequestException",
    ))

    location = f"s3://{bucket}/occupied/"
    s3.put_object(Bucket=bucket, Key="occupied/existing.csv", Body=b"x,y,z\n")
    ctx.on_cleanup(_guarded(lambda: glue.delete_table(DatabaseName=db, Name="t"),
                            "EntityNotFoundException"))
    ctas = (
        f"CREATE TABLE {db}.t WITH (table_type = 'HIVE', is_external = true, "
        f"external_location = '{location}') AS SELECT cast(NULL AS varchar) AS a, "
        "cast(NULL AS varchar) AS b, cast(NULL AS varchar) AS c WITH NO DATA"
    )

    _, refused = _run_sql(ctx, athena, wg, ctas)
    assert refused["State"] == "FAILED", (
        f"CTAS into a location holding an object ended {refused['State']!r}, expected FAILED"
    )
    reason = refused["StateChangeReason"]
    head = (
        f"HIVE_PATH_ALREADY_EXISTS: Target directory for table '{db}.t' already exists: "
        f"{location}. "
    )
    tail = " Athena will not delete data in your account."
    assert reason.startswith(head) and reason.endswith(tail), (
        f"the failure reason was {reason!r}"
    )
    assert refused.get("AthenaError", {}).get("ErrorCategory") == 2, (
        f"AthenaError was {refused.get('AthenaError')!r}, expected a user error (category 2)"
    )

    got = _error_code(lambda: glue.get_table(DatabaseName=db, Name="t"))
    assert got == ("EntityNotFoundException", "Entity Not Found"), (
        f"Glue GetTable after the failed CTAS gave {got!r}"
    )
    left = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix="occupied/")["Contents"]]
    assert left == ["occupied/existing.csv"], f"objects at the location are now {left!r}"

    s3.delete_object(Bucket=bucket, Key="occupied/existing.csv")
    _, retried = _run_sql(ctx, athena, wg, ctas)
    assert retried["State"] == "SUCCEEDED", (
        f"the identical CTAS on the emptied location ended {retried['State']!r}: "
        f"{retried.get('StateChangeReason')!r}"
    )
    names = [c["Name"] for c in glue.get_table(DatabaseName=db, Name="t")["Table"][
        "StorageDescriptor"]["Columns"]]
    assert names == ["a", "b", "c"], f"the table registered on retry has columns {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
