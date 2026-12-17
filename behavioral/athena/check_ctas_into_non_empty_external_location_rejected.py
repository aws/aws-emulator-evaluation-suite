"""ctas-into-non-empty-external-location-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ctas-into-non-empty-external-location-rejected"
GROUP = "ctas"
SERVICES = ["athena"]

_SEED_KEY = "occupied/seed.txt"
_SEED_BODY = b"written before the table\n"


def _bucket(ctx) -> str:
    """A tagged bucket for table data and query output, emptied and deleted at the end."""
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-athctas-").lower().replace("_", "-")[:63]
    conf = {}
    if ctx.region != "us-east-1":
        conf["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **conf)

    def _empty_and_delete() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for entry in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=entry["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_empty_and_delete)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _query(ctx, athena, sql: str, output: dict) -> tuple[str, dict]:
    """Start ``sql`` and poll it to a terminal state; returns its id and final Status."""
    qid = athena.start_query_execution(QueryString=sql, ResultConfiguration=output)[
        "QueryExecutionId"
    ]
    left = ctx.time_left()
    limit = 240.0 if left is None else max(5.0, min(240.0, left - 45.0))
    give_up = time.monotonic() + limit
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return qid, status
        if time.monotonic() > give_up:
            raise AssertionError(f"{sql!r} still {status['State']} after {limit:.0f}s")
        time.sleep(1.5)


def _keys(s3, bucket: str, prefix: str) -> list[str]:
    found = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        found.extend(o["Key"] for o in page.get("Contents", []))
    return sorted(found)


def _refused(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {reply!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CTAS whose external_location already holds an object fails with HIVE_PATH_ALREADY_EXISTS,
    creates no table and leaves the object as it was; once the prefix is empty the same CTAS runs.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/ctas-considerations-limitations.html
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    bucket = _bucket(ctx)
    output = {"OutputLocation": f"s3://{bucket}/results/"}
    database = ctx.unique_name("sim2real_athctas_").lower().replace("-", "_")

    _, made = _query(ctx, athena, f"CREATE DATABASE {database}", output)

    def _drop_database() -> None:
        try:
            glue.delete_database(Name=database)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    ctx.on_cleanup(_drop_database)
    assert made["State"] == "SUCCEEDED", f"CREATE DATABASE failed: {made!r}"

    _, ctrl = _query(
        ctx, athena,
        f"CREATE TABLE {database}.fresh WITH (external_location = 's3://{bucket}/fresh/', "
        f"format = 'TEXTFILE') AS SELECT 7 AS n",
        output,
    )
    assert ctrl["State"] == "SUCCEEDED", f"CTAS into an empty prefix must succeed, got {ctrl!r}"

    s3.put_object(Bucket=bucket, Key=_SEED_KEY, Body=_SEED_BODY)
    blocked_sql = (
        f"CREATE TABLE {database}.blocked WITH (external_location = 's3://{bucket}/occupied/', "
        f"format = 'TEXTFILE') AS SELECT 7 AS n"
    )
    blocked_qid, refused = _query(ctx, athena, blocked_sql, output)
    assert refused["State"] == "FAILED", f"CTAS into an occupied prefix must fail, got {refused!r}"
    reason = refused.get("StateChangeReason") or ""
    want = (
        f"HIVE_PATH_ALREADY_EXISTS: Target directory for table '{database}.blocked' already "
        f"exists: s3://{bucket}/occupied/. You may need to manually clean the data at location "
        f"'s3://{bucket}/results/tables/{blocked_qid}' before retrying. "
        "Athena will not delete data in your account."
    )
    assert reason == want, f"StateChangeReason must be {want!r}, got {reason!r}"
    err = refused.get("AthenaError") or {}
    assert err.get("ErrorCategory") == 2, f"an occupied location is a user error (2), got {err!r}"

    missing = _refused(
        lambda: athena.get_table_metadata(
            CatalogName="AwsDataCatalog", DatabaseName=database, TableName="blocked"
        )
    )
    code, msg = missing
    # The message embeds a request id, so it is matched around that id.
    assert code == "MetadataException" and msg.startswith(
        "Entity Not Found (Service: AmazonDataCatalog; Status Code: 400; "
        "Error Code: EntityNotFoundException; Request ID: "
    ) and msg.endswith("; Proxy: null)"), (
        f"the refused CTAS must register no table, got {missing!r}"
    )
    left_behind = _keys(s3, bucket, "occupied/")
    assert left_behind == [_SEED_KEY], (
        f"the occupied prefix must hold only the seed, got {left_behind!r}"
    )
    seed = s3.get_object(Bucket=bucket, Key=_SEED_KEY)["Body"].read()
    assert seed == _SEED_BODY, f"the refused CTAS must not alter the seed object, got {seed!r}"

    s3.delete_object(Bucket=bucket, Key=_SEED_KEY)
    _, retried = _query(ctx, athena, blocked_sql, output)
    assert retried["State"] == "SUCCEEDED", (
        f"the identical CTAS must run once the prefix is empty, got {retried!r}"
    )
    qid, read = _query(ctx, athena, f"SELECT n FROM {database}.blocked", output)
    assert read["State"] == "SUCCEEDED", f"reading the new table failed: {read!r}"
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    values = [[c.get("VarCharValue") for c in r["Data"]] for r in rows]
    assert values == [["n"], ["7"]], f"the table created on retry must hold its row, got {values!r}"
    written = _keys(s3, bucket, "occupied/")
    assert written, "the successful CTAS must write its data under the chosen location"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
