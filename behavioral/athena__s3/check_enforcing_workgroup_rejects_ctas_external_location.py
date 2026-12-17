"""enforcing-workgroup-rejects-ctas-external-location."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enforcing-workgroup-rejects-ctas-external-location"
GROUP = "query-execution"
SERVICES = ["athena", "s3"]

_TAG = {"Key": "sim2real", "Value": "enforcing-workgroup-ctas-location"}


def _only_missing(undo, *codes: str):
    """Teardown wrapper: ``undo()`` errors other than the named not-found codes propagate."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _wipe(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _settle(athena, qid: str) -> dict:
    end = time.monotonic() + 45
    while True:
        qe = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if qe["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return qe
        if time.monotonic() > end:
            raise AssertionError(f"query {qe['Status']['State']!r} after 45 s")
        time.sleep(1)


def _must_pass(athena, wg: str, sql: str) -> str:
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=wg)["QueryExecutionId"]
    st = _settle(athena, qid)["Status"]
    assert st["State"] == "SUCCEEDED", f"{sql[:70]!r} ended {st['State']!r}: {st.get('StateChangeReason')!r}"
    return qid


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call()`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _under(s3, bucket: str, prefix: str) -> list:
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(o["Key"] for o in page.get("Contents", []))
    return sorted(keys)


def _tables(athena, wg: str, db: str) -> list:
    qid = _must_pass(athena, wg, f"SHOW TABLES IN `{db}`")
    out = []
    for page in athena.get_paginator("get_query_results").paginate(QueryExecutionId=qid):
        out.extend(r["Data"][0].get("VarCharValue") for r in page["ResultSet"]["Rows"])
    return sorted(out)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a workgroup that enforces its results location, CTAS naming external_location fails and
    writes nothing there; without it the table lands under tables/<query id>/ of the results location.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/create-table-as.html
    """
    s3 = ctx.client("s3")
    athena = ctx.client("athena")

    bucket = ctx.unique_name("sim2real-xsvc-enf-")
    req = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_only_missing(lambda: _wipe(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})

    results = f"s3://{bucket}/wg-results/"
    wg = ctx.unique_name("sim2real-xsvc-enf-wg-")
    athena.create_work_group(
        Name=wg,
        Configuration={
            "ResultConfiguration": {"OutputLocation": results},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=[_TAG],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=wg, RecursiveDeleteOption=True))

    db = ctx.unique_name("sim2real_xsvc_enf_").replace("-", "_")
    _must_pass(athena, wg, f"CREATE DATABASE `{db}`")
    ctx.on_cleanup(lambda: _must_pass(athena, wg, f"DROP DATABASE IF EXISTS `{db}` CASCADE"))

    pinned = (
        f'CREATE TABLE "{db}"."pinned" '
        f"WITH (format = 'TEXTFILE', external_location = 's3://{bucket}/chosen/') AS SELECT 5 AS id"
    )
    got = _refusal(lambda: athena.start_query_execution(QueryString=pinned, WorkGroup=wg))
    assert got == (
        "InvalidRequestException",
        "The Create Table As Select query failed because it was submitted with an "
        "'external_location' property to an Athena Workgroup that enforces a centralized output "
        "location for all queries. Please remove the 'external_location' property and resubmit "
        "the query.",
    ), f"CTAS with external_location in an enforcing workgroup answered {got!r}"
    assert _under(s3, bucket, "chosen/") == [], (
        f"the refused CTAS wrote {_under(s3, bucket, 'chosen/')!r} under its external_location"
    )
    assert _tables(athena, wg, db) == [], f"the refused CTAS registered {_tables(athena, wg, db)!r}"

    implicit = f'CREATE TABLE "{db}"."implicit" WITH (format = \'TEXTFILE\') AS SELECT 6 AS id'
    implicit_id = _must_pass(athena, wg, implicit)
    landed = _under(s3, bucket, f"wg-results/tables/{implicit_id}/")
    assert landed, f"the CTAS without external_location wrote nothing under tables/{implicit_id}/"
    meta = athena.get_table_metadata(CatalogName="AwsDataCatalog", DatabaseName=db, TableName="implicit")
    location = meta["TableMetadata"]["Parameters"].get("location")
    assert location == f"{results}tables/{implicit_id}", (
        f"the implicit CTAS table is registered at {location!r}"
    )

    athena.update_work_group(
        WorkGroup=wg, ConfigurationUpdates={"EnforceWorkGroupConfiguration": False}
    )
    _must_pass(athena, wg, pinned)
    chosen = _under(s3, bucket, "chosen/")
    assert chosen, "with enforcement off the identical CTAS wrote nothing under its external_location"
    assert _tables(athena, wg, db) == ["implicit", "pinned"], (
        f"after the retry the database lists {_tables(athena, wg, db)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
