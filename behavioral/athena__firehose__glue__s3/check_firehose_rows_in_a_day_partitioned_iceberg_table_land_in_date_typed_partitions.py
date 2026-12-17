"""firehose-rows-in-a-day-partitioned-iceberg-table-land-in-date-typed-partitions."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "firehose-rows-in-a-day-partitioned-iceberg-table-land-in-date-typed-partitions"
GROUP = "iceberg-hidden-partitioning"
SERVICES = ["athena", "firehose", "glue", "s3"]

_COMMIT_BUDGET_S = 480
# Two readings fall on one UTC day and one on the next, so two day partitions must appear.
_READINGS = [
    ("r-1", "2024-04-18T08:15:00Z"),
    ("r-2", "2024-04-18T23:59:30Z"),
    ("r-3", "2024-04-19T00:00:45Z"),
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, budget_s: float) -> float:
    left = ctx.time_left()
    return budget_s if left is None else max(5.0, min(budget_s, left - 30.0))


def _drop_workgroup(athena, name: str) -> None:
    """Delete the workgroup; a refusal is swallowed only when the workgroup no longer lists."""
    try:
        athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
    except ClientError:
        kwargs = {}
        while True:
            page = athena.list_work_groups(**kwargs)
            if any(w["Name"] == name for w in page.get("WorkGroups", [])):
                raise
            if not page.get("NextToken"):
                return
            kwargs["NextToken"] = page["NextToken"]


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                 for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _stream_gone(ctx, fh, name: str) -> None:
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + _bounded(ctx, 300)
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} still described after its delete")


def _sql(ctx, athena, workgroup: str, database: str, sql: str) -> list[list[str]]:
    """Run ``sql`` to SUCCEEDED and return its data rows as strings."""
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup,
                                       QueryExecutionContext={"Database": database})[
        "QueryExecutionId"]
    deadline = time.monotonic() + _bounded(ctx, 120)
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] not in ("QUEUED", "RUNNING"):
            break
        assert time.monotonic() < deadline, f"query {sql!r} never finished"
        time.sleep(1)
    assert status["State"] == "SUCCEEDED", f"query {sql!r} ended {status!r}"
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    return [[cell.get("VarCharValue", "") for cell in row["Data"]] for row in rows[1:]]


# timing:real-time — buffer: 60 s https://docs.aws.amazon.com/firehose/latest/APIReference/API_BufferingHints.html
@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """Records Firehose writes into an Iceberg table partitioned by day(ts) fall into one
    partition per UTC day, whose partition value is typed date rather than timestamp.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/data-types-timestamps.html
    Reference: https://docs.aws.amazon.com/firehose/latest/dev/apache-iceberg-destination.html
    """
    s3, iam, fh = ctx.client("s3"), ctx.client("iam"), ctx.client("firehose")
    glue, athena = ctx.client("glue"), ctx.client("athena")
    bucket = ctx.unique_name("sim2real-xsvc-iday-")
    role = ctx.unique_name("sim2real-xsvc-iday-")
    stream = ctx.unique_name("sim2real-xsvc-iday-")
    workgroup = ctx.unique_name("sim2real-xsvc-iday-")
    database = ctx.unique_name("sim2real_xsvc_iday_").replace("-", "_")

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"sts:ExternalId": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["s3:PutObject", "s3:GetObject", "s3:DeleteObject", "s3:ListBucket",
                    "s3:GetBucketLocation", "s3:AbortMultipartUpload",
                    "s3:ListBucketMultipartUploads"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow",
         "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetTableVersion",
                    "glue:GetTableVersions", "glue:UpdateTable"],
         "Resource": [f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog",
                      f"arn:aws:glue:{ctx.region}:{ctx.account}:database/{database}",
                      f"arn:aws:glue:{ctx.region}:{ctx.account}:table/{database}/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="iceberg-writer", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="iceberg-writer"), "NoSuchEntity"))

    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                             "EntityNotFoundException"))
    athena.create_work_group(Name=workgroup, Tags=[{"Key": "sim2real", "Value": CHECK}],
                             Configuration={
                                 "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/athena/"},
                                 "EnforceWorkGroupConfiguration": True})
    ctx.on_cleanup(lambda: _drop_workgroup(athena, workgroup))

    _sql(ctx, athena, workgroup, database,
         "CREATE TABLE readings (id string, ts timestamp) PARTITIONED BY (day(ts)) "
         f"LOCATION 's3://{bucket}/warehouse/readings/' TBLPROPERTIES ('table_type'='ICEBERG')")
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name="readings"),
                             "EntityNotFoundException"))

    destination = {
        "RoleARN": role_arn,
        "CatalogConfiguration": {"CatalogARN": f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog"},
        "DestinationTableConfigurationList": [
            {"DestinationDatabaseName": database, "DestinationTableName": "readings"}],
        "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 60},
        "S3BackupMode": "FailedDataOnly",
        "S3Configuration": {"RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}",
                            "ErrorOutputPrefix": "rejected/"},
    }
    # The role's first use is the create itself, which IAM propagation can refuse for a while.
    for attempt in range(8):
        try:
            fh.create_delivery_stream(DeliveryStreamName=stream, DeliveryStreamType="DirectPut",
                                      IcebergDestinationConfiguration=destination,
                                      Tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _stream_gone(ctx, fh, stream), "ResourceNotFoundException"))
    deadline = time.monotonic() + _bounded(ctx, 240)
    while True:
        state = fh.describe_delivery_stream(DeliveryStreamName=stream)[
            "DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if state == "ACTIVE":
            break
        assert state == "CREATING", f"delivery stream reached {state!r} instead of ACTIVE"
        assert time.monotonic() < deadline, "delivery stream never became ACTIVE"
        time.sleep(2)

    sent = fh.put_record_batch(DeliveryStreamName=stream, Records=[
        {"Data": json.dumps({"id": rid, "ts": ts}).encode()} for rid, ts in _READINGS])
    assert sent["FailedPutCount"] == 0, f"Firehose refused records: {sent['RequestResponses']!r}"

    pause = 2.0
    deadline = time.monotonic() + _bounded(ctx, _COMMIT_BUDGET_S)
    while True:
        count = _sql(ctx, athena, workgroup, database, "SELECT count(*) FROM readings")[0][0]
        if count == str(len(_READINGS)):
            break
        failed = s3.list_objects_v2(Bucket=bucket, Prefix="rejected/").get("KeyCount", 0)
        assert failed == 0, f"Firehose wrote {failed} object(s) to the error prefix"
        assert time.monotonic() < deadline, f"the table holds {count} row(s), not {len(_READINGS)}"
        time.sleep(pause)
        pause = min(pause * 2, 15)

    partitions = sorted(tuple(row) for row in _sql(
        ctx, athena, workgroup, database,
        'SELECT CAST(partition.ts_day AS varchar), typeof(partition.ts_day), record_count '
        'FROM "readings$partitions"'))
    assert partitions == [("2024-04-18", "date", "2"), ("2024-04-19", "date", "1")], (
        f"the day partitions were {partitions!r}")

    first_day = sorted(row[0] for row in _sql(
        ctx, athena, workgroup, database,
        "SELECT id FROM readings WHERE ts >= TIMESTAMP '2024-04-18 00:00:00' "
        "AND ts < TIMESTAMP '2024-04-19 00:00:00'"))
    assert first_day == ["r-1", "r-2"], f"rows filtered to 2024-04-18 were {first_day!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
