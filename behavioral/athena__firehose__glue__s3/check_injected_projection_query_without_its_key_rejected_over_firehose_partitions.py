"""injected-projection-query-without-its-key-rejected-over-firehose-partitions."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "injected-projection-query-without-its-key-rejected-over-firehose-partitions"
GROUP = "partition-projection"
SERVICES = ["athena", "firehose", "glue", "s3"]

# Dynamic partitioning holds a 64 MiB buffer floor, so the 60 s interval is what flushes.
_DELIVERY_BUDGET_S = 420
_ROWS = {"tenant-north": ["n-1", "n-2"], "tenant-south": ["s-1"]}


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


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                  for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3, bucket: str) -> None:
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})


def _delivery_role(ctx, iam, name: str, bucket: str) -> str:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"sts:ExternalId": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    writes = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation",
                   "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="deliver", PolicyDocument=json.dumps(writes))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver"),
                             "NoSuchEntity"))
    return arn


def _delete_stream_and_wait(ctx, fh, name: str) -> None:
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


def _create_partitioned_stream(ctx, fh, name: str, role_arn: str, bucket: str) -> None:
    config = {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "Prefix": "events/tenant=!{partitionKeyFromQuery:tenant}/",
        "ErrorOutputPrefix": "failed/!{firehose:error-output-type}/",
        "BufferingHints": {"SizeInMBs": 64, "IntervalInSeconds": 60},
        "DynamicPartitioningConfiguration": {"Enabled": True},
        "ProcessingConfiguration": {"Enabled": True, "Processors": [{
            "Type": "MetadataExtraction",
            "Parameters": [
                {"ParameterName": "MetadataExtractionQuery", "ParameterValue": "{tenant:.tenant}"},
                {"ParameterName": "JsonParsingEngine", "ParameterValue": "JQ-1.6"}]}]},
    }
    # The role's first use is the create itself, which IAM propagation can refuse for a while.
    for attempt in range(8):
        try:
            fh.create_delivery_stream(
                DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=config,
                Tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _delete_stream_and_wait(ctx, fh, name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + _bounded(ctx, 240)
    while True:
        status = fh.describe_delivery_stream(DeliveryStreamName=name)[
            "DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return
        assert status == "CREATING", f"delivery stream reached {status!r} instead of ACTIVE"
        assert time.monotonic() < deadline, "delivery stream never became ACTIVE"
        time.sleep(2)


def _keys_under(s3, bucket: str, prefix: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return [o["Key"] for page in pages for o in page.get("Contents", [])]


def _query(ctx, athena, workgroup: str, database: str, sql: str) -> dict:
    """Run ``sql`` to a terminal state; return the final QueryExecution."""
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup,
                                       QueryExecutionContext={"Database": database})[
        "QueryExecutionId"]
    deadline = time.monotonic() + _bounded(ctx, 120)
    while True:
        execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if execution["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return execution
        assert time.monotonic() < deadline, f"query {sql!r} never finished"
        time.sleep(1)


def _ids(athena, execution: dict) -> list[str]:
    assert execution["Status"]["State"] == "SUCCEEDED", (
        f"expected the query to succeed, got {execution['Status']!r}")
    rows = athena.get_query_results(QueryExecutionId=execution["QueryExecutionId"])[
        "ResultSet"]["Rows"]
    return sorted(r["Data"][0]["VarCharValue"] for r in rows[1:])


# timing:real-time — buffer: 60 s https://docs.aws.amazon.com/firehose/latest/APIReference/API_BufferingHints.html
@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A query on a table whose partition key uses the injected projection type is refused
    when it names no value for that key, while keyed queries read the Firehose partitions.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/partition-projection-dynamic-id-partitioning.html
    """
    s3, iam, fh = ctx.client("s3"), ctx.client("iam"), ctx.client("firehose")
    glue, athena = ctx.client("glue"), ctx.client("athena")
    bucket = ctx.unique_name("sim2real-xsvc-inj-")
    role = ctx.unique_name("sim2real-xsvc-inj-")
    stream = ctx.unique_name("sim2real-xsvc-inj-")
    database = ctx.unique_name("sim2real_xsvc_inj_").replace("-", "_")
    workgroup = ctx.unique_name("sim2real-xsvc-inj-")

    _make_bucket(ctx, s3, bucket)
    role_arn = _delivery_role(ctx, iam, role, bucket)
    _create_partitioned_stream(ctx, fh, stream, role_arn, bucket)

    records = [{"Data": (json.dumps({"id": rid, "tenant": tenant}) + "\n").encode()}
               for tenant, ids in _ROWS.items() for rid in ids]
    put = fh.put_record_batch(DeliveryStreamName=stream, Records=records)
    assert put["FailedPutCount"] == 0, f"Firehose refused records: {put['RequestResponses']!r}"

    pause = 2.0
    deadline = time.monotonic() + _bounded(ctx, _DELIVERY_BUDGET_S)
    while not all(_keys_under(s3, bucket, f"events/tenant={t}/") for t in _ROWS):
        assert not _keys_under(s3, bucket, "failed/"), (
            f"records went to the error prefix: {_keys_under(s3, bucket, 'failed/')!r}")
        assert time.monotonic() < deadline, (
            f"partitions never delivered; keys: {_keys_under(s3, bucket, 'events/')!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15)

    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                             "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": "events",
        "TableType": "EXTERNAL_TABLE",
        "PartitionKeys": [{"Name": "tenant", "Type": "string"}],
        "Parameters": {
            "classification": "json",
            "projection.enabled": "true",
            "projection.tenant.type": "injected",
            "storage.location.template": f"s3://{bucket}/events/tenant=${{tenant}}/",
        },
        "StorageDescriptor": {
            "Columns": [{"Name": "id", "Type": "string"}],
            "Location": f"s3://{bucket}/events/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.openx.data.jsonserde.JsonSerDe"},
        },
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name="events"),
                             "EntityNotFoundException"))

    athena.create_work_group(Name=workgroup, Tags=[{"Key": "sim2real", "Value": CHECK}],
                             Configuration={
                                 "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/results/"},
                                 "EnforceWorkGroupConfiguration": True})
    ctx.on_cleanup(lambda: _drop_workgroup(athena, workgroup))

    north = _ids(athena, _query(ctx, athena, workgroup, database,
                                "SELECT id FROM events WHERE tenant = 'tenant-north'"))
    assert north == _ROWS["tenant-north"], f"tenant-north rows were {north!r}"
    both = _ids(athena, _query(ctx, athena, workgroup, database,
                               "SELECT id FROM events WHERE tenant IN ('tenant-north', 'tenant-south')"))
    assert both == sorted(_ROWS["tenant-north"] + _ROWS["tenant-south"]), (
        f"rows over both injected values were {both!r}")

    refused = _query(ctx, athena, workgroup, database, "SELECT id FROM events")
    status = refused["Status"]
    assert status["State"] == "FAILED", f"a query with no tenant value ended {status!r}"
    error = status.get("AthenaError", {})
    assert error.get("ErrorCategory") == 2, f"the refusal was not a user error: {error!r}"
    assert error.get("ErrorType") == 1100, f"the refusal carried ErrorType {error!r}"
    expected = ("CONSTRAINT_VIOLATION: For the injected projected partition column tenant, the "
                "WHERE clause must contain only static equality conditions, and at least one such "
                "condition must be present.")
    assert error.get("ErrorMessage") == expected, f"the refusal said {error.get('ErrorMessage')!r}"
    assert refused["Statistics"]["DataScannedInBytes"] == 0, (
        f"the refused query scanned data: {refused.get('Statistics')!r}")

    south = _ids(athena, _query(ctx, athena, workgroup, database,
                                "SELECT id FROM events WHERE tenant = 'tenant-south'"))
    assert south == _ROWS["tenant-south"], f"tenant-south rows after the refusal were {south!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
