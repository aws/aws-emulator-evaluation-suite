"""kds-an-iceberg-timestamp-column-rejects-the-space-separated-sql-spelling."""

from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-an-iceberg-timestamp-column-rejects-the-space-separated-sql-spelling"
GROUP = "iceberg-delivery-e2e"
SERVICES = ["firehose", "glue", "s3"]

def _committed_records(ctx, bucket: str, table: str, keys: list[str]) -> int:
    """Records accounted for by the newest committed metadata.json, or -1 if none has committed.

    -1 rather than 0 so the poll predicate cannot confuse "no commit yet" with "a commit of zero
    records", and so a caller that compares against a real count reads the difference.
    """
    versions = sorted(k for k in keys
                      if k.startswith(f"iceberg/{table}/metadata/") and k.endswith(".metadata.json"))
    if len(versions) < 2:
        return -1
    metadata = json.loads(ctx.client("s3").get_object(
        Bucket=bucket, Key=versions[-1])["Body"].read())
    return sum(int(snapshot["summary"]["added-records"]) for snapshot in metadata["snapshots"])


#: The four spellings, asserted together. Three are accepted and the FIRST is not; the order is
#: load-bearing only in that the rejected one is named by label below rather than by position.
_TIMESTAMP_FORMS = (
    ("space-separated", "2026-09-12 00:00:00"),
    ("iso8601-utc", "2026-09-12T00:00:00Z"),
    ("iso8601-naive", "2026-09-12T00:00:00"),
    ("epoch-millis", 1789171200000),
)

#: Measured: the first data object appeared at 90.3 s on a DirectPut stream with 60 s / 1 MiB
#: hints, and the failure object at 90.3 s too. Sized for the tail; also what lifts the suite's
#: validation wrapper to 1800 s.
_DELIVERY_DEADLINE_S = 900


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _keys(ctx, bucket: str, prefix: str = "") -> list[str]:
    """Every key under prefix, paginated.

    An Iceberg delivery writes many small objects, so page one is not the whole set.
    """
    s3 = ctx.client("s3")
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out += [o["Key"] for o in page.get("Contents", [])]
    return out


def _mint_bucket(ctx) -> str:
    """A fresh Iceberg sink bucket.

    The check empties the bucket itself before deleting it. The delete is registered FIRST
    and the emptier SECOND, because on_cleanup is LIFO and a non-empty bucket cannot be deleted.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-kds-")

    def _delete() -> None:
        try:
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    def _empty() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if batch:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_delete)
    ctx.on_cleanup(_empty)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region that refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    return bucket


def _mint_role(ctx, bucket: str) -> str:
    """The role Firehose assumes. Returns its ARN.

    The inline policy grants: read the stream, read/write the sink, and the
    five Glue actions the Iceberg catalog path needs.
    """
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-kds-")
    # LIFO: the role delete is registered first so it pops LAST, after its inline policy is gone.
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName="firehose-iceberg"))
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Principal": {"Service": "firehose.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}))
    iam.put_role_policy(RoleName=role, PolicyName="firehose-iceberg", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:GetBucketLocation",
                        "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:AbortMultipartUpload"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow",
             "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                        "kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:ListShards"],
             "Resource": "*"},
            {"Effect": "Allow",
             "Action": ["glue:GetTable", "glue:GetTableVersion", "glue:GetTableVersions",
                        "glue:GetDatabase", "glue:UpdateTable"],
             "Resource": "*"},
            {"Effect": "Allow", "Action": ["logs:PutLogEvents", "logs:CreateLogStream"],
             "Resource": "*"}]}))
    return iam.get_role(RoleName=role)["Role"]["Arn"]


def _mint_database(ctx) -> str:
    """A fresh Glue database. `unique_name` yields prefix + 12 hex, so an underscore prefix keeps
    the whole name inside Glue's lowercase-alphanumeric-and-underscore charset."""
    glue = ctx.client("glue")
    db = ctx.unique_name("sim2real_kds_")
    ctx.on_cleanup(lambda: glue.delete_database(Name=db))
    glue.create_database(DatabaseInput={"Name": db})
    return db


_COLUMNS = [{"Name": "id", "Type": "string"},
            {"Name": "data", "Type": "string"},
            {"Name": "timestamp", "Type": "timestamp"}]


def _mint_table(ctx, db: str, bucket: str, table: str, marker: str) -> str:
    """A Glue table under `db`, marked Iceberg by one of the two routes, or by neither.

    `marker` is "iceberg-input" (OpenTableFormatInput.IcebergInput, the route that mints real
    Iceberg metadata), "table-type-parameter" or "none".
    """
    glue = ctx.client("glue")
    table_input = {"Name": table, "TableType": "EXTERNAL_TABLE",
                   "StorageDescriptor": {"Columns": list(_COLUMNS),
                                         "Location": f"s3://{bucket}/iceberg/{table}/"}}
    kwargs = {"DatabaseName": db, "TableInput": table_input}
    if marker == "iceberg-input":
        kwargs["OpenTableFormatInput"] = {"IcebergInput": {"MetadataOperation": "CREATE",
                                                          "Version": "2"}}
    elif marker == "table-type-parameter":
        table_input["Parameters"] = {"table_type": "ICEBERG", "format": "parquet"}
        table_input["StorageDescriptor"].update({
            "InputFormat": "org.apache.iceberg.mr.hive.HiveIcebergInputFormat",
            "OutputFormat": "org.apache.iceberg.mr.hive.HiveIcebergOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.iceberg.mr.hive.HiveIcebergSerDe"}})
    ctx.on_cleanup(lambda: glue.delete_table(DatabaseName=db, Name=table))
    glue.create_table(**kwargs)
    return table


def _iceberg_config(role_arn: str, bucket: str, db: str, table: str, catalog_arn: str,
                    **overrides) -> dict:
    """The IcebergDestinationConfiguration the task builds, with nothing defaulted by us.

    BufferingHints is left OUT of the base so a check can assert the SERVICE default; pass it in
    `overrides` when the check wants delivery sooner than the default interval.
    """
    config = {
        "RoleARN": role_arn,
        "CatalogConfiguration": {"CatalogARN": catalog_arn},
        "DestinationTableConfigurationList": [
            {"DestinationDatabaseName": db, "DestinationTableName": table}],
        "S3Configuration": {"RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}",
                            "ErrorOutputPrefix": "errors/"},
    }
    config.update(overrides)
    return config


def _catalog_arn(ctx) -> str:
    account = ctx.client("sts").get_caller_identity()["Account"]
    return f"arn:aws:glue:{ctx.region}:{account}:catalog"


def _register_ds_cleanup(ctx, name: str) -> None:
    """Register the delivery-stream teardown BEFORE the create it undoes — including for a create
    the check EXPECTS to fail.

    A create expected to fail that is ACCEPTED instead leaves a live delivery stream with no
    cleanup registered; that is measured, and it leaked two streams. Registering first makes the
    outcome irrelevant.
    """
    fh = ctx.client("firehose")

    def _net() -> None:
        try:
            fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        deadline = time.monotonic() + 300.0
        while time.monotonic() < deadline:
            try:
                fh.describe_delivery_stream(DeliveryStreamName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(5.0)
        raise AssertionError(f"delivery stream {name} still exists 300s after delete")

    ctx.on_cleanup(_net)


def _create_ds(ctx, **kwargs) -> dict:
    """create_delivery_stream with the fresh-role assumability transient retried, bounded.

    Measured: the FIRST create against a role created seconds earlier fails
    InvalidArgumentException "Firehose is unable to assume role <arn>" and converged after 3
    rounds / 10.3 s; every later create against the same role succeeded on round 1. A carve
    inherits none of CloudFormation's waits, so the retry has to live in the check — and the
    retry is scoped to that one message so a real InvalidArgumentException is not swallowed.
    """
    fh = ctx.client("firehose")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            return fh.create_delivery_stream(**kwargs)
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            # Measured twice: a role created seconds earlier produces EITHER "Firehose is unable to
            # assume role <arn>" OR "The security token included in the request is invalid. Ensure
            # that the provided IAM role associated with firehose is not deleted." Both are the same
            # IAM propagation transient, so both are retried -- and only these two, so a real
            # InvalidArgumentException about the request body is still raised at once.
            transient = ("unable to assume role" in message
                         or "security token included in the request is invalid" in message)
            if transient and time.monotonic() < deadline:
                time.sleep(5.0)
                continue
            raise


def _wait_ds(ctx, name: str, *, timeout_s=420.0) -> dict:
    """DeliveryStreamDescription once the stream leaves CREATING.

    Polls for ANY terminal state and lets the caller assert on it: waiting only for ACTIVE turns a
    CREATING_FAILED stream into a timeout rather than the status that explains it.
    """
    fh = ctx.client("firehose")
    return _poll(
        lambda: fh.describe_delivery_stream(
            DeliveryStreamName=name)["DeliveryStreamDescription"],
        lambda d: d["DeliveryStreamStatus"] != "CREATING",
        timeout_s=timeout_s, interval_s=5.0,
        description=f"delivery stream {name} left CREATING")


# timing:real-time — buffer: 60 s https://docs.aws.amazon.com/firehose/latest/APIReference/API_BufferingHints.html
@tags("axis:rejection", "concern:negative-classes", "concern:e2e", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """An Iceberg `timestamp` column accepts ISO-8601 with and without a zone offset and epoch
    milliseconds, but REJECTS the space-separated SQL spelling "YYYY-MM-DD HH:MM:SS": that record
    is routed to `iceberg-failed/` in the ErrorOutputPrefix while the other three commit.
    """
    bucket = _mint_bucket(ctx)
    role_arn = _mint_role(ctx, bucket)
    db = _mint_database(ctx)
    table = _mint_table(ctx, db, bucket, "timestamp_table", "iceberg-input")
    fh = ctx.client("firehose")

    ds = ctx.unique_name("sim2real-kds-ts-")
    _register_ds_cleanup(ctx, ds)
    _create_ds(ctx, DeliveryStreamName=ds, DeliveryStreamType="DirectPut",
               IcebergDestinationConfiguration=_iceberg_config(
                   role_arn, bucket, db, table, _catalog_arn(ctx),
                   BufferingHints={"SizeInMBs": 1, "IntervalInSeconds": 60}))
    assert _wait_ds(ctx, ds)["DeliveryStreamStatus"] == "ACTIVE", (
        f"delivery stream {ds} did not reach ACTIVE"
    )

    for label, value in _TIMESTAMP_FORMS:
        response = fh.put_record(DeliveryStreamName=ds, Record={
            "Data": json.dumps({"id": label, "data": "ts-probe",
                               "timestamp": value}).encode() + b"\n"})
        assert response["RecordId"], (
            f"PutRecord for the {label!r} timestamp form returned no RecordId: {response!r}"
        )

    # Cardinality before content, and poll to the COUNT rather than to the first object: the data
    # object appears before the Iceberg commit that accounts for it, so exiting on "a parquet
    # exists" leaves the snapshot summary half-written. The bound is >= the valid-form count and the
    # assertion below is ==, so a run in which the malformed record ALSO committed still fails.
    valid_forms = len(_TIMESTAMP_FORMS) - 1
    landed = _poll(
        lambda: _keys(ctx, bucket),
        lambda got: (any(k.startswith("errors/") for k in got)
                     and _committed_records(ctx, bucket, table, got) >= valid_forms),
        timeout_s=_DELIVERY_DEADLINE_S, interval_s=15.0,
        description=(f"the {valid_forms} accepted forms committed and the rejected one reached the "
                     f"error prefix"))

    failures = [k for k in landed if k.startswith("errors/")]
    assert all("iceberg-failed/" in k for k in failures), (
        f"the failed record was written to {failures!r}; real Firehose partitions Iceberg failures "
        f"under an iceberg-failed/ segment of the ErrorOutputPrefix"
    )
    rejected_payloads = []
    for key in failures:
        for line in ctx.client("s3").get_object(Bucket=bucket, Key=key)["Body"].read().splitlines():
            record = json.loads(line)
            assert record["errorCode"] == "Iceberg.MalformedFieldWithinRecord", (
                f"the failed record reports errorCode {record['errorCode']!r}, expected "
                f"Iceberg.MalformedFieldWithinRecord"
            )
            assert record["attemptsMade"] >= 1, (
                f"the failure envelope reports attemptsMade {record['attemptsMade']!r}"
            )
            rejected_payloads.append(
                json.loads(base64.b64decode(record["rawData"]).decode())["timestamp"])

    space_form = dict(_TIMESTAMP_FORMS)["space-separated"]
    assert rejected_payloads == [space_form], (
        f"the error prefix holds the timestamp values {rejected_payloads!r}; exactly the "
        f"space-separated form {space_form!r} must be rejected and nothing else"
    )

    data_objects = [k for k in landed if k.startswith(f"iceberg/{table}/data/")]
    assert data_objects, (
        f"no accepted record reached the table's data prefix, so the rejection above is not a "
        f"discrimination — the whole bucket holds {landed!r}"
    )
    added = _committed_records(ctx, bucket, table, _keys(ctx, bucket))
    assert added == valid_forms, (
        f"the committed Iceberg snapshots account for {added} records; {valid_forms} of the "
        f"{len(_TIMESTAMP_FORMS)} timestamp forms are valid, so exactly that many must commit — a "
        f"higher number means the malformed record was committed as well as reported failed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
