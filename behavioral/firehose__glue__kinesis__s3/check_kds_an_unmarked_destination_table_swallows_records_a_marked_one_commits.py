"""kds-an-unmarked-destination-table-swallows-records-a-marked-one-commits."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-an-unmarked-destination-table-swallows-records-a-marked-one-commits"
GROUP = "iceberg-delivery-e2e"
SERVICES = ["firehose", "glue", "s3"]

#: Measured: 90.3 s to the first delivered object on a DirectPut stream with 60 s / 1 MiB hints.
#: Sized for the tail, and the declaration is what lifts the suite's wrapper to 1800 s.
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
    """Every key under prefix, paginated: an Iceberg delivery writes many small objects, so page
    one is not the set."""
    s3 = ctx.client("s3")
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out += [o["Key"] for o in page.get("Contents", [])]
    return out


def _mint_bucket(ctx) -> str:
    """A fresh Iceberg sink bucket. The delete is registered FIRST and the emptier SECOND, because
    on_cleanup is LIFO and a non-empty bucket cannot be deleted."""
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
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _mint_role(ctx, bucket: str) -> str:
    """The role Firehose assumes. Returns its ARN.

    The inline policy grants read on the stream, read/write on the sink, and the five Glue
    actions the Iceberg catalog path needs.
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
                       "Action": "sts:AssumeRole"}]}),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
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
    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real": CHECK})
    return db


_COLUMNS = [{"Name": "id", "Type": "string"},
            {"Name": "data", "Type": "string"},
            {"Name": "timestamp", "Type": "timestamp"}]


def _mint_table(ctx, db: str, bucket: str, table: str, marker: str) -> str:
    """A Glue table under `db`, marked Iceberg by one of the two routes, or by neither.

    `marker` is "iceberg-input" (OpenTableFormatInput.IcebergInput, the route that mints real
    Iceberg metadata), "table-type-parameter" (Parameters['table_type']='ICEBERG', a route that
    only labels the row) or "none".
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
    # Glue rejects tag_resource on a table/ ARN directly; the table is reachable for cleanup
    # through its already-tagged parent database.
    ctx.on_cleanup(lambda: glue.delete_table(DatabaseName=db, Name=table))
    glue.create_table(**kwargs)
    return table


def _iceberg_config(role_arn: str, bucket: str, db: str, table: str, catalog_arn: str,
                    **overrides) -> dict:
    """An IcebergDestinationConfiguration with nothing defaulted by us.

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
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return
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
@tags("axis:negative-delivery", "concern:data-plane", "concern:e2e", "concern:negative-classes", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A delivery stream pointed at an unmarked Glue table reaches ACTIVE and accepts a PutRecord
    with a RecordId, yet the record lands in no table at all, while a sibling stream pointed at an
    Iceberg-marked table in the same run commits a snapshot from an identical payload."""
    bucket = _mint_bucket(ctx)
    role_arn = _mint_role(ctx, bucket)
    db = _mint_database(ctx)
    marked = _mint_table(ctx, db, bucket, "marked_barrier", "iceberg-input")
    unmarked = _mint_table(ctx, db, bucket, "unmarked_sink", "none")
    fh = ctx.client("firehose")
    catalog = _catalog_arn(ctx)
    payload = json.dumps({"id": "swallow-probe", "data": "payload",
                         "timestamp": "2026-01-01T00:00:00Z"}).encode() + b"\n"

    marked_ds = ctx.unique_name("sim2real-kds-mk-")
    _register_ds_cleanup(ctx, marked_ds)
    _create_ds(ctx, DeliveryStreamName=marked_ds, DeliveryStreamType="DirectPut",
               IcebergDestinationConfiguration=_iceberg_config(
                   role_arn, bucket, db, marked, catalog,
                   BufferingHints={"SizeInMBs": 1, "IntervalInSeconds": 60}),
               Tags=[{"Key": "sim2real", "Value": CHECK}])
    unmarked_ds = ctx.unique_name("sim2real-kds-um-")
    _register_ds_cleanup(ctx, unmarked_ds)
    _create_ds(ctx, DeliveryStreamName=unmarked_ds, DeliveryStreamType="DirectPut",
               IcebergDestinationConfiguration=_iceberg_config(
                   role_arn, bucket, db, unmarked, catalog,
                   BufferingHints={"SizeInMBs": 1, "IntervalInSeconds": 60}),
               Tags=[{"Key": "sim2real", "Value": CHECK}])
    assert _wait_ds(ctx, marked_ds)["DeliveryStreamStatus"] == "ACTIVE", (
        "the marked barrier stream did not reach ACTIVE"
    )
    assert _wait_ds(ctx, unmarked_ds)["DeliveryStreamStatus"] == "ACTIVE", (
        f"the stream pointed at the unmarked table {unmarked!r} did not reach ACTIVE; real "
        f"Firehose accepts it, so this check's premise is that it does"
    )

    for name in (marked_ds, unmarked_ds):
        accepted = fh.put_record(DeliveryStreamName=name, Record={"Data": payload})
        assert accepted["RecordId"], (
            f"PutRecord into {name!r} returned no RecordId: {accepted!r}"
        )

    # The barrier: wait until the MARKED table has committed. Only then is an absence meaningful.
    landed = _poll(
        lambda: _keys(ctx, bucket, f"iceberg/{marked}/"),
        lambda got: (any(k.startswith(f"iceberg/{marked}/data/") for k in got)
                     and any("/snap-" in k for k in got)),
        timeout_s=_DELIVERY_DEADLINE_S, interval_s=15.0,
        description=f"the marked table {marked} committed its snapshot")
    assert any(k.endswith(".parquet") for k in landed), (
        f"the marked table's delivery landed no Parquet: {landed!r}"
    )

    # Scoped to the table's own data/metadata prefixes, never the error prefix: RetryOptions
    # defaults to a 300 s duration, and an error object written after that would be a claim about
    # a window this check does not bound.
    swallowed = _keys(ctx, bucket, f"iceberg/{unmarked}/")
    assert swallowed == [], (
        f"the unmarked table's prefix holds {swallowed!r}; real Firehose writes nothing there — a "
        f"record accepted with a RecordId reaches no table at all, which is the whole cost of the "
        f"marker not being validated at create time"
    )
    unmarked_params = ctx.client("glue").get_table(
        DatabaseName=db, Name=unmarked)["Table"].get("Parameters") or {}
    assert "metadata_location" not in unmarked_params, (
        f"the unmarked table acquired a metadata_location {unmarked_params!r} — delivery must not "
        f"retro-fit the Iceberg marker the create never validated"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
