"""kds-omitted-iceberg-buffering-hints-default-to-5-mib-and-300-seconds."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-omitted-iceberg-buffering-hints-default-to-5-mib-and-300-seconds"
GROUP = "iceberg-destination-config"
SERVICES = ["firehose", "glue", "s3"]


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


def _mint_bucket(ctx) -> str:
    """A fresh Iceberg sink bucket, emptied before delete since on_cleanup is LIFO and a
    non-empty bucket cannot be deleted."""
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
    # us-east-1 is S3's default region: it rejects an explicit LocationConstraint for its own name.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real:check", "Value": CHECK}]})
    return bucket


def _mint_role(ctx, bucket: str) -> str:
    """The role Firehose assumes to read the stream, read/write the sink and manage the Iceberg
    catalog table. Returns its ARN."""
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
        Tags=[{"Key": "sim2real:check", "Value": CHECK}])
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
    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real:check": CHECK})
    return db


#: Columns for the Iceberg table under test.
_COLUMNS = [{"Name": "id", "Type": "string"},
            {"Name": "data", "Type": "string"},
            {"Name": "timestamp", "Type": "timestamp"}]


def _mint_table(ctx, db: str, bucket: str, table: str, marker: str) -> str:
    """A Glue table under `db`, marked Iceberg by one of two routes, or by neither.

    `marker` is "iceberg-input" (OpenTableFormatInput.IcebergInput, which mints real Iceberg
    metadata), "table-type-parameter" (Parameters['table_type']='ICEBERG', which only labels the
    row) or "none".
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
    """The IcebergDestinationConfiguration the check builds, with nothing defaulted by us.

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
    """Register the delivery-stream teardown BEFORE the create it undoes, including for a create
    the check expects to fail, so an unexpectedly accepted create still gets torn down."""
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

    A role created seconds earlier can make Firehose answer InvalidArgumentException before IAM
    propagation catches up; only that specific transient is retried, so a real
    InvalidArgumentException about the request body still raises at once.
    """
    fh = ctx.client("firehose")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            return fh.create_delivery_stream(**kwargs)
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            # A role created seconds earlier produces EITHER "Firehose is unable to assume role
            # <arn>" OR "The security token included in the request is invalid. Ensure that the
            # provided IAM role associated with firehose is not deleted." Both are the same IAM
            # propagation transient, so both are retried -- and only these two, so a real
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


@tags("axis:happy-path", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Omitting BufferingHints, RetryOptions, S3BackupMode and ProcessingConfiguration gets back
    Firehose's documented Iceberg defaults on describe, not absence — except
    ProcessingConfiguration itself, which must stay absent, never {"Enabled": False}.
    """
    bucket = _mint_bucket(ctx)
    role_arn = _mint_role(ctx, bucket)
    db = _mint_database(ctx)
    table = _mint_table(ctx, db, bucket, "defaults_table", "iceberg-input")

    ds = ctx.unique_name("sim2real-kds-")
    _register_ds_cleanup(ctx, ds)
    _create_ds(ctx, DeliveryStreamName=ds, DeliveryStreamType="DirectPut",
               IcebergDestinationConfiguration=_iceberg_config(
                   role_arn, bucket, db, table, _catalog_arn(ctx)),
               Tags=[{"Key": "sim2real:check", "Value": CHECK}])
    desc = _wait_ds(ctx, ds)
    assert desc["DeliveryStreamStatus"] == "ACTIVE", (
        f"delivery stream {ds} reached {desc['DeliveryStreamStatus']!r}, not ACTIVE"
    )
    iceberg = desc["Destinations"][0]["IcebergDestinationDescription"]

    assert iceberg["BufferingHints"] == {"SizeInMBs": 5, "IntervalInSeconds": 300}, (
        f"the DEFAULT Iceberg buffering hints came back {iceberg['BufferingHints']!r}; real "
        f"Firehose applies 5 MiB / 300 s when the create omits them"
    )
    assert iceberg["RetryOptions"] == {"DurationInSeconds": 300}, (
        f"the default RetryOptions came back {iceberg.get('RetryOptions')!r}, expected 300 s"
    )
    assert iceberg["S3BackupMode"] == "FailedDataOnly", (
        f"the default S3BackupMode came back {iceberg.get('S3BackupMode')!r}"
    )
    assert iceberg["AppendOnly"] is False, (
        f"the default AppendOnly came back {iceberg.get('AppendOnly')!r}; it must be present and "
        f"False, not absent"
    )
    assert iceberg["CloudWatchLoggingOptions"] == {"Enabled": False}, (
        f"the default CloudWatchLoggingOptions came back "
        f"{iceberg.get('CloudWatchLoggingOptions')!r}"
    )
    assert "ProcessingConfiguration" not in iceberg, (
        f"ProcessingConfiguration was never sent and must stay ABSENT; describe reports "
        f"{iceberg.get('ProcessingConfiguration')!r}. An emulator that materialises it as "
        f"{{'Enabled': False}} has invented a configuration the caller can then read back and act on"
    )

    s3_dest = iceberg["S3DestinationDescription"]
    assert s3_dest["BufferingHints"] == {"SizeInMBs": 5, "IntervalInSeconds": 300}, (
        f"the nested S3 buffering defaults came back {s3_dest['BufferingHints']!r}"
    )
    assert s3_dest["CompressionFormat"] == "UNCOMPRESSED", (
        f"the default CompressionFormat came back {s3_dest['CompressionFormat']!r}"
    )
    assert s3_dest["EncryptionConfiguration"] == {"NoEncryptionConfig": "NoEncryption"}, (
        f"the default EncryptionConfiguration came back {s3_dest['EncryptionConfiguration']!r}; "
        f"the union arm is spelled NoEncryptionConfig: NoEncryption, not an empty map"
    )
    assert "Prefix" not in s3_dest, (
        f"S3Configuration.Prefix was never sent and must stay absent; describe reports "
        f"{s3_dest.get('Prefix')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
