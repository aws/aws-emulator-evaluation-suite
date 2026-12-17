"""format-conversion-enabled-without-output-format-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "format-conversion-enabled-without-output-format-rejected"
GROUP = "validation"
SERVICES = ["firehose"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the given not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it succeeded: {result!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delivery_role(ctx, iam, bucket: str, database: str, table: str) -> str:
    """A role Firehose may assume: writes to the bucket, reads the one Glue table's schema."""
    role = ctx.unique_name("sim2real-fh-dfc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "firehose.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    catalog = f"arn:aws:glue:{ctx.region}:{ctx.account}"
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                           "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["glue:GetTable", "glue:GetTableVersion", "glue:GetTableVersions"],
                "Resource": [f"{catalog}:catalog", f"{catalog}:database/{database}",
                             f"{catalog}:table/{database}/{table}"],
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="delivery", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="delivery"), "NoSuchEntity"))
    return arn


def _create_when_role_visible(fh, **kwargs) -> dict:
    """CreateDeliveryStream, retried while a new role is not yet assumable by Firehose."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fh.create_delivery_stream(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "role" not in err.get("Message", "").lower():
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _delete_stream_and_wait(fh, name: str) -> None:
    """Delete the stream, then poll until it is gone so its role and bucket outlive it."""
    try:
        fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name!r} was still present 240 s after its delete")


def _wait_active(fh, name: str) -> dict:
    """Poll the stream to a terminal status and return its description."""
    deadline = time.monotonic() + 180
    while True:
        desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        if desc["DeliveryStreamStatus"] in ("ACTIVE", "CREATING_FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"stream still {desc['DeliveryStreamStatus']!r} after 180 s")
        time.sleep(2)


def _stream_names(fh) -> set[str]:
    names: set[str] = set()
    start = None
    while True:
        kwargs = {"Limit": 100}
        if start:
            kwargs["ExclusiveStartDeliveryStreamName"] = start
        page = fh.list_delivery_streams(**kwargs)
        names.update(page["DeliveryStreamNames"])
        if not page.get("HasMoreDeliveryStreams") or not page["DeliveryStreamNames"]:
            return names
        start = page["DeliveryStreamNames"][-1]


def _destination(role_arn: str, bucket: str, conversion: dict) -> dict:
    # Format conversion requires a buffer of at least 64 MiB.
    return {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "BufferingHints": {"SizeInMBs": 64, "IntervalInSeconds": 60},
        "DataFormatConversionConfiguration": conversion,
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Record format conversion enabled with a schema and a deserializer but no serializer is
    refused at create and no stream appears; adding a Parquet serializer creates the stream.

    Reference: https://docs.aws.amazon.com/firehose/latest/APIReference/API_DataFormatConversionConfiguration.html
    Reference: https://docs.aws.amazon.com/firehose/latest/dev/record-format-conversion.html
    """
    fh = ctx.client("firehose")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    glue = ctx.client("glue")

    bucket = ctx.unique_name("sim2real-fh-dfc-")
    create_args = {"Bucket": bucket}
    # us-east-1 is the S3 default Region and refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))

    database = ctx.unique_name("sim2real_fh_dfc_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    table = "readings"
    glue.create_table(DatabaseName=database, TableInput={
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": "sensor", "Type": "string"}, {"Name": "value", "Type": "int"}],
            "Location": f"s3://{bucket}/readings/",
        },
    })
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_table(DatabaseName=database, Name=table), "EntityNotFoundException"))

    role_arn = _delivery_role(ctx, iam, bucket, database, table)
    schema = {"RoleARN": role_arn, "DatabaseName": database, "TableName": table,
              "Region": ctx.region, "VersionId": "LATEST"}
    reader = {"Deserializer": {"OpenXJsonSerDe": {}}}
    writer = {"Serializer": {"ParquetSerDe": {}}}

    control = ctx.unique_name("sim2real-fh-dfc-ok-")
    ctx.on_cleanup(lambda: _delete_stream_and_wait(fh, control))
    _create_when_role_visible(
        fh, DeliveryStreamName=control, DeliveryStreamType="DirectPut", Tags=_TAG,
        ExtendedS3DestinationConfiguration=_destination(role_arn, bucket, {
            "Enabled": True, "SchemaConfiguration": schema,
            "InputFormatConfiguration": reader, "OutputFormatConfiguration": writer,
        }),
    )
    described = _wait_active(fh, control)
    assert described["DeliveryStreamStatus"] == "ACTIVE", (
        f"the control stream ended {described['DeliveryStreamStatus']!r}, expected 'ACTIVE'"
    )
    stored = described["Destinations"][0]["ExtendedS3DestinationDescription"][
        "DataFormatConversionConfiguration"]
    assert stored["Enabled"] is True and "ParquetSerDe" in stored["OutputFormatConfiguration"][
        "Serializer"], f"the control stream stored conversion {stored!r}, expected Parquet enabled"
    assert stored["SchemaConfiguration"]["TableName"] == table, (
        f"the control stream stored schema {stored['SchemaConfiguration']!r}, expected {table!r}"
    )

    refused = ctx.unique_name("sim2real-fh-dfc-bad-")
    ctx.on_cleanup(lambda: _delete_stream_and_wait(fh, refused))
    got = _refusal(lambda: fh.create_delivery_stream(
        DeliveryStreamName=refused, DeliveryStreamType="DirectPut", Tags=_TAG,
        ExtendedS3DestinationConfiguration=_destination(role_arn, bucket, {
            "Enabled": True, "SchemaConfiguration": schema, "InputFormatConfiguration": reader,
        }),
    ))
    expected = ("InvalidArgumentException", "OutputFormatConfiguration must not be null")
    assert got == expected, f"conversion without a serializer was answered {got!r}, expected {expected!r}"

    names = _stream_names(fh)
    assert control in names, "the control stream is missing from ListDeliveryStreams"
    assert refused not in names, "the refused stream name is listed: the create took effect"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
