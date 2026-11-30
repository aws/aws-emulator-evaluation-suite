"""s3-tables-channel-creates-its-table-under-the-table-bucket-customer-key."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-tables-channel-creates-its-table-under-the-table-bucket-customer-key"
GROUP = "data-plane"
SERVICES = ["glue", "iam", "kinesis", "kms", "s3", "s3tables"]

_TABLE_DEADLINE_S = 900.0
_SETTLE_DEADLINE_S = 300.0
_FEED_EVERY_S = 30.0
_MARK = "kin-tbl-cmk"


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


# timing:real-time — buffer: 300 s https://docs.aws.amazon.com/streams/latest/dev/data-delivery-st-about.html
@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """Once records flow, a streaming-table channel whose table bucket defaults to a customer
    managed key creates its Iceberg table there, and S3 Tables reports that table encrypted with
    aws:kms under the same key.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/data-delivery-iam.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-tables-kms-permissions.html
    """
    _FAILED_TEARDOWNS.clear()
    s3tables = ctx.client("s3tables")
    table_bucket_name = ctx.unique_name(f"sim2real-{_MARK}-tb-").lower()
    table_bucket_arn = f"arn:aws:s3tables:{ctx.region}:{ctx.account}:bucket/{table_bucket_name}"
    table = ctx.unique_name("t_").lower().replace("-", "_")
    namespace = ctx.unique_name("ns_").lower().replace("-", "_")

    key_arn = _key_for_tables(ctx, table_bucket_arn)
    schema_arn = _schema(ctx)
    dlq_arn = _dlq_bucket(ctx)
    created_arn = _table_bucket(ctx, table_bucket_name, namespace, table, key_arn)
    assert created_arn == table_bucket_arn, (
        f"CreateTableBucket returned an ARN other than the documented form for {table_bucket_name!r}"
    )
    bucket_enc = s3tables.get_table_bucket_encryption(tableBucketARN=table_bucket_arn)["encryptionConfiguration"]
    assert bucket_enc == {"sseAlgorithm": "aws:kms", "kmsKeyArn": key_arn}, (
        f"table bucket default encryption should be aws:kms under the created key; got sseAlgorithm="
        f"{bucket_enc.get('sseAlgorithm')!r}, key matches: {bucket_enc.get('kmsKeyArn') == key_arn!r}"
    )

    stream_name, stream_arn = _stream(ctx)
    role_arn = _role(ctx, table_bucket_arn, dlq_arn, schema_arn, key_arn)
    channel_arn = _channel(ctx, role_arn, stream_arn, schema_arn, dlq_arn, table_bucket_arn, namespace, table, key_arn)
    _active(ctx, channel_arn)

    made = _feed_until_table(ctx, stream_name, table_bucket_arn, namespace, table)
    assert made["name"] == table and made["namespace"] == [namespace], (
        f"GetTable answered for name={made['name']!r} namespace={made['namespace']!r}, "
        f"expected {table!r} in [{namespace!r}]"
    )
    enc = s3tables.get_table_encryption(tableBucketARN=table_bucket_arn, namespace=namespace, name=table)[
        "encryptionConfiguration"
    ]
    assert enc.get("sseAlgorithm") == "aws:kms", (
        f"the delivered table should be encrypted with aws:kms, got sseAlgorithm={enc.get('sseAlgorithm')!r}"
    )
    assert enc.get("kmsKeyArn") == key_arn, (
        "the delivered table should be encrypted under the table bucket's customer managed key; "
        f"a kmsKeyArn was {'reported but differs' if enc.get('kmsKeyArn') else 'not reported'}"
    )


def _left(ctx, cap_s: float, floor_s: float = 30.0) -> float:
    """A wait's cap, held under the check's remaining time with a floor."""
    remaining = ctx.time_left()
    if remaining is None:
        return cap_s
    return max(floor_s, min(cap_s, remaining - 90.0))


def _key_for_tables(ctx, table_bucket_arn: str) -> str:
    kms = ctx.client("kms")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AccountAdministers",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "TablesMaintenance",
                "Effect": "Allow",
                "Principal": {"Service": "maintenance.s3tables.amazonaws.com"},
                "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
                "Resource": "*",
                "Condition": {"StringLike": {"kms:EncryptionContext:aws:s3:arn": f"{table_bucket_arn}/*"}},
            },
        ],
    }
    meta = kms.create_key(
        Description=f"sim2real {_MARK} table bucket key",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Policy=json.dumps(policy),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]

    def _schedule(key_id=meta["KeyId"]) -> None:
        try:
            _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    _on_cleanup(ctx, _schedule)
    return meta["Arn"]


def _schema(ctx) -> str:
    glue = ctx.client("glue")
    registry = ctx.unique_name(f"sim2real-{_MARK}-reg-")
    glue.create_registry(RegistryName=registry, Tags={"sim2real": CHECK})

    def _drop_registry() -> None:
        try:
            glue.delete_registry(RegistryId={"RegistryName": registry})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    _on_cleanup(ctx, _drop_registry)
    body = {
        "$schema": "http://json-schema.org/draft-07/schema#",
        "type": "object",
        "properties": {
            "item": {"type": "string"},
            "event_time": {"type": "string", "format": "date-time"},
            "qty": {"type": "integer"},
        },
        "required": ["item", "event_time"],
    }
    arn = glue.create_schema(
        RegistryId={"RegistryName": registry},
        SchemaName=ctx.unique_name(f"sim2real-{_MARK}-sch-"),
        DataFormat="JSON",
        Compatibility="NONE",
        SchemaDefinition=json.dumps(body),
    )["SchemaArn"]

    def _drop_schema() -> None:
        try:
            glue.delete_schema(SchemaId={"SchemaArn": arn})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    _on_cleanup(ctx, _drop_schema)
    return arn


def _dlq_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name(f"sim2real-{_MARK}-dlq-").lower()
    params: dict = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def _drop() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=name, Delete={"Objects": keys})
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    _on_cleanup(ctx, _drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return f"arn:aws:s3:::{name}"


def _table_bucket(ctx, name: str, namespace: str, table: str, key_arn: str) -> str:
    s3tables = ctx.client("s3tables")
    arn = s3tables.create_table_bucket(
        name=name,
        encryptionConfiguration={"sseAlgorithm": "aws:kms", "kmsKeyArn": key_arn},
        tags={"sim2real": CHECK},
    )["arn"]

    def _drop() -> None:
        for undo in (
            lambda: s3tables.delete_table(tableBucketARN=arn, namespace=namespace, name=table),
            lambda: s3tables.delete_namespace(tableBucketARN=arn, namespace=namespace),
            lambda: s3tables.delete_table_bucket(tableBucketARN=arn),
        ):
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NotFoundException":
                    raise

    _on_cleanup(ctx, _drop)
    s3tables.create_namespace(tableBucketARN=arn, namespace=[namespace])
    return arn


def _stream(ctx) -> tuple[str, str]:
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name(f"sim2real-{_MARK}-s-")
    kinesis.create_stream(StreamName=name, StreamModeDetails={"StreamMode": "ON_DEMAND"}, Tags={"sim2real": CHECK})

    def _drop() -> None:
        try:
            kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    _on_cleanup(ctx, _drop)
    until = time.monotonic() + _left(ctx, 180.0)
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return name, summary["StreamARN"]
        if time.monotonic() > until:
            raise AssertionError(f"stream stayed {summary['StreamStatus']!r} instead of reaching ACTIVE")
        time.sleep(2)


def _role(ctx, table_bucket_arn: str, dlq_arn: str, schema_arn: str, key_arn: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-{_MARK}-r-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "kinesis.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:aws:kinesis:{ctx.region}:{ctx.account}:channel/*"},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]

    def _drop_role() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    _on_cleanup(ctx, _drop_role)
    registry_arn = schema_arn.replace(":schema/", ":registry/").rsplit("/", 1)[0]
    statements = [
        {
            "Sid": "S3TablesAccess",
            "Effect": "Allow",
            "Action": [
                "s3tables:GetTable", "s3tables:GetTableBucket", "s3tables:GetTableMetadataLocation",
                "s3tables:UpdateTableMetadataLocation", "s3tables:CreateTable", "s3tables:CreateNamespace",
                "s3tables:PutTableData", "s3tables:GetTableData", "s3tables:TagResource",
                "s3tables:PutTableRecordExpirationConfiguration", "s3tables:PutTableEncryption",
            ],
            "Resource": [table_bucket_arn, f"{table_bucket_arn}/table/*"],
        },
        {
            "Sid": "DLQBucketAccess",
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:ListBucket", "s3:ListBucketMultipartUploads"],
            "Resource": [dlq_arn, f"{dlq_arn}/*"],
        },
        {
            "Sid": "GlueSchemaRegistryAccess",
            "Effect": "Allow",
            "Action": ["glue:GetSchemaVersion"],
            "Resource": [registry_arn, schema_arn],
        },
        {
            "Sid": "KMSForCreateTimeValidation",
            "Effect": "Allow",
            "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
            "Resource": [key_arn],
            "Condition": {"StringEqualsIfExists": {"kms:ViaService": f"kinesis.{ctx.region}.amazonaws.com"}},
        },
        {
            "Sid": "KMSForS3TablesEncryption",
            "Effect": "Allow",
            "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
            "Resource": [key_arn],
            "Condition": {
                "StringEquals": {"kms:ViaService": f"s3.{ctx.region}.amazonaws.com"},
                "StringLike": {"kms:EncryptionContext:aws:s3:arn": [f"{table_bucket_arn}/*", f"{dlq_arn}/*"]},
            },
        },
        {
            "Sid": "KMSForCreateTable",
            "Effect": "Allow",
            "Action": ["kms:DescribeKey"],
            "Resource": [key_arn],
            "Condition": {"StringEquals": {"kms:ViaService": f"s3tables.{ctx.region}.amazonaws.com"}},
        },
    ]
    iam.put_role_policy(
        RoleName=name, PolicyName="tables", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements})
    )

    def _drop_policy() -> None:
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="tables")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    _on_cleanup(ctx, _drop_policy)
    return arn


def _describe(kinesis, arn: str):
    try:
        return kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _channel(ctx, role_arn, stream_arn, schema_arn, dlq_arn, table_bucket_arn, namespace, table, key_arn) -> str:
    """CreateChannel, retried only while the new role cannot yet be assumed."""
    kinesis = ctx.client("kinesis")
    request = {
        "ChannelName": ctx.unique_name(f"sim2real-{_MARK}-ch-"),
        "ServiceExecutionRoleARN": role_arn,
        "StreamConfigurationList": [{
            "StreamARN": stream_arn,
            "RecordConfiguration": {"RecordFormatType": "JSON", "GSRSchemaARN": schema_arn},
        }],
        "S3TablesDestinationConfiguration": {
            "DataFreshnessInSeconds": 300,
            "DeadLetterQueueS3Configuration": {"BucketARN": dlq_arn, "ExpectedBucketOwner": ctx.account},
            "S3TablesConfigurationList": [{
                "TableBucketARN": table_bucket_arn,
                "Namespace": namespace,
                "TableName": table,
                "CompressionType": "SNAPPY",
                "PartitionSpec": {"PartitionFields": [{"Transform": "TIME_HOUR", "SourceName": "event_time"}]},
            }],
        },
        "EncryptionConfiguration": {"EncryptionType": "KMS", "KeyId": key_arn},
        "Tags": {"sim2real": CHECK},
    }
    until = time.monotonic() + _left(ctx, 180.0)
    pause = 2.0
    for attempt in range(10):
        try:
            arn = kinesis.create_channel(**request)["ChannelDescription"]["ChannelARN"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "ValidationException" and "assume" in err.get("Message", "")) \
                    or attempt == 9 or time.monotonic() > until:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)

    def _close() -> None:
        try:
            kinesis.delete_channel(ChannelARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        gone_by = time.monotonic() + 300.0
        while _describe(kinesis, arn) is not None:
            if time.monotonic() > gone_by:
                raise AssertionError("channel still describable 300 s after DeleteChannel")
            time.sleep(2)

    _on_cleanup(ctx, _close)
    return arn


def _active(ctx, arn: str) -> None:
    kinesis = ctx.client("kinesis")
    until = time.monotonic() + _left(ctx, _SETTLE_DEADLINE_S)
    pause = 2.0
    while True:
        desc = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
        if desc["ChannelStatus"] == "ACTIVE":
            return
        if desc["ChannelStatus"] == "FAILED" or time.monotonic() > until:
            raise AssertionError(f"the streaming-table channel ended {desc['ChannelStatus']!r} instead of ACTIVE")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _feed_until_table(ctx, stream_name: str, table_bucket_arn: str, namespace: str, table: str) -> dict:
    """Put one schema-conforming record at intervals until the channel's table can be read."""
    kinesis = ctx.client("kinesis")
    s3tables = ctx.client("s3tables")
    until = time.monotonic() + _left(ctx, _TABLE_DEADLINE_S)
    next_feed, sent = 0.0, 0
    pause = 2.0
    while True:
        if time.monotonic() >= next_feed:
            sent += 1
            row = {
                "item": f"item-{sent}",
                "event_time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "qty": sent,
            }
            kinesis.put_record(StreamName=stream_name, Data=json.dumps(row).encode(), PartitionKey=row["item"])
            next_feed = time.monotonic() + _FEED_EVERY_S
        try:
            return s3tables.get_table(tableBucketARN=table_bucket_arn, namespace=namespace, name=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        if time.monotonic() > until:
            raise AssertionError(f"no table appeared after {sent} records within the delivery window")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
