"""s3-tables-channel-with-hmac-destination-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-tables-channel-with-hmac-destination-key-rejected"
GROUP = "negative-classes"
SERVICES = ["glue", "iam", "kinesis", "kms", "s3", "s3tables"]

_SETTLE_DEADLINE_S = 300.0
_MARK = "kin-tbl-hmac"
_REFUSAL = (
    "ValidationException",
    "The KMS key specified in EncryptionConfiguration.KeyId must be a symmetric encryption key with "
    "KeySpec SYMMETRIC_DEFAULT and key usage ENCRYPT_DECRYPT. Asymmetric and HMAC keys are not supported.",
)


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateChannel to a streaming table whose EncryptionConfiguration names an HMAC_256 key is
    refused and leaves no channel on the stream; the identical request naming a symmetric customer
    managed key goes ACTIVE and echoes it.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/data-delivery-security.html
    """
    _FAILED_TEARDOWNS.clear()
    kinesis = ctx.client("kinesis")
    namespace = ctx.unique_name("ns_").lower().replace("-", "_")
    table = ctx.unique_name("t_").lower().replace("-", "_")

    good_key = _key(ctx, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT")
    mac_key = _key(ctx, "HMAC_256", "GENERATE_VERIFY_MAC")
    schema_arn = _schema(ctx)
    dlq_arn = _dlq_bucket(ctx)
    table_bucket_arn = _table_bucket(ctx, namespace)
    stream_arn = _stream(ctx)
    role_arn = _role(ctx, table_bucket_arn, dlq_arn, schema_arn, [good_key, mac_key])

    def request(name: str, key_arn: str) -> dict:
        return {
            "ChannelName": name,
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
                    "CompressionType": "ZSTD",
                    "PartitionSpec": {"PartitionFields": [{"Transform": "TIME_HOUR", "SourceName": "event_time"}]},
                }],
            },
            "EncryptionConfiguration": {"EncryptionType": "KMS", "KeyId": key_arn},
            "Tags": {"sim2real": CHECK},
        }

    good_name = ctx.unique_name(f"sim2real-{_MARK}-ok-")
    good_arn = _create(ctx, request(good_name, good_key))
    desc = _active(ctx, good_arn)
    echoed = desc.get("EncryptionConfiguration") or {}
    assert (echoed.get("EncryptionType"), echoed.get("KeyId") == good_key) == ("KMS", True), (
        f"the accepted channel should echo EncryptionType KMS with its symmetric key; got "
        f"{echoed.get('EncryptionType')!r}, key matches: {echoed.get('KeyId') == good_key!r}"
    )
    live = _listed(kinesis, stream_arn)
    assert good_name in live, (
        f"ListChannels filtered to the stream omitted its live ACTIVE channel ({len(live)} listed)"
    )
    # One channel per destination type per stream: the accepted one goes before the refused request.
    _close(kinesis, good_arn)

    bad_name = ctx.unique_name(f"sim2real-{_MARK}-bad-")
    got = _refused(ctx, request(bad_name, mac_key))
    assert got == _REFUSAL, f"CreateChannel with an HMAC_256 key: expected {_REFUSAL!r}, got {got!r}"

    listed = _listed(kinesis, stream_arn)
    assert bad_name not in listed, (
        f"the refused CreateChannel left a channel on the stream ({len(listed)} listed, the refused one among them)"
    )


def _listed(kinesis, stream_arn: str) -> set:
    """Channel names ListChannels returns for one stream."""
    names = set()
    for page in kinesis.get_paginator("list_channels").paginate(StreamFilter=[{"StreamARN": stream_arn}]):
        names.update(c["ChannelName"] for c in page["ChannelSummaries"])
    return names


def _left(ctx, cap_s: float, floor_s: float = 30.0) -> float:
    """A wait's cap, held under the check's remaining time with a floor."""
    remaining = ctx.time_left()
    if remaining is None:
        return cap_s
    return max(floor_s, min(cap_s, remaining - 90.0))


def _key(ctx, spec: str, usage: str) -> str:
    kms = ctx.client("kms")
    meta = kms.create_key(
        Description=f"sim2real {_MARK} {spec}",
        KeySpec=spec,
        KeyUsage=usage,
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


def _table_bucket(ctx, namespace: str) -> str:
    s3tables = ctx.client("s3tables")
    arn = s3tables.create_table_bucket(
        name=ctx.unique_name(f"sim2real-{_MARK}-tb-").lower(), tags={"sim2real": CHECK}
    )["arn"]

    def _drop() -> None:
        for undo in (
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


def _stream(ctx) -> str:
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
            return summary["StreamARN"]
        if time.monotonic() > until:
            raise AssertionError(f"stream stayed {summary['StreamStatus']!r} instead of reaching ACTIVE")
        time.sleep(2)


def _role(ctx, table_bucket_arn: str, dlq_arn: str, schema_arn: str, key_arns: list) -> str:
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
            "Sid": "KeysUnderTest",
            "Effect": "Allow",
            "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"],
            "Resource": key_arns,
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


def _close(kinesis, arn: str) -> None:
    try:
        kinesis.delete_channel(ChannelARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    gone_by = time.monotonic() + 300.0
    pause = 2.0
    while _describe(kinesis, arn) is not None:
        if time.monotonic() > gone_by:
            raise AssertionError("channel still describable 300 s after DeleteChannel")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _create(ctx, request: dict) -> str:
    """CreateChannel, retried only while the new role cannot yet be assumed."""
    kinesis = ctx.client("kinesis")
    until = time.monotonic() + _left(ctx, 180.0)
    pause = 2.0
    for attempt in range(10):
        try:
            arn = kinesis.create_channel(**request)["ChannelDescription"]["ChannelARN"]
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "ValidationException" and "assume" in err.get("Message", "")) \
                    or attempt == 9 or time.monotonic() > until:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
            continue
        _on_cleanup(ctx, lambda a=arn: _close(kinesis, a))
        return arn
    raise AssertionError("CreateChannel never ran")


def _refused(ctx, request: dict) -> tuple:
    """(code, message) of a CreateChannel that must be refused; a success raises."""
    kinesis = ctx.client("kinesis")
    try:
        arn = kinesis.create_channel(**request)["ChannelDescription"]["ChannelARN"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    _on_cleanup(ctx, lambda: _close(kinesis, arn))
    raise AssertionError("CreateChannel accepted an HMAC_256 key as the delivery encryption key")


def _active(ctx, arn: str) -> dict:
    kinesis = ctx.client("kinesis")
    until = time.monotonic() + _left(ctx, _SETTLE_DEADLINE_S)
    pause = 2.0
    while True:
        desc = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
        if desc["ChannelStatus"] == "ACTIVE":
            return desc
        if desc["ChannelStatus"] == "FAILED" or time.monotonic() > until:
            raise AssertionError(f"the symmetric-key channel ended {desc['ChannelStatus']!r} instead of ACTIVE")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
