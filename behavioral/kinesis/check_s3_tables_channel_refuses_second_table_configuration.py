"""s3-tables-channel-refuses-second-table-configuration."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-tables-channel-refuses-second-table-configuration"
GROUP = "negative-classes"
SERVICES = ["kinesis"]

_EXPECTED_REFUSAL = (
    "ValidationException",
    "S3TablesConfigurationList should contain exactly 1 table configuration.",
)


def _refusal(fn) -> tuple[str, str, dict | None]:
    """Code and message of the refusal ``fn`` raises; an unexpected success returns its body."""
    try:
        body = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), None
    return "", "", body


def _not_found_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _empty_table_bucket(s3tables, bucket_arn: str, namespace: str) -> None:
    """Drop every table in the namespace, the namespace, then the table bucket."""
    try:
        listed = s3tables.list_tables(tableBucketARN=bucket_arn, namespace=namespace)["tables"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
        listed = []
    for entry in listed:
        s3tables.delete_table(tableBucketARN=bucket_arn, namespace=namespace, name=entry["name"])
    _not_found_ok(
        lambda: s3tables.delete_namespace(tableBucketARN=bucket_arn, namespace=namespace),
        "NotFoundException",
    )()
    _not_found_ok(
        lambda: s3tables.delete_table_bucket(tableBucketARN=bucket_arn), "NotFoundException"
    )()


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    try:
        keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    if keys:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys]})
    s3.delete_bucket(Bucket=bucket)


def _channel_state(kinesis, arn: str) -> str | None:
    try:
        return kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]["ChannelStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_channel(ctx, kinesis, arn: str) -> None:
    """Delete the channel once it is settled, then wait until it no longer describes."""
    pause = 1.0
    for _ in range(10):
        state = _channel_state(kinesis, arn)
        if state is None:
            return
        if state not in ("CREATING", "UPDATING"):
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    if _channel_state(kinesis, arn) not in (None, "DELETING"):
        _not_found_ok(lambda: kinesis.delete_channel(ChannelARN=arn), "ResourceNotFoundException")()
    deadline = time.monotonic() + 240
    pause = 1.0
    while _channel_state(kinesis, arn) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"channel {arn} still describes 240s after DeleteChannel")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _await_channel(kinesis, arn: str) -> dict:
    deadline = time.monotonic() + 300
    pause = 1.0
    while True:
        desc = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
        if desc["ChannelStatus"] in ("ACTIVE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"channel still {desc['ChannelStatus']!r} after 300s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _channels_on(kinesis, stream_arn: str) -> list[str]:
    pages = kinesis.get_paginator("list_channels").paginate(StreamFilter=[{"StreamARN": stream_arn}])
    return sorted(s["ChannelName"] for page in pages for s in page["ChannelSummaries"])


def _tables_in(s3tables, bucket_arn: str, namespace: str) -> list[str]:
    listed = s3tables.list_tables(tableBucketARN=bucket_arn, namespace=namespace)["tables"]
    return sorted(t["name"] for t in listed)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A streaming-table channel writes to exactly one table: two table entries are refused and
    leave no channel or table, while the same request naming one table goes ACTIVE.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/data-delivery-quotas.html
    """
    kinesis = ctx.client("kinesis")
    s3 = ctx.client("s3")
    s3tables = ctx.client("s3tables")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    label = {"Key": "sim2real", "Value": CHECK}

    table_bucket = ctx.unique_name("sim2real-onetbl-")
    table_bucket_arn = s3tables.create_table_bucket(name=table_bucket)["arn"]
    namespace = ctx.unique_name("sim2real_onetbl_").replace("-", "_")
    ctx.on_cleanup(lambda: _empty_table_bucket(s3tables, table_bucket_arn, namespace))
    s3tables.create_namespace(tableBucketARN=table_bucket_arn, namespace=[namespace])

    errors_bucket = ctx.unique_name("sim2real-onetbl-err-").lower()
    s3.create_bucket(Bucket=errors_bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, errors_bucket))
    s3.put_bucket_tagging(Bucket=errors_bucket, Tagging={"TagSet": [label]})
    errors_bucket_arn = f"arn:aws:s3:::{errors_bucket}"

    registry = ctx.unique_name("sim2real-onetbl-reg-")
    glue.create_registry(RegistryName=registry, Tags={label["Key"]: label["Value"]})
    ctx.on_cleanup(
        _not_found_ok(
            lambda: glue.delete_registry(RegistryId={"RegistryName": registry}),
            "EntityNotFoundException",
        )
    )
    schema_doc = {
        "$schema": "http://json-schema.org/draft-07/schema#",
        "type": "object",
        "properties": {"reading": {"type": "integer"}, "observed_at": {"type": "string", "format": "date-time"}},
        "required": ["reading", "observed_at"],
    }
    schema_arn = glue.create_schema(
        RegistryId={"RegistryName": registry},
        SchemaName=ctx.unique_name("sim2real-onetbl-sch-"),
        DataFormat="JSON",
        Compatibility="NONE",
        SchemaDefinition=json.dumps(schema_doc),
    )["SchemaArn"]
    ctx.on_cleanup(
        _not_found_ok(
            lambda: glue.delete_schema(SchemaId={"SchemaArn": schema_arn}), "EntityNotFoundException"
        )
    )

    role = ctx.unique_name("sim2real-onetbl-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "kinesis.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[label]
    )["Role"]["Arn"]
    ctx.on_cleanup(_not_found_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3tables:*", "Resource": [table_bucket_arn, f"{table_bucket_arn}/*"]},
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:ListBucket"],
                "Resource": [errors_bucket_arn, f"{errors_bucket_arn}/*"],
            },
            {"Effect": "Allow", "Action": ["glue:GetSchemaVersion", "glue:GetSchemaByDefinition"], "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="delivery", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _not_found_ok(lambda: iam.delete_role_policy(RoleName=role, PolicyName="delivery"), "NoSuchEntity")
    )

    stream = ctx.unique_name("sim2real-onetbl-src-")
    kinesis.create_stream(StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"}, Tags={label["Key"]: label["Value"]})
    ctx.on_cleanup(
        _not_found_ok(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    kinesis.get_waiter("stream_exists").wait(StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]

    def table_entry(name: str) -> dict:
        return {
            "TableBucketARN": table_bucket_arn,
            "Namespace": namespace,
            "TableName": name,
            "CompressionType": "ZSTD",
            "PartitionSpec": {"PartitionFields": [{"Transform": "TIME_HOUR", "SourceName": "observed_at"}]},
        }

    first_table = "readings_primary"
    second_table = "readings_secondary"
    channel = ctx.unique_name("sim2real-onetbl-ch-")

    def create(tables: list[str]):
        return kinesis.create_channel(
            ChannelName=channel,
            ServiceExecutionRoleARN=role_arn,
            StreamConfigurationList=[
                {
                    "StreamARN": stream_arn,
                    "RecordConfiguration": {"RecordFormatType": "JSON", "GSRSchemaARN": schema_arn},
                }
            ],
            S3TablesDestinationConfiguration={
                "DataFreshnessInSeconds": 300,
                "DeadLetterQueueS3Configuration": {
                    "BucketARN": errors_bucket_arn,
                    "ExpectedBucketOwner": ctx.account,
                },
                "S3TablesConfigurationList": [table_entry(t) for t in tables],
            },
            Tags={label["Key"]: label["Value"]},
        )

    def create_once_role_assumable(tables: list[str]):
        # A fresh role can take a short while before the service may assume it.
        for attempt in range(8):
            code, message, body = _refusal(lambda: create(tables))
            if body is not None or not message.startswith("Unable to assume"):
                return code, message, body
            time.sleep(min(5 * 2**attempt, 30))
        return code, message, body

    code, message, body = create_once_role_assumable([first_table, second_table])
    if body is not None:
        ctx.on_cleanup(lambda a=body["ChannelDescription"]["ChannelARN"]: _remove_channel(ctx, kinesis, a))
        raise AssertionError(f"a channel naming two tables was accepted: {body['ChannelDescription']!r}")
    want_code, want_message = _EXPECTED_REFUSAL
    assert code == want_code, f"two-table channel refused with code {code!r}, message {message!r}"
    assert message == want_message, f"two-table channel refused with message {message!r}"

    assert _channels_on(kinesis, stream_arn) == [], (
        f"the refused request left channels on the stream: {_channels_on(kinesis, stream_arn)!r}"
    )
    assert _tables_in(s3tables, table_bucket_arn, namespace) == [], "the refused request created tables"

    code, message, accepted = create_once_role_assumable([first_table])
    assert accepted is not None, f"one-table channel refused: {code!r} {message!r}"
    channel_arn = accepted["ChannelDescription"]["ChannelARN"]
    ctx.on_cleanup(lambda: _remove_channel(ctx, kinesis, channel_arn))

    settled = _await_channel(kinesis, channel_arn)
    assert settled["ChannelStatus"] == "ACTIVE", (
        f"one-table channel ended {settled['ChannelStatus']!r}: {settled.get('ChannelStatusReason')!r}"
    )
    described = [
        (t["Namespace"], t["TableName"])
        for t in settled["S3TablesDestinationConfiguration"]["S3TablesConfigurationList"]
    ]
    assert described == [(namespace, first_table)], f"channel describes tables {described!r}"
    assert _channels_on(kinesis, stream_arn) == [channel], (
        f"stream lists channels {_channels_on(kinesis, stream_arn)!r}, expected only {channel!r}"
    )
    tables = _tables_in(s3tables, table_bucket_arn, namespace)
    assert second_table not in tables, f"the namespace holds the refused table: {tables!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
