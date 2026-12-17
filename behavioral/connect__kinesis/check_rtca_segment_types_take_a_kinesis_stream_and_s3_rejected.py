"""rtca-segment-types-take-a-kinesis-stream-and-s3-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rtca-segment-types-take-a-kinesis-stream-and-s3-rejected"
GROUP = "segment-streams"
SERVICES = ["connect", "kinesis"]

_SEGMENT_TYPES = (
    "REAL_TIME_CONTACT_ANALYSIS_VOICE_SEGMENTS",
    "REAL_TIME_CONTACT_ANALYSIS_CHAT_SEGMENTS",
)
_ACTIVE_BUDGET_S = 300.0
_LIST_BUDGET_S = 120.0
_GONE_BUDGET_S = 300.0
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
#: AssociationId is documented only by its length, 1 to 100 characters.
_ASSOCIATION_ID = r"\S{1,100}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``: the resource's own ``not_found`` codes mean it is gone,
    and any other failed delete raises.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raises if it
    is still present when ``budget_s`` runs out.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _remove_instance(connect, instance_id: str) -> None:
    """DeleteInstance, retried with backoff while the instance still settles, then wait for 404."""
    delay = 2.0
    for attempt in range(10):
        try:
            connect.delete_instance(InstanceId=instance_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 30.0)
    deadline = time.monotonic() + _GONE_BUDGET_S
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still readable {_GONE_BUDGET_S}s after DeleteInstance")
        time.sleep(2)


def _until(ctx, read, done, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + _cap(ctx, budget_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _error(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn()`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _listed(connect, instance_id: str, resource_type: str) -> list:
    found = []
    for page in connect.get_paginator("list_instance_storage_configs").paginate(
        InstanceId=instance_id, ResourceType=resource_type
    ):
        found.extend(page["StorageConfigs"])
    return found


def _delete_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """The voice and chat real-time analysis segment types each take a Kinesis stream and list it
    under their own type; S3 storage for either is refused with InvalidRequestException.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/enable-contact-analysis-segment-streams.html
    """
    connect = ctx.client("connect")
    kinesis = ctx.client("kinesis")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    tag_value = ctx.unique_name("sim2real-xsvc-")

    stream = ctx.unique_name("sim2real-xsvc-seg-")
    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"},
                          Tags={"sim2real": tag_value})
    # Registered before the instance, so the stream goes only after the instance using it.
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kinesis, stream), "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)[
        "StreamDescriptionSummary"]["StreamARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(stream)}",
        stream_arn,
    ), "DescribeStreamSummary StreamARN is not this account's ARN for the stream created"

    bucket = ctx.unique_name("sim2real-xsvc-seg-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": tag_value}]})

    alias = ctx.unique_name("sim2real-xsvc-seg-").lower()
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/connect/{alias}"))
    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=alias,
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": tag_value},
    )["Id"]
    ctx.on_cleanup(lambda: _remove_instance(connect, instance_id))
    assert re.fullmatch(_UUID, instance_id), (
        f"CreateInstance returned an Id of length {len(instance_id)} that is not a UUID"
    )

    instance = _until(
        ctx,
        lambda: connect.describe_instance(InstanceId=instance_id)["Instance"],
        lambda i: i["InstanceStatus"] != "CREATION_IN_PROGRESS",
        _ACTIVE_BUDGET_S,
        "instance leaving CREATION_IN_PROGRESS",
    )
    assert instance["InstanceStatus"] == "ACTIVE", (
        f"instance ended {instance['InstanceStatus']!r}, expected 'ACTIVE'"
    )

    for resource_type in _SEGMENT_TYPES:
        association_id = connect.associate_instance_storage_config(
            InstanceId=instance_id, ResourceType=resource_type,
            StorageConfig={"StorageType": "KINESIS_STREAM",
                           "KinesisStreamConfig": {"StreamArn": stream_arn}},
        )["AssociationId"]
        ctx.on_cleanup(_teardown(
            lambda t=resource_type, a=association_id: connect.disassociate_instance_storage_config(
                InstanceId=instance_id, AssociationId=a, ResourceType=t),
            "ResourceNotFoundException"))
        assert re.fullmatch(_ASSOCIATION_ID, association_id), (
            f"{resource_type} AssociationId has length {len(association_id)}, outside 1 to 100"
        )

        listed = _until(ctx, lambda t=resource_type: _listed(connect, instance_id, t),
                        lambda v: len(v) == 1, _LIST_BUDGET_S, f"{resource_type} listing")
        assert listed[0]["AssociationId"] == association_id, (
            f"{resource_type} lists another association than the one created"
        )
        assert listed[0]["StorageType"] == "KINESIS_STREAM", (
            f"{resource_type} lists storage type {listed[0]['StorageType']!r}"
        )
        assert listed[0]["KinesisStreamConfig"]["StreamArn"] == stream_arn, (
            f"{resource_type} lists a stream other than the one associated"
        )

        code, message = _error(lambda t=resource_type: connect.associate_instance_storage_config(
            InstanceId=instance_id, ResourceType=t,
            StorageConfig={"StorageType": "S3",
                           "S3Config": {"BucketName": bucket, "BucketPrefix": "segments"}}))
        assert code == "InvalidRequestException", (
            f"S3 storage for {resource_type} gave {code!r}: {message!r}"
        )
        expected = f"Storage type not supported for ResourceType: {resource_type}"
        assert message == expected, f"expected message {expected!r}, got {message!r}"

        after = _listed(connect, instance_id, resource_type)
        assert [c["AssociationId"] for c in after] == [association_id], (
            f"after the refused S3 storage {resource_type} lists {len(after)} association(s)"
        )

    voice = _listed(connect, instance_id, _SEGMENT_TYPES[0])
    chat = _listed(connect, instance_id, _SEGMENT_TYPES[1])
    assert voice[0]["AssociationId"] != chat[0]["AssociationId"], (
        "the voice and chat segment types share one association id"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
