"""describe-channel-echoes-every-s3-destination-member-set-at-create."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-channel-echoes-every-s3-destination-member-set-at-create"
GROUP = "state-machine"
SERVICES = ["kinesis"]

_FRESHNESS_S = 600
_KEY_TEMPLATE = "landing/!{yyyy}/!{MM}/!{dd}/!{HH}/!{channel-id}!{extension}"
_ERROR_PREFIX = "undeliverable/"
_LOG_STREAM = "delivery"
# Errors CreateChannel answers while a just-created role or key grant is not yet visible to it.
_PROPAGATION_CODES = frozenset({
    "AccessDeniedException", "InvalidArgumentException", "KMSAccessDeniedException",
    "ValidationException",
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix).lower()
    args = {"Bucket": name}
    # us-east-1 is the S3 default Region, where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _drain_and_drop(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drain_and_drop(s3, name: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=name, Key=obj["Key"])
    s3.delete_bucket(Bucket=name)


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


def _key(ctx, kms, role_arn: str) -> str:
    """A symmetric key the channel role may use; scheduled for deletion after everything else."""
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Owner", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "ChannelRole", "Effect": "Allow", "Principal": {"AWS": role_arn},
             "Action": ["kms:Decrypt", "kms:DescribeKey", "kms:Encrypt", "kms:GenerateDataKey",
                        "kms:GenerateDataKeyWithoutPlaintext", "kms:CreateGrant"],
             "Resource": "*"},
        ],
    }
    for attempt in range(8):
        try:
            meta = kms.create_key(
                Description=f"sim2real {CHECK}", Policy=json.dumps(policy),
                Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
            )["KeyMetadata"]
            break
        except ClientError as exc:
            # A principal named in a key policy must already be visible to KMS.
            if exc.response["Error"]["Code"] != "MalformedPolicyDocumentException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    key_id = meta["KeyId"]
    ctx.on_cleanup(_teardown(
        lambda: _schedule_key_deletion_checked(kms, KeyId=key_id, PendingWindowInDays=7),
        "NotFoundException",
    ))
    return meta["Arn"]


def _role(ctx, iam, buckets: list[str], log_group_arn: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-chrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "kinesis.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    bucket_arns = [f"arn:aws:s3:::{b}" for b in buckets]
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:ListBucket", "s3:GetBucketLocation", "s3:ListBucketMultipartUploads"],
             "Resource": bucket_arns},
            {"Effect": "Allow",
             "Action": ["s3:PutObject", "s3:GetObject", "s3:AbortMultipartUpload",
                        "s3:ListMultipartUploadParts"],
             "Resource": [f"{a}/*" for a in bucket_arns]},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
             "Resource": [log_group_arn, f"{log_group_arn}:*"]},
            {"Effect": "Allow",
             "Action": ["kms:Decrypt", "kms:DescribeKey", "kms:Encrypt", "kms:GenerateDataKey",
                        "kms:GenerateDataKeyWithoutPlaintext", "kms:CreateGrant"],
             "Resource": f"arn:aws:kms:{ctx.region}:{ctx.account}:key/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="channel-delivery", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="channel-delivery"), "NoSuchEntity"
    ))
    return name, arn


def _on_demand_stream(ctx, kinesis) -> dict:
    name = ctx.unique_name("sim2real-chsrc-")
    kinesis.create_stream(StreamName=name, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                          Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
        "ResourceNotFoundException",
    ))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    return kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]


def _create_channel(kinesis, **request) -> dict:
    """CreateChannel, retried with backoff while the new role and key grants propagate."""
    for attempt in range(9):
        try:
            return kinesis.create_channel(**request)["ChannelDescription"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATION_CODES or attempt == 8:
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    raise AssertionError("unreachable: the retry loop returns or raises")


def _settled(kinesis, arn: str, budget_s: float, cap_s: float | None = None) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
        if desc["ChannelStatus"] in ("ACTIVE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            if cap_s is not None and budget_s < cap_s:
                raise TimeoutError(
                    f"channel still {desc['ChannelStatus']!r} after {budget_s:.0f}s: the run "
                    "budget ended first; not graded"
                )
            raise AssertionError(f"channel still {desc['ChannelStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _gone(kinesis, arn: str, budget_s: float, cap_s: float | None = None) -> tuple[str, str]:
    """Poll DescribeChannel after a delete until it refuses; return the (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]["ChannelStatus"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            if cap_s is not None and budget_s < cap_s:
                raise TimeoutError(
                    f"deleted channel still described as {status!r} after {budget_s:.0f}s: the "
                    "run budget ended first; not graded"
                )
            raise AssertionError(f"deleted channel still described as {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _assert_channel_ids(ctx, created: dict) -> None:
    """ChannelId is lowercase alphanumeric; ChannelARN is this Region and account's channel/<ChannelId>."""
    cid = created["ChannelId"]
    assert re.fullmatch(r"[a-z0-9]{1,64}", cid), (
        f"ChannelId is not 1-64 lowercase alphanumerics (length {len(cid)})"
    )
    expected = f"arn:aws:kinesis:{ctx.region}:{ctx.account}:channel/{cid}"
    assert created["ChannelARN"] == expected, (
        f"ChannelARN is not this Region and account's channel/<ChannelId> "
        f"(length {len(created['ChannelARN'])})"
    )


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to time left less ``reserve_s``, never under half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeChannel returns every member CreateChannel set, each with the value it was given:
    role, stream and record format, S3 storage and dead-letter settings, KMS key and logging.
    """
    kinesis = ctx.client("kinesis")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    logs = ctx.client("logs")

    log_group = ctx.unique_name("/sim2real/channel-")
    logs.create_log_group(logGroupName=log_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=log_group),
                             "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{log_group}"

    landing = _bucket(ctx, s3, "sim2real-chland-")
    rejects = _bucket(ctx, s3, "sim2real-chdlq-")
    _, role_arn = _role(ctx, iam, [landing, rejects], group_arn)
    key_arn = _key(ctx, kms, role_arn)
    source = _on_demand_stream(ctx, kinesis)

    streams = [{"StreamARN": source["StreamARN"], "RecordConfiguration": {"RecordFormatType": "JSON"}}]
    destination = {
        "DataFreshnessInSeconds": _FRESHNESS_S,
        "DeadLetterQueueS3Configuration": {
            "BucketARN": f"arn:aws:s3:::{rejects}",
            "ExpectedBucketOwner": ctx.account,
            "ErrorOutputPrefix": _ERROR_PREFIX,
        },
        "StorageConfiguration": {
            "BucketARN": f"arn:aws:s3:::{landing}",
            "ExpectedBucketOwner": ctx.account,
            "OutputKeyTemplate": _KEY_TEMPLATE,
            "StorageClass": "INTELLIGENT_TIERING",
            "CompressionType": "GZIP",
        },
    }
    encryption = {"EncryptionType": "KMS", "KeyId": key_arn}
    logging = {"CloudWatchLogs": {"Enabled": True, "LogGroupName": log_group,
                                  "LogStreamName": _LOG_STREAM}}
    name = ctx.unique_name("sim2real-chfull-")

    created = _create_channel(
        kinesis,
        ChannelName=name,
        ServiceExecutionRoleARN=role_arn,
        StreamConfigurationList=streams,
        S3DestinationConfiguration=destination,
        EncryptionConfiguration=encryption,
        LoggingConfiguration=logging,
        Tags={"sim2real": CHECK},
    )
    arn = created["ChannelARN"]
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_channel(ChannelARN=arn),
                             "ResourceNotFoundException"))
    _assert_channel_ids(ctx, created)
    assert created["ChannelStatus"] in ("CREATING", "ACTIVE"), (
        f"CreateChannel returned status {created['ChannelStatus']!r}"
    )

    desc = _settled(kinesis, arn, _budget_s(ctx, 300.0, 120.0), 300.0)
    assert desc["ChannelStatus"] == "ACTIVE", (
        f"channel settled as {desc['ChannelStatus']!r}: {desc.get('ChannelStatusReason')!r}"
    )
    assert desc["ChannelARN"] == arn and desc["ChannelId"] == created["ChannelId"], (
        "DescribeChannel names a different channel than CreateChannel returned"
    )
    assert desc["ChannelName"] == name, f"ChannelName read back as {desc['ChannelName']!r}"
    assert desc["ServiceExecutionRoleARN"] == role_arn, (
        f"ServiceExecutionRoleARN read back as a different role (length {len(desc['ServiceExecutionRoleARN'])})"
    )

    got_streams = desc["StreamConfigurationList"]
    assert len(got_streams) == 1, f"expected one source stream, got {len(got_streams)}"
    assert got_streams[0]["StreamARN"] == source["StreamARN"], "source StreamARN read back differently"
    assert got_streams[0]["RecordConfiguration"] == streams[0]["RecordConfiguration"], (
        f"RecordConfiguration read back as {got_streams[0]['RecordConfiguration']!r}"
    )
    assert got_streams[0]["StreamCreationTimestamp"] == source["StreamCreationTimestamp"], (
        f"StreamCreationTimestamp {got_streams[0]['StreamCreationTimestamp']!r} differs from the "
        f"stream's own {source['StreamCreationTimestamp']!r}"
    )

    got_dest = desc.get("S3DestinationConfiguration")
    assert got_dest == destination, f"S3DestinationConfiguration read back as {got_dest!r}"
    assert "S3TablesDestinationConfiguration" not in desc, (
        f"an S3 channel also describes an S3 Tables destination: {desc['S3TablesDestinationConfiguration']!r}"
    )
    assert desc.get("EncryptionConfiguration") == encryption, (
        f"EncryptionConfiguration read back as type "
        f"{desc.get('EncryptionConfiguration', {}).get('EncryptionType')!r}, key equal: "
        f"{desc.get('EncryptionConfiguration', {}).get('KeyId') == key_arn}"
    )
    assert desc.get("LoggingConfiguration") == logging, (
        f"LoggingConfiguration read back as {desc.get('LoggingConfiguration')!r}"
    )

    kinesis.delete_channel(ChannelARN=arn)
    code, message = _gone(kinesis, arn, _budget_s(ctx, 300.0, 60.0), 300.0)
    # The refusal names the deleted channel by its id; the wording between is not graded.
    assert (code == "ResourceNotFoundException"
            and message.startswith(f"Channel {created['ChannelId']} ")
            and message.endswith(" not found.")), (
        f"after DeleteChannel, DescribeChannel answered {code!r} with a {len(message)}-char message; "
        f"expected ResourceNotFoundException naming the deleted channel"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
