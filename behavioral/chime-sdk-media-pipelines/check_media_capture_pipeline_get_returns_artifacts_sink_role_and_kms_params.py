"""media-capture-pipeline-get-returns-artifacts-sink-role-and-kms-params."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "media-capture-pipeline-get-returns-artifacts-sink-role-and-kms-params"
GROUP = "relation"
SERVICES = ["chime-sdk-media-pipelines"]

# Every artifact stream is switched away from its plainest setting, so a read can only match by
# carrying the request back.
_ARTIFACTS = {
    "Audio": {"MuxType": "AudioWithActiveSpeakerVideo"},
    "Video": {"State": "Enabled", "MuxType": "VideoOnly"},
    "Content": {"State": "Enabled", "MuxType": "ContentOnly"},
}

_GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(probe, done, what: str, budget_s: float, pause_s: float = 2.0):
    """Read until ``done(value)`` holds; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(pause_s)


def _adopt_pipelines_service_role(iam) -> None:
    """Media pipelines act through the service's own linked role; create it when absent."""
    try:
        iam.create_service_linked_role(AWSServiceName="mediapipelines.chime.amazonaws.com")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInput":
            raise


def _sink_role(ctx, iam, bucket: str) -> str:
    """A role the service assumes to write artifacts into the check's bucket with its key."""
    name = ctx.unique_name("sim2real-capsink-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "mediapipelines.chime.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:aws:chime:*:{ctx.account}:*"},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "kms:GenerateDataKey", "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:PutObjectAcl"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="artifact-writes", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="artifact-writes"), "NoSuchEntity"
    ))
    return arn


def _schedule_key_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _artifact_key(ctx, kms, role_arn: str) -> str:
    """A customer key whose policy lets the sink role generate data keys."""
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
                "Sid": "SinkRoleEncrypts",
                "Effect": "Allow",
                "Principal": {"AWS": role_arn},
                "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
                "Resource": "*",
            },
        ],
    }
    # A role created moments ago may not yet be accepted as a key-policy principal.
    for attempt in range(8):
        try:
            key = kms.create_key(
                Description=f"sim2real {CHECK}",
                Policy=json.dumps(policy),
                Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
            )["KeyMetadata"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "MalformedPolicyDocumentException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    key_id = key["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _schedule_key_deletion(kms, k))
    return key["Arn"]


def _empty_then_drop(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"objects left in the artifact bucket: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _artifact_bucket(ctx, s3, bucket: str) -> str:
    # S3 refuses a LocationConstraint naming us-east-1, the one Region CreateBucket takes without it.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_then_drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return f"arn:aws:s3:::{bucket}"


def _allow_writers(ctx, s3, bucket: str, role_arn: str) -> None:
    """The bucket admits the pipelines service and the sink role, both scoped to this account."""
    scope = {
        "StringEquals": {"aws:SourceAccount": ctx.account},
        "ArnLike": {"aws:SourceArn": f"arn:aws:chime:*:{ctx.account}:*"},
    }
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "PipelinesWriteArtifacts",
                "Effect": "Allow",
                "Principal": {"Service": "mediapipelines.chime.amazonaws.com"},
                "Action": ["s3:PutObject", "s3:PutObjectAcl"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
                "Condition": scope,
            },
            {
                "Sid": "SinkRoleWritesArtifacts",
                "Effect": "Allow",
                "Principal": {"AWS": role_arn},
                "Action": ["s3:PutObject", "s3:PutObjectAcl"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
        ],
    }
    for attempt in range(8):
        try:
            s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "MalformedPolicy" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _drop_pipeline(chime, pipeline_id: str, budget_s: float) -> None:
    """Delete the pipeline and read until it is gone, so its role, key and bucket outlive it."""
    try:
        chime.delete_media_capture_pipeline(MediaPipelineId=pipeline_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise

    def gone() -> bool:
        try:
            chime.get_media_capture_pipeline(MediaPipelineId=pipeline_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return True
            raise
        return False

    _wait(gone, bool, "capture pipeline deletion", budget_s)


def _create_capture(chime, request: dict):
    # The pipelines service role or a fresh sink role can take a moment to be usable.
    for attempt in range(8):
        try:
            return chime.create_media_capture_pipeline(**request)["MediaCapturePipeline"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 7:
                raise
            message = exc.response["Error"].get("Message", "").lower()
            if "role" not in message and "permission" not in message:
                raise
            time.sleep(min(2 ** attempt, 15))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A capture pipeline reads back the artifacts configuration, sink role and KMS parameters it
    was created with, through both its own Get and the generic pipeline Get, and starts capturing.
    """
    chime = ctx.client("chime-sdk-media-pipelines")
    meetings = ctx.client("chime-sdk-meetings")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    left = ctx.time_left()
    left = 900.0 if left is None else left

    _adopt_pipelines_service_role(iam)
    bucket = ctx.unique_name("sim2real-capkms-").lower()[:63]
    bucket_arn = _artifact_bucket(ctx, s3, bucket)
    role_arn = _sink_role(ctx, iam, bucket)
    key_arn = _artifact_key(ctx, kms, role_arn)
    _allow_writers(ctx, s3, bucket, role_arn)
    context_b64 = base64.b64encode(json.dumps({"purpose": "capture"}).encode()).decode()

    meeting = meetings.create_meeting(
        ClientRequestToken=ctx.unique_name("sim2real-mtg")[:64],
        MediaRegion=ctx.region,
        ExternalMeetingId=ctx.unique_name("sim2real-capkms-")[:64],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Meeting"]
    meeting_id = meeting["MeetingId"]
    ctx.on_cleanup(_teardown(lambda: meetings.delete_meeting(MeetingId=meeting_id), "NotFoundException"))

    request = {
        "SourceType": "ChimeSdkMeeting",
        "SourceArn": meeting["MeetingArn"],
        "SinkType": "S3Bucket",
        "SinkArn": bucket_arn,
        "SinkIamRoleArn": role_arn,
        "SseAwsKeyManagementParams": {"AwsKmsKeyId": key_arn, "AwsKmsEncryptionContext": context_b64},
        "ChimeSdkMeetingConfiguration": {"ArtifactsConfiguration": _ARTIFACTS},
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    created = _create_capture(chime, request)
    pipeline_id = created["MediaPipelineId"]
    ctx.on_cleanup(lambda p=pipeline_id: _drop_pipeline(chime, p, max(30.0, min(180.0, left / 4))))
    assert created["Status"] in ("Initializing", "InProgress"), (
        f"a new capture pipeline started as {created['Status']!r}"
    )
    assert _GUID.fullmatch(pipeline_id), f"the pipeline id is not a lowercase UUID ({len(pipeline_id)} chars)"
    pipeline_arn = f"arn:aws:chime:{ctx.region}:{ctx.account}:media-pipeline/{pipeline_id}"
    assert created["MediaPipelineArn"] == pipeline_arn, (
        "the created ARN is not arn:aws:chime:<region>:<account>:media-pipeline/<its id>"
    )

    status = _wait(
        lambda: chime.get_media_capture_pipeline(MediaPipelineId=pipeline_id)["MediaCapturePipeline"],
        lambda p: p["Status"] in ("InProgress", "Failed"),
        "capture pipeline start",
        max(30.0, min(240.0, left / 3)),
    )
    assert status["Status"] == "InProgress", f"capture pipeline settled at {status['Status']!r}"

    generic = chime.get_media_pipeline(MediaPipelineId=pipeline_id)["MediaPipeline"]["MediaCapturePipeline"]
    for view, got in (("GetMediaCapturePipeline", status), ("GetMediaPipeline", generic)):
        assert got["MediaPipelineId"] == pipeline_id, (
            f"{view} answered for another pipeline id of length {len(got['MediaPipelineId'])}"
        )
        assert got.get("MediaPipelineArn") == pipeline_arn, (
            f"{view} returned a pipeline ARN other than the one the create answered with"
        )
        for member in ("SourceType", "SourceArn", "SinkType", "SinkArn", "SinkIamRoleArn"):
            assert got.get(member) == request[member], (
                f"{view} {member}: expected the created value, got {got.get(member)!r}"
            )
        sse = got.get("SseAwsKeyManagementParams") or {}
        assert sse.get("AwsKmsKeyId") == key_arn, (
            f"{view} AwsKmsKeyId: expected the key ARN it was created with, got {sse.get('AwsKmsKeyId')!r}"
        )
        assert sse.get("AwsKmsEncryptionContext") == context_b64, (
            f"{view} AwsKmsEncryptionContext: expected {context_b64!r}, "
            f"got {sse.get('AwsKmsEncryptionContext')!r}"
        )
        artifacts = (got.get("ChimeSdkMeetingConfiguration") or {}).get("ArtifactsConfiguration") or {}
        for kind, sent in _ARTIFACTS.items():
            assert artifacts.get(kind) == sent, (
                f"{view} {kind} artifacts: expected {sent!r}, got {artifacts.get(kind)!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
