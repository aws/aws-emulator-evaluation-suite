"""create-media-capture-pipeline-reused-token-with-other-sink-returns-original-pipeline."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-media-capture-pipeline-reused-token-with-other-sink-returns-original-pipeline"
GROUP = "idempotency"
SERVICES = ["chime-sdk-media-pipelines"]

_PIPELINE_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _guarded(fn, *absent_codes: str):
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _linked_role(iam) -> None:
    try:
        iam.create_service_linked_role(AWSServiceName="mediapipelines.chime.amazonaws.com")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInput":
            raise


def _clear_and_delete(s3, bucket: str) -> None:
    try:
        listing = s3.list_objects_v2(Bucket=bucket)
        while True:
            keys = [{"Key": o["Key"]} for o in listing.get("Contents", [])]
            if keys:
                bad = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if bad:
                    raise AssertionError(f"{len(bad)} artifact(s) would not delete: {bad[:2]!r}")
            if not listing.get("IsTruncated"):
                break
            listing = s3.list_objects_v2(
                Bucket=bucket, ContinuationToken=listing["NextContinuationToken"]
            )
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _sink_bucket(ctx, s3, label: str) -> str:
    bucket = ctx.unique_name(f"sim2real-{label}-").lower()[:63]
    # S3 refuses a LocationConstraint naming us-east-1, the one Region CreateBucket takes without it.
    extra = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(lambda b=bucket: _clear_and_delete(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    statement = {
        "Sid": "MediaPipelinesPut",
        "Effect": "Allow",
        "Principal": {"Service": "mediapipelines.chime.amazonaws.com"},
        "Action": ["s3:PutObject", "s3:PutObjectAcl"],
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {
            "StringEquals": {"aws:SourceAccount": ctx.account},
            "ArnLike": {"aws:SourceArn": f"arn:aws:chime:*:{ctx.account}:*"},
        },
    }
    s3.put_bucket_policy(
        Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    )
    return f"arn:aws:s3:::{bucket}"


def _start_capture(chime, request: dict) -> dict:
    # Until a just-created linked role propagates, the service refuses naming the role or its
    # permission on the meeting.
    for attempt in range(8):
        try:
            return chime.create_media_capture_pipeline(**request)["MediaCapturePipeline"]
        except ClientError as exc:
            err = exc.response["Error"]
            message = err.get("Message", "").lower()
            retry = err["Code"] == "BadRequestException" and ("role" in message or "permission" in message)
            if not retry or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _sinks_of(chime, source_arn: str) -> list:
    """Sink ARNs of every capture pipeline that captures ``source_arn``."""
    sinks, token = [], None
    while True:
        page = chime.list_media_capture_pipelines(**({"NextToken": token} if token else {}))
        for item in page.get("MediaCapturePipelines", []):
            try:
                got = chime.get_media_capture_pipeline(MediaPipelineId=item["MediaPipelineId"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NotFoundException":
                    continue
                raise
            pipeline = got["MediaCapturePipeline"]
            if pipeline.get("SourceArn") == source_arn:
                sinks.append(pipeline.get("SinkArn"))
        token = page.get("NextToken")
        if not token:
            return sorted(sinks)


def _capturing(chime, pipeline_id: str, budget_s: float) -> None:
    """Read until the pipeline settles; it must settle InProgress."""
    deadline = time.monotonic() + budget_s
    while True:
        status = chime.get_media_capture_pipeline(MediaPipelineId=pipeline_id)["MediaCapturePipeline"]["Status"]
        if status in ("InProgress", "Failed"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"capture pipeline still {status!r} after {budget_s}s")
        time.sleep(2)
    assert status == "InProgress", f"capture pipeline settled at {status!r}, expected InProgress"


def _stop_capture(chime, pipeline_id: str, budget_s: float) -> None:
    try:
        chime.delete_media_capture_pipeline(MediaPipelineId=pipeline_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            chime.get_media_capture_pipeline(MediaPipelineId=pipeline_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted capture pipeline still readable after {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ClientRequestToken already used for a capture pipeline returns that pipeline even when the
    request names another sink; a fresh token then captures into that sink.
    """
    chime = ctx.client("chime-sdk-media-pipelines")
    meetings = ctx.client("chime-sdk-meetings")
    s3 = ctx.client("s3")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wait_s = max(30.0, min(180.0, left / 5))

    _linked_role(ctx.client("iam"))
    first_sink = _sink_bucket(ctx, s3, "capone")
    other_sink = _sink_bucket(ctx, s3, "captwo")
    meeting = meetings.create_meeting(
        ClientRequestToken=ctx.unique_name("sim2real-reusemtg")[:64],
        MediaRegion=ctx.region,
        ExternalMeetingId=ctx.unique_name("sim2real-reuse-")[:64],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Meeting"]
    meeting_id = meeting["MeetingId"]
    ctx.on_cleanup(_guarded(lambda: meetings.delete_meeting(MeetingId=meeting_id), "NotFoundException"))

    token = ctx.unique_name("sim2real-reuse").replace(".", "-")[:64]
    base = {
        "SourceType": "ChimeSdkMeeting",
        "SourceArn": meeting["MeetingArn"],
        "SinkType": "S3Bucket",
        "ClientRequestToken": token,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    first = _start_capture(chime, {**base, "SinkArn": first_sink})
    first_id = first["MediaPipelineId"]
    ctx.on_cleanup(lambda p=first_id: _stop_capture(chime, p, wait_s))
    arn_prefix = f"arn:aws:chime:{ctx.region}:{ctx.account}:media-pipeline/"
    assert _PIPELINE_ID.fullmatch(first_id), "the first pipeline id is not a lowercase UUID"
    assert first["MediaPipelineArn"] == arn_prefix + first_id, (
        "the first pipeline ARN is not arn:aws:chime:<region>:<account>:media-pipeline/<its id>"
    )

    reused = chime.create_media_capture_pipeline(**base, SinkArn=other_sink)["MediaCapturePipeline"]
    reused_id = reused["MediaPipelineId"]
    if reused_id != first_id:
        ctx.on_cleanup(lambda p=reused_id: _stop_capture(chime, p, wait_s))
    assert reused_id == first_id, "the reused token created a new pipeline instead of returning the first"
    assert reused["MediaPipelineArn"] == first["MediaPipelineArn"], (
        "the reused token answered with a pipeline ARN other than the first pipeline's"
    )
    assert reused["SinkArn"] == first_sink, (
        "the reused token answered with the requested sink rather than the first pipeline's sink"
    )
    assert _sinks_of(chime, meeting["MeetingArn"]) == [first_sink], (
        "after the reused token the meeting should be captured only into the first sink"
    )

    _capturing(chime, first_id, wait_s)
    _stop_capture(chime, first_id, wait_s)
    fresh = _start_capture(
        chime,
        {**base, "SinkArn": other_sink,
         "ClientRequestToken": ctx.unique_name("sim2real-fresh").replace(".", "-")[:64]},
    )
    fresh_id = fresh["MediaPipelineId"]
    ctx.on_cleanup(lambda p=fresh_id: _stop_capture(chime, p, wait_s))
    assert _PIPELINE_ID.fullmatch(fresh_id), "the fresh pipeline id is not a lowercase UUID"
    assert fresh["MediaPipelineArn"] == arn_prefix + fresh_id, (
        "the fresh pipeline ARN is not arn:aws:chime:<region>:<account>:media-pipeline/<its id>"
    )
    assert fresh_id != first_id, "a fresh token returned the deleted pipeline instead of a new one"
    assert _sinks_of(chime, meeting["MeetingArn"]) == [other_sink], (
        "with a fresh token the meeting should be captured into the second sink only"
    )

    _capturing(chime, fresh_id, wait_s)
    _stop_capture(chime, fresh_id, wait_s)
    assert _sinks_of(chime, meeting["MeetingArn"]) == [], (
        "a capture pipeline for the meeting remains after both were deleted"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
