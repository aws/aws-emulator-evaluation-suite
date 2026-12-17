"""create-media-capture-pipeline-for-deleted-meeting-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-media-capture-pipeline-for-deleted-meeting-rejected"
GROUP = "negative-classes"
SERVICES = ["chime-sdk-media-pipelines"]


def _ignore_absent(fn, code: str):
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return call


def _ensure_linked_role(iam) -> None:
    """The service writes captures under its linked role; make it when the account has none."""
    try:
        iam.create_service_linked_role(AWSServiceName="mediapipelines.chime.amazonaws.com")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInput":
            raise


def _empty_then_drop(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": item["Key"]} for item in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"{len(errors)} capture object(s) survived: {errors[:2]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _writable_sink(ctx, s3) -> str:
    """A bucket of this account that the pipelines service may put capture artifacts into."""
    bucket = ctx.unique_name("sim2real-deadmtg-").lower()[:63]
    # CreateBucket takes no LocationConstraint for us-east-1 and needs one everywhere else.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _empty_then_drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "CaptureWrites",
            "Effect": "Allow",
            "Principal": {"Service": "mediapipelines.chime.amazonaws.com"},
            "Action": ["s3:PutObject", "s3:PutObjectAcl"],
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:aws:chime:*:{ctx.account}:*"},
            },
        }],
    }))
    return f"arn:aws:s3:::{bucket}"


def _first_capture(chime, request: dict) -> dict:
    # A linked role made moments ago is refused, naming the role or the meeting permission, until
    # it propagates; only this first create waits for that.
    for attempt in range(8):
        try:
            return chime.create_media_capture_pipeline(**request)["MediaCapturePipeline"]
        except ClientError as exc:
            err = exc.response["Error"]
            text = err.get("Message", "").lower()
            propagating = err["Code"] == "BadRequestException" and ("role" in text or "permission" in text)
            if not propagating or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _wait_capturing(chime, pipeline_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = chime.get_media_capture_pipeline(MediaPipelineId=pipeline_id)["MediaCapturePipeline"]["Status"]
        if status in ("InProgress", "Failed"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"control capture pipeline still {status!r} after {budget_s}s")
        time.sleep(2)
    assert status == "InProgress", f"control capture pipeline settled at {status!r}, not InProgress"


def _delete_and_confirm(chime, pipeline_id: str, budget_s: float) -> None:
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
            raise AssertionError(f"capture pipeline still readable {budget_s}s after its delete")
        time.sleep(2)


def _capturing_meeting(chime, meeting_arn: str) -> list:
    """Ids of the capture pipelines whose source is the given meeting."""
    found, token = [], None
    while True:
        page = chime.list_media_capture_pipelines(**({"NextToken": token} if token else {}))
        for summary in page.get("MediaCapturePipelines", []):
            try:
                one = chime.get_media_capture_pipeline(MediaPipelineId=summary["MediaPipelineId"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NotFoundException":
                    continue
                raise
            if one["MediaCapturePipeline"].get("SourceArn") == meeting_arn:
                found.append(summary["MediaPipelineId"])
        token = page.get("NextToken")
        if not token:
            return sorted(found)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateMediaCapturePipeline names a meeting as its source; once that meeting is deleted the
    same request is refused and no pipeline captures the meeting, though it was accepted while live.
    """
    chime = ctx.client("chime-sdk-media-pipelines")
    meetings = ctx.client("chime-sdk-meetings")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wait_s = max(30.0, min(180.0, left / 5))

    _ensure_linked_role(ctx.client("iam"))
    sink = _writable_sink(ctx, ctx.client("s3"))
    meeting = meetings.create_meeting(
        ClientRequestToken=ctx.unique_name("sim2real-deadmtg")[:64],
        MediaRegion=ctx.region,
        ExternalMeetingId=ctx.unique_name("sim2real-deadmtg-")[:64],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Meeting"]
    meeting_id = meeting["MeetingId"]
    meeting_arn = meeting["MeetingArn"]
    ctx.on_cleanup(_ignore_absent(lambda: meetings.delete_meeting(MeetingId=meeting_id), "NotFoundException"))

    def request(label: str) -> dict:
        return {
            "SourceType": "ChimeSdkMeeting",
            "SourceArn": meeting_arn,
            "SinkType": "S3Bucket",
            "SinkArn": sink,
            "ClientRequestToken": ctx.unique_name(label).replace(".", "-")[:64],
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        }

    # Control: while the meeting is live the request is accepted and captures it.
    control = _first_capture(chime, request("sim2real-livecap"))
    control_id = control["MediaPipelineId"]
    ctx.on_cleanup(lambda: _delete_and_confirm(chime, control_id, wait_s))
    assert control["SourceArn"] == meeting_arn, "the control pipeline names another source"
    _wait_capturing(chime, control_id, wait_s)
    _delete_and_confirm(chime, control_id, wait_s)

    meetings.delete_meeting(MeetingId=meeting_id)
    try:
        meetings.get_meeting(MeetingId=meeting_id)
    except ClientError as exc:
        gone = exc.response["Error"]
    else:
        raise AssertionError("the meeting is still readable after its delete")
    assert gone["Code"] == "NotFoundException", f"deleted meeting read answered {gone!r}"

    try:
        stray = chime.create_media_capture_pipeline(**request("sim2real-deadcap"))["MediaCapturePipeline"]
    except ClientError as exc:
        refused = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    else:
        stray_id = stray["MediaPipelineId"]
        ctx.on_cleanup(lambda: _delete_and_confirm(chime, stray_id, wait_s))
        raise AssertionError("a capture pipeline was created for a meeting that no longer exists")
    assert (refused["Code"], status) == ("BadRequestException", 400), (
        f"expected BadRequestException 400, got {refused['Code']!r} {status}: {refused.get('Message')!r}"
    )
    expected = "Requested meeting not found"
    assert refused.get("Message") == expected, (
        f"refusal message {refused.get('Message')!r} differs from {expected!r}"
    )

    assert _capturing_meeting(chime, meeting_arn) == [], (
        "a capture pipeline names the deleted meeting as its source after the refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
