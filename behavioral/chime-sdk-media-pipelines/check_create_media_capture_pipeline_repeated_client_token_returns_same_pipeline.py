"""create-media-capture-pipeline-repeated-client-token-returns-same-pipeline."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-media-capture-pipeline-repeated-client-token-returns-same-pipeline"
GROUP = "idempotency"
SERVICES = ["chime-sdk-media-pipelines"]

_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _undo(fn, *gone_codes: str):
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _service_role_present(iam) -> None:
    """Capture pipelines run under the service's linked role; create it if the account lacks it."""
    try:
        iam.create_service_linked_role(AWSServiceName="mediapipelines.chime.amazonaws.com")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInput":
            raise


def _purge_bucket(s3, name: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                failed = s3.delete_objects(Bucket=name, Delete={"Objects": doomed}).get("Errors")
                if failed:
                    raise AssertionError(f"capture bucket kept {len(failed)} object(s): {failed[:2]!r}")
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _capture_bucket(ctx, s3) -> str:
    """A bucket in this Region that only the pipelines service, for this account, may write to."""
    name = ctx.unique_name("sim2real-captok-").lower()[:63]
    # S3 refuses a LocationConstraint naming us-east-1, the one Region CreateBucket takes without it.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=name, **location)
    ctx.on_cleanup(lambda: _purge_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=name, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "mediapipelines.chime.amazonaws.com"},
            "Action": ["s3:PutObject", "s3:PutObjectAcl"],
            "Resource": f"arn:aws:s3:::{name}/*",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:aws:chime:*:{ctx.account}:*"},
            },
        }],
    }))
    return f"arn:aws:s3:::{name}"


def _create(chime, request: dict) -> dict:
    # Until a linked role created moments ago propagates, the service refuses naming the role or
    # its permission on the meeting.
    for attempt in range(8):
        try:
            return chime.create_media_capture_pipeline(**request)["MediaCapturePipeline"]
        except ClientError as exc:
            err = exc.response["Error"]
            message = err.get("Message", "").lower()
            if err["Code"] != "BadRequestException" or not ("role" in message or "permission" in message):
                raise
            if attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _pipelines_for(chime, source_arn: str) -> list:
    """Ids of the capture pipelines whose source is ``source_arn``."""
    ids, token = [], None
    while True:
        page = chime.list_media_capture_pipelines(**({"NextToken": token} if token else {}))
        for summary in page.get("MediaCapturePipelines", []):
            try:
                one = chime.get_media_capture_pipeline(MediaPipelineId=summary["MediaPipelineId"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NotFoundException":
                    continue
                raise
            if one["MediaCapturePipeline"].get("SourceArn") == source_arn:
                ids.append(summary["MediaPipelineId"])
        token = page.get("NextToken")
        if not token:
            return sorted(ids)


def _settle(chime, pipeline_id: str, budget_s: float) -> str:
    """The status the pipeline settles at, InProgress or Failed."""
    deadline = time.monotonic() + budget_s
    while True:
        got = chime.get_media_capture_pipeline(MediaPipelineId=pipeline_id)["MediaCapturePipeline"]
        if got["Status"] in ("InProgress", "Failed"):
            return got["Status"]
        if time.monotonic() > deadline:
            raise AssertionError(f"capture pipeline still {got['Status']!r} after {budget_s}s")
        time.sleep(2)


def _remove(chime, pipeline_id: str, budget_s: float) -> None:
    """Delete the pipeline and read until it no longer exists."""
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateMediaCapturePipeline repeated with the same ClientRequestToken and parameters answers
    with the first pipeline again and leaves exactly one pipeline capturing the meeting.
    """
    chime = ctx.client("chime-sdk-media-pipelines")
    meetings = ctx.client("chime-sdk-meetings")
    left = ctx.time_left()
    left = 600.0 if left is None else left

    _service_role_present(ctx.client("iam"))
    sink = _capture_bucket(ctx, ctx.client("s3"))
    meeting = meetings.create_meeting(
        ClientRequestToken=ctx.unique_name("sim2real-tokmtg")[:64],
        MediaRegion=ctx.region,
        ExternalMeetingId=ctx.unique_name("sim2real-captok-")[:64],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Meeting"]
    meeting_id = meeting["MeetingId"]
    ctx.on_cleanup(_undo(lambda: meetings.delete_meeting(MeetingId=meeting_id), "NotFoundException"))

    token = ctx.unique_name("sim2real-captoken").replace(".", "-")[:64]
    request = {
        "SourceType": "ChimeSdkMeeting",
        "SourceArn": meeting["MeetingArn"],
        "SinkType": "S3Bucket",
        "SinkArn": sink,
        "ClientRequestToken": token,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    first = _create(chime, request)
    first_id = first["MediaPipelineId"]
    ctx.on_cleanup(lambda p=first_id: _remove(chime, p, max(30.0, min(180.0, left / 4))))
    assert _UUID.fullmatch(first_id), f"pipeline id is not a lowercase UUID: {len(first_id)} chars"
    expected_arn = f"arn:aws:chime:{ctx.region}:{ctx.account}:media-pipeline/{first_id}"
    assert first["MediaPipelineArn"] == expected_arn, (
        "the pipeline ARN is not arn:aws:chime:<region>:<account>:media-pipeline/<its id>"
    )

    again = chime.create_media_capture_pipeline(**request)["MediaCapturePipeline"]
    if again["MediaPipelineId"] != first_id:
        second_id = again["MediaPipelineId"]
        ctx.on_cleanup(lambda p=second_id: _remove(chime, p, max(30.0, min(180.0, left / 4))))
    assert again["MediaPipelineId"] == first_id, (
        "the repeated request with the same token created a second pipeline instead of "
        "returning the first"
    )
    assert again["MediaPipelineArn"] == first["MediaPipelineArn"], (
        "the repeated request returned a different pipeline ARN for the same pipeline id"
    )
    assert again["SinkArn"] == sink and again["SourceArn"] == meeting["MeetingArn"], (
        f"the repeated answer describes another source or sink: {again.get('SinkType')!r} "
        f"{again.get('SourceType')!r}"
    )

    listed = _pipelines_for(chime, meeting["MeetingArn"])
    assert listed == [first_id], (
        f"expected exactly the one pipeline for the meeting, found {len(listed)} "
        f"(first among them: {first_id in listed!r})"
    )

    settled = _settle(chime, first_id, max(30.0, min(180.0, left / 4)))
    assert settled == "InProgress", f"the one capture pipeline settled at {settled!r}"
    _remove(chime, first_id, max(30.0, min(180.0, left / 4)))
    assert _pipelines_for(chime, meeting["MeetingArn"]) == [], (
        "a capture pipeline for the meeting remains after deleting the one the token named"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
