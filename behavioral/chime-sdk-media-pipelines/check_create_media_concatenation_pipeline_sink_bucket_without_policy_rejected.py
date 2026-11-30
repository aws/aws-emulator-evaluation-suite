"""create-media-concatenation-pipeline-sink-bucket-without-policy-rejected."""
from __future__ import annotations

import json
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-media-concatenation-pipeline-sink-bucket-without-policy-rejected"
GROUP = "errors"
SERVICES = ["chime-sdk-media-pipelines"]


def _not_found_ok(undo, *codes: str):
    """A teardown calling ``undo``; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _refused(ctx, mp, call) -> tuple[str, str]:
    """(code, message) of the refused create; an accepted one is cleaned up, then fails the check."""
    try:
        made = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    pipeline_id = made["MediaConcatenationPipeline"]["MediaPipelineId"]
    ctx.on_cleanup(_not_found_ok(
        lambda: mp.delete_media_pipeline(MediaPipelineId=pipeline_id), "NotFoundException"
    ))
    raise AssertionError(f"the concatenation pipeline was created: {made['MediaConcatenationPipeline']!r}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateMediaConcatenationPipeline refuses an S3 sink bucket that has no bucket policy; once the
    bucket grants the media pipelines service, the same request passes the sink and is refused
    only for its missing capture-pipeline source.
    """
    mp = ctx.client("chime-sdk-media-pipelines")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-concat-").lower()

    # S3 refuses a LocationConstraint naming us-east-1, so that one Region omits it.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_not_found_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": "sim2real", "Value": "media-concatenation-sink"}]})

    source_arn = f"arn:aws:chime:{ctx.region}:{ctx.account}:media-pipeline/{uuid.uuid4()}"
    off = {"State": "Disabled"}
    artifacts = {"Audio": {"State": "Enabled"}, "Video": off, "Content": off, "DataChannel": off,
                 "TranscriptionMessages": off, "MeetingEvents": off, "CompositedVideo": off}

    def concatenate():
        return mp.create_media_concatenation_pipeline(
            Sources=[{"Type": "MediaCapturePipeline", "MediaCapturePipelineSourceConfiguration": {
                "MediaPipelineArn": source_arn,
                "ChimeSdkMeetingConfiguration": {"ArtifactsConfiguration": artifacts}}}],
            Sinks=[{"Type": "S3Bucket",
                    "S3BucketSinkConfiguration": {"Destination": f"arn:aws:s3:::{bucket}"}}],
            Tags=[{"Key": "sim2real", "Value": "media-concatenation-sink"}],
        )

    without_policy = _refused(ctx, mp, concatenate)
    assert without_policy == ("BadRequestException", "The bucket policy does not exist"), (
        f"a sink bucket with no policy was refused with {without_policy!r}"
    )
    listed = s3.list_objects_v2(Bucket=bucket)
    assert listed["KeyCount"] == 0, f"the refused pipeline wrote {listed['KeyCount']} object(s)"

    grant = {"Version": "2012-10-17", "Statement": [{
        "Sid": "MediaPipelinesWriteArtifacts", "Effect": "Allow",
        "Principal": {"Service": "mediapipelines.chime.amazonaws.com"},
        "Action": ["s3:PutObject", "s3:PutObjectAcl"],
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(grant))
    stored = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert stored["Statement"][0]["Sid"] == "MediaPipelinesWriteArtifacts", (
        f"the bucket policy read back as {stored!r}"
    )

    code, message = _refused(ctx, mp, concatenate)
    assert code == "BadRequestException", (
        f"with the sink granted, the missing source was refused with code {code!r}"
    )
    assert message.startswith("Media capture pipeline ") and message.endswith(" does not exist"), (
        f"with the sink granted, the missing source was refused with message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
