"""start-label-detection-unknown-label-filter-rejected."""
from __future__ import annotations

import subprocess
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "start-label-detection-unknown-label-filter-rejected"
GROUP = "video-analysis"
SERVICES = ["rekognition"]

_UNKNOWN_LABEL = "Zzyzx Nonexistent Thing"


def _grey_mp4(ctx) -> bytes:
    """Two seconds of flat grey video, H.264 in an MP4 container, rendered locally."""
    with tempfile.TemporaryDirectory() as scratch:
        target = Path(scratch) / "grey.mp4"
        rendered = subprocess.run(
            ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
             "-f", "lavfi", "-i", "color=c=gray:s=320x240:d=2:r=10",
             "-c:v", "libx264", "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(target)],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
        )
        assert rendered.returncode == 0, f"ffmpeg failed: {rendered.stderr[-400:]!r}"
        return target.read_bytes()


def _bucket_up(ctx, s3, name: str) -> None:
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})


def _bucket_down(s3, name: str) -> None:
    """Remove the objects and the bucket; NoSuchBucket is the only code meaning it is gone."""
    try:
        keys = [{"Key": o["Key"]} for o in s3.list_objects_v2(Bucket=name).get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=name, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _finished(ctx, rek, job_id: str) -> dict:
    """GetLabelDetection until JobStatus is no longer IN_PROGRESS, inside the time left."""
    left = ctx.time_left()
    budget_s = min(600.0, (left - 30.0) if left is not None else 600.0)
    give_up = time.monotonic() + budget_s
    pause = 1.0
    while True:
        answer = rek.get_label_detection(JobId=job_id)
        if answer["JobStatus"] != "IN_PROGRESS":
            return answer
        if time.monotonic() > give_up:
            raise AssertionError(f"label job still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """StartLabelDetection refuses a label inclusion filter naming no known label and registers
    no job for its ClientRequestToken; the token then starts a job with a known label filter.

    Reference: https://docs.aws.amazon.com/rekognition/latest/dg/labels-detecting-labels-video.html
    """
    require_tools("ffmpeg")
    video = _grey_mp4(ctx)
    rek = ctx.client("rekognition")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-reklbl-").lower().replace("_", "-")[:63]
    _bucket_up(ctx, s3, bucket)
    ctx.on_cleanup(lambda b=bucket: _bucket_down(s3, b))
    s3.put_object(Bucket=bucket, Key="grey.mp4", Body=video, ContentType="video/mp4")
    source = {"S3Object": {"Bucket": bucket, "Name": "grey.mp4"}}
    token = ctx.unique_name("sim2real-lbl-").replace(".", "-")[:64]

    try:
        stray = rek.start_label_detection(
            Video=source, ClientRequestToken=token, Features=["GENERAL_LABELS"],
            Settings={"GeneralLabels": {"LabelInclusionFilters": [_UNKNOWN_LABEL]}},
        )
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda j=stray["JobId"]: _finished(ctx, rek, j))
        raise AssertionError(f"a filter naming an unknown label started a job: {stray!r}")
    assert refused == ("InvalidParameterException", "Request has invalid parameters"), (
        f"an unknown label in LabelInclusionFilters was answered with {refused!r}"
    )

    # Legal neighbour on the same token: a known label. A job recorded for the refused request
    # would make this an IdempotentParameterMismatchException.
    job_id = rek.start_label_detection(
        Video=source, ClientRequestToken=token, Features=["GENERAL_LABELS"],
        Settings={"GeneralLabels": {"LabelInclusionFilters": ["Person"]}},
    )["JobId"]
    ctx.on_cleanup(lambda j=job_id: _finished(ctx, rek, j))

    done = _finished(ctx, rek, job_id)
    assert done["JobStatus"] == "SUCCEEDED", (
        f"the job with a known label filter ended {done['JobStatus']!r}: {done.get('StatusMessage')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
