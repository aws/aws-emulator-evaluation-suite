"""start-text-detection-eleven-regions-of-interest-rejected."""

from __future__ import annotations

import re
import subprocess
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "start-text-detection-eleven-regions-of-interest-rejected"
GROUP = "video-analysis"
SERVICES = ["rekognition", "s3"]

_KEY = "clips/blank.mp4"
# StartTextDetectionFilters.RegionsOfInterest holds at most 10 regions.
_LIMIT = 10
# A JobId is 1 to 64 characters of letters, digits, hyphens and underscores.
_JOB_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_WHOLE = {"BoundingBox": {"Left": 0.0, "Top": 0.0, "Width": 1.0, "Height": 1.0}}


def _render(ctx) -> bytes:
    """A 2 s plain grey 320x240 H.264 MP4."""
    with tempfile.TemporaryDirectory() as work:
        out = Path(work) / "blank.mp4"
        made = subprocess.run(
            [
                "ffmpeg",
                "-hide_banner",
                "-loglevel",
                "error",
                "-y",
                "-f",
                "lavfi",
                "-i",
                "color=c=gray:s=320x240:r=25:d=2",
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-movflags",
                "+faststart",
                str(out),
            ],
            env=ctx.subprocess_env(),
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert made.returncode == 0, f"ffmpeg could not render the clip: {made.stderr[-400:]!r}"
        return out.read_bytes()


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` from the ClientError ``call`` raises; a started job fails the check."""
    try:
        started = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted and started job {bool(started.get('JobId'))!r}")


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 30 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 30.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 31.0


def _finished(ctx, rek, job_id: str) -> dict:
    """GetTextDetection once the job is no longer IN_PROGRESS."""
    budget_s = _budget_s(ctx, 900.0)
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        page = rek.get_text_detection(JobId=job_id)
        if page["JobStatus"] != "IN_PROGRESS":
            return page
        if time.monotonic() > deadline:
            if _budget_spent(ctx):
                raise TimeoutError("run budget ended while the text detection job was IN_PROGRESS")
            raise AssertionError(f"text detection job still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _teardown(ctx, rek, s3, bucket: str, jobs: list[str]) -> None:
    """Wait out each started job, then delete the clip and the bucket (NoSuchBucket: gone)."""
    for job_id in jobs:
        _finished(ctx, rek, job_id)
    try:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartTextDetection takes at most ten regions of interest: ten start a job that succeeds,
    eleven are refused with a ValidationException naming the length constraint.

    Reference: https://docs.aws.amazon.com/rekognition/latest/APIReference/API_StartTextDetectionFilters.html
    """
    require_tools("ffmpeg")
    clip = _render(ctx)
    rek = ctx.client("rekognition")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-rek-roilim-").lower().replace("_", "-")[:63]
    where = {"Bucket": bucket}
    # us-east-1 refuses a LocationConstraint naming itself.
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**where)
    jobs: list[str] = []
    ctx.on_cleanup(lambda b=bucket: _teardown(ctx, rek, s3, b, jobs))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=clip, ContentType="video/mp4")
    video = {"S3Object": {"Bucket": bucket, "Name": _KEY}}

    at_limit = rek.start_text_detection(
        Video=video,
        Filters={"RegionsOfInterest": [_WHOLE] * _LIMIT},
        JobTag="sim2real-ten-regions",
    )["JobId"]
    assert isinstance(at_limit, str) and _JOB_ID.fullmatch(at_limit), (
        f"the ten-region job id has the wrong shape (length {len(str(at_limit))})"
    )
    jobs.append(at_limit)

    over = _refused(
        lambda: rek.start_text_detection(
            Video=video,
            Filters={"RegionsOfInterest": [_WHOLE] * (_LIMIT + 1)},
            JobTag="sim2real-eleven-regions",
        )
    )
    # The message echoes the refused list between a fixed opening and a fixed constraint clause.
    code, message = over
    head = "1 validation error detected: Value '["
    tail = (
        "]' at 'filters.regionsOfInterest' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LIMIT}"
    )
    assert code == "ValidationException", f"eleven regions of interest were answered {over!r}"
    assert message.startswith(head) and message.endswith(tail), (
        f"eleven regions of interest were refused with {message!r}"
    )

    done = _finished(ctx, rek, at_limit)
    assert (done["JobStatus"], done["JobTag"]) == ("SUCCEEDED", "sim2real-ten-regions"), (
        f"the ten-region job ended {done['JobStatus']!r} with tag {done.get('JobTag')!r}: "
        f"{done.get('StatusMessage')!r}"
    )
    assert done["TextDetections"] == [], f"a plain grey clip read text: {done['TextDetections']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
