"""get-segment-detection-of-a-text-detection-job-rejected-not-found."""

from __future__ import annotations

import re
import subprocess
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "get-segment-detection-of-a-text-detection-job-rejected-not-found"
GROUP = "video-analysis"
SERVICES = ["rekognition", "s3"]

_KEY = "clips/plain.mp4"
_TAG = "sim2real-text-job"
# A JobId is 1 to 64 characters of letters, digits, hyphens and underscores.
_JOB_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")


def _render(ctx) -> bytes:
    """A 3 s plain white 320x240 H.264 MP4."""
    with tempfile.TemporaryDirectory() as work:
        out = Path(work) / "plain.mp4"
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
                "color=c=white:s=320x240:r=25:d=3",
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


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; an answer instead fails."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was answered instead of refused: {sorted(answer)!r}")


def _clear_bucket(s3, bucket: str) -> None:
    """Delete the clip and then the bucket; NoSuchBucket means it is already gone."""
    try:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 30 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 30.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 31.0


def _job_result(ctx, get, job_id: str, what: str) -> dict:
    """``get(JobId=job_id)`` once the job has left IN_PROGRESS."""
    budget_s = _budget_s(ctx, 900.0)
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        page = get(JobId=job_id)
        if page["JobStatus"] != "IN_PROGRESS":
            return page
        if time.monotonic() > deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while the {what} job was IN_PROGRESS")
            raise AssertionError(f"{what} job still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _after_jobs(ctx, rek, s3, bucket: str, jobs: list[tuple[str, str]]) -> None:
    """Let each job reading the clip end before the clip and its bucket go."""
    for kind, job_id in jobs:
        get = rek.get_text_detection if kind == "text" else rek.get_segment_detection
        _job_result(ctx, get, job_id, kind)
    _clear_bucket(s3, bucket)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A job id is bound to the analysis that started it: GetSegmentDetection serves a segment job
    on the clip but refuses a text detection job's id as not found, while GetTextDetection keeps
    serving that same job.

    Reference: https://docs.aws.amazon.com/rekognition/latest/APIReference/API_GetSegmentDetection.html
    """
    require_tools("ffmpeg")
    clip = _render(ctx)
    rek = ctx.client("rekognition")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-rek-xjob-").lower().replace("_", "-")[:63]
    where = {"Bucket": bucket}
    # us-east-1 refuses a LocationConstraint naming itself.
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**where)
    jobs: list[tuple[str, str]] = []
    ctx.on_cleanup(lambda b=bucket: _after_jobs(ctx, rek, s3, b, jobs))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=clip, ContentType="video/mp4")

    job_id = rek.start_text_detection(
        Video={"S3Object": {"Bucket": bucket, "Name": _KEY}},
        JobTag=_TAG,
    )["JobId"]
    # A well-formed id, so the refusal below is about the job's kind and not the id's form.
    assert isinstance(job_id, str) and _JOB_ID.fullmatch(job_id), (
        f"StartTextDetection returned a job id of the wrong shape (length {len(str(job_id))})"
    )
    jobs.append(("text", job_id))
    segment_id = rek.start_segment_detection(
        Video={"S3Object": {"Bucket": bucket, "Name": _KEY}},
        SegmentTypes=["SHOT"],
        JobTag=_TAG,
    )["JobId"]
    jobs.append(("segment", segment_id))

    done = _job_result(ctx, rek.get_text_detection, job_id, "text")
    assert done["JobStatus"] == "SUCCEEDED", (
        f"text detection ended {done['JobStatus']!r}: {done.get('StatusMessage')!r}"
    )
    assert (done["JobId"], done["JobTag"]) == (job_id, _TAG), (
        f"GetTextDetection named job {done.get('JobId') == job_id!r} and tag {done.get('JobTag')!r}"
    )
    assert done["TextDetections"] == [], f"a plain white clip read text: {done['TextDetections']!r}"

    # Positive control: GetSegmentDetection serves a segment detection job on the same clip.
    segments = _job_result(ctx, rek.get_segment_detection, segment_id, "segment")
    assert (segments["JobStatus"], segments["JobId"]) == ("SUCCEEDED", segment_id), (
        f"segment detection ended {segments['JobStatus']!r}: {segments.get('StatusMessage')!r}"
    )

    crossed = _refusal(lambda: rek.get_segment_detection(JobId=job_id))
    assert crossed == ("ResourceNotFoundException", "Could not find JobId"), (
        f"GetSegmentDetection of a text detection job answered {crossed!r}"
    )

    again = rek.get_text_detection(JobId=job_id)
    assert (again["JobStatus"], again["JobId"], again["TextDetections"]) == (
        "SUCCEEDED",
        job_id,
        [],
    ), f"after the refusal the text job read {again['JobStatus']!r}, {again['TextDetections']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
