"""get-face-search-of-a-label-detection-job-rejected-not-found."""
from __future__ import annotations

import subprocess
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "get-face-search-of-a-label-detection-job-rejected-not-found"
GROUP = "validation"
SERVICES = ["rekognition"]

_NAME = "src/mandel.mp4"


def _fractal_clip(ctx) -> bytes:
    """Two seconds of a zooming fractal rendered by ffmpeg, H.264 in MP4."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "mandel.mp4"
        res = subprocess.run(
            ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi",
             "-i", "mandelbrot=size=160x120:rate=5", "-t", "2",
             "-c:v", "libx264", "-pix_fmt", "yuv420p", str(path)],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
        )
        assert res.returncode == 0, f"ffmpeg failed: {res.stderr[-400:]!r}"
        return path.read_bytes()


def _safe(fn, *gone_codes: str):
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return call


def _wipe_bucket(s3, bucket: str) -> None:
    for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _labels_finished(ctx, rek, job_id: str) -> dict:
    """GetLabelDetection until the job is no longer IN_PROGRESS."""
    left = ctx.time_left()
    budget = 600.0 if left is None else max(10.0, min(600.0, left - 30.0))
    stop = time.monotonic() + budget
    while True:
        seen = rek.get_label_detection(JobId=job_id)
        if seen["JobStatus"] != "IN_PROGRESS":
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"label detection unfinished after {budget:.0f}s")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A JobId from StartLabelDetection is not a face search: GetFaceSearch with it is refused with
    ResourceNotFoundException, while GetLabelDetection with the same id reads the finished job.
    """
    require_tools("ffmpeg")
    clip = _fractal_clip(ctx)
    rek = ctx.client("rekognition")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-rek-fsxjob-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_safe(lambda b=bucket: _wipe_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_NAME, Body=clip, ContentType="video/mp4")

    job_id = rek.start_label_detection(
        Video={"S3Object": {"Bucket": bucket, "Name": _NAME}}, MinConfidence=80
    )["JobId"]
    ctx.on_cleanup(lambda j=job_id: _labels_finished(ctx, rek, j))

    done = _labels_finished(ctx, rek, job_id)
    assert done["JobStatus"] == "SUCCEEDED", (
        f"the label detection job ended {done['JobStatus']!r}: {done.get('StatusMessage')!r}"
    )
    assert done["JobId"] == job_id, f"GetLabelDetection echoed JobId {done['JobId']!r}"

    got = _refusal(lambda: rek.get_face_search(JobId=job_id))
    assert got == ("ResourceNotFoundException", "Could not find JobId"), (
        f"GetFaceSearch with a label detection JobId answered {got!r}"
    )

    reread = rek.get_label_detection(JobId=job_id)
    assert reread["JobStatus"] == "SUCCEEDED", (
        f"after the refused read the label job reads {reread['JobStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
