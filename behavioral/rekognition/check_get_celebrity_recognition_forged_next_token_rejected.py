"""get-celebrity-recognition-forged-next-token-rejected."""
from __future__ import annotations

import subprocess
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "get-celebrity-recognition-forged-next-token-rejected"
GROUP = "video-analysis"
SERVICES = ["rekognition"]

_FORGED_TOKEN = "c2ltMnJlYWwtZm9yZ2VkLXBhZ2UtdG9rZW4="


def _render_clip(ctx) -> bytes:
    """A two-second flat grey H.264 MP4: a valid stored video in which no face appears."""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "clip.mp4"
        proc = subprocess.run(
            ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
             "-f", "lavfi", "-i", "color=c=gray:s=320x240:d=2:r=10",
             "-c:v", "libx264", "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(out)],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
        )
        assert proc.returncode == 0, f"ffmpeg could not render the clip: {proc.stderr[-400:]!r}"
        return out.read_bytes()


def _make_bucket(ctx, s3, name: str) -> None:
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})


def _drop_bucket(s3, name: str) -> None:
    """Delete every object version, then the bucket; only a missing bucket counts as gone."""
    try:
        listing = s3.list_object_versions(Bucket=name)
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in listing.get("Versions", []) + listing.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=name, Delete={"Objects": doomed})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _settle(ctx, rek, job_id: str) -> dict:
    """GetCelebrityRecognition until the job leaves IN_PROGRESS, bounded by the time the check has."""
    left = ctx.time_left()
    budget_s = min(600.0, (left - 30.0) if left is not None else 600.0)
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        page = rek.get_celebrity_recognition(JobId=job_id)
        if page["JobStatus"] != "IN_PROGRESS":
            return page
        if time.monotonic() > deadline:
            raise AssertionError(f"celebrity job still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted instead of refused: {answer!r}")


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A finished celebrity-recognition job whose results fit one page issues no NextToken, refuses
    a NextToken presented to it as an invalid pagination token, and still reads as before.

    Reference: https://docs.aws.amazon.com/rekognition/latest/APIReference/API_GetCelebrityRecognition.html
    """
    require_tools("ffmpeg")
    clip = _render_clip(ctx)
    rek = ctx.client("rekognition")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-rekcel-").lower().replace("_", "-")[:63]
    _make_bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_object(Bucket=bucket, Key="clip.mp4", Body=clip, ContentType="video/mp4")

    job_id = rek.start_celebrity_recognition(
        Video={"S3Object": {"Bucket": bucket, "Name": "clip.mp4"}},
        JobTag="sim2real-celebrity",
    )["JobId"]
    # The job reads the bucket: it must be finished before the bucket teardown runs.
    ctx.on_cleanup(lambda j=job_id: _settle(ctx, rek, j))

    done = _settle(ctx, rek, job_id)
    assert done["JobStatus"] == "SUCCEEDED", (
        f"the job on a valid H.264 clip ended {done['JobStatus']!r}: {done.get('StatusMessage')!r}"
    )
    assert done["Celebrities"] == [], f"a flat grey clip yielded celebrities: {done['Celebrities']!r}"
    assert done["JobTag"] == "sim2real-celebrity", f"JobTag came back as {done.get('JobTag')!r}"

    # Positive control: the same read with a page size of one is a complete single page.
    control = rek.get_celebrity_recognition(JobId=job_id, MaxResults=1)
    assert control["JobStatus"] == "SUCCEEDED", f"the paged read reported {control['JobStatus']!r}"
    assert "NextToken" not in control, f"an empty result set issued a NextToken: {control!r}"

    got = _refusal(lambda: rek.get_celebrity_recognition(
        JobId=job_id, MaxResults=1, NextToken=_FORGED_TOKEN))
    assert got == ("InvalidPaginationTokenException", "Invalid pagination token"), (
        f"a NextToken presented to a job that issued none was answered with {got!r}"
    )

    after = rek.get_celebrity_recognition(JobId=job_id)
    assert (after["JobStatus"], after["Celebrities"]) == ("SUCCEEDED", []), (
        f"after the refused page the job reads {after['JobStatus']!r} with {after['Celebrities']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
