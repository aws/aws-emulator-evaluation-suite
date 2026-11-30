"""start-text-detection-token-reuse-with-changed-input-rejected."""
from __future__ import annotations

import re
import subprocess
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "start-text-detection-token-reuse-with-changed-input-rejected"
GROUP = "video-idempotency"
SERVICES = ["rekognition"]

_TERMINAL = ("SUCCEEDED", "FAILED")
_JOB_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _render_clip(workdir: Path) -> bytes:
    """A two-second H.264 MP4 of a test pattern, encoded locally."""
    out = workdir / "pattern.mp4"
    proc = subprocess.run(
        [
            "ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
            "-f", "lavfi", "-i", "testsrc=size=320x240:rate=10",
            "-t", "2", "-c:v", "libx264", "-pix_fmt", "yuv420p", str(out),
        ],
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, f"ffmpeg exited {proc.returncode}: {proc.stderr[-400:]!r}"
    return out.read_bytes()


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _assert_job_id(job_id: object, which: str) -> None:
    """A minted JobId is a 1 to 64 character string of letters, digits, hyphens and underscores."""
    assert isinstance(job_id, str) and _JOB_ID.fullmatch(job_id), (
        f"{which} JobId {job_id!r} does not match [a-zA-Z0-9_-]{{1,64}}"
    )


def _job_status(rek, job_id: str, budget_s: float) -> dict:
    """GetTextDetection polled until the job is terminal, within ``budget_s`` seconds."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = rek.get_text_detection(JobId=job_id, MaxResults=5)
        if answer["JobStatus"] in _TERMINAL:
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(
                f"job still {answer['JobStatus']!r} after {budget_s:.0f}s of polling"
            )
        time.sleep(2)


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Reusing a StartTextDetection ClientRequestToken with the same input returns the same JobId,
    and with a changed input is refused with IdempotentParameterMismatchException while a fresh
    token with that changed input starts a separate job.

    Reference: https://docs.aws.amazon.com/rekognition/latest/APIReference/API_StartTextDetection.html
    """
    require_tools("ffmpeg")
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")

    with tempfile.TemporaryDirectory() as tmp:
        clip = _render_clip(Path(tmp))

    bucket = ctx.unique_name("sim2real-behav-rek-txt-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_object(Bucket=bucket, Key="pattern.mp4", Body=clip, ContentType="video/mp4")
    video = {"S3Object": {"Bucket": bucket, "Name": "pattern.mp4"}}

    token = ctx.unique_name("tok-").replace("_", "-")[:64]
    first = rek.start_text_detection(Video=video, ClientRequestToken=token, JobTag="first")
    job_id = first["JobId"]
    # The bucket outlives every job reading it: this wait runs before the bucket teardown.
    ctx.on_cleanup(lambda: _job_status(rek, job_id, _budget(ctx, 50.0)))
    _assert_job_id(job_id, "first")

    replay = rek.start_text_detection(Video=video, ClientRequestToken=token, JobTag="first")
    assert replay["JobId"] == job_id, (
        f"same token and input gave JobId of length {len(replay['JobId'])} differing from the "
        f"first, expected the original job back"
    )

    code, message = _error(
        lambda: rek.start_text_detection(Video=video, ClientRequestToken=token, JobTag="second")
    )
    assert code == "IdempotentParameterMismatchException", (
        f"token reuse with a changed JobTag gave {code!r} ({message!r})"
    )
    head, tail = "The ClientRequestToken: '", "' you have supplied is already in use."
    assert message.startswith(head) and message.endswith(tail), (
        f"mismatch message was {message!r}"
    )
    assert message[len(head):-len(tail)] == token, (
        "mismatch message names a token other than the one reused"
    )

    fresh_token = ctx.unique_name("tok-").replace("_", "-")[:64]
    other = rek.start_text_detection(
        Video=video, ClientRequestToken=fresh_token, JobTag="second"
    )
    other_id = other["JobId"]
    ctx.on_cleanup(lambda: _job_status(rek, other_id, _budget(ctx, 50.0)))
    _assert_job_id(other_id, "fresh-token")
    assert other_id != job_id, "a fresh token with a changed JobTag returned the original JobId"

    done = _job_status(rek, job_id, _budget(ctx, 240.0))
    assert done["JobStatus"] == "SUCCEEDED", (
        f"original job ended {done['JobStatus']!r}: {done.get('StatusMessage')!r}"
    )
    assert done.get("JobTag") == "first", (
        f"original job reports JobTag {done.get('JobTag')!r}; the refused call must not alter it"
    )
    done_other = _job_status(rek, other_id, _budget(ctx, 240.0))
    assert done_other["JobStatus"] == "SUCCEEDED", (
        f"second job ended {done_other['JobStatus']!r}: {done_other.get('StatusMessage')!r}"
    )
    assert done_other.get("JobTag") == "second", (
        f"second job reports JobTag {done_other.get('JobTag')!r}, expected 'second'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
