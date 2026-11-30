"""start-face-detection-reused-token-with-another-job-tag-rejected."""
from __future__ import annotations

import re
import subprocess
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-face-detection-reused-token-with-another-job-tag-rejected"
GROUP = "idempotency"
SERVICES = ["rekognition"]

#: Upper bound on one stored-video face detection job of a two-second clip reaching a final state.
_JOB_WAIT_S = 420.0
_FINAL = ("SUCCEEDED", "FAILED")
#: A stored-video job id as the API models it: 1 to 64 letters, digits, hyphens or underscores.
_JOB_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
#: The fixed wording either side of the reused token in the parameter-mismatch refusal.
_MISMATCH_HEAD = "The ClientRequestToken: '"
_MISMATCH_TAIL = "' you have supplied is already in use."


def _render_clip(ctx) -> bytes:
    """A two-second H.264 MP4 of a synthetic test pattern, rendered locally."""
    from fidelity_tests_runner import require_tools

    require_tools("ffmpeg")
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "pattern.mp4"
        cmd = ["ffmpeg", "-hide_banner", "-loglevel", "error", "-f", "lavfi",
               "-i", "testsrc=size=320x240:rate=10", "-t", "2", "-c:v", "libx264",
               "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(out)]
        done = subprocess.run(cmd, env=ctx.subprocess_env(), capture_output=True, text=True,
                              timeout=120)
        assert done.returncode == 0, f"ffmpeg could not render the clip: {done.stderr[-400:]!r}"
        return out.read_bytes()


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _job_wait_s(ctx) -> float:
    left = ctx.time_left()
    return _JOB_WAIT_S if left is None else max(0.0, min(_JOB_WAIT_S, left - 20.0))


def _settle(ctx, rek, job_id: str) -> dict:
    """GetFaceDetection for ``job_id`` once its status is final; raises if it never gets there."""
    deadline = time.monotonic() + _job_wait_s(ctx)
    while True:
        answer = rek.get_face_detection(JobId=job_id, MaxResults=10)
        if answer["JobStatus"] in _FINAL:
            return answer
        if time.monotonic() >= deadline:
            raise AssertionError(f"face detection job still {answer['JobStatus']!r} at its deadline")
        time.sleep(2.0)


def _drop_bucket(ctx, s3, rek, bucket: str, jobs: list) -> None:
    """Deletes the bucket only after every job reading from it has reached a final state."""
    for job_id in jobs:
        _settle(ctx, rek, job_id)
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        for item in listed:
            s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A reused ClientRequestToken with the same request returns the first JobId, while the same
    token with another JobTag is refused as a parameter mismatch and leaves the first job's tag;
    a fresh token with that JobTag starts its own job, and both jobs finish with no faces found.
    """
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")
    bucket = ctx.unique_name("sim2real-behav-rekvid-").lower().replace("_", "-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    jobs: list = []
    ctx.on_cleanup(lambda: _drop_bucket(ctx, s3, rek, bucket, jobs))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="pattern.mp4", Body=_render_clip(ctx))
    video = {"S3Object": {"Bucket": bucket, "Name": "pattern.mp4"}}

    token = ctx.unique_name("sim2real-tok-").replace(".", "-")[:60]
    first = rek.start_face_detection(Video=video, ClientRequestToken=token, JobTag="first-tag")
    jobs.append(first["JobId"])
    assert _JOB_ID.fullmatch(first["JobId"]), (
        f"the first job id is not 1-64 id characters ({len(first['JobId'])} characters)")
    again = rek.start_face_detection(Video=video, ClientRequestToken=token, JobTag="first-tag")
    assert again["JobId"] == first["JobId"], (
        f"the identical retry under one token started job {again['JobId']!r}, "
        f"not the first job {first['JobId']!r}"
    )

    code, message = _refusal(lambda: rek.start_face_detection(
        Video=video, ClientRequestToken=token, JobTag="second-tag"))
    assert code == "IdempotentParameterMismatchException", (
        f"reusing the token with another JobTag was refused as {code!r}: {message!r}"
    )
    assert message.startswith(_MISMATCH_HEAD) and message.endswith(_MISMATCH_TAIL), (
        f"the parameter-mismatch refusal reads {message!r}"
    )
    assert token in message, "the parameter-mismatch refusal does not name the reused token"

    fresh = rek.start_face_detection(Video=video, ClientRequestToken=token + "-b",
                                     JobTag="second-tag")
    jobs.append(fresh["JobId"])
    assert _JOB_ID.fullmatch(fresh["JobId"]), (
        f"the fresh job id is not 1-64 id characters ({len(fresh['JobId'])} characters)")
    assert fresh["JobId"] != first["JobId"], (
        f"a fresh token returned the first job's id {fresh['JobId']!r}"
    )

    for job_id, tag in ((first["JobId"], "first-tag"), (fresh["JobId"], "second-tag")):
        final = _settle(ctx, rek, job_id)
        assert final["JobStatus"] == "SUCCEEDED", (
            f"job {tag} ended {final['JobStatus']!r}: {final.get('StatusMessage')!r}"
        )
        assert final.get("JobTag") == tag, f"job {tag} reports JobTag {final.get('JobTag')!r}"
        assert final["Faces"] == [], f"job {tag} found faces in a test pattern: {final['Faces']!r}"
        assert final["VideoMetadata"]["Codec"] == "h264", (
            f"job {tag} read the clip as {final['VideoMetadata']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
