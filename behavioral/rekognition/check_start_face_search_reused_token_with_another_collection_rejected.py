"""start-face-search-reused-token-with-another-collection-rejected."""
from __future__ import annotations

import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "start-face-search-reused-token-with-another-collection-rejected"
GROUP = "idempotency"
SERVICES = ["rekognition"]

_OBJECT = "media/noise.mp4"


def _noise_clip(ctx) -> bytes:
    """A short clip of a moving colour gradient, H.264 in MP4, with nothing face-like in it."""
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "noise.mp4"
        res = subprocess.run(
            ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi",
             "-i", "gradients=size=192x108:rate=6:duration=2",
             "-c:v", "libx264", "-pix_fmt", "yuv420p", str(target)],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
        )
        assert res.returncode == 0, f"ffmpeg could not render the clip: {res.stderr[-400:]!r}"
        return target.read_bytes()


def _guarded(fn, *gone_codes: str):
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return call


def _clear_bucket(s3, bucket: str) -> None:
    for entry in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=entry["Key"])
    s3.delete_bucket(Bucket=bucket)


def _refused(fn) -> tuple[str, str]:
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until_done(ctx, rek, job_id: str) -> dict:
    """GetFaceSearch until the job has left IN_PROGRESS."""
    left = ctx.time_left()
    budget = 600.0 if left is None else max(10.0, min(600.0, left - 30.0))
    stop = time.monotonic() + budget
    while True:
        state = rek.get_face_search(JobId=job_id)
        if state["JobStatus"] != "IN_PROGRESS":
            return state
        if time.monotonic() > stop:
            raise AssertionError(f"face search job still running after {budget:.0f}s")
        time.sleep(2)


def _new_collection(ctx, rek, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    rek.create_collection(CollectionId=name, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_guarded(lambda c=name: rek.delete_collection(CollectionId=c),
                            "ResourceNotFoundException"))
    return name


def _first_start(rek, **request):
    """The first start on a new collection may meet ResourceNotFoundException briefly."""
    for attempt in range(8):
        try:
            return rek.start_face_search(**request)
        except rek.exceptions.ResourceNotFoundException:
            if attempt == 7:
                raise
            time.sleep(min(2.0, 0.5 * (attempt + 1)))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Repeating StartFaceSearch with one ClientRequestToken and the same request returns the same
    JobId; reusing the token against another collection is refused with IdempotentParameterMismatch.
    """
    require_tools("ffmpeg")
    clip = _noise_clip(ctx)
    rek = ctx.client("rekognition")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-rek-fstok-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_guarded(lambda b=bucket: _clear_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_OBJECT, Body=clip, ContentType="video/mp4")
    video = {"S3Object": {"Bucket": bucket, "Name": _OBJECT}}

    first_coll = _new_collection(ctx, rek, "sim2real-rek-fstok-a-")
    other_coll = _new_collection(ctx, rek, "sim2real-rek-fstok-b-")
    token = uuid.uuid4().hex

    job = _first_start(rek, Video=video, CollectionId=first_coll, ClientRequestToken=token)["JobId"]
    ctx.on_cleanup(lambda j=job: _until_done(ctx, rek, j))

    again = rek.start_face_search(Video=video, CollectionId=first_coll,
                                  ClientRequestToken=token)["JobId"]
    assert again == job, f"the same token and request started a second job ({again!r} vs {job!r})"

    got = _refused(lambda: _first_start(rek, Video=video, CollectionId=other_coll,
                                        ClientRequestToken=token))
    assert got == ("IdempotentParameterMismatchException",
                   f"The ClientRequestToken: '{token}' you have supplied is already in use."), (
        f"reusing the token against another collection answered {got!r}"
    )

    done = _until_done(ctx, rek, job)
    assert done["JobStatus"] == "SUCCEEDED", (
        f"the job the token started ended {done['JobStatus']!r}: {done.get('StatusMessage')!r}"
    )
    assert done["Persons"] == [], f"a gradient clip matched persons: {done['Persons']!r}"

    fresh = _first_start(rek, Video=video, CollectionId=other_coll,
                         ClientRequestToken=uuid.uuid4().hex)["JobId"]
    ctx.on_cleanup(lambda j=fresh: _until_done(ctx, rek, j))
    assert fresh != job, "a fresh token against the other collection returned the first job's id"
    other = _until_done(ctx, rek, fresh)
    assert other["JobStatus"] == "SUCCEEDED", (
        f"the search on the other collection ended {other['JobStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
