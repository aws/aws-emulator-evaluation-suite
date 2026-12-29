"""start-face-search-unknown-collection-rejected."""
from __future__ import annotations

import subprocess
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "start-face-search-unknown-collection-rejected"
GROUP = "validation"
SERVICES = ["rekognition"]

_KEY = "input/pattern.mp4"


def _pattern_clip(ctx) -> bytes:
    """Two seconds of an animated test pattern, encoded as H.264 in MP4."""
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / "pattern.mp4"
        res = subprocess.run(
            ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi",
             "-i", "testsrc2=size=256x144:rate=8:duration=2",
             "-c:v", "libx264", "-pix_fmt", "yuv420p", str(dest)],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
        )
        assert res.returncode == 0, f"ffmpeg did not render the clip: {res.stderr[-400:]!r}"
        return dest.read_bytes()


def _undo(fn, *gone_codes: str):
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return call


def _empty_and_delete(s3, bucket: str) -> None:
    for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected StartFaceSearch to be refused, it returned {got!r}")


def _finished(ctx, rek, job_id: str) -> dict:
    """GetFaceSearch until the job is no longer IN_PROGRESS."""
    left = ctx.time_left()
    budget = 600.0 if left is None else max(10.0, min(600.0, left - 30.0))
    stop = time.monotonic() + budget
    while True:
        seen = rek.get_face_search(JobId=job_id)
        if seen["JobStatus"] != "IN_PROGRESS":
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"face search job unfinished after {budget:.0f}s")
        time.sleep(2)


def _start_on_new_collection(rek, **request):
    """A collection just created may answer ResourceNotFoundException briefly; retry only that."""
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
    """StartFaceSearch naming a collection that does not exist is refused with
    ResourceNotFoundException, while the same video against an owned collection runs to SUCCEEDED.
    """
    require_tools("ffmpeg")
    clip = _pattern_clip(ctx)
    rek = ctx.client("rekognition")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-rek-fsmiss-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=clip, ContentType="video/mp4")
    video = {"S3Object": {"Bucket": bucket, "Name": _KEY}}

    owned = ctx.unique_name("sim2real-rek-fsown-")
    rek.create_collection(CollectionId=owned, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda c=owned: rek.delete_collection(CollectionId=c),
                         "ResourceNotFoundException"))

    control = _start_on_new_collection(rek, Video=video, CollectionId=owned)["JobId"]
    ctx.on_cleanup(lambda j=control: _finished(ctx, rek, j))

    missing = ctx.unique_name("sim2real-rek-fsnone-")
    got = _refusal(lambda: rek.start_face_search(Video=video, CollectionId=missing))
    assert got == ("ResourceNotFoundException", f"The collection id: {missing} does not exist"), (
        f"StartFaceSearch on a collection never created answered {got!r}"
    )

    absent = _refusal(lambda: rek.describe_collection(CollectionId=missing))
    assert absent == ("ResourceNotFoundException", f"Collection:{missing} not found!"), (
        f"the refused search left a collection behind: DescribeCollection answered {absent!r}"
    )

    done = _finished(ctx, rek, control)
    assert done["JobStatus"] == "SUCCEEDED", (
        f"the control search on an owned collection ended {done['JobStatus']!r}: "
        f"{done.get('StatusMessage')!r}"
    )
    assert done["Persons"] == [], f"a test pattern clip matched persons: {done['Persons']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
