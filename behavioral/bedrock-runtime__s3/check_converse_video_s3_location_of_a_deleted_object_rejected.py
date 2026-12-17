"""converse-video-s3-location-of-a-deleted-object-rejected."""
from __future__ import annotations

import os
import subprocess
import tempfile

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "converse-video-s3-location-of-a-deleted-object-rejected"
GROUP = "video-understanding"
SERVICES = ["bedrock-runtime", "s3"]

_MODEL = "amazon.nova-lite-v1:0"


_MISSING_OBJECT = (
    "The model returned the following errors: The provided S3 URI points to a bucket or key that "
    "does not exist. Try again with a valid S3 object URI."
)


def _render(ctx) -> bytes:
    """Render a short solid red clip as H.264 MP4."""
    with tempfile.TemporaryDirectory() as scratch:
        target = os.path.join(scratch, "red.mp4")
        res = subprocess.run(
            ["ffmpeg", "-nostdin", "-loglevel", "error", "-f", "lavfi",
             "-i", "color=c=red:s=320x180:d=2:r=8", "-c:v", "libx264",
             "-pix_fmt", "yuv420p", target],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
        )
        assert res.returncode == 0, f"ffmpeg exited {res.returncode}: {res.stderr[-400:]!r}"
        with open(target, "rb") as fh:
            return fh.read()


def _describe(brt, uri: str) -> dict:
    return brt.converse(
        modelId=_MODEL,
        messages=[{"role": "user", "content": [
            {"video": {"format": "mp4", "source": {"s3Location": {"uri": uri}}}},
            {"text": "What colour is this clip? One word."},
        ]}],
        inferenceConfig={"maxTokens": 12, "temperature": 0.0},
    )


def _code_and_message(fn) -> tuple[str, str]:
    """Run ``fn`` expecting a ClientError; a success fails the check with what came back."""
    try:
        resp = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, got a successful response {resp!r}")


def _object_gone(s3, bucket: str, key: str) -> str:
    """The HeadObject error code for ``key``; raises if the object still answers."""
    try:
        head = s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"the deleted object still answers HeadObject: {head!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Converse reads a video s3Location at request time: once the object is deleted the same turn
    is refused, and writing the object back makes the identical turn answer again.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/conversation-inference.html
    """
    require_tools("ffmpeg")
    brt = ctx.client("bedrock-runtime")
    s3 = ctx.client("s3")

    clip = _render(ctx)
    assert clip[4:8] == b"ftyp", f"the rendered clip is not an MP4: {clip[:16]!r}"

    bucket = ctx.unique_name("sim2real-xsvc-gone-").lower()
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    key = "deleted/red.mp4"

    def _teardown_bucket() -> None:
        try:
            s3.delete_object(Bucket=bucket, Key=key)
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_teardown_bucket)
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "deleted-video"}]}
    )
    uri = f"s3://{bucket}/{key}"

    s3.put_object(Bucket=bucket, Key=key, Body=clip, ContentType="video/mp4")
    first = _describe(brt, uri)
    said = "".join(b.get("text", "") for b in first["output"]["message"]["content"])
    assert "red" in said.lower(), f"the stored clip was not described as red: {said!r}"

    s3.delete_object(Bucket=bucket, Key=key)
    assert _object_gone(s3, bucket, key) == "404", "HeadObject must answer 404 for the deleted key"

    got = _code_and_message(lambda: _describe(brt, uri))
    assert got == ("ValidationException", _MISSING_OBJECT), (
        f"a turn naming the deleted object gave {got!r}"
    )

    s3.put_object(Bucket=bucket, Key=key, Body=clip, ContentType="video/mp4")
    restored = _describe(brt, uri)
    assert restored["usage"]["inputTokens"] == first["usage"]["inputTokens"], (
        f"the object written back must be read like the first time; first={first['usage']!r} "
        f"restored={restored['usage']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
