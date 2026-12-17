"""converse-video-s3-location-behind-a-get-object-deny-rejected."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "converse-video-s3-location-behind-a-get-object-deny-rejected"
GROUP = "video-understanding"
SERVICES = ["bedrock-runtime", "s3"]

_MODEL = "amazon.nova-lite-v1:0"
_POLICY_WAIT_S = 120.0


_NO_ACCESS = (
    "The model returned the following errors: Your account does not have access to the specified "
    "S3 resource."
)


def _yellow_clip(ctx) -> bytes:
    """A solid yellow two-second H.264 MP4 written by ffmpeg."""
    with tempfile.TemporaryDirectory() as tmpdir:
        dest = os.path.join(tmpdir, "yellow.mp4")
        ran = subprocess.run(
            ["ffmpeg", "-nostdin", "-loglevel", "error", "-f", "lavfi",
             "-i", "color=c=yellow:s=320x240:d=2:r=8", "-c:v", "libx264",
             "-pix_fmt", "yuv420p", dest],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
        )
        assert ran.returncode == 0, f"ffmpeg did not encode the clip: {ran.stderr[-400:]!r}"
        with open(dest, "rb") as fh:
            return fh.read()


def _turn(brt, uri: str) -> dict:
    return brt.converse(
        modelId=_MODEL,
        messages=[{"role": "user", "content": [
            {"video": {"format": "mp4", "source": {"s3Location": {"uri": uri}}}},
            {"text": "In one word, which colour is on screen?"},
        ]}],
        inferenceConfig={"maxTokens": 12, "temperature": 0.0},
    )


def _rejection(fn) -> tuple[str, str]:
    """``(Error.Code, Error.Message)`` of the refusal; a success raises with the response."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused; it returned {reply!r}")


def _get_code(s3, bucket: str, key: str) -> str:
    """``"ok"`` when GetObject reads ``key``, else the error code it answered."""
    try:
        s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "ok"


def _until_get(s3, bucket: str, key: str, want: str, budget_s: float) -> None:
    """Poll GetObject until it answers ``want``: a bucket policy change takes effect eventually."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _get_code(s3, bucket, key)
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"GetObject still answered {seen!r}, waiting for {want!r}")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Converse reads a video s3Location with the caller's own S3 access: a bucket policy denying
    s3:GetObject on one key refuses that turn, while the same clip under an undenied key is read.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/conversation-inference.html
    """
    require_tools("ffmpeg")
    brt = ctx.client("bedrock-runtime")
    s3 = ctx.client("s3")

    clip = _yellow_clip(ctx)
    assert clip[4:8] == b"ftyp", f"the clip is not an MP4: {clip[:16]!r}"

    bucket = ctx.unique_name("sim2real-xsvc-deny-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    denied_key = "denied/yellow.mp4"
    open_key = "open/yellow.mp4"

    def _remove_bucket() -> None:
        try:
            s3.delete_bucket_policy(Bucket=bucket)
            for k in (denied_key, open_key):
                s3.delete_object(Bucket=bucket, Key=k)
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_remove_bucket)
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "video-get-deny"}]}
    )
    for k in (denied_key, open_key):
        s3.put_object(Bucket=bucket, Key=k, Body=clip, ContentType="video/mp4")
    denied_uri = f"s3://{bucket}/{denied_key}"
    open_uri = f"s3://{bucket}/{open_key}"

    before = _turn(brt, denied_uri)
    words = "".join(b.get("text", "") for b in before["output"]["message"]["content"])
    assert "yellow" in words.lower(), f"the readable clip was not described as yellow: {words!r}"

    deny_read = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyReadingOneClip",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/{denied_key}",
        }],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(deny_read))
    _until_get(s3, bucket, denied_key, "AccessDenied", _POLICY_WAIT_S)
    assert _get_code(s3, bucket, open_key) == "ok", "the deny must not cover the twin key"

    got = _rejection(lambda: _turn(brt, denied_uri))
    assert got == ("ValidationException", _NO_ACCESS), (
        f"a turn naming a clip the caller may not read gave {got!r}"
    )

    twin = _turn(brt, open_uri)
    assert twin["usage"]["inputTokens"] == before["usage"]["inputTokens"], (
        f"the same clip under the undenied key must still be read in full; "
        f"before the deny={before['usage']!r} twin={twin['usage']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
