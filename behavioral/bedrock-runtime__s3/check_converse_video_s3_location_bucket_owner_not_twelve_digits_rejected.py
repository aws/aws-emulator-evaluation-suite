"""converse-video-s3-location-bucket-owner-not-twelve-digits-rejected."""
from __future__ import annotations

import os
import subprocess
import tempfile

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "converse-video-s3-location-bucket-owner-not-twelve-digits-rejected"
GROUP = "video-understanding"
SERVICES = ["bedrock-runtime", "s3"]

_MODEL = "amazon.nova-lite-v1:0"
_PROMPT = "Name the colour shown in this clip in one word."
_BAD_OWNER_MESSAGE = (
    "1 validation error detected: Value at "
    "'messages.1.member.content.1.member.video.source.s3Location.bucketOwner' failed to satisfy "
    "constraint: Member must satisfy regular expression pattern: [0-9]{12}"
)


def _clip_bytes(ctx) -> bytes:
    """A two-second solid green H.264 MP4 the check renders for itself."""
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "green.mp4")
        done = subprocess.run(
            ["ffmpeg", "-nostdin", "-loglevel", "error", "-f", "lavfi",
             "-i", "color=c=green:s=256x144:d=2:r=8", "-c:v", "libx264",
             "-pix_fmt", "yuv420p", out],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
        )
        assert done.returncode == 0, f"ffmpeg failed to encode: {done.stderr[-400:]!r}"
        with open(out, "rb") as fh:
            return fh.read()


def _own_bucket(ctx, s3) -> str:
    """Create, tag and register the teardown of a private bucket for the clip."""
    name = ctx.unique_name("sim2real-xsvc-owner-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _drop() -> None:
        try:
            listed = s3.list_objects_v2(Bucket=name).get("Contents", [])
            for obj in listed:
                s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop)
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "bucket-owner"}]}
    )
    return name


def _converse(brt, location: dict) -> dict:
    return brt.converse(
        modelId=_MODEL,
        messages=[{"role": "user", "content": [
            {"video": {"format": "mp4", "source": {"s3Location": location}}},
            {"text": _PROMPT},
        ]}],
        inferenceConfig={"maxTokens": 12, "temperature": 0.0},
    )


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises when ``fn`` succeeds."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {out!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An s3Location bucketOwner must be a 12-digit account id: eleven digits are refused with a
    ValidationException, while the caller's own account id reads the clip like no bucketOwner.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_S3Location.html
    """
    require_tools("ffmpeg")
    brt = ctx.client("bedrock-runtime")
    s3 = ctx.client("s3")

    clip = _clip_bytes(ctx)
    assert clip[4:8] == b"ftyp", f"the encoded clip is not an MP4: {clip[:16]!r}"
    bucket = _own_bucket(ctx, s3)
    key = "owner/green.mp4"
    s3.put_object(Bucket=bucket, Key=key, Body=clip, ContentType="video/mp4")
    uri = f"s3://{bucket}/{key}"

    plain = _converse(brt, {"uri": uri})
    owned = _converse(brt, {"uri": uri, "bucketOwner": ctx.account})
    for label, answer in (("no bucketOwner", plain), ("own bucketOwner", owned)):
        words = "".join(b.get("text", "") for b in answer["output"]["message"]["content"])
        assert "green" in words.lower(), f"the {label} turn did not see the clip: {words!r}"
    assert owned["usage"]["inputTokens"] == plain["usage"]["inputTokens"], (
        f"naming the caller's own account as bucketOwner must read the same clip; "
        f"own={owned['usage']!r} none={plain['usage']!r}"
    )

    short_owner = ctx.account[:-1]
    got = _refused(lambda: _converse(brt, {"uri": uri, "bucketOwner": short_owner}))
    assert got == ("ValidationException", _BAD_OWNER_MESSAGE), (
        f"an 11-digit bucketOwner gave {got!r}"
    )

    still = s3.head_object(Bucket=bucket, Key=key)
    assert still["ContentLength"] == len(clip), (
        f"the refused turn must leave the clip in place; S3 reports {still['ContentLength']} bytes"
    )
    again = _converse(brt, {"uri": uri, "bucketOwner": ctx.account})
    assert again["usage"]["inputTokens"] == owned["usage"]["inputTokens"], (
        f"the identical turn with the 12-digit owner must still be answered: {again['usage']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
