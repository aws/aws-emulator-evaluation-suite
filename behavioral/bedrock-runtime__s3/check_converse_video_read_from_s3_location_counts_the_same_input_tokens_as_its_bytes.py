"""converse-video-read-from-s3-location-counts-the-same-input-tokens-as-its-bytes."""
from __future__ import annotations

import os
import subprocess
import tempfile

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "converse-video-read-from-s3-location-counts-the-same-input-tokens-as-its-bytes"
GROUP = "video-understanding"
SERVICES = ["bedrock-runtime", "s3"]

_MODEL = "amazon.nova-lite-v1:0"
_QUESTION = "Which single colour fills every frame of this clip? Reply with one word."


def _encode_clip(ctx) -> bytes:
    """Two seconds of solid blue at 10 fps, H.264 in an MP4 container, rendered locally."""
    with tempfile.TemporaryDirectory() as work:
        path = os.path.join(work, "clip.mp4")
        proc = subprocess.run(
            ["ffmpeg", "-nostdin", "-loglevel", "error", "-f", "lavfi",
             "-i", "color=c=blue:s=320x240:d=2:r=10", "-c:v", "libx264",
             "-pix_fmt", "yuv420p", "-movflags", "+faststart", path],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
        )
        assert proc.returncode == 0, f"ffmpeg could not render the clip: {proc.stderr[-400:]!r}"
        with open(path, "rb") as fh:
            return fh.read()


def _make_bucket(ctx, s3) -> str:
    """A tagged private bucket of the check's own, emptied and deleted at cleanup."""
    bucket = ctx.unique_name("sim2real-xsvc-vid-").lower()
    kwargs = {}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)

    def _empty_and_delete() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_empty_and_delete)
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "video-understanding"}]}
    )
    return bucket


def _ask(brt, video: dict | None) -> dict:
    """One Converse turn carrying ``video`` (a VideoBlock) ahead of the question, or no video."""
    content = [{"video": video}] if video is not None else []
    content.append({"text": _QUESTION})
    return brt.converse(
        modelId=_MODEL,
        messages=[{"role": "user", "content": content}],
        inferenceConfig={"maxTokens": 16, "temperature": 0.0},
    )


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Converse video block whose source is an s3Location is read from the caller's bucket: it
    counts exactly the input tokens of the same clip sent as bytes, and more than the text alone.

    Reference: https://docs.aws.amazon.com/nova/latest/userguide/modalities-video.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/conversation-inference.html
    """
    require_tools("ffmpeg")
    brt = ctx.client("bedrock-runtime")
    s3 = ctx.client("s3")

    clip = _encode_clip(ctx)
    assert clip[4:8] == b"ftyp", f"the rendered clip is not an MP4 container: {clip[:16]!r}"

    bucket = _make_bucket(ctx, s3)
    key = "clips/solid-blue.mp4"
    s3.put_object(Bucket=bucket, Key=key, Body=clip, ContentType="video/mp4")
    stored = s3.head_object(Bucket=bucket, Key=key)
    assert stored["ContentLength"] == len(clip), (
        f"S3 holds {stored['ContentLength']} bytes, the clip is {len(clip)}"
    )

    text_only = _ask(brt, None)
    inline = _ask(brt, {"format": "mp4", "source": {"bytes": clip}})
    from_s3 = _ask(brt, {"format": "mp4", "source": {"s3Location": {"uri": f"s3://{bucket}/{key}"}}})

    for label, answer in (("inline", inline), ("s3Location", from_s3)):
        assert answer["stopReason"] in ("end_turn", "max_tokens"), (
            f"the {label} video turn did not finish normally: stopReason={answer['stopReason']!r}"
        )
        reply = "".join(b.get("text", "") for b in answer["output"]["message"]["content"])
        assert "blue" in reply.lower(), (
            f"the {label} video turn did not name the colour every frame shows: {reply!r}"
        )

    assert from_s3["usage"]["inputTokens"] == inline["usage"]["inputTokens"], (
        f"the clip read from S3 must count the input tokens of the same clip sent inline; "
        f"s3Location={from_s3['usage']!r} bytes={inline['usage']!r}"
    )
    assert from_s3["usage"]["inputTokens"] > text_only["usage"]["inputTokens"], (
        f"the s3Location turn must count the video's tokens on top of the question's; "
        f"s3Location={from_s3['usage']!r} text only={text_only['usage']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
