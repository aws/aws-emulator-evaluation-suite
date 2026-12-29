"""invoke-model-reads-a-video-past-the-inline-payload-limit-from-s3."""
from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "invoke-model-reads-a-video-past-the-inline-payload-limit-from-s3"
GROUP = "video-understanding"
SERVICES = ["bedrock-runtime", "s3"]

_MODEL = "amazon.nova-lite-v1:0"
_INLINE_LIMIT = 25 * 1024 * 1024
_ASK = "What single colour dominates every frame of this video? Answer with one word."


def _render(ctx, size: str, noisy: bool) -> bytes:
    """Three seconds of red at 24 fps; with ``noisy`` it is lossless grain, far past 25 MB."""
    args = ["ffmpeg", "-nostdin", "-loglevel", "error", "-f", "lavfi",
            "-i", f"color=c=red:s={size}:d=3:r=24"]
    if noisy:
        args += ["-vf", "noise=alls=60:allf=t+u", "-qp", "0", "-preset", "ultrafast"]
    with tempfile.TemporaryDirectory() as scratch:
        target = os.path.join(scratch, "red.mp4")
        made = subprocess.run(
            args + ["-c:v", "libx264", "-pix_fmt", "yuv420p", target],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=180,
        )
        assert made.returncode == 0, f"ffmpeg did not produce the clip: {made.stderr[-400:]!r}"
        with open(target, "rb") as fh:
            return fh.read()


def _body(source: dict) -> str:
    return json.dumps({
        "schemaVersion": "messages-v1",
        "messages": [{"role": "user", "content": [
            {"video": {"format": "mp4", "source": source}},
            {"text": _ASK},
        ]}],
        "inferenceConfig": {"maxTokens": 10, "temperature": 0.0},
    })


def _invoke(brt, source: dict) -> dict:
    raw = brt.invoke_model(modelId=_MODEL, contentType="application/json",
                           accept="application/json", body=_body(source))
    return json.loads(raw["body"].read())


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) of the refusal ``fn`` meets; a success raises with what it returned."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the oversized inline request was accepted: {got!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A video larger than the 25 MB inline payload is read by InvokeModel from an S3 URI, counting
    the tokens of a same-length inline clip, while the same bytes sent inline are refused.

    Reference: https://docs.aws.amazon.com/nova/latest/userguide/modalities-video.html
    """
    require_tools("ffmpeg")
    brt = ctx.client("bedrock-runtime", config=Config(read_timeout=300, retries={"max_attempts": 2}))
    s3 = ctx.client("s3")

    big = _render(ctx, "640x480", True)
    small = _render(ctx, "160x120", False)
    assert big[4:8] == b"ftyp" and small[4:8] == b"ftyp", (
        f"a rendered clip is not MP4: {big[:12]!r} {small[:12]!r}"
    )
    assert _INLINE_LIMIT < len(big) < 1024 ** 3, (
        f"the large clip must sit between the inline limit and 1 GB; it is {len(big)} bytes"
    )

    bucket = ctx.unique_name("sim2real-xsvc-bigvid-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, so that Region sends none.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    key = "large/red-grain.mp4"

    def _drop() -> None:
        try:
            s3.delete_object(Bucket=bucket, Key=key)
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop)
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": "large-video"}]})
    s3.put_object(Bucket=bucket, Key=key, Body=big, ContentType="video/mp4")
    stored = s3.head_object(Bucket=bucket, Key=key)
    assert stored["ContentLength"] == len(big), (
        f"S3 holds {stored['ContentLength']} bytes of the {len(big)}-byte clip"
    )

    from_s3 = _invoke(brt, {"s3Location": {"uri": f"s3://{bucket}/{key}"}})
    said = "".join(b.get("text", "") for b in from_s3["output"]["message"]["content"])
    assert "red" in said.lower(), f"the clip read from S3 was not described as red: {said!r}"
    assert from_s3["output"]["message"]["role"] == "assistant", (
        f"the reply must come from the assistant role: {from_s3['output']['message']!r}"
    )

    inline_small = _invoke(brt, {"bytes": base64.b64encode(small).decode()})
    assert from_s3["usage"]["inputTokens"] == inline_small["usage"]["inputTokens"], (
        f"a video's tokens follow its length, not its size: the large clip from S3 counted "
        f"{from_s3['usage']!r}, the same-length small inline clip {inline_small['usage']!r}"
    )

    got = _refusal(lambda: _invoke(brt, {"bytes": base64.b64encode(big).decode()}))
    assert got == ("ValidationException", "Input is too long."), (
        f"the same large clip sent inline gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
