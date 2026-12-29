"""converse-image-read-from-s3-location-bills-the-tokens-of-its-inline-bytes."""
from __future__ import annotations

import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "converse-image-read-from-s3-location-bills-the-tokens-of-its-inline-bytes"
GROUP = "multimodal-s3-input"
SERVICES = ["bedrock-runtime", "s3"]

_MODEL = "amazon.nova-lite-v1:0"
_KEY = "inputs/stripes.png"
_QUESTION = "Describe this picture in three words."
_LIMITS = {"maxTokens": 24, "temperature": 0.0}


def _teardown(undo, *not_found):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _png(width, height):
    """An RGB PNG of vertical red and blue stripes, built from the format's chunks."""

    def chunk(kind, data):
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))

    rows = b"".join(
        b"\x00" + b"".join(b"\xff\x00\x00" if (x // 8) % 2 == 0 else b"\x00\x00\xff"
                           for x in range(width))
        for _ in range(height))
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows))
            + chunk(b"IEND", b""))


def _with_image(source):
    return [{"role": "user", "content": [
        {"image": {"format": "png", "source": source}}, {"text": _QUESTION}]}]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Converse reads an image block's s3Location from the caller's bucket: it bills exactly the
    input tokens of the same PNG sent as bytes, and more than the question without the image.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ImageSource.html
    """
    s3 = ctx.client("s3")
    rt = ctx.client("bedrock-runtime")

    bucket = ctx.unique_name("sim2real-xsvc-brt-img-").lower()
    where = {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}} \
        if ctx.region != "us-east-1" else {}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    picture = _png(96, 64)
    s3.put_object(Bucket=bucket, Key=_KEY, Body=picture, ContentType="image/png")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=_KEY), "NoSuchKey"))
    stored = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert stored == picture, f"the bucket returned {len(stored)} bytes, not the {len(picture)} put"

    inline = rt.converse(modelId=_MODEL, messages=_with_image({"bytes": picture}),
                         inferenceConfig=_LIMITS)
    located = rt.converse(
        modelId=_MODEL,
        messages=_with_image({"s3Location": {"uri": f"s3://{bucket}/{_KEY}",
                                             "bucketOwner": ctx.account}}),
        inferenceConfig=_LIMITS)
    text_only = rt.converse(
        modelId=_MODEL, messages=[{"role": "user", "content": [{"text": _QUESTION}]}],
        inferenceConfig=_LIMITS)

    for name, resp in (("inline", inline), ("s3Location", located)):
        assert resp["usage"]["outputTokens"] > 0, (
            f"the {name} image request generated nothing: usage={resp['usage']!r}")
    assert located["usage"]["inputTokens"] == inline["usage"]["inputTokens"], (
        f"the image read from S3 should bill the input tokens of the same bytes inline; "
        f"s3Location={located['usage']['inputTokens']} inline={inline['usage']['inputTokens']}")
    assert located["usage"]["inputTokens"] > text_only["usage"]["inputTokens"], (
        f"the S3 image should add input tokens over the bare question; with image "
        f"{located['usage']['inputTokens']}, without {text_only['usage']['inputTokens']}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
