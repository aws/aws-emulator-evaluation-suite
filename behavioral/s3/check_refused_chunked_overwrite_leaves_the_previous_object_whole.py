"""refused-chunked-overwrite-leaves-the-previous-object-whole."""
from __future__ import annotations

import datetime
import hashlib
import hmac
import ssl
import urllib.error
import urllib.parse
import urllib.request
from xml.etree import ElementTree

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refused-chunked-overwrite-leaves-the-previous-object-whole"
GROUP = "chunked-upload"
SERVICES = ["s3"]

_SENTINEL = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
_HASH_OF_NOTHING = hashlib.sha256(b"").hexdigest()
_MISMATCH = (
    "The request signature we calculated does not match the signature you provided. "
    "Check your key and signing method."
)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A streaming overwrite whose last data chunk fails its signature is refused after earlier valid
    chunks arrived and leaves the previous object whole; the valid overwrite stores every byte.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-streaming.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    key = "whole/object.bin"
    original = b"original-object-" * 64
    first = s3.put_object(Bucket=bucket, Key=key, Body=original)

    replacement = bytes((i * 7) % 251 for i in range(3 * 65536 + 1000))
    status, raw = _chunked_put(ctx, bucket, key, replacement, spoil_last_data_chunk=True)
    assert status == 403, f"the overwrite with a bad tail chunk answered {status}: {raw[:400]!r}"
    refused = _error_of(raw)
    assert refused == ("SignatureDoesNotMatch", _MISMATCH), (
        f"the overwrite with a bad tail chunk was refused with {refused!r}"
    )

    sizes = _listed_sizes(s3, bucket)
    assert sizes == {key: len(original)}, f"after the refused overwrite the bucket lists {sizes!r}"
    current = s3.get_object(Bucket=bucket, Key=key)
    kept = current["Body"].read()
    assert kept == original, (
        f"the current object is {len(kept)} bytes starting {kept[:32]!r}, not the original {len(original)}"
    )
    assert current["ETag"] == first["ETag"], f"ETag moved to {current['ETag']!r} after the refusal"

    # The same overwrite signed correctly replaces the object with every byte sent.
    status, raw = _chunked_put(ctx, bucket, key, replacement, spoil_last_data_chunk=False)
    assert status == 200, f"the valid streaming overwrite answered {status}: {raw[:400]!r}"
    sizes = _listed_sizes(s3, bucket)
    assert sizes == {key: len(replacement)}, f"after the valid overwrite the bucket lists {sizes!r}"
    latest = s3.get_object(Bucket=bucket, Key=key)
    stored = latest["Body"].read()
    assert stored == replacement, (
        f"the new current object is {len(stored)} bytes, not the {len(replacement)} bytes sent"
    )
    assert latest["ETag"] == f'"{hashlib.md5(replacement).hexdigest()}"', (
        f"ETag {latest['ETag']!r} is not the MD5 of the whole replacement"
    )


def _listed_sizes(s3, bucket: str) -> dict:
    return {o["Key"]: o["Size"]
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])}


def _empty_and_delete(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for o in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=o["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-behav-whole-").lower()
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda b=name: _empty_and_delete(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def _derive_key(secret: str, day: str, region: str) -> bytes:
    key = ("AWS4" + secret).encode()
    for part in (day, region, "s3", "aws4_request"):
        key = _hmac(key, part)
    return key


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _chunked_put(ctx, bucket: str, key: str, data: bytes, *, spoil_last_data_chunk: bool):
    """Send ``data`` as a SigV4 streaming PUT in 64 KiB chunks; optionally sign the last data chunk
    over other bytes, so every earlier chunk is valid and only the tail fails."""
    declared = _SENTINEL
    env = ctx.subprocess_env()
    access, secret = env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"]
    token = env.get("AWS_SESSION_TOKEN")
    url = ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{urllib.parse.quote(key)}", bucket, key
    )
    parts = urllib.parse.urlsplit(url)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    day = stamp[:8]
    scope = f"{day}/{ctx.region}/s3/aws4_request"
    signing_key = _derive_key(secret, day, ctx.region)

    pieces = [data[i:i + 65536] for i in range(0, len(data), 65536)] + [b""]
    framing = sum(len(f"{len(p):x};chunk-signature={'0' * 64}\r\n\r\n") for p in pieces)
    headers = {
        "content-encoding": "aws-chunked",
        "content-length": str(framing + len(data)),
        "host": parts.netloc,
        "x-amz-content-sha256": declared,
        "x-amz-date": stamp,
        "x-amz-decoded-content-length": str(len(data)),
    }
    if token:
        headers["x-amz-security-token"] = token
    names = sorted(headers)
    canonical = "\n".join([
        "PUT", parts.path or "/", "", "".join(f"{n}:{headers[n]}\n" for n in names),
        ";".join(names), declared,
    ])
    seed = hmac.new(signing_key, "\n".join([
        "AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest(),
    ]).encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={';'.join(names)}, "
        f"Signature={seed}"
    )

    framed, previous = [], seed
    for index, piece in enumerate(pieces):
        signed_over = piece
        if spoil_last_data_chunk and len(pieces) >= 2 and index == len(pieces) - 2:
            signed_over = piece[::-1]
        previous = hmac.new(signing_key, "\n".join([
            "AWS4-HMAC-SHA256-PAYLOAD", stamp, scope, previous, _HASH_OF_NOTHING,
            hashlib.sha256(signed_over).hexdigest(),
        ]).encode(), hashlib.sha256).hexdigest()
        framed.append(f"{len(piece):x};chunk-signature={previous}\r\n".encode() + piece + b"\r\n")
    payload = b"".join(framed)
    assert len(payload) == int(headers["content-length"]), "chunk framing length miscounted"

    request = urllib.request.Request(url, data=payload, method="PUT")
    for name, value in headers.items():
        if name != "host":
            request.add_header(name, value)
    try:
        with urllib.request.urlopen(request, timeout=60, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _error_of(raw: bytes):
    """(Code, Message) of an S3 XML error document."""
    try:
        root = ElementTree.fromstring(raw)
    except ElementTree.ParseError:
        return None, None
    return root.findtext("Code"), root.findtext("Message")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
