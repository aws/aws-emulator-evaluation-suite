"""chunked-put-with-a-truncated-streaming-sentinel-rejected."""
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

CHECK = "chunked-put-with-a-truncated-streaming-sentinel-rejected"
GROUP = "chunked-upload"
SERVICES = ["s3"]

_SENTINEL = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
_HASH_OF_NOTHING = hashlib.sha256(b"").hexdigest()
_ALLOWED_MESSAGE = (
    "x-amz-content-sha256 must be UNSIGNED-PAYLOAD, STREAMING-UNSIGNED-PAYLOAD-TRAILER, "
    "STREAMING-AWS4-HMAC-SHA256-PAYLOAD, STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER, "
    "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD, STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD-TRAILER "
    "or a valid sha256 value."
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
    """A signed aws-chunked PUT whose x-amz-content-sha256 is not the STREAMING-AWS4-HMAC-SHA256-PAYLOAD
    constant is refused with InvalidArgument and stores nothing; with the constant it stores the bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-streaming.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    data = bytes(range(256)) * 300  # 76800 bytes: two 64 KiB-bounded chunks

    off_key = "streaming/off-sentinel.bin"
    off_value = _SENTINEL[: -len("-PAYLOAD")]
    status, raw = _chunked_put(ctx, bucket, off_key, data, off_value)
    assert status == 400, f"a chunked PUT declaring {off_value!r} answered {status}: {raw[:400]!r}"
    refused = _error_of(raw)
    assert refused == ("InvalidArgument", _ALLOWED_MESSAGE), (
        f"a chunked PUT declaring {off_value!r} was refused with {refused!r}"
    )

    missing = _refusal(lambda: s3.head_object(Bucket=bucket, Key=off_key))
    assert missing == "404", f"HeadObject of the refused key answered {missing!r}, expected 404"
    listed = [o["Key"] for p in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
              for o in p.get("Contents", [])]
    assert listed == [], f"the bucket lists {listed!r} after the refused upload"

    # The legal neighbour: the identical body under the documented constant.
    ok_key = "streaming/sentinel.bin"
    status, raw = _chunked_put(ctx, bucket, ok_key, data, _SENTINEL)
    assert status == 200, f"the chunked PUT declaring {_SENTINEL!r} answered {status}: {raw[:400]!r}"
    stored = s3.get_object(Bucket=bucket, Key=ok_key)
    body = stored["Body"].read()
    assert body == data, f"the stored object is {len(body)} bytes, not the {len(data)} decoded bytes sent"
    assert stored["ContentLength"] == len(data), f"ContentLength is {stored['ContentLength']!r}"
    assert stored["ETag"] == f'"{hashlib.md5(data).hexdigest()}"', (
        f"ETag {stored['ETag']!r} is not the MD5 of the decoded payload"
    )


def _refusal(fn) -> str:
    """The error code ``fn`` raised; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-behav-strm-").lower()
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


def _chunked_put(ctx, bucket: str, key: str, data: bytes, declared: str):
    """Send ``data`` as a SigV4 aws-chunked PUT whose x-amz-content-sha256 is ``declared``."""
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
    for piece in pieces:
        previous = hmac.new(signing_key, "\n".join([
            "AWS4-HMAC-SHA256-PAYLOAD", stamp, scope, previous, _HASH_OF_NOTHING,
            hashlib.sha256(piece).hexdigest(),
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
