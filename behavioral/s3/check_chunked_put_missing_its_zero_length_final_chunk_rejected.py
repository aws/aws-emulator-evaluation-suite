"""chunked-put-missing-its-zero-length-final-chunk-rejected."""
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

CHECK = "chunked-put-missing-its-zero-length-final-chunk-rejected"
GROUP = "chunked-upload"
SERVICES = ["s3"]

_STREAMING = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
_HASH_OF_NOTHING = hashlib.sha256(b"").hexdigest()


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A signed aws-chunked PutObject body must end with a chunk of 0 bytes of data: the same
    stream cut after its last data chunk is refused and stores nothing, and with the closing chunk
    it stores exactly the decoded bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-streaming.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    data = bytes(range(97, 123)) * 40

    cut_key = "stream/without-closing-chunk.bin"
    status, raw = _send_chunked(ctx, bucket, cut_key, data, close_stream=False)
    code, message = _s3_error(raw)
    assert (status, code, message) == (400, "IncompleteBody", "The request body terminated unexpectedly"), (
        f"a chunked body with no zero-length final chunk must be refused; got status {status!r}, "
        f"code {code!r}, message {message!r}"
    )
    absent = _refusal(lambda: s3.head_object(Bucket=bucket, Key=cut_key))
    assert absent == ("404", "Not Found"), (
        f"the refused stream must leave no object behind; HeadObject answered {absent!r}"
    )

    whole_key = "stream/with-closing-chunk.bin"
    status, raw = _send_chunked(ctx, bucket, whole_key, data, close_stream=True)
    assert status == 200, f"the same stream closed by its 0-byte chunk must be stored; got {status!r}: {raw[:300]!r}"
    stored = s3.get_object(Bucket=bucket, Key=whole_key)
    body = stored["Body"].read()
    assert body == data, f"stored {len(body)} bytes {body[:40]!r}..., expected the {len(data)} decoded bytes"
    assert stored["ContentLength"] == len(data), (
        f"stored ContentLength {stored['ContentLength']!r} != decoded length {len(data)!r}"
    )
    assert stored["ETag"] == f'"{hashlib.md5(data).hexdigest()}"', (
        f"stored ETag {stored['ETag']!r} is not the MD5 of the decoded bytes"
    )


def _purge(s3, bucket):
    """Delete every object in the bucket and then the bucket; raises unless it is gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-behav-chunk-").lower()
    kwargs = {"Bucket": name}
    # us-east-1 refuses a LocationConstraint naming itself.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda b=name: _purge(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def _derive_key(secret: str, day: str, region: str) -> bytes:
    key = ("AWS4" + secret).encode()
    for label in (day, region, "s3", "aws4_request"):
        key = _hmac(key, label)
    return key


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _send_chunked(ctx, bucket, key, data, *, close_stream):
    """PUT ``data`` as one signed aws-chunked data chunk, followed by the signed 0-byte closing
    chunk only when ``close_stream``; returns (status, raw response body)."""
    url = ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{urllib.parse.quote(key)}", bucket, key
    )
    split = urllib.parse.urlsplit(url)
    env = ctx.subprocess_env()
    access, secret, token = env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    day = stamp[:8]
    scope = f"{day}/{ctx.region}/s3/aws4_request"
    signing_key = _derive_key(secret, day, ctx.region)

    signed = {
        "host": split.netloc,
        "content-encoding": "aws-chunked",
        "x-amz-content-sha256": _STREAMING,
        "x-amz-date": stamp,
        "x-amz-decoded-content-length": str(len(data)),
    }
    if token:
        signed["x-amz-security-token"] = token
    names = sorted(signed)
    canonical = "\n".join([
        "PUT",
        split.path or "/",
        "",
        "".join(f"{n}:{signed[n]}\n" for n in names),
        ";".join(names),
        _STREAMING,
    ])
    seed_text = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    previous = hmac.new(signing_key, seed_text.encode(), hashlib.sha256).hexdigest()

    frames = []
    pieces = [data, b""] if close_stream else [data]
    for piece in pieces:
        chunk_text = "\n".join([
            "AWS4-HMAC-SHA256-PAYLOAD", stamp, scope, previous, _HASH_OF_NOTHING,
            hashlib.sha256(piece).hexdigest(),
        ])
        previous = hmac.new(signing_key, chunk_text.encode(), hashlib.sha256).hexdigest()
        frames.append(f"{len(piece):x};chunk-signature={previous}\r\n".encode() + piece + b"\r\n")
    payload = b"".join(frames)

    headers = dict(signed)
    headers["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={';'.join(names)}, "
        f"Signature={hmac.new(signing_key, seed_text.encode(), hashlib.sha256).hexdigest()}"
    )
    headers["content-length"] = str(len(payload))
    request = urllib.request.Request(url, data=payload, method="PUT")
    for name, value in headers.items():
        request.add_header(name, value)
    try:
        with urllib.request.urlopen(request, timeout=60, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _s3_error(raw: bytes):
    """(Code, Message) of an S3 XML error document, or (None, None) when it is not one."""
    try:
        doc = ElementTree.fromstring(raw)
    except ElementTree.ParseError:
        return None, None
    return doc.findtext("Code"), doc.findtext("Message")


def _refusal(call):
    """The (code, message) a refused SDK call carries; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
