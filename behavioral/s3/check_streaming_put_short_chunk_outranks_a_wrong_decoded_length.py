"""streaming-put-short-chunk-outranks-a-wrong-decoded-length."""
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

CHECK = "streaming-put-short-chunk-outranks-a-wrong-decoded-length"
GROUP = "chunked-upload"
SERVICES = ["s3"]

_STREAMING = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
_NO_BYTES_HASH = hashlib.sha256(b"").hexdigest()

@tags(
    "axis:precedence",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A decoded length one past the chunk data alone is refused with IncompleteBody, but with an
    8191-byte non-final chunk too the chunk-size refusal InvalidChunkSizeError wins; corrected, the
    upload is stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-streaming.html
    """
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)
    data = bytes((i * 17 + 9) % 233 for i in range(11000))

    status, raw = _stream_put(ctx, bucket, "two-faults.bin", data, "aws-chunked", piece=8192,
                              declared=len(data) + 1)
    assert (status, _xml_error(raw)) == (400, (
        "IncompleteBody",
        "You did not provide the number of bytes specified by the Content-Length HTTP header",
    )), f"the upload breaking only the decoded length answered {status} {_xml_error(raw)!r}"
    missing = _error(lambda: s3.get_object(Bucket=bucket, Key="two-faults.bin"))
    assert missing == ("NoSuchKey", "The specified key does not exist."), (
        f"after the refused decoded-length upload the key reads as {missing!r}"
    )

    status, raw = _stream_put(ctx, bucket, "two-faults.bin", data, "aws-chunked", piece=8191,
                              declared=len(data) + 1)
    assert (status, _xml_error(raw)) == (403, (
        "InvalidChunkSizeError", "Only the last chunk is allowed to have a size less than 8192 bytes",
    )), f"the upload breaking chunk size and decoded length answered {status} {_xml_error(raw)!r}"
    missing = _error(lambda: s3.get_object(Bucket=bucket, Key="two-faults.bin"))
    assert missing == ("NoSuchKey", "The specified key does not exist."), (
        f"after the refused upload the key reads as {missing!r}"
    )

    status, raw = _stream_put(ctx, bucket, "two-faults.bin", data, "aws-chunked", piece=8192)
    assert status == 200, f"the corrected upload answered {status} {_xml_error(raw)!r}"
    stored = s3.get_object(Bucket=bucket, Key="two-faults.bin")["Body"].read()
    assert stored == data, f"the corrected upload stored {len(stored)} bytes, sent {len(data)}"


def _error(call):
    """(code, message) of a refused call; a call that goes through fails the check."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call was expected to be refused but succeeded")


def _own_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-behav-chunk-").lower()
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=name: _empty_and_delete(s3, b))
    return name


def _empty_and_delete(s3, bucket):
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _mac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def _stream_put(ctx, bucket, key, data, coding, *, piece=8192, declared=None):
    """Send ``data`` as signed aws-chunked pieces; return (status, response body)."""
    env = ctx.subprocess_env()
    access, secret = env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"]
    token = env.get("AWS_SESSION_TOKEN")
    url = ctx.s3_object_url(f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{key}", bucket, key)
    parts = urllib.parse.urlsplit(url)
    now = datetime.datetime.now(datetime.timezone.utc)
    stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    scope = f"{day}/{ctx.region}/s3/aws4_request"
    pieces = [data[i:i + piece] for i in range(0, len(data), piece)] + [b""]
    framing = sum(len(f"{len(p):x};chunk-signature=") + 64 + 4 + len(p) for p in pieces)
    headers = {
        "host": parts.netloc,
        "content-type": "application/octet-stream",
        "content-length": str(framing),
        "x-amz-content-sha256": _STREAMING,
        "x-amz-date": stamp,
        "x-amz-decoded-content-length": str(len(data) if declared is None else declared),
    }
    if coding is not None:
        headers["content-encoding"] = coding
    if token:
        headers["x-amz-security-token"] = token
    names = sorted(headers)
    canonical = "\n".join([
        "PUT", parts.path, "", "".join(f"{n}:{headers[n]}\n" for n in names),
        ";".join(names), _STREAMING,
    ])
    signing = _mac(_mac(_mac(_mac(("AWS4" + secret).encode(), day), ctx.region), "s3"),
                   "aws4_request")
    seed = hmac.new(signing, "\n".join([
        "AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest(),
    ]).encode(), hashlib.sha256).hexdigest()
    previous, body = seed, b""
    for p in pieces:
        previous = hmac.new(signing, "\n".join([
            "AWS4-HMAC-SHA256-PAYLOAD", stamp, scope, previous, _NO_BYTES_HASH,
            hashlib.sha256(p).hexdigest(),
        ]).encode(), hashlib.sha256).hexdigest()
        body += f"{len(p):x};chunk-signature={previous}\r\n".encode() + p + b"\r\n"
    assert len(body) == framing, f"framed body is {len(body)} bytes, declared {framing}"
    headers["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={';'.join(names)}, "
        f"Signature={seed}"
    )
    request = urllib.request.Request(url, data=body, method="PUT", headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=60,
                                    context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _xml_error(raw: bytes):
    try:
        root = ElementTree.fromstring(raw)
    except ElementTree.ParseError:
        return None, raw[:200]
    return root.findtext("Code"), root.findtext("Message")



if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
