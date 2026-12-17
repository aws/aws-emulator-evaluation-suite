"""raw-plus-in-hand-signed-put-path-is-signed-and-stored-as-a-space."""
from __future__ import annotations

import datetime
import hashlib
import hmac
import http.client
import ssl
import urllib.parse
from xml.etree import ElementTree

from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "raw-plus-in-hand-signed-put-path-is-signed-and-stored-as-a-space"
GROUP = "auth"
SERVICES = ["s3"]

_LABEL = {"Key": "sim2real", "Value": CHECK}
_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_MISMATCH = (
    "SignatureDoesNotMatch",
    "The request signature we calculated does not match the signature you provided. "
    "Check your key and signing method.",
)


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _new_bucket(ctx, s3, prefix: str) -> str:
    bucket = ctx.unique_name(prefix)[:63].lower()
    args = {"Bucket": bucket}
    # CreateBucket in us-east-1 takes no LocationConstraint; every other Region needs one.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_LABEL]})
    return bucket


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def _signed_headers(creds, region: str, host: str, canonical_uri: str) -> dict:
    """SigV4 headers for an empty-body PUT, signed over ``canonical_uri`` exactly as given."""
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    headers = {"host": host, "x-amz-content-sha256": _EMPTY_SHA256, "x-amz-date": stamp}
    if creds.token:
        headers["x-amz-security-token"] = creds.token
    names = sorted(headers)
    canonical = "\n".join([
        "PUT", canonical_uri, "", "".join(f"{n}:{headers[n]}\n" for n in names),
        ";".join(names), _EMPTY_SHA256,
    ])
    scope = f"{stamp[:8]}/{region}/s3/aws4_request"
    to_sign = "\n".join([
        "AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest(),
    ])
    key = _hmac(("AWS4" + creds.secret_key).encode(), stamp[:8])
    for part in (region, "s3", "aws4_request"):
        key = _hmac(key, part)
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={creds.access_key}/{scope}, "
        f"SignedHeaders={';'.join(names)}, Signature={signature}"
    )
    headers["content-length"] = "0"
    return headers


def _put(ctx, creds, base: str, raw_path: str, canonical_uri: str) -> tuple[int, bytes]:
    """(status, body) of a PUT whose request line carries ``raw_path`` byte for byte."""
    parts = urllib.parse.urlsplit(base)
    conn_type = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    kwargs = {"context": _tls(ctx.http_verify)} if parts.scheme == "https" else {}
    conn = conn_type(parts.hostname, parts.port, timeout=60, **kwargs)
    try:
        conn.putrequest("PUT", raw_path, skip_host=True, skip_accept_encoding=True)
        for name, value in _signed_headers(creds, ctx.region, parts.netloc, canonical_uri).items():
            conn.putheader(name, value)
        conn.endheaders()
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def _code_and_message(body: bytes) -> tuple[str | None, str | None]:
    try:
        root = ElementTree.fromstring(body)
    except ElementTree.ParseError as exc:
        raise AssertionError(f"the refusal body is not XML: {body[:200]!r}") from exc
    return root.findtext("Code"), root.findtext("Message")


def _keys(s3, bucket: str) -> list:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


def _exercise(ctx, s3, creds, bucket: str, base: str, prefix: str, style: str) -> None:
    """Send the four PUTs under ``prefix`` (the path before the key) and grade each and the keys."""
    status, body = _put(ctx, creds, base, f"{prefix}c%2Bd", f"{prefix}c%2Bd")
    assert status == 200, f"{style}: c%2Bd signed as sent answered {status}: {body[:200]!r}"

    for signed_as in ("a%2Bb", "a+b"):
        status, body = _put(ctx, creds, base, f"{prefix}a+b", f"{prefix}{signed_as}")
        assert status == 403, (
            f"{style}: a raw a+b signed over {signed_as!r} answered {status}, expected 403"
        )
        got = _code_and_message(body)
        assert got == _MISMATCH, f"{style}: a raw a+b signed over {signed_as!r} answered {got!r}"
        keys = _keys(s3, bucket)
        assert keys == ["c+d"], (
            f"{style}: after the refused a+b signed over {signed_as!r} the bucket lists {keys!r}; "
            f"a refused PUT stores nothing"
        )

    status, body = _put(ctx, creds, base, f"{prefix}a+b", f"{prefix}a%20b")
    assert status == 200, f"{style}: a raw a+b signed over a%20b answered {status}: {body[:200]!r}"

    keys = _keys(s3, bucket)
    assert keys == ["a b", "c+d"], (
        f"{style}: the bucket lists {keys!r}; expected the raw '+' stored as a space and "
        f"c%2Bd as a literal '+'"
    )


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A raw '+' in a PutObject path is read as a space: only a signature over '%20' verifies,
    one over '%2B' or '+' is refused, and the key is stored with a space, path- and virtual-style.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-keys.html
    """
    s3 = ctx.client("s3")
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN")).get_frozen_credentials()

    path_bucket = _new_bucket(ctx, s3, "sim2real-rawplus-p-")
    path_base = ctx.service_url(f"https://s3.{ctx.region}.amazonaws.com")
    _exercise(ctx, s3, creds, path_bucket, path_base, f"/{path_bucket}/", "path-style")

    vhost_bucket = _new_bucket(ctx, s3, "sim2real-rawplus-v-")
    # The object URL of a placeholder key gives the host and the path before the key.
    placeholder = ctx.s3_object_url(
        f"https://{vhost_bucket}.s3.{ctx.region}.amazonaws.com/k", vhost_bucket, "k")
    assert placeholder.endswith("/k"), f"the object URL did not end in the key: {placeholder!r}"
    vhost_prefix = urllib.parse.urlsplit(placeholder).path[:-1]
    _exercise(ctx, s3, creds, vhost_bucket, placeholder, vhost_prefix, "virtual-hosted-style")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
