"""unsigned-x-amz-headers-do-not-take-effect."""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from xml.etree import ElementTree

from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unsigned-x-amz-headers-do-not-take-effect"
GROUP = "signed-headers"
SERVICES = ["s3"]

_SRC_KEY = "source/original.txt"
_SRC_BODY = b"the source object a forged copy-source would exfiltrate"
_DEST_KEY = "dest/written-by-a-plain-put.txt"
_NO_SUCH_KEY = "The specified key does not exist."
_UNSIGNED_MESSAGE = "There were headers present in the request which were not signed"
_OK_DEST_KEY = "dest/written-by-a-signed-copy.txt"


def _ssl_context(verify):
    """An SSLContext honouring ctx.http_verify: True, False, or a CA-bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _frozen(ctx):
    """The harness's per-run credentials, through the one sanctioned seam."""
    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "ctx.subprocess_env() carried no credentials to sign with"
    return Credentials(akid, secret, env.get("AWS_SESSION_TOKEN"))


def _send(ctx, method: str, dial: str, headers: dict, body: bytes) -> tuple:
    """Dial a hand-built S3 request over urllib. Returns (status, body-bytes)."""
    req = urllib.request.Request(dial, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _object_dial(ctx, bucket: str, key: str) -> str:
    """The object endpoint addressed through the ctx helper (never a hand-built host)."""
    return ctx.s3_object_url(f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{key}", bucket, key)


@tags("axis:rejection", "concern:negative-classes", "plane:data", "dp:endpoint", "cap:c1")
def run(ctx) -> None:
    """A correctly signed, empty-bodied PUT that also carries an UNSIGNED x-amz-copy-source,
    x-amz-tagging and x-amz-meta-* header is refused with AccessDenied and stores nothing at the
    destination; the same PUT with x-amz-copy-source SIGNED performs the copy.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-authenticating-requests.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key=_SRC_KEY, Body=_SRC_BODY)

    # NEGATIVE: sign an empty-bodied PUT, THEN inject x-amz-* headers so they fall outside
    # SignedHeaders. The body is empty so that, with the copy-source header present, the request
    # differs from the positive control below only in which headers are signed.
    dial = _object_dial(ctx, bucket, _DEST_KEY)
    req = AWSRequest(method="PUT", url=dial, data=b"")
    S3SigV4Auth(_frozen(ctx), "s3", ctx.region).add_auth(req)
    wire = dict(req.headers)
    wire["x-amz-copy-source"] = f"/{bucket}/{_SRC_KEY}"
    wire["x-amz-tagging"] = "injected=yes"
    wire["x-amz-meta-injected"] = "yes"
    # S3 requires every x-amz-* header to be signed and refuses the whole request otherwise.
    status, body = _send(ctx, "PUT", dial, wire, b"")
    code, message = _s3_error(body)
    assert (status, code, message) == (403, "AccessDenied", _UNSIGNED_MESSAGE), (
        f"the PUT carrying UNSIGNED x-amz-* headers answered {status} {code!r} {message!r}, "
        f"expected 403 'AccessDenied' {_UNSIGNED_MESSAGE!r}"
    )

    got, exists = _read(s3, bucket, _DEST_KEY)
    assert not exists, (
        "a PUT carrying UNSIGNED x-amz-* headers was accepted: the destination holds "
        f"{got!r} ({'the source bytes' if got == _SRC_BODY else 'the PUT body'})"
    )

    # POSITIVE CONTROL: x-amz-copy-source signed (present before add_auth) performs the copy.
    ok_dial = _object_dial(ctx, bucket, _OK_DEST_KEY)
    ok_req = AWSRequest(method="PUT", url=ok_dial, data=b"",
                        headers={"x-amz-copy-source": f"/{bucket}/{_SRC_KEY}"})
    S3SigV4Auth(_frozen(ctx), "s3", ctx.region).add_auth(ok_req)
    status, body = _send(ctx, "PUT", ok_dial, dict(ok_req.headers), b"")
    assert status == 200, (
        f"the signed-copy PUT answered {status} {_s3_error(body)[0]!r}, expected 200"
    )
    copied, exists = _read(s3, bucket, _OK_DEST_KEY)
    assert exists and copied == _SRC_BODY, (
        f"the signed x-amz-copy-source PUT stored {copied!r}, expected the source bytes"
    )


def _s3_error(body: bytes) -> tuple:
    """(Code, Message) from an S3 XML error body; (None, None) when the body is not one."""
    try:
        root = ElementTree.fromstring(body)
    except ElementTree.ParseError:
        return None, None
    return root.findtext("Code"), root.findtext("Message")


def _read(s3, bucket: str, key: str) -> tuple:
    """(body-bytes, exists) for an object; absence is GetObject's NoSuchKey."""
    try:
        return s3.get_object(Bucket=bucket, Key=key)["Body"].read(), True
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err["Message"]) == ("NoSuchKey", _NO_SUCH_KEY):
            return None, False
        raise


def _purge(s3, bucket: str) -> None:
    """Empty the bucket, then delete it; a NoSuchBucket is treated as already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for entry in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3) -> str:
    """Create a private, tagged bucket of this check's own and register its teardown."""
    name = ctx.unique_name("sim2real-behav-unsgnhdr-")
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _purge(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
