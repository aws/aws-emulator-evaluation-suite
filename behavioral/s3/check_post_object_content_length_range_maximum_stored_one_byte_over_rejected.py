"""post-object-content-length-range-maximum-stored-one-byte-over-rejected."""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-object-content-length-range-maximum-stored-one-byte-over-rejected"
GROUP = "post-object-form-upload"
SERVICES = ["s3"]

_CEILING = 2048
_AT_LIMIT_KEY = "ledger/at-ceiling.bin"
_OVER_KEY = "ledger/over-ceiling.bin"
_OVERSIZE = ("EntityTooLarge", "Your proposed upload exceeds the maximum allowed size")


def _tls(verify) -> ssl.SSLContext:
    """A TLS context honouring ``verify`` (True, False or a CA bundle path)."""
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post_form(ctx, url: str, fields: dict, content: bytes):
    """POST a multipart/form-data upload with the file part last; returns (status, body)."""
    boundary = uuid.uuid4().hex
    chunks = [
        f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'
        .encode("utf-8")
        for name, value in fields.items()
    ]
    chunks.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="ledger.bin"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n".encode("utf-8") + content + b"\r\n"
    )
    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    request = urllib.request.Request(
        url, data=b"".join(chunks), method="POST",
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    try:
        with urllib.request.urlopen(request, timeout=60, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def _error_fields(status: int, body: bytes) -> dict:
    """The child elements of an S3 XML error; raises when the upload was accepted."""
    if status < 300:
        raise AssertionError(f"the upload was expected to be refused but answered {status}: {body!r}")
    root = ET.fromstring(body)
    return {child.tag: child.text for child in root}


def _head_code(s3, bucket: str, key: str) -> str:
    """HeadObject's error code for ``key``; raises if the object exists."""
    try:
        found = s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"{key!r} exists ({found['ContentLength']} bytes) but should not")


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object, then the bucket; only NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _form_url(ctx, bucket: str) -> str:
    """The bucket's own Regional address, which a form posts to; the global one answers 307."""
    return ctx.s3_object_url(f"https://{bucket}.s3.{ctx.region}.amazonaws.com/", bucket, "")


def _signed_fields(s3, bucket: str, key: str) -> dict:
    """Form fields for ``key`` under a policy capping the file at the ceiling."""
    return s3.generate_presigned_post(
        Bucket=bucket, Key=key,
        Conditions=[["content-length-range", 0, _CEILING]],
        ExpiresIn=900,
    )["fields"]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A form upload of exactly the policy's content-length-range maximum is stored, and one byte more
    is refused with EntityTooLarge naming both sizes and stores nothing.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-HTTPPOSTConstructPolicy.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-postceil-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    url = _form_url(ctx, bucket)

    at_limit = bytes(i % 251 for i in range(_CEILING))
    status, body = _post_form(ctx, url, _signed_fields(s3, bucket, _AT_LIMIT_KEY), at_limit)
    assert status == 204, f"a {_CEILING}-byte file under a {_CEILING}-byte cap answered {status}: {body!r}"
    stored = s3.get_object(Bucket=bucket, Key=_AT_LIMIT_KEY)["Body"].read()
    assert stored == at_limit, f"the stored object is {len(stored)} bytes, expected the {_CEILING} sent"

    over = at_limit + b"\x00"
    status, body = _post_form(ctx, url, _signed_fields(s3, bucket, _OVER_KEY), over)
    error = _error_fields(status, body)
    got = (status, error.get("Code"), error.get("Message"))
    assert got == (400, *_OVERSIZE), f"a file one byte over the cap was refused with {got!r}"
    sizes = (error.get("ProposedSize"), error.get("MaxSizeAllowed"))
    assert sizes == (str(_CEILING + 1), str(_CEILING)), (
        f"the refusal reported ProposedSize/MaxSizeAllowed {sizes!r}, "
        f"expected ({str(_CEILING + 1)!r}, {str(_CEILING)!r})"
    )

    code = _head_code(s3, bucket, _OVER_KEY)
    assert code == "404", f"HeadObject on the refused key gave {code!r}, expected '404'"
    kept = s3.head_object(Bucket=bucket, Key=_AT_LIMIT_KEY)["ContentLength"]
    assert kept == _CEILING, f"the at-limit object now reports {kept} bytes, expected {_CEILING}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
