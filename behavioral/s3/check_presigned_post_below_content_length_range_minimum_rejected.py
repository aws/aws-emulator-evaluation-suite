"""presigned-post-below-content-length-range-minimum-rejected."""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'presigned-post-below-content-length-range-minimum-rejected'
GROUP = 'browser-upload'
SERVICES = ['s3']

_FLOOR = 48
_CEILING = 4096


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the failure is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post_form(url: str, fields: dict, payload: bytes, verify) -> tuple[int, bytes]:
    """POST ``fields`` then ``payload`` as the file part of a multipart form; (status, body)."""
    boundary = uuid.uuid4().hex
    parts = []
    for name, value in fields.items():
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        )
    parts.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="part.bin"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n".encode()
        + payload
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode())
    req = urllib.request.Request(
        url,
        data=b"".join(parts),
        method="POST",
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    try:
        with urllib.request.urlopen(req, context=_ssl_context(verify), timeout=60) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _head_code(s3, bucket: str, key: str) -> str:
    """The error code HeadObject answers; a successful HEAD raises, naming the object found."""
    try:
        found = s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected no object at {key!r}, but HEAD found {found.get('ContentLength')!r} bytes")


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A browser POST upload one byte under the policy's content-length-range minimum is refused
    400 EntityTooSmall naming both sizes and stores nothing, while an upload of exactly the minimum
    under the same conditions is stored byte for byte.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-HTTPPOSTConstructPolicy.html
    """
    # Path-style keeps the presigned form on the regional endpoint while a new bucket's DNS settles.
    s3 = ctx.client("s3", config=Config(s3={"addressing_style": "path"}))
    bucket = ctx.unique_name("sim2real-behav-postfloor-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    conditions = [["content-length-range", _FLOOR, _CEILING]]

    short_key = "uploads/short.bin"
    short = s3.generate_presigned_post(
        Bucket=bucket, Key=short_key, Conditions=conditions, ExpiresIn=600
    )
    short_payload = b"s" * (_FLOOR - 1)
    status, body = _post_form(short["url"], short["fields"], short_payload, ctx.http_verify)
    assert status == 400, (
        f"a {len(short_payload)}-byte POST under content-length-range [{_FLOOR}, {_CEILING}] "
        f"answered {status}, expected 400: {body[:400]!r}"
    )
    err = ET.fromstring(body)
    got = (err.findtext("Code"), err.findtext("Message"))
    assert got == ("EntityTooSmall", "Your proposed upload is smaller than the minimum allowed size"), (
        f"the undersized POST was refused with {got!r}: {body[:400]!r}"
    )
    sizes = (err.findtext("ProposedSize"), err.findtext("MinSizeAllowed"))
    assert sizes == (str(_FLOOR - 1), str(_FLOOR)), (
        f"the refusal reported (ProposedSize, MinSizeAllowed) {sizes!r}, "
        f"expected {(str(_FLOOR - 1), str(_FLOOR))!r}"
    )
    code = _head_code(s3, bucket, short_key)
    assert code == "404", f"HEAD of the refused upload's key answered {code!r}, expected '404'"

    exact_key = "uploads/exact.bin"
    exact = s3.generate_presigned_post(
        Bucket=bucket, Key=exact_key, Conditions=conditions, ExpiresIn=600
    )
    exact_payload = bytes(range(_FLOOR))
    status, body = _post_form(exact["url"], exact["fields"], exact_payload, ctx.http_verify)
    assert status == 204, (
        f"a POST of exactly the {_FLOOR}-byte minimum answered {status}, expected 204: {body[:400]!r}"
    )
    stored = s3.get_object(Bucket=bucket, Key=exact_key)["Body"].read()
    assert stored == exact_payload, (
        f"the at-minimum upload stored {len(stored)} bytes {stored[:16]!r}..., "
        f"expected the {_FLOOR} bytes posted"
    )
    keys = sorted(
        obj["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="uploads/")
        for obj in page.get("Contents", [])
    )
    assert keys == [exact_key], f"the bucket holds {keys!r}, expected only {[exact_key]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
