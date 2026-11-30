"""post-object-file-one-byte-under-the-policy-minimum-rejected."""

from __future__ import annotations

import ssl
import uuid
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-object-file-one-byte-under-the-policy-minimum-rejected"
GROUP = "post-policy"
SERVICES = ["s3"]

_MIN_BYTES = 16
_MAX_BYTES = 64


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in the bucket, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents") or []:
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _ssl_context(verify):
    """An SSL context honouring the target's verification setting (bool or CA bundle path)."""
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _submit(ctx, url: str, fields: dict, payload: bytes) -> tuple[int, bytes]:
    """POST a multipart/form-data upload whose last part is the file; return (status, body)."""
    boundary = uuid.uuid4().hex
    chunks = []
    for name, value in fields.items():
        chunks.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        )
    chunks.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="blob.bin"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n".encode()
    )
    chunks.append(payload + f"\r\n--{boundary}--\r\n".encode())
    req = urllib.request.Request(
        url, data=b"".join(chunks), method="POST",
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _form(signer, bucket: str, key: str) -> dict:
    """A presigned POST bound to one key and a content-length-range of [_MIN_BYTES, _MAX_BYTES]."""
    return signer.generate_presigned_post(
        Bucket=bucket, Key=key,
        Conditions=[["content-length-range", _MIN_BYTES, _MAX_BYTES]],
        ExpiresIn=600,
    )


def _missing(s3, bucket: str, key: str) -> str:
    """The error code HeadObject answers for key; raises if the object exists."""
    try:
        head = s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"{key!r} exists after a refused upload ({head['ContentLength']} bytes)")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A browser POST upload one byte under the policy's content-length-range minimum is refused
    EntityTooSmall naming both sizes and stores nothing, while a file of exactly the minimum lands.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-HTTPPOSTConstructPolicy.html
    """
    s3 = ctx.client("s3")
    # Virtual-hosted addressing names the bucket's Regional host, which a new bucket answers at once.
    signer = ctx.client("s3", config=Config(s3={"addressing_style": "virtual"}))
    bucket = ctx.unique_name("sim2real-behav-postmin-")
    create = {"Bucket": bucket}
    # CreateBucket refuses a LocationConstraint of us-east-1, the default Region.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # Positive control: exactly the minimum is inside the inclusive range.
    at_min = b"m" * _MIN_BYTES
    form = _form(signer, bucket, "sizes/at-minimum.bin")
    status, body = _submit(ctx, form["url"], form["fields"], at_min)
    assert status == 204, f"a {_MIN_BYTES}-byte upload got {status}: {body[:300]!r}"
    stored = s3.get_object(Bucket=bucket, Key="sizes/at-minimum.bin")["Body"].read()
    assert stored == at_min, f"the stored object is {stored!r}, expected {at_min!r}"

    # One byte under the minimum, same policy shape on its own key.
    under = b"u" * (_MIN_BYTES - 1)
    form = _form(signer, bucket, "sizes/under-minimum.bin")
    status, body = _submit(ctx, form["url"], form["fields"], under)
    err = ET.fromstring(body)
    got = (status, err.findtext("Code"), err.findtext("Message"))
    want = (400, "EntityTooSmall", "Your proposed upload is smaller than the minimum allowed size")
    assert got == want, f"an under-minimum upload answered {got!r}, expected {want!r}"
    sizes = (err.findtext("ProposedSize"), err.findtext("MinSizeAllowed"))
    assert sizes == (str(_MIN_BYTES - 1), str(_MIN_BYTES)), (
        f"the refusal reported (ProposedSize, MinSizeAllowed) {sizes!r}, "
        f"expected {(str(_MIN_BYTES - 1), str(_MIN_BYTES))!r}"
    )
    code = _missing(s3, bucket, "sizes/under-minimum.bin")
    assert code == "404", f"HeadObject on the refused key answered {code!r}, expected '404'"

    # The refused key is not poisoned: the same key accepts a conforming file afterwards.
    form = _form(signer, bucket, "sizes/under-minimum.bin")
    status, body = _submit(ctx, form["url"], form["fields"], at_min)
    assert status == 204, f"a conforming retry on the refused key got {status}: {body[:300]!r}"
    head = s3.head_object(Bucket=bucket, Key="sizes/under-minimum.bin")
    assert head["ContentLength"] == _MIN_BYTES, (
        f"the retried object holds {head['ContentLength']} bytes, expected {_MIN_BYTES}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
