"""post-object-server-side-encryption-field-outside-enum-rejected."""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-object-server-side-encryption-field-outside-enum-rejected"
GROUP = "post-policy"
SERVICES = ["s3"]

_BOUNDARY = "sseformedge"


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


def _drop_bucket(s3, name: str) -> None:
    """Remove every object the check wrote, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        for item in page.get("Contents") or []:
            s3.delete_object(Bucket=name, Key=item["Key"])
    s3.delete_bucket(Bucket=name)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _submit(ctx, url: str, fields: dict, payload: bytes) -> tuple[int, bytes]:
    """POST a multipart/form-data upload with ``payload`` as the trailing file part."""
    body = b""
    for name, value in fields.items():
        body += (
            f'--{_BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n'
            f"{value}\r\n"
        ).encode()
    body += (
        f'--{_BOUNDARY}\r\nContent-Disposition: form-data; name="file"; filename="blob.bin"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + payload + f"\r\n--{_BOUNDARY}--\r\n".encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": f"multipart/form-data; boundary={_BOUNDARY}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _refusal(fn) -> tuple[str, str]:
    """The (Code, Message) ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")



@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A browser POST upload whose x-amz-server-side-encryption field names no supported algorithm
    is refused with InvalidArgument and stores nothing, while AES256 in that field is stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/RESTObjectPOST.html
    """
    s3 = ctx.client("s3")
    signer = ctx.client("s3", config=Config(s3={"addressing_style": "virtual"}))
    bucket = ctx.unique_name("sim2real-behav-postsse-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    def form(key: str, extra: dict, payload: bytes) -> tuple[int, bytes]:
        signed = signer.generate_presigned_post(
            Bucket=bucket, Key=key, Fields=extra,
            Conditions=[{name: value} for name, value in extra.items()], ExpiresIn=600,
        )
        return _submit(ctx, signed["url"], dict(signed["fields"]), payload)

    payload = b"form upload asking for server-side encryption\n"

    good_key = "enc/aes256.txt"
    status, raw = form(good_key, {"x-amz-server-side-encryption": "AES256"}, payload)
    assert status == 204, f"the form asking for AES256 got HTTP {status}: {raw[:300]!r}"
    head = s3.head_object(Bucket=bucket, Key=good_key)
    assert head.get("ServerSideEncryption") == "AES256", (
        f"the AES256 upload is stored with ServerSideEncryption {head.get('ServerSideEncryption')!r}"
    )

    bad_key = "enc/unsupported.txt"
    asked = "AES512"
    status, raw = form(bad_key, {"x-amz-server-side-encryption": asked}, payload)
    root = ET.fromstring(raw)
    got = (status, root.findtext("Code"), root.findtext("Message"),
           root.findtext("ArgumentName"), root.findtext("ArgumentValue"))
    assert got == (400, "InvalidArgument", "The encryption method specified is not supported",
                   "x-amz-server-side-encryption", asked), (
        f"a form asking for {asked!r} got {got!r}: {raw[:400]!r}"
    )

    missing = _refusal(lambda: s3.get_object(Bucket=bucket, Key=bad_key))
    assert missing == ("NoSuchKey", "The specified key does not exist."), (
        f"reading the refused upload's key gave {missing!r}; the refused form must store nothing"
    )
    body = s3.get_object(Bucket=bucket, Key=good_key)["Body"].read()
    assert body == payload, f"the AES256 upload reads back as {body!r}, expected {payload!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
