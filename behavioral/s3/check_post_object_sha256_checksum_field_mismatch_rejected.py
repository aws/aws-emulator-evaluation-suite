"""post-object-sha256-checksum-field-mismatch-rejected."""
from __future__ import annotations

import base64
import hashlib
import ssl
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-object-sha256-checksum-field-mismatch-rejected"
GROUP = "post-policy"
SERVICES = ["s3"]

_BOUNDARY = "sha256formedge"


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


def _code_and_message(raw: bytes) -> tuple[str | None, str | None]:
    root = ET.fromstring(raw)
    return root.findtext("Code"), root.findtext("Message")


def _refusal(fn) -> tuple[str, str]:
    """The (Code, Message) ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _b64_sha256(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A browser POST upload whose x-amz-checksum-sha256 field does not match the file is refused
    with BadDigest and stores nothing, while the same form with the file's own digest stores it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/RESTObjectPOST.html
    """
    s3 = ctx.client("s3")
    signer = ctx.client("s3", config=Config(s3={"addressing_style": "virtual"}))
    bucket = ctx.unique_name("sim2real-behav-postsha-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    payload = b"checksummed browser upload payload\n" * 4
    digest = _b64_sha256(payload)

    def form(key: str, claimed: str) -> tuple[int, bytes]:
        extra = {"x-amz-checksum-algorithm": "SHA256", "x-amz-checksum-sha256": claimed}
        signed = signer.generate_presigned_post(
            Bucket=bucket, Key=key, Fields=extra,
            Conditions=[{name: value} for name, value in extra.items()], ExpiresIn=600,
        )
        return _submit(ctx, signed["url"], dict(signed["fields"]), payload)

    good_key = "uploads/matching-digest.bin"
    status, raw = form(good_key, digest)
    assert status == 204, f"the form carrying the file's own SHA-256 got HTTP {status}: {raw[:300]!r}"
    head = s3.head_object(Bucket=bucket, Key=good_key, ChecksumMode="ENABLED")
    assert head.get("ChecksumSHA256") == digest, (
        f"stored SHA-256 is {head.get('ChecksumSHA256')!r}, expected {digest!r}"
    )
    assert head["ContentLength"] == len(payload), (
        f"stored length {head['ContentLength']!r}, expected {len(payload)}"
    )

    bad_key = "uploads/mismatched-digest.bin"
    wrong = _b64_sha256(payload + b"!")
    status, raw = form(bad_key, wrong)
    assert (status, *_code_and_message(raw)) == (
        400, "BadDigest", "The SHA256 you specified did not match the calculated checksum.",
    ), f"a form claiming another file's SHA-256 got HTTP {status}: {raw[:400]!r}"

    got = _refusal(lambda: s3.get_object(Bucket=bucket, Key=bad_key))
    assert got == ("NoSuchKey", "The specified key does not exist."), (
        f"reading the refused upload's key gave {got!r}; the refused form must store nothing"
    )
    body = s3.get_object(Bucket=bucket, Key=good_key)["Body"].read()
    assert body == payload, f"the accepted upload now reads {len(body)} bytes that differ from the file"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
