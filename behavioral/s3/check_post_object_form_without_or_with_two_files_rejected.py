"""post-object-form-without-or-with-two-files-rejected."""

from __future__ import annotations

import ssl
import uuid
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-object-form-without-or-with-two-files-rejected"
GROUP = "post-policy"
SERVICES = ["s3"]

_KEY = "forms/single-file.txt"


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


def _purge(s3, bucket: str) -> None:
    """Remove every object, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents") or []:
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _context(verify):
    """SSL settings for the target: verify by default, not at all, or against a CA bundle."""
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _send(ctx, url: str, fields: dict, files: list[bytes]) -> tuple[int, bytes]:
    """POST the form fields followed by one file part per entry of files."""
    sep = "f" + uuid.uuid4().hex
    out = [
        f'--{sep}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
        for k, v in fields.items()
    ]
    for n, data in enumerate(files):
        out.append(
            f'--{sep}\r\nContent-Disposition: form-data; name="file"; filename="part{n}.txt"\r\n'
            "Content-Type: text/plain\r\n\r\n".encode() + data + b"\r\n"
        )
    out.append(f"--{sep}--\r\n".encode())
    req = urllib.request.Request(
        url, data=b"".join(out), method="POST",
        headers={"Content-Type": f"multipart/form-data; boundary={sep}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_context(ctx.http_verify)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _refusal(status: int, body: bytes) -> tuple[int, str, str]:
    """(status, Code, Message) of an S3 XML error body."""
    doc = ET.fromstring(body)
    return status, doc.findtext("Code"), doc.findtext("Message")


def _head_code(s3, bucket: str, key: str) -> str:
    """HeadObject's error code for key; raises when the object exists."""
    try:
        found = s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"{key!r} exists with {found['ContentLength']} bytes after a refused POST")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A POST Object form carries exactly one file: a validly signed form with no file part or with
    two is refused InvalidArgument and stores nothing, and the same form with one file is stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/RESTObjectPOST.html
    """
    s3 = ctx.client("s3")
    # Virtual-hosted addressing names the bucket's Regional host, which a new bucket answers at once.
    poster = ctx.client("s3", config=Config(s3={"addressing_style": "virtual"}))
    bucket = ctx.unique_name("sim2real-behav-postone-")
    make = {"Bucket": bucket}
    # CreateBucket refuses a LocationConstraint of us-east-1, the default Region.
    if ctx.region != "us-east-1":
        make["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**make)
    ctx.on_cleanup(_teardown(lambda: _purge(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    signed = poster.generate_presigned_post(Bucket=bucket, Key=_KEY, ExpiresIn=600)
    want = (400, "InvalidArgument", "POST requires exactly one file upload per request.")

    got = _refusal(*_send(ctx, signed["url"], signed["fields"], []))
    assert got == want, f"a form with no file part answered {got!r}, expected {want!r}"
    code = _head_code(s3, bucket, _KEY)
    assert code == "404", f"HeadObject after the file-less POST answered {code!r}, expected '404'"

    got = _refusal(*_send(ctx, signed["url"], signed["fields"], [b"first file", b"second file"]))
    assert got == want, f"a form with two file parts answered {got!r}, expected {want!r}"
    code = _head_code(s3, bucket, _KEY)
    assert code == "404", f"HeadObject after the two-file POST answered {code!r}, expected '404'"

    # Legal neighbour: the identical signed form with a single file part.
    content = b"the only file in the form"
    status, body = _send(ctx, signed["url"], signed["fields"], [content])
    assert status == 204, f"the one-file form answered {status}: {body[:300]!r}"
    stored = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert stored == content, f"the stored object is {stored!r}, expected {content!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
