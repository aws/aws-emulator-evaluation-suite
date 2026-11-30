"""presigned-put-content-md5-mismatch-rejected-keeps-the-stored-object."""
from __future__ import annotations

import base64
import hashlib
import xml.etree.ElementTree as ET

import requests
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "presigned-put-content-md5-mismatch-rejected-keeps-the-stored-object"
GROUP = "presigned"
SERVICES = ["s3"]

_KEY = "uploads/report.csv"
_TYPE = "text/csv"
_META = {"stage": "draft"}
_FIRST = b"id,amount\n1,40\n2,75\n"
_SECOND = b"id,amount\n1,41\n2,76\n"
# Same length as _SECOND, different bytes: only the digest disagrees.
_TAMPERED = b"id,amount\n1,99\n2,99\n"


def _md5_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.md5(data).digest()).decode("ascii")


def _quoted_hex(data: bytes) -> str:
    """The ETag S3 answers for a single-part SSE-S3 upload: the quoted hex MD5 of the bytes."""
    return '"' + hashlib.md5(data).hexdigest() + '"'


def _send(ctx, url: str, headers: dict, data: bytes):
    """PUT ``data`` to a presigned URL; (status, lower-cased headers, body), HTTP errors included."""
    resp = requests.put(url, data=data, headers=headers, verify=ctx.http_verify, timeout=30)
    return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, resp.content


def _error_of(body: bytes):
    """(Code, Message) of an S3 XML error document."""
    root = ET.fromstring(body)
    return root.findtext("Code"), root.findtext("Message")


def _remove_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _signed_upload(signer, bucket: str, body: bytes):
    """A presigned PUT for _KEY that signs Content-MD5 of ``body``, and the headers it requires."""
    md5 = _md5_b64(body)
    url = signer.generate_presigned_url(
        "put_object",
        Params={
            "Bucket": bucket,
            "Key": _KEY,
            "ContentType": _TYPE,
            "ContentMD5": md5,
            "Metadata": _META,
        },
        ExpiresIn=600,
    )
    headers = {"Content-Type": _TYPE, "Content-MD5": md5}
    headers.update({f"x-amz-meta-{k}": v for k, v in _META.items()})
    return url, headers


def _assert_stored(s3, bucket: str, body: bytes, what: str) -> None:
    head = s3.head_object(Bucket=bucket, Key=_KEY)
    assert head["ETag"] == _quoted_hex(body), (
        f"{what}: HeadObject ETag is {head['ETag']!r}, expected {_quoted_hex(body)!r}"
    )
    assert head["ContentLength"] == len(body), (
        f"{what}: HeadObject ContentLength is {head['ContentLength']!r}, expected {len(body)}"
    )
    assert head["ContentType"] == _TYPE, (
        f"{what}: HeadObject ContentType is {head['ContentType']!r}, expected {_TYPE!r}"
    )
    assert head["Metadata"] == _META, (
        f"{what}: HeadObject Metadata is {head['Metadata']!r}, expected {_META!r}"
    )
    got = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert got == body, f"{what}: GetObject returned {got!r}, expected {body!r}"


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A presigned PUT stores its body and answers 200 with the MD5 ETag and SSE header, no body.

    A body that fails the URL's signed Content-MD5 is refused 400 BadDigest and leaves the stored
    object as it was; the matching body through that same URL then replaces it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/PresignedUrlUploadObject.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html
    """
    s3 = ctx.client("s3")
    # Virtual-hosted addressing signs for the bucket's regional host, which a new bucket answers
    # at once; the global host redirects until the bucket's name has propagated.
    signer = ctx.client(
        "s3",
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "virtual"},
            retries={"max_attempts": 1},
        ),
    )

    bucket = ctx.unique_name()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # the one Region that refuses a LocationConstraint
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(s3, b))

    # Positive control: the first upload, graded on the raw answer and then by independent reads.
    url, headers = _signed_upload(signer, bucket, _FIRST)
    status, answer, body = _send(ctx, url, headers, _FIRST)
    assert status == 200, f"presigned PUT returned {status}, expected 200: {body[:300]!r}"
    assert body == b"", f"a successful presigned PUT answered with a body: {body[:300]!r}"
    assert answer.get("etag") == _quoted_hex(_FIRST), (
        f"presigned PUT ETag header is {answer.get('etag')!r}, expected {_quoted_hex(_FIRST)!r}"
    )
    assert answer.get("x-amz-server-side-encryption") == "AES256", (
        "presigned PUT x-amz-server-side-encryption header is "
        f"{answer.get('x-amz-server-side-encryption')!r}, expected 'AES256' (default encryption)"
    )
    assert "x-amz-version-id" not in answer, (
        f"a PUT into an unversioned bucket answered x-amz-version-id {answer['x-amz-version-id']!r}"
    )
    _assert_stored(s3, bucket, _FIRST, "after the first presigned PUT")

    # Break one thing: the second URL signs the digest of _SECOND, the body sent is _TAMPERED.
    url2, headers2 = _signed_upload(signer, bucket, _SECOND)
    status, answer, body = _send(ctx, url2, headers2, _TAMPERED)
    assert status == 400, (
        f"a presigned PUT whose body does not match its signed Content-MD5 returned {status}, "
        f"expected 400: {body[:300]!r}"
    )
    got = _error_of(body)
    assert got == ("BadDigest", "The Content-MD5 you specified did not match what we received."), (
        f"the digest-mismatched presigned PUT returned error {got!r}"
    )
    assert "etag" not in answer, (
        f"the refused presigned PUT still answered an ETag {answer['etag']!r}"
    )
    _assert_stored(s3, bucket, _FIRST, "after the refused presigned PUT")

    # Restore: the identical URL with the body its digest names replaces the stored object.
    status, answer, body = _send(ctx, url2, headers2, _SECOND)
    assert status == 200, (
        f"the same presigned URL with the matching body returned {status}: {body[:300]!r}"
    )
    assert answer.get("etag") == _quoted_hex(_SECOND), (
        f"the replacing PUT's ETag header is {answer.get('etag')!r}, "
        f"expected {_quoted_hex(_SECOND)!r}"
    )
    _assert_stored(s3, bucket, _SECOND, "after the replacing presigned PUT")

    keys = [
        (o["Key"], o["Size"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for o in page.get("Contents", [])
    ]
    assert keys == [(_KEY, len(_SECOND))], (
        f"the bucket lists {keys!r}, expected only {_KEY!r} at {len(_SECOND)} bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
