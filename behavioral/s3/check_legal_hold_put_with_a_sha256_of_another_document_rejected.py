"""legal-hold-put-with-a-sha256-of-another-document-rejected."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legal-hold-put-with-a-sha256-of-another-document-rejected"
GROUP = "request-checksums"
SERVICES = ["s3"]

_HEADER = "x-amz-checksum-sha256"
_DECOY = b"<LegalHold><Status>OFF</Status></LegalHold>"


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def _swap_in_decoy_digest(request, **_):
    """Replace the SDK's SHA-256 header with the digest of a different legal-hold document."""
    if _HEADER not in request.headers:
        raise AssertionError(f"PutObjectLegalHold went out without a {_HEADER} header")
    assert request.body != _DECOY, "the decoy document equals the request body; pick other bytes"
    del request.headers[_HEADER]
    request.headers[_HEADER] = _sha256_b64(_DECOY)


def _failure(call) -> tuple:
    """``(code, message, http status)`` of the ClientError ``call`` raises; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _release_hold(s3, bucket: str, key: str, version: str) -> None:
    try:
        s3.put_object_legal_hold(Bucket=bucket, Key=key, VersionId=version,
                                 LegalHold={"Status": "OFF"})
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchKey", "NoSuchVersion"):
            raise


def _remove_bucket(s3, bucket: str) -> None:
    """Delete every version and delete marker of the lock-enabled bucket, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """S3 checks the SHA-256 of a PutObjectLegalHold body: a digest of another document is refused
    with BadDigest and places no hold, while the true digest places one that blocks a version delete.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectLegalHold.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lhsha-").lower()
    params = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "evidence/case-118.txt"
    version = s3.put_object(Bucket=bucket, Key=key, Body=b"exhibit A, page 1")["VersionId"]
    assert isinstance(version, str) and version and version != "null", (
        f"a lock-enabled bucket gave the object VersionId {version!r}, expected a real version"
    )
    ctx.on_cleanup(lambda: _release_hold(s3, bucket, key, version))

    hook = "before-sign.s3.PutObjectLegalHold"
    s3.meta.events.register(hook, _swap_in_decoy_digest)
    try:
        refused = _failure(lambda: s3.put_object_legal_hold(
            Bucket=bucket, Key=key, VersionId=version, LegalHold={"Status": "ON"},
            ChecksumAlgorithm="SHA256",
        ))
    finally:
        s3.meta.events.unregister(hook, _swap_in_decoy_digest)
    want = ("BadDigest", "The SHA256 you specified did not match the calculated checksum.", 400)
    assert refused == want, f"a legal hold sent with another document's SHA-256 got {refused!r}, want {want!r}"

    unheld = _failure(lambda: s3.get_object_legal_hold(Bucket=bucket, Key=key, VersionId=version))
    none = ("NoSuchObjectLockConfiguration",
            "The specified object does not have a ObjectLock configuration", 404)
    assert unheld == none, f"after the refused write GetObjectLegalHold gave {unheld!r}, want {none!r}"

    placed = s3.put_object_legal_hold(
        Bucket=bucket, Key=key, VersionId=version, LegalHold={"Status": "ON"},
        ChecksumAlgorithm="SHA256",
    )
    status = placed["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"the legal hold with its true SHA-256 answered HTTP {status}, want 200"
    hold = s3.get_object_legal_hold(Bucket=bucket, Key=key, VersionId=version)["LegalHold"]
    assert hold == {"Status": "ON"}, f"GetObjectLegalHold reads {hold!r} after the accepted write"
    head = s3.head_object(Bucket=bucket, Key=key, VersionId=version)
    assert head.get("ObjectLockLegalHoldStatus") == "ON", (
        f"HeadObject reports ObjectLockLegalHoldStatus={head.get('ObjectLockLegalHoldStatus')!r}"
    )

    blocked = _failure(lambda: s3.delete_object(Bucket=bucket, Key=key, VersionId=version))
    denied = ("AccessDenied", "Access Denied because object protected by object lock.", 403)
    assert blocked == denied, f"deleting the held version gave {blocked!r}, want {denied!r}"
    body = s3.get_object(Bucket=bucket, Key=key, VersionId=version)["Body"].read()
    assert body == b"exhibit A, page 1", f"the held version now reads {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
