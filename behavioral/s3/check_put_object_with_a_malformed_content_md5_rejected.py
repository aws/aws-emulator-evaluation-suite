"""put-object-with-a-malformed-content-md5-rejected."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-with-a-malformed-content-md5-rejected"
GROUP = "object-integrity"
SERVICES = ["s3"]

_PAYLOAD = b"quarterly ledger export, row 0001..0040\n" * 8
_KEY = "exports/ledger.csv"


def _refusal(fn) -> tuple:
    """(Code, Message) of the error ``fn`` raises; an accepted request raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted where a refusal was expected: {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drain_and_delete(s3, bucket: str) -> None:
    """Remove every object version, delete marker and open upload, then the bucket itself."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            out = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
            if out.get("Errors"):
                raise AssertionError(f"could not delete {out['Errors']!r} from the bucket")
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutObject refuses a Content-MD5 that is not a Base64 128-bit digest and stores nothing,
    while the same bytes sent with their true digest are stored and served back unchanged.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-md5put-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drain_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    digest = hashlib.md5(_PAYLOAD).digest()
    malformed = {
        "text outside the Base64 alphabet": "ledger*digest*not*base64",
        "Base64 of only the first 8 digest bytes": base64.b64encode(digest[:8]).decode(),
    }
    for label, value in malformed.items():
        got = _refusal(lambda v=value: s3.put_object(
            Bucket=bucket, Key=_KEY, Body=_PAYLOAD, ContentMD5=v))
        want = ("InvalidDigest", "The Content-MD5 you specified was invalid.")
        assert got == want, f"PutObject with Content-MD5 as {label} answered {got!r}, expected {want!r}"

    head = _refusal(lambda: s3.head_object(Bucket=bucket, Key=_KEY))
    assert head == ("404", "Not Found"), (
        f"after the refused uploads HeadObject answered {head!r}; the key must not exist")
    listed = s3.list_objects_v2(Bucket=bucket, Prefix="exports/")
    assert listed["KeyCount"] == 0, (
        f"the refused uploads left keys behind: {[o['Key'] for o in listed.get('Contents', [])]!r}")

    stored = s3.put_object(
        Bucket=bucket, Key=_KEY, Body=_PAYLOAD, ContentMD5=base64.b64encode(digest).decode())
    assert stored["ETag"] == f'"{digest.hex()}"', (
        f"PutObject with the true digest answered ETag {stored['ETag']!r}, "
        f"expected the payload's MD5 {digest.hex()!r}")

    served = s3.get_object(Bucket=bucket, Key=_KEY)
    body = served["Body"].read()
    assert body == _PAYLOAD, (
        f"GetObject served {len(body)} bytes that differ from the {len(_PAYLOAD)} bytes uploaded")
    assert served["ETag"] == stored["ETag"], (
        f"GetObject ETag {served['ETag']!r} differs from the upload's {stored['ETag']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
