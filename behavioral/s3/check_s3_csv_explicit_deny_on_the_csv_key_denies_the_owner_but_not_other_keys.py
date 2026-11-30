"""s3-csv-explicit-deny-on-the-csv-key-denies-the-owner-but-not-other-keys."""

from __future__ import annotations

import json
import sys
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError


CHECK = "s3-csv-explicit-deny-on-the-csv-key-denies-the-owner-but-not-other-keys"
GROUP = "csv-object-policy-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A bucket policy denying s3:GetObject on the CSV's ARN refuses even the owner (explicit Deny
    outranks the identity Allow), while another key still reads and a missing key stays NoSuchKey.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-deny-")
    _seed(s3, bucket)
    _seed(s3, bucket, key="other.csv")
    ctl = _read(s3.get_object(Bucket=bucket, Key=_KEY))
    assert ctl == (200, _CSV), f"positive control: the owner must read before the policy; got {ctl!r}"
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Deny", "Principal": "*", "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/{_KEY}"}]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    code, message = _poll_refusal(lambda: s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read())
    assert code == "AccessDenied", f"an explicit Deny must refuse the owner with AccessDenied; got {code!r}"
    assert message == (
        f"User: {caller_arn} is not authorized to perform: s3:GetObject on resource: "
        f"\"arn:aws:s3:::{bucket}/{_KEY}\" with an explicit deny in a resource-based policy"
    ), f"the refusal must name the caller, the action, the key's ARN and the explicit deny; got {message!r}"
    other = _read(s3.get_object(Bucket=bucket, Key="other.csv"))
    assert other == (200, _CSV), f"a key outside the denied ARN must still read; got {other!r}"
    code, status, missing_message = _error(lambda: s3.get_object(Bucket=bucket, Key="missing.csv"))
    assert (code, status) == ("NoSuchKey", 404), (
        f"a missing key outside the denied ARN must stay NoSuchKey; got {code!r}/{status!r}"
    )
    assert missing_message == "The specified key does not exist.", (
        f"NoSuchKey must carry S3's own message; got {missing_message!r}"
    )


#: No trailing newline: 58 bytes, a header and three rows.
_CSV = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"
_KEY = "sample.csv"


def _estate_bucket(ctx, s3, prefix: str, *, kms: bool = True, versioned: bool = True) -> str:
    """Create a bucket (versioned, SSE-KMS default with the AWS managed key) and register teardown."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    if versioned:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    if kms:
        s3.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]},
        )
    return bucket


def _seed(s3, bucket: str, key: str = None, body: bytes = None, **kwargs) -> dict:
    """PutObject the seeded CSV with Content-Type text/csv."""
    return s3.put_object(Bucket=bucket, Key=key or _KEY, Body=_CSV if body is None else body,
                         ContentType="text/csv", **kwargs)


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Drop the policy, abort uploads, delete every version and delete marker, then the bucket;
    raise on any failure but NoSuchBucket."""
    s3 = ctx.client("s3")
    try:
        try:
            s3.delete_bucket_policy(Bucket=bucket)
        except ClientError as err:
            if err.response["Error"]["Code"] != "NoSuchBucket":
                raise
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _error(fn) -> tuple:
    """(AWS error code, HTTP status, message) fn() raises; raises itself when the call SUCCEEDS,
    because real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        meta = exc.response.get("ResponseMetadata", {})
        return (exc.response["Error"]["Code"], meta.get("HTTPStatusCode"),
                exc.response["Error"].get("Message", ""))
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _read(resp: dict) -> tuple:
    """(HTTP status, body bytes) of a GetObject response."""
    return resp["ResponseMetadata"]["HTTPStatusCode"], resp["Body"].read()


#: Bucket-policy propagation is eventually consistent; the deadline bounds the wait for the Deny.
_POLICY_DEADLINE_S = 60.0


def _poll_refusal(fn, *, interval_s: float = 2.0) -> tuple[str, str]:
    """Call fn() until it raises a ClientError and return (code, message); fail at the deadline."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _POLICY_DEADLINE_S
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"the call kept succeeding for {_POLICY_DEADLINE_S}s; the refusal never took effect")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
