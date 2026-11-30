"""s3-csv-get-if-unmodified-since-is-evaluated-against-the-addressed-version."""

from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-csv-get-if-unmodified-since-is-evaluated-against-the-addressed-version"
GROUP = "csv-object-conditional"
SERVICES = ["s3"]

_PRECONDITION = ("PreconditionFailed", 412,
                 "At least one of the pre-conditions you specified did not hold")
_CLOCK_DEADLINE_S = 30.0


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With VersionId, If-Unmodified-Since is compared to that version's own LastModified, not the
    latest's: a date between the two writes reads the original and rejects the newer version, and
    an unqualified GET follows the latest the same way.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-ius-")
    v1 = _seed(s3, bucket)["VersionId"]
    modified1 = s3.head_object(Bucket=bucket, Key=_KEY, VersionId=v1)["LastModified"]
    _after_second(s3, bucket, modified1)
    newer = _CSV + b"\nAmy,40,Rome"
    v2 = _seed(s3, bucket, body=newer)["VersionId"]
    modified2 = s3.head_object(Bucket=bucket, Key=_KEY, VersionId=v2)["LastModified"]
    assert v1 != v2 and modified2 > modified1, (
        f"two writes must mint two versions with increasing LastModified; got {(v1, modified1, v2, modified2)!r}"
    )
    between = modified1

    old = _read(s3.get_object(Bucket=bucket, Key=_KEY, VersionId=v1, IfUnmodifiedSince=between))
    assert old == (200, v1, _CSV), (
        f"If-Unmodified-Since=<the original's own LastModified> with its VersionId must read the "
        f"original (not yet modified since that instant); got {old!r}"
    )
    err = _error(lambda: s3.get_object(Bucket=bucket, Key=_KEY, VersionId=v2, IfUnmodifiedSince=between))
    assert err == _PRECONDITION, (
        f"the same date while addressing the NEWER version must be {_PRECONDITION!r} (that version "
        f"was written after it); got {err!r}"
    )
    err = _error(lambda: s3.get_object(Bucket=bucket, Key=_KEY, IfUnmodifiedSince=between))
    assert err == _PRECONDITION, (
        f"an unqualified GET addresses the latest version, so the same date must be "
        f"{_PRECONDITION!r}; got {err!r}"
    )
    latest = _read(s3.get_object(Bucket=bucket, Key=_KEY, IfUnmodifiedSince=modified2 + datetime.timedelta(days=1)))
    assert latest == (200, v2, newer), (
        f"an unqualified GET with a date after the latest write must read the newer CSV; got {latest!r}"
    )


def _read(resp: dict) -> tuple:
    """(HTTP status, VersionId, body bytes) of a GetObject response."""
    return resp["ResponseMetadata"]["HTTPStatusCode"], resp.get("VersionId"), resp["Body"].read()


#: A header and three rows, no trailing newline.
_CSV = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"
_KEY = "sample.csv"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A fresh bucket under ctx.unique_name whose teardown is registered right after the create."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every version and delete marker, then the bucket; a failure raises."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads") or []:
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
            if resp.get("Errors"):
                raise AssertionError(
                    f"could not delete {len(resp['Errors'])} version(s) in {bucket}: "
                    f"{resp['Errors'][:3]!r}"
                )
    s3.delete_bucket(Bucket=bucket)


def _error(fn) -> tuple:
    """(Code, HTTP status, Message) of the ClientError fn() raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message")
    raise AssertionError(f"the call succeeded where AWS refuses it: {result!r}")


def _estate_bucket(ctx, s3, prefix: str) -> str:
    """The bucket's shape: versioned, SSE-KMS with the AWS managed key, public access
    blocked (the S3 default)."""
    bucket = _new_bucket(ctx, s3, prefix)
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]},
    )
    return bucket


def _seed(s3, bucket: str, body: bytes = _CSV, **kwargs) -> dict:
    """PutObject the CSV with the Content-Type a .csv upload carries."""
    return s3.put_object(Bucket=bucket, Key=_KEY, Body=body, ContentType="text/csv", **kwargs)


def _server_now(s3, bucket: str):
    """The S3 server's own clock, read off a HeadBucket response's Date header (second resolution)."""
    from email.utils import parsedate_to_datetime

    hdrs = s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPHeaders"]
    return parsedate_to_datetime(hdrs["date"])


def _after_second(s3, bucket: str, stamp) -> None:
    """Block until the SERVER clock is strictly past `stamp`'s second — a bounded poll, not a sleep.

    The condition is read from the service, so the barrier holds on any target whose Date header and
    LastModified share a clock, and a target whose clock never advances fails loudly at the deadline.
    """
    import time

    deadline = time.monotonic() + _CLOCK_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        last = _server_now(s3, bucket)
        if last.replace(microsecond=0) > stamp.replace(microsecond=0):
            return
        time.sleep(0.25)
    raise AssertionError(
        f"the server clock never passed {stamp.isoformat()} within {_CLOCK_DEADLINE_S}s; last Date "
        f"header read {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
