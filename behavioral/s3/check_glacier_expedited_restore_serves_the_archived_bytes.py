"""glacier-expedited-restore-serves-the-archived-bytes."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "glacier-expedited-restore-serves-the-archived-bytes"
GROUP = "archive-restore"
SERVICES = ["s3"]

_KEY = "vault/ledger.txt"


def _wait_cap(ctx, cap_s: float) -> float:
    """Seconds a wait may use: cap_s, held under the runner's remaining budget, never below 5 s."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 30.0))


def _refusal(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version in bucket, then the bucket; a missing bucket is already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _await_restored(ctx, s3, bucket: str, key: str) -> dict:
    """HeadObject once the restore reports ongoing-request="false"; raises when the wait runs out."""
    limit = _wait_cap(ctx, 600.0)
    start = time.monotonic()
    head = s3.head_object(Bucket=bucket, Key=key)
    while 'ongoing-request="false"' not in (head.get("Restore") or ""):
        if time.monotonic() - start > limit:
            raise AssertionError(
                f"the Expedited restore had not finished after {limit:.0f}s; last Restore header "
                f"{head.get('Restore')!r}"
            )
        time.sleep(2.0)
        head = s3.head_object(Bucket=bucket, Key=key)
    return head


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An Expedited restore is accepted for a GLACIER object and makes its exact bytes readable,
    while the object keeps its archive storage class and GetObject was refused before the restore.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/restoring-objects-retrieval-options.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-gxr-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    body = f"ledger for {bucket}\n".encode() * 8
    s3.put_object(Bucket=bucket, Key=_KEY, Body=body, StorageClass="GLACIER")

    archived = s3.head_object(Bucket=bucket, Key=_KEY)
    assert archived.get("StorageClass") == "GLACIER", (
        f"a GLACIER put reads back StorageClass {archived.get('StorageClass')!r}"
    )
    assert "Restore" not in archived, (
        f"an object never restored carries Restore {archived.get('Restore')!r}"
    )
    before = _refusal(lambda: s3.get_object(Bucket=bucket, Key=_KEY))
    assert before == ("InvalidObjectState", "The operation is not valid for the object's storage class"), (
        f"GetObject on an unrestored GLACIER object answered {before!r}"
    )

    started = s3.restore_object(
        Bucket=bucket, Key=_KEY,
        RestoreRequest={"Days": 1, "GlacierJobParameters": {"Tier": "Expedited"}},
    )
    status = started["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"an Expedited restore of a GLACIER object answered HTTP {status}, not 202"

    restored = _await_restored(ctx, s3, bucket, _KEY)
    assert "expiry-date=" in restored["Restore"], (
        f"a finished restore names no expiry date: {restored['Restore']!r}"
    )
    assert restored.get("StorageClass") == "GLACIER", (
        f"the restored object reports StorageClass {restored.get('StorageClass')!r}; a restore makes "
        f"a temporary copy and leaves the object in GLACIER"
    )

    got = s3.get_object(Bucket=bucket, Key=_KEY)
    served = got["Body"].read()
    assert hashlib.sha256(served).hexdigest() == hashlib.sha256(body).hexdigest(), (
        f"the restored object served {len(served)} bytes that differ from the {len(body)} archived"
    )
    assert got.get("ContentLength") == len(body), (
        f"GetObject ContentLength {got.get('ContentLength')!r}, expected {len(body)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
