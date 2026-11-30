"""restore-tier-upgrade-that-changes-days-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-tier-upgrade-that-changes-days-rejected"
GROUP = "archive-restore"
SERVICES = ["s3"]

_KEY = "cold/ledger-2019.bin"
_BODY = b"archived ledger rows for an upgraded retrieval"


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {out!r}")


def _restore_marker(s3, bucket: str, ctx) -> str:
    """The object's Restore header once S3 reports one, waiting within the check's budget."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(10.0, min(90.0, (left or 90.0) - 30.0))
    while True:
        marker = s3.head_object(Bucket=bucket, Key=_KEY).get("Restore")
        if marker:
            return marker
        if time.monotonic() > deadline:
            raise AssertionError("HeadObject never reported a Restore header after RestoreObject")
        time.sleep(2)


def _drop_bucket(s3, bucket: str) -> None:
    try:
        listing = s3.list_objects_v2(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for item in listing.get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """While a Bulk restore runs, a faster-tier request that also changes Days is refused and the
    restore stays ongoing; the same upgrade keeping the original Days is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/restoring-objects.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rtud-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY, StorageClass="GLACIER")
    head = s3.head_object(Bucket=bucket, Key=_KEY)
    assert head.get("StorageClass") == "GLACIER", f"object stored as {head.get('StorageClass')!r}"

    def restore(tier: str, days: int):
        return s3.restore_object(
            Bucket=bucket, Key=_KEY,
            RestoreRequest={"Days": days, "GlacierJobParameters": {"Tier": tier}},
        )

    started = restore("Bulk", 3)["ResponseMetadata"]["HTTPStatusCode"]
    assert started == 202, f"the Bulk restore answered HTTP {started}, expected 202"
    marker = _restore_marker(s3, bucket, ctx)
    assert marker == 'ongoing-request="true"', f"Restore header after the Bulk request: {marker!r}"

    code, message = _refusal(lambda: restore("Standard", 5))
    assert code == "RestoreAlreadyInProgress", (
        f"a Standard upgrade that also changed Days from 3 to 5 answered {code!r}"
    )
    assert message == "Object restore is already in progress", (
        f"the refused upgrade said {message!r}"
    )
    after_refusal = s3.head_object(Bucket=bucket, Key=_KEY).get("Restore")
    assert after_refusal == 'ongoing-request="true"', (
        f"after the refused request the Restore header read {after_refusal!r}"
    )

    upgraded = restore("Standard", 3)["ResponseMetadata"]["HTTPStatusCode"]
    assert upgraded == 202, f"the Standard upgrade keeping Days=3 answered HTTP {upgraded}, expected 202"
    final = s3.head_object(Bucket=bucket, Key=_KEY)
    assert final.get("Restore") == 'ongoing-request="true"', (
        f"after the accepted upgrade the Restore header read {final.get('Restore')!r}"
    )
    assert final.get("StorageClass") == "GLACIER", f"storage class became {final.get('StorageClass')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
