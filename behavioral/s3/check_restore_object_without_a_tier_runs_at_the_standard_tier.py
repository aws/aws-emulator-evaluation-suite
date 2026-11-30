"""restore-object-without-a-tier-runs-at-the-standard-tier."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-object-without-a-tier-runs-at-the-standard-tier"
GROUP = "restore"
SERVICES = ["s3"]

def _gone_ok(undo, *codes):
    """Run undo(); only the named not-found codes are swallowed."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _drop_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(call):
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _ongoing(s3, bucket, key, budget_s):
    """Poll HeadObject until the object reports a restore in flight; raise when the budget ends."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = s3.head_object(Bucket=bucket, Key=key).get("Restore")
        if last == 'ongoing-request="true"':
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{key!r} never reported an ongoing restore; last Restore={last!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A RestoreRequest with no retrieval tier runs at Standard: a later Standard request is a repeat
    (RestoreAlreadyInProgress) and Expedited an accepted upgrade, while after Bulk, Standard upgrades.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/restoring-objects.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rsdflt-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _gone_ok(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    untiered, slow = "frozen/untiered.txt", "frozen/bulk.txt"
    for key in (untiered, slow):
        s3.put_object(Bucket=bucket, Key=key, Body=f"cold copy of {key}\n".encode(), StorageClass="GLACIER")

    def restore(key, tier=None):
        request = {"Days": 1}
        if tier:
            request["GlacierJobParameters"] = {"Tier": tier}
        return s3.restore_object(Bucket=bucket, Key=key, RestoreRequest=request)

    wait = max(10.0, min(60.0, ctx.time_left() / 4))

    # Control: after a Bulk restore, a Standard request is a faster tier and is accepted.
    first = restore(slow, "Bulk")["ResponseMetadata"]["HTTPStatusCode"]
    assert first == 202, f"Bulk restore returned HTTP {first}, expected 202"
    _ongoing(s3, bucket, slow, wait)
    upgrade = restore(slow, "Standard")["ResponseMetadata"]["HTTPStatusCode"]
    assert upgrade == 202, f"Standard after Bulk returned HTTP {upgrade}, expected the 202 of an upgrade"

    # Subject: no tier at all; Standard is now the same tier, Expedited a faster one.
    plain = restore(untiered)["ResponseMetadata"]["HTTPStatusCode"]
    assert plain == 202, f"a RestoreRequest without a tier returned HTTP {plain}, expected 202"
    _ongoing(s3, bucket, untiered, wait)
    code, message = _refusal(lambda: restore(untiered, "Standard"))
    assert (code, message) == ("RestoreAlreadyInProgress", "Object restore is already in progress"), (
        f"Standard after an untiered restore was answered {code!r}: {message!r}"
    )
    faster = restore(untiered, "Expedited")["ResponseMetadata"]["HTTPStatusCode"]
    assert faster == 202, f"Expedited after an untiered restore returned HTTP {faster}, expected 202"

    for key in (untiered, slow):
        head = s3.head_object(Bucket=bucket, Key=key)
        assert head.get("StorageClass") == "GLACIER", f"{key!r} class became {head.get('StorageClass')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
