"""bucket-default-event-hold-places-new-objects-under-hold."""

from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-default-event-hold-places-new-objects-under-hold"
GROUP = "object-lock"
SERVICES = ["s3"]


def _unheld_then_removed(s3, bucket: str) -> None:
    """Turn off each version's event hold, delete every version past governance, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            versions = page.get("Versions") or []
            for v in versions:
                ret = s3.get_object_retention(
                    Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"]
                ).get("Retention", {})
                if ret.get("EventHold") == "ON":
                    s3.put_object_retention(
                        Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                        BypassGovernanceRetention=True,
                        Retention={"Mode": ret["Mode"], "RetainUntilDate": ret["RetainUntilDate"],
                                   "EventHold": "OFF"},
                    )
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in versions + (page.get("DeleteMarkers") or [])]
            if doomed:
                errors = s3.delete_objects(
                    Bucket=bucket, Delete={"Objects": doomed}, BypassGovernanceRetention=True,
                ).get("Errors")
                if errors:
                    raise AssertionError(f"{len(errors)} version(s) survived: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A bucket default retention with a DefaultEventHold puts every new object that names no lock
    settings under an event hold of that duration; an upload with its own retention gets no hold.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DefaultRetention.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ObjectLockRetention.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dfhold-")
    args: dict = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda: _unheld_then_removed(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object_lock_configuration(Bucket=bucket, ObjectLockConfiguration={
        "ObjectLockEnabled": "Enabled",
        "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 2,
                                      "DefaultEventHold": {"Days": 1}}},
    })
    rule = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"].get("Rule")
    assert rule == {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 2,
                                         "DefaultEventHold": {"Days": 1}}}, (
        f"the stored Object Lock rule is {rule!r}"
    )

    issued_at = datetime.datetime.now(datetime.timezone.utc)
    plain = s3.put_object(Bucket=bucket, Key="plain.txt", Body=b"default settings apply")
    answered_at = datetime.datetime.now(datetime.timezone.utc)
    head = s3.head_object(Bucket=bucket, Key="plain.txt", VersionId=plain["VersionId"])
    assert head.get("ObjectLockMode") == "GOVERNANCE", f"mode {head.get('ObjectLockMode')!r}"
    assert head.get("ObjectLockEventHold") == "ON", (
        f"an upload naming no lock settings has event hold {head.get('ObjectLockEventHold')!r}"
    )
    assert head.get("ObjectLockEventHoldDurationDays") == 1, (
        f"event hold duration days {head.get('ObjectLockEventHoldDurationDays')!r}"
    )
    retention = s3.get_object_retention(
        Bucket=bucket, Key="plain.txt", VersionId=plain["VersionId"]
    )["Retention"]
    assert retention.get("EventHold") == "ON", f"GetObjectRetention reports {retention!r}"
    assert retention.get("EventHoldDuration") == {"Days": 1}, f"GetObjectRetention reports {retention!r}"
    # The 2-day default retention runs from the upload; a minute of slack covers clock skew.
    earliest = issued_at + datetime.timedelta(days=2, minutes=-1)
    latest = answered_at + datetime.timedelta(days=2, minutes=1)
    plain_until = head.get("ObjectLockRetainUntilDate")
    assert plain_until is not None and earliest <= plain_until <= latest, (
        f"the default-retention upload's retain-until is {plain_until!r}, "
        f"expected between {earliest!r} and {latest!r}"
    )
    assert retention.get("RetainUntilDate") == plain_until, (
        f"GetObjectRetention retain-until {retention.get('RetainUntilDate')!r} differs from "
        f"HeadObject's {plain_until!r}"
    )

    until = (datetime.datetime.now(datetime.timezone.utc)
             + datetime.timedelta(days=1, hours=1)).replace(microsecond=0)
    own = s3.put_object(
        Bucket=bucket, Key="own.txt", Body=b"explicit settings",
        ObjectLockMode="GOVERNANCE", ObjectLockRetainUntilDate=until,
    )
    own_head = s3.head_object(Bucket=bucket, Key="own.txt", VersionId=own["VersionId"])
    assert own_head.get("ObjectLockEventHold") is None and \
        own_head.get("ObjectLockEventHoldDurationDays") is None, (
            f"an upload with its own retention got hold {own_head.get('ObjectLockEventHold')!r}, "
            f"duration {own_head.get('ObjectLockEventHoldDurationDays')!r}"
        )
    got_until = own_head.get("ObjectLockRetainUntilDate")
    assert got_until is not None and abs((got_until - until).total_seconds()) <= 1, (
        f"the explicit retain-until date read back as {got_until!r}, sent {until!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
