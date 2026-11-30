"""directory-bucket-lifecycle-transition-rule-rejected."""

from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-lifecycle-transition-rule-rejected"
GROUP = "lifecycle-config"
SERVICES = ["s3"]

# Region-pinned: Availability Zone IDs the S3 User Guide lists as hosting directory buckets.
_ZONE_FOR_REGION = {
    "us-east-1": "use1-az6",
    "us-east-2": "use2-az1",
    "us-west-2": "usw2-az4",
    "eu-west-1": "euw1-az3",
    "ap-northeast-1": "apne1-az1",
}

_EXPIRE = {"ID": "expire-scratch", "Status": "Enabled",
           "Filter": {"Prefix": "scratch/"}, "Expiration": {"Days": 3}}
_TRANSITION = {"ID": "archive-scratch", "Status": "Enabled",
               "Filter": {"Prefix": "scratch/"},
               "Transitions": [{"Days": 30, "StorageClass": "STANDARD_IA"}]}

_TRANSITION_MESSAGE = "Transition rules are not supported in S3 Express lifecycle configurations."


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(call) -> tuple:
    """Return ``(code, message)`` of the ClientError ``call`` raises; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"S3 accepted a lifecycle rule it should refuse; answer: {answer!r}")


def _remove_bucket(control, bucket: str) -> None:
    try:
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _stored_rule_ids(control, bucket: str, want: list, ctx) -> list:
    """Poll GetBucketLifecycleConfiguration until three reads in a row list exactly ``want``."""
    deadline = time.monotonic() + max(10.0, min(90.0, _time_left(ctx) - 30.0))
    streak, last = 0, None
    while True:
        try:
            rules = control.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
            last = rules
            streak = streak + 1 if [r["ID"] for r in rules] == want else 0
        except ClientError as exc:
            last, streak = exc.response["Error"]["Code"], 0
        if streak >= 3:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"lifecycle rules never settled on {want!r}; last read {last!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A directory bucket stores an Expiration lifecycle rule but refuses a Transition rule, since
    its objects can only expire, and the refused write leaves the stored rules unchanged.
    """
    zone = _ZONE_FOR_REGION.get(ctx.region)
    assert zone, f"no directory-bucket Availability Zone ID is listed for region {ctx.region!r}"
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))

    bucket = f"{ctx.unique_name('sim2real-dlc-')}--{zone}--x-s3"
    control.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        },
    )
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(control, b))

    control.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_EXPIRE]})
    stored = _stored_rule_ids(control, bucket, [_EXPIRE["ID"]], ctx)
    assert stored[0].get("Expiration") == {"Days": 3}, (
        f"the stored Expiration rule reads back as {stored[0]!r}"
    )

    got = _refusal(lambda: control.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_TRANSITION]}))
    expected = ("NotImplemented", _TRANSITION_MESSAGE)
    assert got == expected, (
        f"a Transition rule on a directory bucket: expected {expected!r}, got {got!r}"
    )

    after = _stored_rule_ids(control, bucket, [_EXPIRE["ID"]], ctx)
    assert after == stored, f"the refused write changed the stored rules to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
