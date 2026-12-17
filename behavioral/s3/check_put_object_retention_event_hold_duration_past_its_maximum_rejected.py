"""put-object-retention-event-hold-duration-past-its-maximum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-retention-event-hold-duration-past-its-maximum-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_MAX_DAYS = 36500
_MAX_YEARS = 100
_DAYS_MSG = "Event hold duration must be at most 36500 days."
_YEARS_MSG = "Event hold duration must be at most 100 years."


def _lock_bucket(ctx, s3) -> str:
    """An Object Lock bucket of the check's own, torn down with every version it holds."""
    name = ctx.unique_name("sim2real-evhmax-").lower()[:63]
    args = {"Bucket": name, "ObjectLockEnabledForBucket": True}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda b=name: _drop_lock_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drop_lock_bucket(s3, bucket: str) -> None:
    """Release each event hold, delete every version past governance, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions") or []:
                lock = s3.get_object_retention(
                    Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"]
                )["Retention"]
                if lock.get("EventHold") == "ON":
                    s3.put_object_retention(
                        Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                        Retention={"Mode": lock["Mode"], "EventHold": "OFF"},
                        BypassGovernanceRetention=True,
                    )
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                                 BypassGovernanceRetention=True)
            for m in page.get("DeleteMarkers") or []:
                s3.delete_object(Bucket=bucket, Key=m["Key"], VersionId=m["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted: {answer!r}")


def _hold(s3, bucket: str, key: str, version: str, duration: dict):
    return s3.put_object_retention(
        Bucket=bucket, Key=key, VersionId=version,
        Retention={"Mode": "GOVERNANCE", "EventHold": "ON", "EventHoldDuration": duration},
    )


def _duration(s3, bucket: str, key: str, version: str):
    return s3.get_object_retention(
        Bucket=bucket, Key=key, VersionId=version
    )["Retention"].get("EventHoldDuration")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An event hold duration is accepted at 36,500 days and at 100 years and refused one past each,
    and a refused put leaves the object's stored duration as it was.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html
    """
    s3 = ctx.client("s3")
    bucket = _lock_bucket(ctx, s3)
    cases = (
        ("by-days.txt", "Days", _MAX_DAYS, _DAYS_MSG),
        ("by-years.txt", "Years", _MAX_YEARS, _YEARS_MSG),
    )
    for key, unit, limit, message in cases:
        version = s3.put_object(Bucket=bucket, Key=key, Body=unit.encode())["VersionId"]

        _hold(s3, bucket, key, version, {unit: limit})
        stored = _duration(s3, bucket, key, version)
        assert stored == {unit: limit}, f"a hold of {limit} {unit} reads back as {stored!r}"

        got = _refusal(lambda k=key, v=version, u=unit, n=limit + 1:
                       _hold(s3, bucket, k, v, {u: n}))
        assert got == ("InvalidArgument", message), (
            f"a hold of {limit + 1} {unit} answered {got!r}"
        )

        after = _duration(s3, bucket, key, version)
        assert after == {unit: limit}, (
            f"the refused {limit + 1} {unit} hold changed the stored duration to {after!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
