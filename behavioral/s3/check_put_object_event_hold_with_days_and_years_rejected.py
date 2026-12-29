"""put-object-event-hold-with-days-and-years-rejected."""
from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-event-hold-with-days-and-years-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_ONE_DURATION = (
    "x-amz-object-lock-event-hold:ON must be supplied with exactly one event hold duration "
    "(days or years)."
)


def _undo(fn, *gone_codes: str):
    """A cleanup that calls ``fn``; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _lift_holds_and_drop(s3, bucket: str) -> None:
    """Release every event hold, delete each version past its governance retention, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []):
            held = s3.get_object_retention(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
            ret = held.get("Retention", {})
            if ret.get("EventHold") == "ON":
                s3.put_object_retention(
                    Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                    BypassGovernanceRetention=True,
                    Retention={"Mode": ret["Mode"], "RetainUntilDate": ret["RetainUntilDate"],
                               "EventHold": "OFF"})
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            out = s3.delete_objects(Bucket=bucket, BypassGovernanceRetention=True,
                                    Delete={"Objects": doomed, "Quiet": True})
            if out.get("Errors"):
                raise AssertionError(f"locked versions left in the bucket: {out['Errors']!r}")
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"S3 stored the upload it should refuse: {answer.get('VersionId')!r}")


def _keys(s3, bucket: str) -> list[str]:
    found = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        found += [v["Key"] for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
    return sorted(found)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PutObject under an Object Lock event hold takes its duration in days or in years, never both:
    InvalidRequest refuses both at once and stores nothing, while days alone uploads a held object.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-evhold-dy-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True, **where)
    ctx.on_cleanup(_undo(lambda b=bucket: _lift_holds_and_drop(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # Far enough out to cover a one-year hold too, so only the duration pair can be refused.
    until = (datetime.datetime.now(datetime.timezone.utc)
             + datetime.timedelta(days=368)).replace(microsecond=0)
    lock = {"ObjectLockMode": "GOVERNANCE", "ObjectLockRetainUntilDate": until,
            "ObjectLockEventHold": "ON"}

    code, message = _refusal(lambda: s3.put_object(
        Bucket=bucket, Key="both-durations.txt", Body=b"two durations",
        ObjectLockEventHoldDurationDays=3, ObjectLockEventHoldDurationYears=1, **lock))
    assert code == "InvalidRequest", f"days and years together were refused with {code!r}"
    assert message == _ONE_DURATION, f"days and years together were refused with message {message!r}"
    left = _keys(s3, bucket)
    assert left == [], f"the refused upload left versions {left!r}"

    body = b"one duration in days"
    s3.put_object(Bucket=bucket, Key="both-durations.txt", Body=body,
                  ObjectLockEventHoldDurationDays=3, **lock)
    head = s3.head_object(Bucket=bucket, Key="both-durations.txt")
    held = (head.get("ObjectLockMode"), head.get("ObjectLockEventHold"),
            head.get("ObjectLockEventHoldDurationDays"), head.get("ObjectLockEventHoldDurationYears"))
    assert held == ("GOVERNANCE", "ON", 3, None), (
        f"the days-only upload reads back (mode, hold, days, years) = {held!r}")
    got = s3.get_object(Bucket=bucket, Key="both-durations.txt")["Body"].read()
    assert got == body, f"the held object read back {got!r}"
    listed = _keys(s3, bucket)
    assert listed == ["both-durations.txt"], f"after the accepted upload the bucket lists {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
