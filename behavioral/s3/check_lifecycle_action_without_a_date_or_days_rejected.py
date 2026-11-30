"""lifecycle-action-without-a-date-or-days-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'lifecycle-action-without-a-date-or-days-rejected'
GROUP = 'lifecycle'
SERVICES = ['s3']


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an accepted call raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the configuration was accepted but should be refused: {got!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _rules_when(ctx, s3, bucket, want):
    """Poll GetBucketLifecycleConfiguration until its rules equal ``want``; raise on timeout."""
    deadline = time.monotonic() + max(15.0, min(90.0, _time_left(ctx) - 30))
    seen = None
    while True:
        try:
            seen = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
        except ClientError as exc:
            seen = exc.response["Error"]["Code"]
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"lifecycle rules never became {want!r}; last read {seen!r}")
        time.sleep(2)


def _rule(rule_id, **action):
    return {"ID": rule_id, "Status": "Enabled", "Filter": {"Prefix": "archive/"}, **action}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Expiration or Transition naming no Date, no Days and no ExpiredObjectDeleteMarker is
    refused and leaves the stored rules as they were; each timing element alone is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_LifecycleExpiration.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcdate-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # A midnight-UTC date a year out: S3 accepts only midnight-UTC lifecycle dates.
    today = datetime.datetime.now(datetime.timezone.utc).date()
    future = datetime.datetime.combine(
        today + datetime.timedelta(days=365), datetime.time(0), tzinfo=datetime.timezone.utc
    )

    by_days = _rule("by-days", Expiration={"Days": 30})
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [by_days]}
    )
    _rules_when(ctx, s3, bucket, [by_days])

    code, message = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_rule("bare-expiry", Expiration={})]}))
    assert (code, message) == (
        "MalformedXML",
        "The XML you provided was not well-formed or did not validate against our published schema",
    ), f"an Expiration with no Date, Days or ExpiredObjectDeleteMarker gave {(code, message)!r}"
    _rules_when(ctx, s3, bucket, [by_days])

    code, message = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [
            _rule("bare-transition", Transitions=[{"StorageClass": "GLACIER"}])]}))
    assert (code, message) == (
        "MalformedXML",
        "The XML you provided was not well-formed or did not validate against our published schema",
    ), f"a Transition with a StorageClass but no Date or Days gave {(code, message)!r}"
    _rules_when(ctx, s3, bucket, [by_days])

    marker_only = _rule("marker-only", Expiration={"ExpiredObjectDeleteMarker": True})
    dated = _rule(
        "dated", Filter={"Prefix": "dated/"}, Expiration={"Date": future},
        Transitions=[{"Date": future - datetime.timedelta(days=180), "StorageClass": "GLACIER"}],
    )
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [marker_only, dated]}
    )
    rules = _rules_when(ctx, s3, bucket, [marker_only, dated])
    assert rules[1]["Expiration"]["Date"] == future, (
        f"the dated Expiration read back as {rules[1]['Expiration']!r}, expected {future!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
