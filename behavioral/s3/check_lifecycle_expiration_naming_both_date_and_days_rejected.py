"""lifecycle-expiration-naming-both-date-and-days-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-expiration-naming-both-date-and-days-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]

_MIDNIGHT = datetime.datetime(2031, 3, 1, tzinfo=datetime.timezone.utc)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; succeeding is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _rule(expiration: dict) -> dict:
    return {
        "ID": "expire-reports",
        "Filter": {"Prefix": "reports/"},
        "Status": "Enabled",
        "Expiration": expiration,
    }


def _stored_rules(ctx, s3, bucket: str, expiration: dict) -> list:
    """The bucket's rules once a read shows ``expiration``; lifecycle reads converge late."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(10.0, min(60.0, (left or 60.0) - 30.0))
    seen = None
    while True:
        try:
            rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
            seen = [r.get("Expiration") for r in rules]
            if seen == [expiration]:
                return rules
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            seen = exc.response["Error"]["Code"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the stored expiration never read back as {expiration!r}: {seen!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """One lifecycle Expiration action may name a Date or a Days count, never both: the pair
    is refused and nothing is stored, while each alone is accepted and read back.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcdd-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    code, message = _refusal(
        lambda: s3.put_bucket_lifecycle_configuration(
            Bucket=bucket,
            LifecycleConfiguration={"Rules": [_rule({"Date": _MIDNIGHT, "Days": 30})]},
        )
    )
    assert (code, message) == (
        "MalformedXML",
        "The XML you provided was not well-formed or did not validate against our published schema",
    ), f"Expiration with Date and Days answered {(code, message)!r}"

    code, message = _refusal(lambda: s3.get_bucket_lifecycle_configuration(Bucket=bucket))
    assert (code, message) == (
        "NoSuchLifecycleConfiguration",
        "The lifecycle configuration does not exist",
    ), f"after the refused put the bucket's lifecycle read answered {(code, message)!r}"

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_rule({"Days": 30})]}
    )
    days_rules = _stored_rules(ctx, s3, bucket, {"Days": 30})
    assert [r["ID"] for r in days_rules] == ["expire-reports"], (
        f"the Days-only rule ids are {[r.get('ID') for r in days_rules]!r}"
    )

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_rule({"Date": _MIDNIGHT})]}
    )
    date_rules = _stored_rules(ctx, s3, bucket, {"Date": _MIDNIGHT})
    assert [r["ID"] for r in date_rules] == ["expire-reports"], (
        f"the stored rule ids are {[r.get('ID') for r in date_rules]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
