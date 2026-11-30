"""lifecycle-expiration-date-not-iso8601-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-expiration-date-not-iso8601-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]

_DATE_ELEMENT = re.compile(rb"<Date>[^<]*</Date>")


def _gone(fn, *codes: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _refusal(fn) -> tuple[str, str]:
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _date_rewriter(text: str):
    """A before-call hook putting ``text`` in the serialized Date element, ahead of the checksum."""
    def rewrite(params, **_kwargs) -> None:
        body = params["body"]
        if isinstance(body, str):
            body = body.encode()
        new, n = _DATE_ELEMENT.subn(f"<Date>{text}</Date>".encode(), body)
        if n != 1:
            raise AssertionError(f"expected one Date element in the request body, found {n}")
        params["body"] = new
        params["headers"].pop("Content-MD5", None)

    return rewrite


def _stored_rules(ctx, s3, bucket: str) -> list:
    """The bucket's stored rules, read until one appears or the time is up."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(5.0, min(60.0, (left if left is not None else 60.0) - 30.0))
    while True:
        try:
            return s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            if time.monotonic() >= deadline:
                raise AssertionError("the accepted lifecycle configuration never became readable")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Expiration Date that is not ISO 8601 is refused and stores nothing, while the same rule
    with the date written in ISO 8601 at midnight UTC is stored with that date.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcdate-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    when = datetime.datetime(2031, 3, 1, tzinfo=datetime.timezone.utc)
    config = {"Rules": [{
        "ID": "expire-on-date",
        "Status": "Enabled",
        "Filter": {"Prefix": "dated/"},
        "Expiration": {"Date": when},
    }]}

    event = "before-call.s3.PutBucketLifecycleConfiguration"
    hook = _date_rewriter("03/01/2031")
    s3.meta.events.register(event, hook)
    try:
        refused = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
            Bucket=bucket, LifecycleConfiguration=config))
    finally:
        s3.meta.events.unregister(event, hook)
    assert refused == (
        "MalformedXML",
        "The XML you provided was not well-formed or did not validate against our published schema",
    ), f"a non-ISO 8601 Date answered {refused!r}"
    absent = _refusal(lambda: s3.get_bucket_lifecycle_configuration(Bucket=bucket))
    assert absent == ("NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist"), (
        f"after the refused configuration the bucket read back {absent!r}"
    )

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration=config)
    rules = _stored_rules(ctx, s3, bucket)
    assert [r["ID"] for r in rules] == ["expire-on-date"], f"stored rules {rules!r}"
    assert rules[0].get("Expiration") == {"Date": when}, (
        f"the ISO 8601 rule stored Expiration {rules[0].get('Expiration')!r}, expected {when!r}"
    )
    assert rules[0].get("Filter") == {"Prefix": "dated/"}, f"stored filter {rules[0].get('Filter')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
