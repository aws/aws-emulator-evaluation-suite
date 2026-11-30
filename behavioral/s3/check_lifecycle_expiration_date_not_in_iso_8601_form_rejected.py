"""lifecycle-expiration-date-not-in-iso-8601-form-rejected."""
from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-expiration-date-not-in-iso-8601-form-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]

_EXPIRES = datetime.datetime(2031, 3, 1, tzinfo=datetime.timezone.utc)
# The SDK writes a timestamp as ISO 8601; the request body is rewritten to carry these instead.
_ISO_TEXT = b"<Date>2031-03-01T00:00:00Z</Date>"
_US_TEXT = b"<Date>03/01/2031</Date>"
_MALFORMED = (
    "MalformedXML",
    "The XML you provided was not well-formed or did not validate against our published schema",
)


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_drop(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _rules(rule_id: str, prefix: str) -> dict:
    return {"Rules": [{
        "ID": rule_id,
        "Status": "Enabled",
        "Filter": {"Prefix": prefix},
        "Expiration": {"Date": _EXPIRES},
    }]}


def _put_with_date_text(s3, bucket: str, config: dict, date_text: bytes):
    """PUT ``config`` with its serialized Date element replaced by ``date_text``, checksummed after."""

    def rewrite(params, **_):
        body = params["body"]
        assert _ISO_TEXT in body, f"the serialized lifecycle body carries no {_ISO_TEXT!r}: {body!r}"
        params["body"] = body.replace(_ISO_TEXT, date_text)

    event = "before-call.s3.PutBucketLifecycleConfiguration"
    s3.meta.events.register(event, rewrite, unique_id=CHECK)
    try:
        return s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration=config)
    finally:
        s3.meta.events.unregister(event, unique_id=CHECK)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) pair ``fn`` is refused with; an accepted call is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the lifecycle configuration was accepted: {answer!r}")


def _stored(s3, bucket: str) -> list[tuple]:
    rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    return [(r["ID"], r["Filter"].get("Prefix"), r["Expiration"].get("Date")) for r in rules]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle Expiration Date must be ISO 8601: the same date written month/day/year is refused
    MalformedXML and leaves the stored rules unchanged, while its ISO 8601 form is stored and read
    back as that midnight UTC.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_LifecycleExpiration.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-led-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    _put_with_date_text(s3, bucket, _rules("iso-date", "first/"), _ISO_TEXT)
    stored = _stored(s3, bucket)
    assert stored == [("iso-date", "first/", _EXPIRES)], (
        f"the ISO 8601 rule read back as {stored!r}, expected one rule expiring {_EXPIRES.isoformat()}"
    )

    got = _refusal(lambda: _put_with_date_text(s3, bucket, _rules("us-date", "second/"), _US_TEXT))
    assert got == _MALFORMED, f"a month/day/year Date gave {got!r}, expected {_MALFORMED!r}"

    after = _stored(s3, bucket)
    assert after == [("iso-date", "first/", _EXPIRES)], (
        f"after the refused PUT the rules read {after!r}, expected the ISO 8601 rule alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
