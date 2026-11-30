"""s3-lifecycle-two-size-bounds-outside-and-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-lifecycle-two-size-bounds-outside-and-rejected"
GROUP = "lifecycle-filters"
SERVICES = ["s3"]

#: Upper bound on waiting for a lifecycle put to become readable; reads are eventually consistent.
_SETTLE_CAP_S = 180.0

_LOW, _HIGH = 2048, 8192


def _bucket(ctx, s3) -> str:
    """A new empty bucket in ctx.region whose delete is registered at once."""
    name = ctx.unique_name("sim2real-lcsz-")
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))
    return name


def _drop_bucket(s3, name: str) -> None:
    try:
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _stored_rules(s3, bucket: str):
    try:
        return s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchLifecycleConfiguration":
            return None
        raise


def _steady(ctx, read, want, what: str, streak: int = 3):
    """Poll read() until it equals ``want`` on ``streak`` reads in a row; fail quoting the last."""
    budget = min(_SETTLE_CAP_S, max(10.0, (ctx.time_left() or _SETTLE_CAP_S) - 30.0))
    deadline = time.monotonic() + budget
    hits, last = 0, None
    while True:
        last = read()
        hits = hits + 1 if last == want else 0
        if hits >= streak:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held for {streak} reads in {budget:.0f}s; last {last!r}")
        time.sleep(1.0)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the put was accepted but must be refused: {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle Filter naming ObjectSizeGreaterThan and ObjectSizeLessThan directly is refused;
    a range of two conditions is accepted only wrapped in And, and the stored rules stay as they were.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)

    wrapped = [{
        "ID": "range-in-and",
        "Status": "Enabled",
        "Filter": {"And": {"ObjectSizeGreaterThan": _LOW, "ObjectSizeLessThan": _HIGH}},
        "Expiration": {"Days": 7},
    }]
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": wrapped})
    stored = _steady(ctx, lambda: _stored_rules(s3, bucket), wrapped, "the And-wrapped range rule")
    assert stored == wrapped, f"the And-wrapped range must read back as written; read {stored!r}"

    bare = [{
        "ID": "range-bare",
        "Status": "Enabled",
        "Filter": {"ObjectSizeGreaterThan": _LOW, "ObjectSizeLessThan": _HIGH},
        "Expiration": {"Days": 7},
    }]
    code, message = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": bare}))
    assert (code, message) == (
        "MalformedXML",
        "The XML you provided was not well-formed or did not validate against our published schema",
    ), f"two size bounds side by side in Filter answered {code!r} / {message!r}"

    after = _steady(ctx, lambda: _stored_rules(s3, bucket), wrapped, "the rules after the refusal")
    assert after == wrapped, f"the refused put changed the stored rules to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
