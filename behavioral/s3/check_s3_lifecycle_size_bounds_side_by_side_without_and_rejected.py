"""s3-lifecycle-size-bounds-side-by-side-without-and-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-lifecycle-size-bounds-side-by-side-without-and-rejected"
GROUP = "lifecycle-filter-scope"
SERVICES = ["s3"]

# A fresh lifecycle configuration may read back late; each read polls to its condition.
_READBACK_DEADLINE_S = 300.0

_LOW = 1024
_HIGH = 1048576
_SCHEMA_MESSAGE = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)


def _wait_budget(ctx) -> float:
    left = ctx.time_left()
    if left is None:
        return _READBACK_DEADLINE_S
    return max(30.0, min(_READBACK_DEADLINE_S, left - 60.0))


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-lcsize-")
    params = {"Bucket": name}
    # us-east-1 is the one Region that refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    return name


def _drop_bucket(s3, bucket: str) -> None:
    """Delete the (empty) bucket; only NoSuchBucket counts as already gone."""
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _rules(s3, bucket: str) -> list:
    try:
        return s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchLifecycleConfiguration":
            return []
        raise


def _rules_once(ctx, s3, bucket: str, ids: list) -> list:
    """Poll the stored rules every 2 s until their IDs are ``ids``; raise quoting the last read."""
    stop = time.monotonic() + _wait_budget(ctx)
    while True:
        rules = _rules(s3, bucket)
        if [r.get("ID") for r in rules] == ids:
            return rules
        if time.monotonic() > stop:
            raise AssertionError(f"stored rule ids never became {ids!r}; last read {rules!r}")
        time.sleep(2.0)


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the configuration was accepted: {answer.get('ResponseMetadata')!r}")


def _rule(rule_id: str, flt: dict) -> dict:
    return {"ID": rule_id, "Status": "Enabled", "Filter": flt, "Expiration": {"Days": 2}}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle Filter holding ObjectSizeGreaterThan and ObjectSizeLessThan as siblings is refused
    MalformedXML; the same two bounds inside And are accepted, and the refusal stores nothing.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)

    wrapped = _rule("ranged", {"And": {"ObjectSizeGreaterThan": _LOW,
                                       "ObjectSizeLessThan": _HIGH}})
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [wrapped]}
    )
    stored = _rules_once(ctx, s3, bucket, ["ranged"])
    assert stored[0]["Filter"] == {"And": {"ObjectSizeGreaterThan": _LOW,
                                           "ObjectSizeLessThan": _HIGH}}, (
        f"the And-wrapped size range should read back as sent; read {stored[0]['Filter']!r}"
    )

    bare = _rule("bare", {"ObjectSizeGreaterThan": _LOW, "ObjectSizeLessThan": _HIGH})
    got = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [bare]}
    ))
    assert got == ("MalformedXML", _SCHEMA_MESSAGE), (
        f"two size bounds directly under Filter should be refused as malformed; got {got!r}"
    )

    after = _rules(s3, bucket)
    assert [r.get("ID") for r in after] == ["ranged"], (
        f"the refused document must not replace the stored rule; rules now {after!r}"
    )

    # The refused rule's single-bound neighbour is a legal Filter on its own.
    single = _rule("bare", {"ObjectSizeGreaterThan": _LOW})
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [single]}
    )
    final = _rules_once(ctx, s3, bucket, ["bare"])
    assert final[0]["Filter"] == {"ObjectSizeGreaterThan": _LOW}, (
        f"the single-bound Filter should read back as sent; read {final[0]['Filter']!r}"
    )
    s3.delete_bucket_lifecycle(Bucket=bucket)
    _rules_once(ctx, s3, bucket, [])
    absent = _refusal(lambda: s3.get_bucket_lifecycle_configuration(Bucket=bucket))
    assert absent == ("NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist"), (
        f"after DeleteBucketLifecycle the configuration should be gone; got {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
