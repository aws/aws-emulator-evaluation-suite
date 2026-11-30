"""lifecycle-tag-filter-without-value-rejected."""

from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-tag-filter-without-value-rejected"
GROUP = "lifecycle-filters-rejected"
SERVICES = ["s3"]

# The object view of a lifecycle change can lag its configuration read by minutes.
_PROPAGATION_BUDGET_S = 600.0

_SCHEMA_REFUSAL = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)
_TAG_KEY = "retire"


def _deadline(ctx, floor_s: float, cap_s: float) -> float:
    """A monotonic deadline under the check's remaining budget, never below a floor."""
    left = ctx.time_left()
    span = cap_s if left is None else max(floor_s, min(cap_s, left - 30.0))
    return time.monotonic() + span


def _wait_for(probe, done, deadline: float, what: str):
    """Read until ``done(value)`` holds; raise naming the last read once the deadline passes."""
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still not observed; last read {value!r}")
        time.sleep(2.0)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket`` and then the bucket; only NoSuchBucket means gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents") or []]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"objects left behind in teardown: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _stamp(s3, bucket: str, key: str):
    """The rule id x-amz-expiration names for ``key``, or None when no rule applies to it."""
    header = s3.head_object(Bucket=bucket, Key=key).get("Expiration")
    if header is None:
        return None
    m = re.fullmatch(r'expiry-date="[^"]+", rule-id="([^"]*)"', header)
    assert m, f"x-amz-expiration is not expiry-date/rule-id shaped: {header!r}"
    return m.group(1)


def _stored_rules(s3, bucket: str):
    """The stored lifecycle rules, or the error code while none is readable."""
    try:
        return s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    except ClientError as exc:
        return exc.response["Error"]["Code"]


def _document(rule_id: str, tag: dict) -> dict:
    return {
        "Rules": [
            {"ID": rule_id, "Status": "Enabled", "Filter": {"Tag": tag}, "Expiration": {"Days": 3}}
        ]
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A lifecycle Tag filter that names a Key with no Value element is refused MalformedXML, and the
    rule already applying to the bucket's objects is left in place; a Value of "" is accepted.
    """
    s3 = ctx.client("s3")
    # Tag.Value is a required member, so the SDK's own validation is switched off to send it absent.
    raw = ctx.client("s3", config=Config(parameter_validation=False))
    bucket = ctx.unique_name("sim2real-lc-novalue-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region that refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_object(Bucket=bucket, Key="valueless", Body=b"payload", Tagging=f"{_TAG_KEY}=")

    # The legal neighbour: the same tag with an explicit empty Value.
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration=_document("empty-value", {"Key": _TAG_KEY, "Value": ""})
    )
    deadline = _deadline(ctx, 60.0, _PROPAGATION_BUDGET_S)
    stored = _wait_for(
        lambda: _stored_rules(s3, bucket),
        lambda r: isinstance(r, list),
        deadline,
        "the empty-Value rule readable through GetBucketLifecycleConfiguration",
    )
    assert [(r["ID"], r.get("Filter")) for r in stored] == [
        ("empty-value", {"Tag": {"Key": _TAG_KEY, "Value": ""}})
    ], f"the empty-Value rule must read back as sent; read {stored!r}"
    _wait_for(
        lambda: _stamp(s3, bucket, "valueless"),
        lambda rid: rid == "empty-value",
        deadline,
        f"HeadObject of the object tagged {_TAG_KEY}= naming rule 'empty-value'",
    )

    got = _refusal(
        lambda: raw.put_bucket_lifecycle_configuration(
            Bucket=bucket, LifecycleConfiguration=_document("key-only", {"Key": _TAG_KEY})
        )
    )
    assert got == ("MalformedXML", _SCHEMA_REFUSAL), (
        f"a Tag with no Value must be refused ('MalformedXML', {_SCHEMA_REFUSAL!r}); got {got!r}"
    )

    after = _stored_rules(s3, bucket)
    assert after == stored, f"the refused document replaced the stored rules: {stored!r} -> {after!r}"
    reads = [_stamp(s3, bucket, "valueless") for _ in range(3)]
    assert reads == ["empty-value"] * 3, (
        f"the object must still be stamped by the stored rule after the refusal; read {reads!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
