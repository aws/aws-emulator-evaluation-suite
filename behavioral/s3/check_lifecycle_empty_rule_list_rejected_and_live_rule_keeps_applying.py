"""lifecycle-empty-rule-list-rejected-and-live-rule-keeps-applying."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-empty-rule-list-rejected-and-live-rule-keeps-applying"
GROUP = "lifecycle-rules-rejected"
SERVICES = ["s3"]

# The object view of a lifecycle change can lag its configuration read by minutes.
_PROPAGATION_BUDGET_S = 600.0

_SCHEMA_REFUSAL = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)
_LIVE = {
    "ID": "archive-expiry",
    "Status": "Enabled",
    "Filter": {"Prefix": "archive/"},
    "Expiration": {"Days": 5},
}


def _deadline(ctx, floor_s: float, cap_s: float) -> float:
    """A monotonic deadline under the check's remaining budget, never below a floor."""
    left = ctx.time_left()
    span = cap_s if left is None else max(floor_s, min(cap_s, left - 30.0))
    return time.monotonic() + span


def _until(probe, done, deadline: float, what: str):
    """Read until ``done(value)`` holds; raise naming the last read once the deadline passes."""
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still not observed; last read {value!r}")
        time.sleep(2.0)


def _refused(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _remove_bucket(s3, bucket: str) -> None:
    """Delete the bucket's objects and then the bucket; only NoSuchBucket means it is gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            batch = [{"Key": o["Key"]} for o in page.get("Contents") or []]
            if batch:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch}).get("Errors")
                if errors:
                    raise AssertionError(f"objects left behind in teardown: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _rule_on(s3, bucket: str, key: str):
    """The rule id HeadObject's x-amz-expiration names for ``key``, or None."""
    header = s3.head_object(Bucket=bucket, Key=key).get("Expiration")
    if header is None:
        return None
    m = re.fullmatch(r'expiry-date="[^"]+", rule-id="([^"]*)"', header)
    assert m, f"x-amz-expiration is not expiry-date/rule-id shaped: {header!r}"
    return m.group(1)


def _rules(s3, bucket: str):
    """The stored lifecycle rules, or the error code when none is readable."""
    try:
        return s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    except ClientError as exc:
        return exc.response["Error"]["Code"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A lifecycle document with no Rule is refused MalformedXML, not taken as a clear: the stored
    rule still reads back and still stamps the object it applies to; DeleteBucketLifecycle clears it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketLifecycleConfiguration.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lc-norules-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region that refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(s3, b))
    s3.put_object(Bucket=bucket, Key="archive/report.csv", Body=b"a,b\n1,2\n")

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [_LIVE]})
    deadline = _deadline(ctx, 60.0, _PROPAGATION_BUDGET_S)
    stored = _until(
        lambda: _rules(s3, bucket),
        lambda r: isinstance(r, list),
        deadline,
        "the one-rule configuration readable",
    )
    assert stored == [_LIVE], f"the one-rule document must read back as sent; read {stored!r}"
    _until(
        lambda: _rule_on(s3, bucket, "archive/report.csv"),
        lambda rid: rid == _LIVE["ID"],
        deadline,
        f"HeadObject of archive/report.csv naming rule {_LIVE['ID']!r}",
    )

    got = _refused(
        lambda: s3.put_bucket_lifecycle_configuration(
            Bucket=bucket, LifecycleConfiguration={"Rules": []}
        )
    )
    assert got == ("MalformedXML", _SCHEMA_REFUSAL), (
        f"an empty rule list must be refused ('MalformedXML', {_SCHEMA_REFUSAL!r}); got {got!r}"
    )

    kept = _rules(s3, bucket)
    assert kept == [_LIVE], f"the refused empty document changed the stored rules to {kept!r}"
    reads = [_rule_on(s3, bucket, "archive/report.csv") for _ in range(3)]
    assert reads == [_LIVE["ID"]] * 3, (
        f"the object must stay stamped by {_LIVE['ID']!r} after the refusal; read {reads!r}"
    )

    # Clearing is DeleteBucketLifecycle's job; once it lands the object carries no expiration.
    s3.delete_bucket_lifecycle(Bucket=bucket)
    gone = _until(
        lambda: _rules(s3, bucket),
        lambda r: r == "NoSuchLifecycleConfiguration",
        deadline,
        "GetBucketLifecycleConfiguration refusing once the configuration is deleted",
    )
    assert gone == "NoSuchLifecycleConfiguration", f"after the delete the read gave {gone!r}"
    _until(
        lambda: _rule_on(s3, bucket, "archive/report.csv"),
        lambda rid: rid is None,
        deadline,
        "HeadObject of archive/report.csv carrying no expiration after the delete",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
