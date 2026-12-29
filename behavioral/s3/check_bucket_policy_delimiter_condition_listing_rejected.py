"""bucket-policy-delimiter-condition-listing-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-policy-delimiter-condition-listing-rejected"
GROUP = "bucket-policy-conditions"
SERVICES = ["s3"]

#: Upper bound on how long a new or removed bucket policy may take to be enforced, in seconds.
_ENFORCE_S = 90.0
#: At most this many calls per wait; a policy is enforced within a few of them.
_MAX_PROBES = 25

_KEYS = ("alpha-one.txt", "alpha-two.txt", "beta/inner.txt", "gamma.txt")


def _outcome(fn) -> tuple:
    """('OK', result) when fn() succeeds, else (error code, error message)."""
    try:
        return "OK", fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError fn() raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _until(ctx, probe, done, what: str, *, streak: int = 1):
    """Call probe() every 2 s until done(result) holds ``streak`` times in a row, within
    _ENFORCE_S, _MAX_PROBES calls and the check's time left.
    """
    left = ctx.time_left()
    cap = _ENFORCE_S if left is None else max(5.0, min(_ENFORCE_S, left - 60.0))
    deadline = time.monotonic() + cap
    held = 0
    for _ in range(_MAX_PROBES):
        result = probe()
        held = held + 1 if done(result) else 0
        if held >= streak:
            return result
        if time.monotonic() > deadline:
            break
        time.sleep(2.0)
    raise AssertionError(f"{what}: not reached within {cap:.0f}s or {_MAX_PROBES} calls, "
                         f"last result {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Remove the policy and every object, then the bucket; only NoSuchBucket counts as gone."""
    try:
        s3.delete_bucket_policy(Bucket=bucket)
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents") or []]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _grouped(page: dict) -> tuple:
    """(sorted CommonPrefixes, sorted Contents keys) of one listing page."""
    prefixes = sorted(p["Prefix"] for p in page.get("CommonPrefixes") or [])
    keys = sorted(o["Key"] for o in page.get("Contents") or [])
    return prefixes, keys


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A bucket-policy Deny on s3:ListBucket keyed on s3:delimiter refuses a listing that groups by
    the named delimiter with AccessDenied, while a listing with another delimiter or none still runs.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_s3.html
    """
    s3 = ctx.client("s3")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    bucket = ctx.unique_name("sim2real-delim-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(ctx.client("s3"), bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for key in _KEYS:
        s3.put_object(Bucket=bucket, Key=key, Body=key.encode())

    by_dash = lambda: s3.list_objects_v2(Bucket=bucket, Delimiter="-")  # noqa: E731
    before = by_dash()
    assert _grouped(before) == (["alpha-"], ["beta/inner.txt", "gamma.txt"]), (
        f"with no policy a '-' listing must group the alpha- keys, got {_grouped(before)!r}"
    )

    policy = {"Version": "2012-10-17", "Statement": [{
        "Sid": "DenyDashGroupedListing", "Effect": "Deny",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "s3:ListBucket", "Resource": f"arn:{partition}:s3:::{bucket}",
        "Condition": {"StringEquals": {"s3:delimiter": "-"}}}]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    ctx.on_cleanup(lambda: ctx.client("s3").delete_bucket_policy(Bucket=bucket))

    _until(ctx, lambda: _outcome(by_dash), lambda r: r[0] != "OK", "the delimiter Deny takes effect", streak=3)
    want = ("AccessDenied",
            f"User: {caller} is not authorized to perform: s3:ListBucket on resource: "
            f'"arn:{partition}:s3:::{bucket}" with an explicit deny in a resource-based policy')
    got = _refusal(by_dash)
    assert got == want, f"a '-' delimited listing under the Deny: expected {want!r}, got {got!r}"

    slash = s3.list_objects_v2(Bucket=bucket, Delimiter="/")
    assert _grouped(slash) == (["beta/"], ["alpha-one.txt", "alpha-two.txt", "gamma.txt"]), (
        f"a '/' delimited listing is outside the condition and must group beta/, got {_grouped(slash)!r}"
    )
    flat = s3.list_objects_v2(Bucket=bucket)
    assert _grouped(flat) == ([], sorted(_KEYS)), (
        f"a listing with no delimiter must still return every key, got {_grouped(flat)!r}"
    )

    s3.delete_bucket_policy(Bucket=bucket)
    after = _until(ctx, lambda: _outcome(by_dash), lambda r: r[0] == "OK",
                   "the '-' listing after the policy is removed")
    assert _grouped(after[1]) == (["alpha-"], ["beta/inner.txt", "gamma.txt"]), (
        f"with the policy removed the '-' listing must group alpha- again, got {_grouped(after[1])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
