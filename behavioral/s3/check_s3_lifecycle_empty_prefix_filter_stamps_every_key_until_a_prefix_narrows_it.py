"""s3-lifecycle-empty-prefix-filter-stamps-every-key-until-a-prefix-narrows-it."""

from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-lifecycle-empty-prefix-filter-stamps-every-key-until-a-prefix-narrows-it"
GROUP = "lifecycle-filter-scope"
SERVICES = ["s3"]

# Lifecycle changes reach the object read path eventually; each read polls to its condition.
_PROPAGATION_DEADLINE_S = 600.0

_KEYS = ("top.txt", "logs/app.log", "logsx.txt", "deep/a/b/c.bin")
_HEADER_RE = re.compile(r'^expiry-date="(?P<date>[^"]+)", rule-id="(?P<rule>[^"]+)"$')


def _wait_budget(ctx) -> float:
    """The propagation deadline, shortened to what the runner leaves, never below a floor."""
    left = ctx.time_left()
    if left is None:
        return _PROPAGATION_DEADLINE_S
    return max(30.0, min(_PROPAGATION_DEADLINE_S, left - 90.0))


def _until(ctx, read, done, what):
    """Re-run ``read`` every 2 s until ``done`` holds on its result; raise quoting the last one."""
    stop = time.monotonic() + _wait_budget(ctx)
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: never held; last read {got!r}")
        time.sleep(2.0)


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-lcscope-")
    params = {"Bucket": name}
    # us-east-1 is the one Region that refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    return name


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object then the bucket; only NoSuchBucket counts as already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errs = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errs:
                    raise AssertionError(f"objects left behind in teardown: {errs[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _stamp(s3, bucket: str, key: str):
    """``(expiry date, rule id)`` from HeadObject's Expiration header, or None when absent."""
    head = s3.head_object(Bucket=bucket, Key=key)
    raw = head.get("Expiration")
    if raw is None:
        return None
    m = _HEADER_RE.match(raw)
    assert m, f"Expiration header on {key!r} has an unexpected form: {raw!r}"
    return m.group("date"), m.group("rule")


def _due(modified: dt.datetime, days: int) -> str:
    """The documented expiry: creation time plus ``days``, rounded up to the next UTC midnight."""
    when = modified.astimezone(dt.timezone.utc) + dt.timedelta(days=days)
    day = when.date() + dt.timedelta(days=1)
    return dt.datetime(day.year, day.month, day.day, tzinfo=dt.timezone.utc).strftime(
        "%a, %d %b %Y %H:%M:%S GMT"
    )


def _rule_ids(s3, bucket: str):
    try:
        rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchLifecycleConfiguration":
            return {}
        raise
    return {r["ID"]: r for r in rules}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An expiration rule whose Filter has an empty Prefix applies to every key in the bucket;
    replacing it with a prefixed Filter leaves only keys under that prefix with an expiry.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)

    modified = {}
    for key in _KEYS:
        s3.put_object(Bucket=bucket, Key=key, Body=f"payload of {key}".encode())
        modified[key] = s3.head_object(Bucket=bucket, Key=key)["LastModified"]

    whole = {"ID": "whole-bucket", "Status": "Enabled", "Filter": {"Prefix": ""},
             "Expiration": {"Days": 3}}
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [whole]}
    )
    stored = _until(ctx, lambda: _rule_ids(s3, bucket), lambda r: "whole-bucket" in r,
                    "the empty-prefix rule reads back")
    assert stored["whole-bucket"]["Filter"] == {"Prefix": ""}, (
        f"the stored Filter should be the empty Prefix sent; read {stored['whole-bucket']['Filter']!r}"
    )

    for key in _KEYS:
        want = (_due(modified[key], 3), "whole-bucket")
        got = _until(ctx, lambda k=key: _stamp(s3, bucket, k), lambda s, w=want: s == w,
                     f"{key!r} carries the empty-prefix rule's expiry {want!r}")
        assert got == want, f"{key!r}: expected {want!r}, got {got!r}"

    narrow = {"ID": "logs-only", "Status": "Enabled", "Filter": {"Prefix": "logs/"},
              "Expiration": {"Days": 5}}
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [narrow]}
    )
    _until(ctx, lambda: _rule_ids(s3, bucket), lambda r: set(r) == {"logs-only"},
           "the prefixed rule replaces the empty-prefix one")

    inside = (_due(modified["logs/app.log"], 5), "logs-only")
    got = _until(ctx, lambda: _stamp(s3, bucket, "logs/app.log"), lambda s: s == inside,
                 f"logs/app.log carries the prefixed rule's expiry {inside!r}")
    assert got == inside, f"logs/app.log: expected {inside!r}, got {got!r}"
    for key in ("top.txt", "logsx.txt", "deep/a/b/c.bin"):
        got = _until(ctx, lambda k=key: _stamp(s3, bucket, k), lambda s: s is None,
                     f"{key!r}, outside the logs/ prefix, loses its expiry")
        assert got is None, f"{key!r} is outside logs/ but still reports {got!r}"
    # The narrowed rule still stamps the matching key after the others cleared.
    final = _stamp(s3, bucket, "logs/app.log")
    assert final == inside, f"logs/app.log should keep {inside!r}; it now reports {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
