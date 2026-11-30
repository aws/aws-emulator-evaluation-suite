"""s3-lifecycle-prefix-rule-stamps-expiration-only-on-keys-under-its-prefix."""
from __future__ import annotations

import datetime
import re
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-lifecycle-prefix-rule-stamps-expiration-only-on-keys-under-its-prefix"
GROUP = "lifecycle-object-expiry"
SERVICES = ["s3"]

_DAYS = 3
#: How long the object-side evaluator may take to apply a new configuration.
_STAMP_WAIT_S = 420
_RULE_ID = "expire-quarterly-reports"
_INSIDE = "reports/2024/q1.csv"
#: Keys that share text with the prefix but do not start with it, byte for byte.
_OUTSIDE = ("reports", "Reports/q1.csv", "archive/reports/q1.csv", "report/q1.csv")
_EXPIRY = re.compile(r'^expiry-date="(?P<date>[^"]+)", rule-id="(?P<rule>[^"]*)"$')


def _rules(prefix: str) -> dict:
    return {
        "Rules": [
            {
                "ID": _RULE_ID,
                "Status": "Enabled",
                "Filter": {"Prefix": prefix},
                "Expiration": {"Days": _DAYS},
            }
        ]
    }


def _expected_expiry(last_modified: datetime.datetime) -> datetime.datetime:
    """Creation time plus the rule's days, rounded up to the next midnight UTC."""
    shifted = last_modified.astimezone(datetime.timezone.utc) + datetime.timedelta(days=_DAYS)
    day = shifted.date() + datetime.timedelta(days=1)
    return datetime.datetime(day.year, day.month, day.day, tzinfo=datetime.timezone.utc)


def _parse(header: str) -> tuple[datetime.datetime, str]:
    m = _EXPIRY.match(header)
    assert m, f"x-amz-expiration {header!r} is not expiry-date=\"...\", rule-id=\"...\""
    when = datetime.datetime.strptime(m["date"], "%a, %d %b %Y %H:%M:%S GMT").replace(
        tzinfo=datetime.timezone.utc
    )
    return when, urllib.parse.unquote(m["rule"])


def _await_stamp(s3, bucket: str, prefix: str, budget_s: float) -> None:
    """Write fresh keys under ``prefix`` until one is stamped; the stamp is decided at write time."""
    deadline = time.monotonic() + budget_s
    pause, n = 2.0, 0
    while True:
        n += 1
        key = f"{prefix}barrier-{n:02d}.csv"
        s3.put_object(Bucket=bucket, Key=key, Body=b"barrier\n")
        head = s3.head_object(Bucket=bucket, Key=key)
        if head.get("Expiration") is not None:
            return
        if time.monotonic() + pause > deadline:
            raise AssertionError(
                f"no object written under {prefix!r} was stamped within {budget_s:.0f}s "
                f"({n} writes); last HeadObject Expiration {head.get('Expiration')!r}"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _stored_rules(s3, bucket: str, budget_s: float) -> list:
    """GetBucketLifecycleConfiguration's rules once the configuration is readable."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "NoSuchLifecycleConfiguration" or time.monotonic() > deadline:
                raise
        time.sleep(2)


def _empty_and_delete(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A lifecycle expiration rule filtered by key prefix stamps x-amz-expiration, naming the rule and
    its computed date, only on objects whose keys start with that prefix, compared case-sensitively.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcprefix-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration=_rules("reports/"))
    # The object-side evaluator can lag the configuration read by minutes.
    _await_stamp(s3, bucket, "reports/", max(30.0, min(_STAMP_WAIT_S, ctx.time_left() / 2)))
    stored = _stored_rules(s3, bucket, max(10.0, min(60.0, ctx.time_left() / 4)))
    assert [(r["ID"], r["Filter"]) for r in stored] == [(_RULE_ID, {"Prefix": "reports/"})], (
        f"GetBucketLifecycleConfiguration returned {stored!r}, expected the one 'reports/' rule"
    )

    put = s3.put_object(Bucket=bucket, Key=_INSIDE, Body=b"q1\n")
    assert put.get("Expiration") is not None, (
        f"PutObject of {_INSIDE!r} under the prefix answered no x-amz-expiration: {put!r}"
    )
    head = s3.head_object(Bucket=bucket, Key=_INSIDE)
    assert head.get("Expiration") == put["Expiration"], (
        f"HeadObject {_INSIDE!r} answers {head.get('Expiration')!r}, PutObject {put['Expiration']!r}"
    )
    when, rule = _parse(head["Expiration"])
    assert rule == _RULE_ID, f"{_INSIDE!r} names rule {rule!r}, expected {_RULE_ID!r}"
    expected = _expected_expiry(head["LastModified"])
    assert when == expected, (
        f"{_INSIDE!r} last modified {head['LastModified']!r} expires {when!r}, expected {expected!r}"
    )

    for key in _OUTSIDE:
        out = s3.put_object(Bucket=bucket, Key=key, Body=f"row for {key}\n".encode())
        assert out.get("Expiration") is None, (
            f"{key!r} does not start with 'reports/' but PutObject answered x-amz-expiration "
            f"{out['Expiration']!r}"
        )
        other = s3.head_object(Bucket=bucket, Key=key)
        assert other.get("Expiration") is None, (
            f"{key!r} does not start with 'reports/' but HeadObject answers Expiration "
            f"{other['Expiration']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
