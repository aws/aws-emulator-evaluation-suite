"""lifecycle-partial-prefix-without-slash-stamps-every-key-starting-with-it."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-partial-prefix-without-slash-stamps-every-key-starting-with-it"
GROUP = "lifecycle-filter"
SERVICES = ["s3"]

_PARTIAL = "sales"
_RULE = "sales-years"
_DAYS = 5
# Keys under several "folders" that share the partial prefix, and keys that merely resemble it.
_MATCH = ["sales1999/q1.csv", "sales2000/q2.csv", "sales2001/q3.csv", "salesforce.json", "sales"]
_MISS = ["Sales2002/q4.csv", "presales/q1.csv", "sale/q2.csv", "2001/sales.csv"]
_EXPIRATION = re.compile(r'^expiry-date="(?P<date>[^"]+)", rule-id="(?P<rule>[^"]+)"$')


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drain_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _due(last_modified: dt.datetime) -> str:
    """Creation day plus Days, at the following midnight UTC, in the header's date form."""
    midnight = dt.datetime.combine(
        last_modified.astimezone(dt.timezone.utc).date() + dt.timedelta(days=_DAYS + 1),
        dt.time(0, 0),
    )
    return midnight.strftime("%a, %d %b %Y %H:%M:%S GMT")


def _expiration_of(s3, bucket: str, key: str, *, until_s: float):
    """HeadObject's parsed expiration, polled until present or ``until_s`` elapses."""
    stop = time.monotonic() + until_s
    head = s3.head_object(Bucket=bucket, Key=key)
    while head.get("Expiration") is None and time.monotonic() < stop:
        time.sleep(2.0)
        head = s3.head_object(Bucket=bucket, Key=key)
    raw = head.get("Expiration")
    if raw is None:
        return head, None
    parsed = _EXPIRATION.match(raw)
    assert parsed, f"x-amz-expiration on {key!r} has an unexpected form: {raw!r}"
    return head, (parsed["date"], parsed["rule"])


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A lifecycle prefix with no trailing slash matches every key starting with that string, across
    folders and plain names alike, while a key that differs in case or contains it later is not.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-lifecycle.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcpart-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration={"Rules": [{
            "ID": _RULE, "Filter": {"Prefix": _PARTIAL}, "Status": "Enabled",
            "Expiration": {"Days": _DAYS},
        }]},
    )

    left = ctx.time_left()
    wait_s = 120.0 if left is None else max(5.0, min(120.0, left - 30.0))
    stamped = {}
    for key in _MATCH:
        s3.put_object(Bucket=bucket, Key=key, Body=b"quarterly figures")
        head, expiration = _expiration_of(s3, bucket, key, until_s=wait_s)
        stamped[key] = expiration
        assert expiration == (_due(head["LastModified"]), _RULE), (
            f"{key!r} starts with {_PARTIAL!r} but HeadObject reports expiration {expiration!r}"
        )

    for key in _MISS:
        s3.put_object(Bucket=bucket, Key=key, Body=b"unrelated figures")
        _, expiration = _expiration_of(s3, bucket, key, until_s=0.0)
        assert expiration is None, (
            f"{key!r} does not start with {_PARTIAL!r} but HeadObject reports expiration "
            f"{expiration!r}"
        )

    got = s3.get_object(Bucket=bucket, Key="salesforce.json")
    assert got["Body"].read() == b"quarterly figures", "GetObject returned a different body"
    via_get = _EXPIRATION.match(got.get("Expiration") or "")
    via_get = (via_get["date"], via_get["rule"]) if via_get else None
    assert via_get == stamped["salesforce.json"], (
        f"GetObject reports expiration {via_get!r}, HeadObject {stamped['salesforce.json']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
