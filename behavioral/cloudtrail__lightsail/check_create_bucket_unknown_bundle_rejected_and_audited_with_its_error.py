"""create-bucket-unknown-bundle-rejected-and-audited-with-its-error."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-bucket-unknown-bundle-rejected-and-audited-with-its-error"
GROUP = "observability"
SERVICES = ["cloudtrail", "lightsail"]

# CloudTrail documents event history delivery as about 5 minutes on average, not as a bound.
_TRAIL_DELIVERY_BUDGET_S = 900.0
_SETTLE_BUDGET_S = 180.0
_PAUSE_S = 2.0
_SOURCE = "lightsail.amazonaws.com"
_NO_SUCH_BUNDLE = "sim2real_no_such_bundle_9_9"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drop_bucket(ls, bucket: str) -> None:
    """Force-delete the bucket once it is idle; a bucket that reads as gone is done."""
    pause = 1.0
    for attempt in range(8):
        try:
            ls.get_buckets(bucketName=bucket)
            ls.delete_bucket(bucketName=bucket, forceDelete=True)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            still_settling = "conflicting conditional" in exc.response["Error"]["Message"]
            if not still_settling or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)


def _create_calls(ct, since, bucket: str) -> list[dict]:
    """CloudTrail's CreateBucket records since ``since`` that name ``bucket``."""
    try:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "CreateBucket"}],
            StartTime=since,
        )
        records = [json.loads(e["CloudTrailEvent"]) for p in pages for e in p["Events"]]
    except ClientError as exc:
        # LookupEvents allows two calls a second per account; a throttled read saw nothing new.
        if exc.response["Error"]["Code"] != "ThrottlingException":
            raise
        return []
    return [r for r in records
            if r["eventSource"] == _SOURCE
            and (r.get("requestParameters") or {}).get("bucketName") == bucket]


@tags("axis:rejection", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBucket naming a bundle Lightsail does not offer is refused and creates nothing, and
    CloudTrail audits the refusal with its code beside the same call's later success.
    """
    ls, ct = ctx.client("lightsail"), ctx.client("cloudtrail")
    bucket = ctx.unique_name("sim2real-ct-bad-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    offered = [b for b in ls.get_bucket_bundles()["bundles"] if b.get("isActive")]
    assert offered, "GetBucketBundles listed no active bundle"
    bundle = min(offered, key=lambda b: b["price"])["bundleId"]
    assert _NO_SUCH_BUNDLE not in {b["bundleId"] for b in offered}, "the unknown bundle is offered"

    ctx.on_cleanup(lambda: _drop_bucket(ls, bucket))
    got = _refusal(lambda: ls.create_bucket(
        bucketName=bucket, bundleId=_NO_SUCH_BUNDLE, tags=[{"key": "sim2real", "value": CHECK}]
    ))
    assert got == ("InvalidInputException", f"The bundle id {_NO_SUCH_BUNDLE} you provided is not valid."), (
        f"CreateBucket with an unknown bundle answered {got!r}"
    )
    absent = _refusal(lambda: ls.get_buckets(bucketName=bucket))
    assert absent == ("NotFoundException", f"Requested resource not found: {{{bucket}}}"), (
        f"the refused bucket read back as {absent!r}"
    )

    # The legal neighbour: the identical call with an offered bundle succeeds.
    made = ls.create_bucket(
        bucketName=bucket, bundleId=bundle, tags=[{"key": "sim2real", "value": CHECK}]
    )["bucket"]
    assert made["name"] == bucket, f"CreateBucket answered bucket {made['name']!r}"
    deadline = time.monotonic() + _SETTLE_BUDGET_S
    while True:
        found = ls.get_buckets(bucketName=bucket)["buckets"]
        if found and found[0]["bundleId"] == bundle and found[0]["state"]["code"] == "OK":
            break
        assert time.monotonic() < deadline, f"the control bucket read as {found!r}"
        time.sleep(_PAUSE_S)

    deadline = time.monotonic() + _TRAIL_DELIVERY_BUDGET_S
    calls = _create_calls(ct, since, bucket)
    while len(calls) < 2:
        assert time.monotonic() < deadline, (
            f"after {_TRAIL_DELIVERY_BUDGET_S:.0f} s CloudTrail held {len(calls)} of the 2 "
            f"CreateBucket calls naming the bucket"
        )
        time.sleep(_PAUSE_S)
        calls = _create_calls(ct, since, bucket)

    assert len(calls) == 2, f"CloudTrail held {len(calls)} CreateBucket calls, expected 2"
    by_bundle = {r["requestParameters"].get("bundleId"): r for r in calls}
    assert set(by_bundle) == {_NO_SUCH_BUNDLE, bundle}, f"audited bundles {sorted(by_bundle)!r}"
    refused, accepted = by_bundle[_NO_SUCH_BUNDLE], by_bundle[bundle]
    assert (refused.get("errorCode"), refused["readOnly"]) == ("InvalidInputException", False), (
        f"the refused call was audited with (errorCode, readOnly) "
        f"{(refused.get('errorCode'), refused['readOnly'])!r}"
    )
    assert refused.get("errorMessage") == got[1], (
        f"the refused call was audited with message {refused.get('errorMessage')!r}"
    )
    assert refused.get("responseElements") is None, (
        f"the refused call was audited with a response {refused['responseElements']!r}"
    )
    assert "errorCode" not in accepted, f"the control was audited as {accepted['errorCode']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
