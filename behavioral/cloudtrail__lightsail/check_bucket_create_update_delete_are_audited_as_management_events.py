"""bucket-create-update-delete-are-audited-as-management-events."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-create-update-delete-are-audited-as-management-events"
GROUP = "observability"
SERVICES = ["cloudtrail", "lightsail"]

# CloudTrail documents event history delivery as about 5 minutes on average, not as a bound.
_TRAIL_DELIVERY_BUDGET_S = 900.0
_SETTLE_BUDGET_S = 180.0
_PAUSE_S = 2.0
_SOURCE = "lightsail.amazonaws.com"
_MUTATIONS = ("CreateBucket", "UpdateBucket", "DeleteBucket")
# CloudTrail stamps eventTime to the second; a longer gap keeps a read's place between calls visible.
_STEP_GAP_S = 1.5


def _busy(exc: ClientError) -> bool:
    """Whether Lightsail refused the call only because the bucket is still settling."""
    return "conflicting conditional operation" in exc.response["Error"].get("Message", "")


def _settled(ls, bucket: str) -> dict:
    """The bucket once its state is OK."""
    deadline = time.monotonic() + _SETTLE_BUDGET_S
    while True:
        found = ls.get_buckets(bucketName=bucket)["buckets"][0]
        if found["state"]["code"] == "OK":
            return found
        assert time.monotonic() < deadline, f"bucket state stayed {found['state']!r}"
        time.sleep(_PAUSE_S)


def _call_when_idle(fn) -> None:
    """Run ``fn``, waiting out the bucket's own in-progress operation with bounded backoff."""
    pause = 1.0
    for attempt in range(8):
        try:
            fn()
            return
        except ClientError as exc:
            if not _busy(exc) or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)


def _delete_bucket(ls, bucket: str) -> None:
    """Force-delete the bucket unless it already reads as gone (a delete in progress included)."""
    try:
        ls.get_buckets(bucketName=bucket)
        _call_when_idle(lambda: ls.delete_bucket(bucketName=bucket, forceDelete=True))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _smallest_bundle(ls) -> str:
    """The id of the cheapest bucket bundle Lightsail offers for new buckets."""
    bundles = [b for b in ls.get_bucket_bundles()["bundles"] if b.get("isActive")]
    assert bundles, "GetBucketBundles listed no active bundle"
    return min(bundles, key=lambda b: b["price"])["bundleId"]


def _stamp(record: dict) -> datetime.datetime:
    """The record's eventTime as an aware datetime."""
    return datetime.datetime.fromisoformat(record["eventTime"].replace("Z", "+00:00"))


def _audited(ct, since, bucket: str) -> dict[str, list[dict]]:
    """Lightsail events since ``since`` whose request names ``bucket``, by event name."""
    seen: dict[str, list[dict]] = {}
    try:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": _SOURCE}],
            StartTime=since,
        )
        for page in pages:
            for event in page["Events"]:
                record = json.loads(event["CloudTrailEvent"])
                if (record.get("requestParameters") or {}).get("bucketName") == bucket:
                    seen.setdefault(record["eventName"], []).append(record)
    except ClientError as exc:
        # LookupEvents allows two calls a second per account; a throttled read saw nothing new.
        if exc.response["Error"]["Code"] != "ThrottlingException":
            raise
    return seen


@tags(
    "axis:happy-path",
    "concern:eventing",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Creating, versioning and deleting a Lightsail bucket each leave a write management event
    naming the bucket and the request; every read of it is audited as read-only, and a
    successful one falls between the create and the delete.
    """
    ls, ct = ctx.client("lightsail"), ctx.client("cloudtrail")
    bucket = ctx.unique_name("sim2real-ct-bkt-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    bundle = _smallest_bundle(ls)

    ls.create_bucket(
        bucketName=bucket, bundleId=bundle, tags=[{"key": "sim2real", "value": CHECK}]
    )
    ctx.on_cleanup(lambda: _delete_bucket(ls, bucket))
    time.sleep(_STEP_GAP_S)
    assert _settled(ls, bucket)["objectVersioning"] == "NeverEnabled", "versioning began enabled"
    _call_when_idle(lambda: ls.update_bucket(bucketName=bucket, versioning="Enabled"))
    after = _settled(ls, bucket)["objectVersioning"]
    assert after == "Enabled", f"bucket versioning read {after!r} after enabling it"

    time.sleep(_STEP_GAP_S)
    _call_when_idle(lambda: ls.delete_bucket(bucketName=bucket))
    deadline = time.monotonic() + _SETTLE_BUDGET_S
    while True:
        try:
            left = ls.get_buckets(bucketName=bucket)["buckets"]
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            assert got == ("NotFoundException", f"Requested resource not found: {{{bucket}}}"), (
                f"reading the deleted bucket answered {got!r}"
            )
            break
        assert time.monotonic() < deadline, f"the deleted bucket still reads as {left!r}"
        time.sleep(_PAUSE_S)

    wanted = set(_MUTATIONS) | {"GetBuckets"}
    deadline = time.monotonic() + _TRAIL_DELIVERY_BUDGET_S
    seen = _audited(ct, since, bucket)
    while not wanted <= {n for n, rs in seen.items() if any("errorCode" not in r for r in rs)}:
        assert time.monotonic() < deadline, (
            f"after {_TRAIL_DELIVERY_BUDGET_S:.0f} s CloudTrail held only {sorted(seen)} "
            f"of {sorted(wanted)} for the bucket"
        )
        time.sleep(_PAUSE_S)
        seen = _audited(ct, since, bucket)

    for name in _MUTATIONS:
        done = [r for r in seen[name] if r.get("errorCode") is None]
        assert len(done) == 1, f"{name} was audited as succeeding {len(done)} times, expected once"
        record = done[0]
        facts = (record["eventSource"], record["eventType"], record["readOnly"],
                 record["awsRegion"], record["recipientAccountId"], record.get("errorCode"))
        assert facts == (_SOURCE, "AwsApiCall", False, ctx.region, ctx.account, None), (
            f"{name} audited as (source, type, readOnly, region, own account, errorCode) "
            f"{facts[:3] + (facts[3], facts[4] == ctx.account, facts[5])!r}"
        )
    done = {n: next(r for r in seen[n] if r.get("errorCode") is None) for n in _MUTATIONS}
    created = done["CreateBucket"]["requestParameters"]
    assert created.get("bundleId") == bundle, f"CreateBucket audited request {created!r}"
    updated = next(r for r in seen["UpdateBucket"] if r.get("errorCode") is None)
    updated = updated["requestParameters"]
    assert updated.get("versioning") == "Enabled", f"UpdateBucket audited request {updated!r}"
    flags = [r["readOnly"] for r in seen["GetBuckets"]]
    assert all(f is True for f in flags), f"GetBuckets audited with readOnly {flags!r}"
    opened, closed = _stamp(done["CreateBucket"]), _stamp(done["DeleteBucket"])
    between = [r for r in seen["GetBuckets"]
               if r.get("errorCode") is None and opened < _stamp(r) < closed]
    assert between, (
        f"no successful GetBuckets record lies between CreateBucket at {opened.isoformat()} and "
        f"DeleteBucket at {closed.isoformat()}: {sorted(_stamp(r).isoformat() for r in seen['GetBuckets'])}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
