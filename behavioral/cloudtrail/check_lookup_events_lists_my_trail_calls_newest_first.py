"""lookup-events-lists-my-trail-calls-newest-first."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lookup-events-lists-my-trail-calls-newest-first"
GROUP = "lookup-events"
SERVICES = ["cloudtrail"]

# Event history indexes a management event several minutes after the call; the wait ends at
# this cap or the runner's remaining time, whichever is first.
_INDEX_CAP_S = 1200.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})


def _make_bucket(ctx, s3, bucket: str) -> None:
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: (_empty_bucket(s3, bucket), s3.delete_bucket(Bucket=bucket)),
                             "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _grant_trail(s3, bucket: str, partition: str, account: str, region: str, trail: str) -> None:
    trail_arn = f"arn:{partition}:cloudtrail:{region}:{account}:trail/{trail}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "TrailAcl", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:{partition}:s3:::{bucket}",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}}},
            {"Sid": "TrailWrite", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{account}/*",
             "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control",
                                            "aws:SourceArn": trail_arn}}},
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))


def _events_naming(ct, resource: str, start: datetime) -> list:
    """Every event since ``start`` that names ``resource``, in the order LookupEvents returns them,
    two to a page so the order is read across page boundaries."""
    events: list = []
    kwargs = {"StartTime": start, "EndTime": datetime.now(timezone.utc), "MaxResults": 2,
              "LookupAttributes": [{"AttributeKey": "ResourceName", "AttributeValue": resource}]}
    for _ in range(25):
        page = ct.lookup_events(**kwargs)
        events.extend(page["Events"])
        token = page.get("NextToken")
        if not token:
            break
        kwargs["NextToken"] = token
        # fixed-wait: LookupEvents allows two calls per second per account
        time.sleep(0.6)
    return events


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """LookupEvents filtered by this run's trail name, and by its ARN, lists this run's calls on
    that trail newest first across pages, the reverse of the order they were made, and the two
    listings together hold each of CreateTrail, AddTags, RemoveTags and DeleteTrail exactly once.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    trail = ctx.unique_name("sim2real-order-")
    bucket = ctx.unique_name("sim2real-order-logs-").lower()[:63]

    _make_bucket(ctx, s3, bucket)
    _grant_trail(s3, bucket, partition, ctx.account, ctx.region, trail)

    start = datetime.now(timezone.utc) - timedelta(seconds=60)
    created = ct.create_trail(Name=trail, S3BucketName=bucket,
                              TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
    trail_arn = created["TrailARN"]
    assert trail_arn == f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}", (
        f"CreateTrail returned TrailARN of an unexpected form: {trail_arn!r}"
    )

    made = ["CreateTrail"]
    steps = [
        ("AddTags", lambda: ct.add_tags(ResourceId=trail_arn,
                                        TagsList=[{"Key": "order", "Value": "second"}])),
        ("RemoveTags", lambda: ct.remove_tags(ResourceId=trail_arn,
                                              TagsList=[{"Key": "order"}])),
        ("DeleteTrail", lambda: ct.delete_trail(Name=trail)),
    ]
    for name, call in steps:
        # fixed-wait: EventTime has one-second resolution; the gap keeps each call in its own second
        time.sleep(2.5)
        call()
        made.append(name)

    missing = ct.describe_trails(trailNameList=[trail])["trailList"]
    assert missing == [], f"DescribeTrails still lists the deleted trail: {missing!r}"

    def own(events: list) -> list:
        return [e for e in events if trail in e.get("CloudTrailEvent", "")
                and e.get("EventName") in made]

    deadline = time.monotonic() + _budget_s(ctx, _INDEX_CAP_S)
    delay = 2.0
    while True:
        listings = {"name": _events_naming(ct, trail, start),
                    "ARN": _events_naming(ct, trail_arn, start)}
        found = {e["EventId"]: e["EventName"] for got in listings.values() for e in own(got)}
        if set(found.values()) >= set(made) or time.monotonic() > deadline:
            break
        # Indexing takes minutes and LookupEvents allows two calls per second: back off from 2 s.
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)

    assert sorted(found.values()) == sorted(made), (
        f"the trail name and ARN listings hold this run's events {sorted(found.values())!r}; "
        f"expected each of {sorted(made)!r} once"
    )
    for form, got in listings.items():
        ids = [e["EventId"] for e in got]
        assert len(ids) == len(set(ids)), (
            f"the listing by trail {form} repeats an event across pages: {len(ids)} events, "
            f"{len(set(ids))} distinct"
        )
        mine = own(got)
        names = [e["EventName"] for e in mine]
        newest_first = [n for n in reversed(made) if n in names]
        assert names == newest_first, (
            f"the listing by trail {form} returned this run's events as {names!r}; "
            f"newest first is {newest_first!r}"
        )
        own_times = [e["EventTime"] for e in mine]
        assert all(x > y for x, y in zip(own_times, own_times[1:])), (
            f"the listing by trail {form} has this run's EventTimes not strictly descending: "
            f"{own_times!r}"
        )
        times = [e["EventTime"] for e in got]
        assert times == sorted(times, reverse=True), (
            f"the listing by trail {form} returned {len(times)} events not newest first: {times!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
