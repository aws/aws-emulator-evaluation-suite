"""lookup-events-every-management-attribute-key-finds-my-create-trail."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lookup-events-every-management-attribute-key-finds-my-create-trail"
GROUP = "data-plane"
SERVICES = ["cloudtrail"]

# Event history can take many minutes to list a call.
_HISTORY_WAIT_S = 900.0
# LookupEvents serves two requests a second per account, so polling backs off.
_FIRST_PAUSE_S = 2.0
_MAX_PAUSE_S = 15.0
_TRAIL_TYPE = "AWS::CloudTrail::Trail"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    """Remove any object versions, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        victims = [
            {"Key": o["Key"], "VersionId": o["VersionId"]}
            for o in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if victims:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": victims}).get("Errors")
            if failed:
                raise AssertionError(f"could not empty the bucket: {failed[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _trail_bucket(ctx, s3) -> str:
    """The check's own bucket, with the policy CreateTrail requires for delivery."""
    name = ctx.unique_name("sim2real-ct-allkeys-").lower()
    request = {"Bucket": name}
    if ctx.region != "us-east-1":  # us-east-1 refuses an explicit LocationConstraint
        request["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**request)
    ctx.on_cleanup(_teardown(lambda b=name: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "TrailAclCheck",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:aws:s3:::{name}",
            },
            {
                "Sid": "TrailWrite",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{name}/AWSLogs/{ctx.account}/*",
                "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}},
            },
        ],
    }
    s3.put_bucket_policy(Bucket=name, Policy=json.dumps(policy))
    return name


def _create_record(ct, since, request_id, deadline) -> dict:
    """This run's CreateTrail event, found by request id once event history lists it."""
    attrs = [{"AttributeKey": "EventName", "AttributeValue": "CreateTrail"}]
    pause = _FIRST_PAUSE_S
    while True:
        for page in ct.get_paginator("lookup_events").paginate(
            StartTime=since, LookupAttributes=attrs
        ):
            for ev in page["Events"]:
                if json.loads(ev["CloudTrailEvent"]).get("requestID") == request_id:
                    return ev
        if time.monotonic() > deadline:
            raise AssertionError("event history never listed this run's CreateTrail by request id")
        time.sleep(pause)
        pause = min(pause * 2, _MAX_PAUSE_S)


def _listed_by(ct, key, value, start, end, wanted, deadline) -> list:
    """Events one lookup returns, re-read until ``wanted`` is among them: each index fills alone."""
    pause = _FIRST_PAUSE_S
    while True:
        events = []
        for page in ct.get_paginator("lookup_events").paginate(
            StartTime=start,
            EndTime=end,
            LookupAttributes=[{"AttributeKey": key, "AttributeValue": value}],
        ):
            events.extend(page["Events"])
        if any(ev["EventId"] == wanted for ev in events) or time.monotonic() > deadline:
            return events
        time.sleep(pause)
        pause = min(pause * 2, _MAX_PAUSE_S)


def _satisfies(ev, key: str, value: str) -> bool:
    """Whether a returned event carries ``value`` in the member ``key`` filters on."""
    if key == "ResourceName":
        return any(r.get("ResourceName") == value for r in ev.get("Resources", []))
    if key == "ResourceType":
        return any(r.get("ResourceType") == value for r in ev.get("Resources", []))
    return ev.get(key) == value


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each of the eight management lookup keys, given this run's CreateTrail values, returns that
    one record, and every event a key returns carries the value it filtered on.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    since = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) - datetime.timedelta(
        seconds=30
    )
    bucket = _trail_bucket(ctx, s3)
    trail = ctx.unique_name("sim2real-ct-allkeys-")
    made = ct.create_trail(
        Name=trail, S3BucketName=bucket, TagsList=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda n=trail: ct.delete_trail(Name=n), "TrailNotFoundException"))
    trail_arn = made["TrailARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:cloudtrail:{re.escape(ctx.region)}:{ctx.account}:trail/{re.escape(trail)}",
        trail_arn,
    ), "CreateTrail answered a TrailARN not naming this trail in this account and Region"
    request_id = made["ResponseMetadata"]["RequestId"]

    left = ctx.time_left()
    budget = _HISTORY_WAIT_S if left is None else max(5.0, min(_HISTORY_WAIT_S, left - 120.0))
    deadline = time.monotonic() + budget
    own = _create_record(ct, since, request_id, deadline)
    assert own["ReadOnly"] == "false", f"CreateTrail is listed with ReadOnly={own['ReadOnly']!r}"
    assert _UUID.fullmatch(own["EventId"]), (
        f"EventId is not a lower-case UUID ({len(own['EventId'])} characters)"
    )
    for member in ("AccessKeyId", "Username"):
        assert isinstance(own.get(member), str) and own[member], f"{member} is empty or absent"

    lookups = {
        "AccessKeyId": own["AccessKeyId"],
        "EventId": own["EventId"],
        "EventName": "CreateTrail",
        "EventSource": "cloudtrail.amazonaws.com",
        "ReadOnly": "false",
        "ResourceName": trail_arn,
        "ResourceType": _TRAIL_TYPE,
        "Username": own["Username"],
    }
    start = own["EventTime"]
    end = start + datetime.timedelta(seconds=1)
    for key, value in sorted(lookups.items()):
        events = _listed_by(ct, key, value, start, end, own["EventId"], deadline)
        ids = [ev["EventId"] for ev in events]
        assert ids.count(own["EventId"]) == 1, (
            f"AttributeKey={key!r} listed this run's CreateTrail {ids.count(own['EventId'])} "
            f"times among {len(ids)} events"
        )
        strays = [ev["EventName"] for ev in events if not _satisfies(ev, key, value)]
        assert strays == [], (
            f"AttributeKey={key!r} returned {len(strays)} events lacking the value: {strays[:5]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
