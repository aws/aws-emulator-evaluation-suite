"""lookup-events-leaves-resource-type-null-for-an-add-tags-record-but-types-create-trail."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lookup-events-leaves-resource-type-null-for-an-add-tags-record-but-types-create-trail"
GROUP = "data-plane"
SERVICES = ["cloudtrail"]

_TRAIL_TYPE = "AWS::CloudTrail::Trail"
_BUCKET_TYPE = "AWS::S3::Bucket"
# Event history lists a call several minutes after it is made.
_HISTORY_BUDGET_S = 1080.0
# LookupEvents allows two requests a second per account, so the poll backs off to a slow pace.
_POLL_FIRST_S = 2.0
_POLL_CAP_S = 15.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_bucket(s3, bucket: str) -> None:
    """Delete every object version left in the bucket, then the bucket itself."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
            if errors:
                raise AssertionError(f"objects survived the bucket purge: {errors[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _log_bucket(ctx, s3) -> str:
    """A bucket of the check's own whose policy lets CloudTrail write this account's logs."""
    bucket = ctx.unique_name("sim2real-ct-restype-").lower()
    params = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    grants = [
        {
            "Sid": "ReadAclForTrail",
            "Effect": "Allow",
            "Principal": {"Service": "cloudtrail.amazonaws.com"},
            "Action": "s3:GetBucketAcl",
            "Resource": f"arn:aws:s3:::{bucket}",
        },
        {
            "Sid": "PutLogsForTrail",
            "Effect": "Allow",
            "Principal": {"Service": "cloudtrail.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
            "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}},
        },
    ]
    s3.put_bucket_policy(
        Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": grants})
    )
    return bucket


def _history(ct, start, attribute: str, value: str) -> dict:
    """Every event since ``start`` matching one lookup attribute, keyed by its record's requestID."""
    found = {}
    pages = ct.get_paginator("lookup_events").paginate(
        StartTime=start, LookupAttributes=[{"AttributeKey": attribute, "AttributeValue": value}]
    )
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            found[record.get("requestID")] = (event, record)
    return found


def _resources(event) -> set:
    """The (ResourceType, ResourceName) pairs LookupEvents lists, None where a type is null."""
    return {(r.get("ResourceType"), r.get("ResourceName")) for r in event.get("Resources", [])}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Event history types a CreateTrail record's trail and bucket, while an AddTags record on
    the same trail names its ARN with a null ResourceType, so a ResourceType lookup omits it.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_Resource.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    start = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) - datetime.timedelta(
        seconds=30
    )
    bucket = _log_bucket(ctx, s3)
    trail = ctx.unique_name("sim2real-ct-restype-")
    created = ct.create_trail(Name=trail, S3BucketName=bucket)
    ctx.on_cleanup(_teardown(lambda n=trail: ct.delete_trail(Name=n), "TrailNotFoundException"))
    arn = created["TrailARN"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudtrail:{re.escape(ctx.region)}:{ctx.account}:trail/{re.escape(trail)}",
        arn,
    ), f"CreateTrail returned a TrailARN of an unexpected form: {arn!r}"
    create_rid = created["ResponseMetadata"]["RequestId"]
    tag_rid = ct.add_tags(ResourceId=arn, TagsList=[{"Key": "sim2real", "Value": CHECK}])[
        "ResponseMetadata"
    ]["RequestId"]
    # A typed read made after AddTags: once the ResourceType index lists it, AddTags is due too.
    status_rid = ct.get_trail_status(Name=trail)["ResponseMetadata"]["RequestId"]

    left = ctx.time_left()
    budget = _HISTORY_BUDGET_S if left is None else max(5.0, min(_HISTORY_BUDGET_S, left - 60.0))
    deadline = time.monotonic() + budget
    pause = _POLL_FIRST_S
    while True:
        by_name = _history(ct, start, "ResourceName", arn)
        if create_rid in by_name and tag_rid in by_name:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget:.0f}s a ResourceName lookup of the trail ARN held CreateTrail="
                f"{create_rid in by_name}, AddTags={tag_rid in by_name} among {len(by_name)} events"
            )
        time.sleep(pause)
        pause = min(pause * 2, _POLL_CAP_S)

    create_event, create_record = by_name[create_rid]
    tag_event, tag_record = by_name[tag_rid]
    assert (create_event["EventName"], tag_event["EventName"]) == ("CreateTrail", "AddTags"), (
        f"the request ids resolved to {create_event['EventName']!r} and {tag_event['EventName']!r}"
    )

    want_create = {(_TRAIL_TYPE, trail), (_TRAIL_TYPE, arn), (_BUCKET_TYPE, bucket)}
    assert _resources(create_event) == want_create, (
        f"CreateTrail listed resources {sorted(_resources(create_event), key=str)!r}, "
        f"expected the trail by name and ARN and the bucket, all typed"
    )
    assert _resources(tag_event) == {(None, arn)}, (
        f"AddTags listed resources {sorted(_resources(tag_event), key=str)!r}, expected only "
        f"the trail ARN with no ResourceType"
    )
    assert tag_record.get("resources") is None, (
        f"the AddTags record carries a resources array: {tag_record.get('resources')!r}"
    )

    # The ResourceType index holds only typed entries: CreateTrail and the later GetTrailStatus
    # are listed, the AddTags made between them is not.
    pause = _POLL_FIRST_S
    while True:
        by_type = _history(ct, start, "ResourceType", _TRAIL_TYPE)
        if create_rid in by_type and status_rid in by_type:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"a ResourceType lookup for {_TRAIL_TYPE} never listed both CreateTrail="
                f"{create_rid in by_type} and GetTrailStatus={status_rid in by_type}"
            )
        time.sleep(pause)
        pause = min(pause * 2, _POLL_CAP_S)
    assert tag_rid not in by_type, (
        f"a ResourceType lookup for {_TRAIL_TYPE} lists this run's AddTags, whose type is null"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
