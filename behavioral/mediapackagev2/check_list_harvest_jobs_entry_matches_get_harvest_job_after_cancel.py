"""list-harvest-jobs-entry-matches-get-harvest-job-after-cancel."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-harvest-jobs-entry-matches-get-harvest-job-after-cancel"
GROUP = "representation"
SERVICES = ["mediapackagev2"]

_SHARED = (
    "Arn",
    "ChannelGroupName",
    "ChannelName",
    "CreatedAt",
    "Description",
    "Destination",
    "ETag",
    "ErrorMessage",
    "HarvestJobName",
    "HarvestedManifests",
    "ModifiedAt",
    "OriginEndpointName",
    "ScheduleConfiguration",
    "Status",
)
_TERMINAL = ("CANCELLED", "COMPLETED", "FAILED")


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


def _bucket(ctx, s3) -> str:
    """A tagged destination bucket the MediaPackage service principal of this account may write."""
    name = ctx.unique_name("sim2real-hjdest-").lower().replace("_", "-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region S3 refuses as a LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def empty_and_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"{len(errors)} object(s) could not be deleted: {errors[:2]!r}")
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(
        Bucket=name,
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "HarvesterWrites",
                "Effect": "Allow",
                "Principal": {"Service": "mediapackagev2.amazonaws.com"},
                "Action": ["s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
                "Resource": [f"arn:aws:s3:::{name}", f"arn:aws:s3:::{name}/*"],
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
    )
    return name


def _poll_status(mp, key: dict, want: tuple, budget_s: float) -> dict:
    """GetHarvestJob until its Status is one of ``want``; raises on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = mp.get_harvest_job(**key)
        if got["Status"] in want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"harvest job stayed {got['Status']!r}, never reached {want!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once a harvest job is cancelled, its ListHarvestJobs entry equals GetHarvestJob on every
    member both carry, and both hold the schedule, destination and manifests sent, a CANCELLED
    status and an ETag other than the one CreateHarvestJob returned.
    """
    mp = ctx.client("mediapackagev2")
    s3 = ctx.client("s3")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    budget = max(10.0, min(90.0, left / 4))

    group = ctx.unique_name("sim2real-hjlist-")
    mp.create_channel_group(ChannelGroupName=group, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: mp.delete_channel_group(ChannelGroupName=g),
                  "ResourceNotFoundException")
    )
    channel = ctx.unique_name("sim2real-hjsrc-")
    mp.create_channel(ChannelGroupName=group, ChannelName=channel, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda c=channel: mp.delete_channel(ChannelGroupName=group, ChannelName=c),
                  "ResourceNotFoundException")
    )
    endpoint = ctx.unique_name("sim2real-hjout-")
    ep = mp.create_origin_endpoint(
        ChannelGroupName=group,
        ChannelName=channel,
        OriginEndpointName=endpoint,
        ContainerType="TS",
        StartoverWindowSeconds=3600,
        HlsManifests=[{"ManifestName": "program"}],
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(
            lambda e=endpoint: mp.delete_origin_endpoint(
                ChannelGroupName=group, ChannelName=channel, OriginEndpointName=e
            ),
            "ResourceNotFoundException",
        )
    )
    mp.put_origin_endpoint_policy(
        ChannelGroupName=group,
        ChannelName=channel,
        OriginEndpointName=endpoint,
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "HarvesterReads",
                "Effect": "Allow",
                "Principal": {"Service": "mediapackagev2.amazonaws.com"},
                "Action": ["mediapackagev2:GetObject", "mediapackagev2:HarvestObject"],
                "Resource": ep["Arn"],
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
    )
    bucket = _bucket(ctx, s3)

    # The start must lie in the past; an end in the future keeps the job waiting, not running.
    now = datetime.now(timezone.utc).replace(microsecond=0)
    schedule = {"StartTime": now - timedelta(minutes=2), "EndTime": now + timedelta(minutes=30)}
    job = ctx.unique_name("sim2real-hj-")
    key = {
        "ChannelGroupName": group,
        "ChannelName": channel,
        "OriginEndpointName": endpoint,
        "HarvestJobName": job,
    }
    request = dict(
        key,
        Description="Second-half highlights",
        HarvestedManifests={"HlsManifests": [{"ManifestName": "program"}]},
        ScheduleConfiguration=schedule,
        Destination={"S3Destination": {"BucketName": bucket, "DestinationPath": "highlights/program.m3u8"}},
        Tags={"sim2real": CHECK},
    )
    created = mp.create_harvest_job(**request)
    def cancel_until_terminal(k=dict(key)) -> None:
        if mp.get_harvest_job(**k)["Status"] not in _TERMINAL:
            mp.cancel_harvest_job(**k)
        _poll_status(mp, k, _TERMINAL, 120.0)

    ctx.on_cleanup(_teardown(cancel_until_terminal, "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:mediapackagev2:{re.escape(ctx.region)}:{ctx.account}:channelGroup/"
        rf"{re.escape(group)}/channel/{re.escape(channel)}/originEndpoint/{re.escape(endpoint)}/"
        rf"harvestJob/{re.escape(job)}",
        created["Arn"],
    ), f"CreateHarvestJob returned an Arn of an unexpected form: {created['Arn']!r}"

    mp.cancel_harvest_job(**key)
    _poll_status(mp, key, ("CANCELLED",), budget)

    deadline = time.monotonic() + budget
    while True:
        got = mp.get_harvest_job(**key)
        items = [
            i
            for page in mp.get_paginator("list_harvest_jobs").paginate(
                ChannelGroupName=group, ChannelName=channel, OriginEndpointName=endpoint
            )
            for i in page.get("Items", [])
            if i.get("HarvestJobName") == job
        ]
        got_view = {k: got.get(k) for k in _SHARED}
        item_views = [{k: i.get(k) for k in _SHARED} for i in items]
        if item_views == [got_view]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListHarvestJobs entries {item_views!r} never matched GetHarvestJob {got_view!r}"
            )
        time.sleep(1.0)

    assert got_view["Status"] == "CANCELLED", f"job Status reads {got_view['Status']!r}, expected 'CANCELLED'"
    assert got_view["Arn"] == created["Arn"], "GetHarvestJob Arn differs from the CreateHarvestJob Arn"
    assert got_view["ETag"] != created["ETag"], "the job kept its creation ETag through the cancel"
    assert got_view["Description"] == "Second-half highlights", (
        f"job Description reads {got_view['Description']!r}"
    )
    assert got_view["Destination"] == request["Destination"], (
        f"job Destination reads {got_view['Destination']!r}, expected {request['Destination']!r}"
    )
    manifests = {k: v for k, v in (got_view["HarvestedManifests"] or {}).items() if v}
    assert manifests == request["HarvestedManifests"], (
        f"job HarvestedManifests reads {got_view['HarvestedManifests']!r}, "
        f"expected {request['HarvestedManifests']!r}"
    )
    assert got_view["ScheduleConfiguration"] == schedule, (
        f"job ScheduleConfiguration reads {got_view['ScheduleConfiguration']!r}, expected {schedule!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
