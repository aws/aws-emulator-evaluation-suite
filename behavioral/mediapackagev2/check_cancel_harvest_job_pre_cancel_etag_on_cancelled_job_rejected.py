"""cancel-harvest-job-pre-cancel-etag-on-cancelled-job-rejected."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-harvest-job-pre-cancel-etag-on-cancelled-job-rejected"
GROUP = "concurrency-control"
SERVICES = ["mediapackagev2"]

_RUNNING = ("QUEUED", "IN_PROGRESS")
_DONE = ("CANCELLED", "COMPLETED", "FAILED")
_STALE_TAG_MESSAGE = (
    "You’ve specified an entity tag with your request that does not match the resource’s"
    " current entity tag. This can occur if the resource has been updated by another request"
    " between the time you retrieved the ETag and when you made your update request"
)


def _etag_shape(tag, which: str) -> None:
    """The model's EntityTag: a str, 1 to 256 characters, none of them whitespace."""
    assert isinstance(tag, str) and re.fullmatch(r"\S{1,256}", tag), (
        f"the {which} ETag breaks the EntityTag shape: {type(tag).__name__}, "
        f"length {len(tag) if isinstance(tag, str) else None}"
    )


def _refusal_of(call) -> tuple[str, str, str]:
    """Code, message and ConflictExceptionType of the refusal ``call`` raises; success fails."""
    try:
        answer = call()
    except ClientError as err:
        body = err.response["Error"]
        kind = err.response.get("ConflictExceptionType", "")
        return body["Code"], body.get("Message", ""), kind
    raise AssertionError(f"the request succeeded where a refusal was expected: {answer!r}")


def _teardown(undo, *not_found: str):
    """Cleanup running ``undo``; only the resource's own not-found codes count as gone."""

    def _undo() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in not_found:
                raise

    return _undo


def _until_status(ctx, mp, where: dict, job: str, wanted: tuple, cap_s: float = 120.0) -> dict:
    """Read the harvest job every 2 s until its Status is in ``wanted``; fail at the cap."""
    left = ctx.time_left()
    cap_s = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    stop = time.monotonic() + cap_s
    while True:
        seen = mp.get_harvest_job(HarvestJobName=job, **where)
        if seen["Status"] in wanted:
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"harvest job remained {seen['Status']!r}, expected one of {wanted!r}")
        time.sleep(2)


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": item["Key"]} for item in page.get("Contents", [])]
        if batch:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch}).get("Errors", [])
            if failed:
                raise AssertionError(f"could not remove {len(failed)} object(s): {failed[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _end_job(ctx, mp, where: dict, job: str) -> None:
    """Cancel the job if it is still running and wait for an end state before parents go."""
    if mp.get_harvest_job(HarvestJobName=job, **where)["Status"] in _RUNNING:
        mp.cancel_harvest_job(HarvestJobName=job, **where)
    _until_status(ctx, mp, where, job, _DONE, cap_s=40.0)


def _service_policy(sid: str, actions: list, resource, account: str) -> str:
    """A grant to the MediaPackage v2 service principal, scoped to this account."""
    statement = {
        "Sid": sid,
        "Effect": "Allow",
        "Principal": {"Service": "mediapackagev2.amazonaws.com"},
        "Action": actions,
        "Resource": resource,
        "Condition": {"StringEquals": {"aws:SourceAccount": account}},
    }
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cancelling a job changes its ETag: a repeat cancel of the cancelled job carrying the
    pre-cancel ETag is refused with ConflictException, while the post-cancel ETag is accepted.

    Reference: https://docs.aws.amazon.com/mediapackage/latest/APIReference/API_CancelHarvestJob.html
    Reference: https://docs.aws.amazon.com/mediapackage/latest/userguide/live-to-vod.html
    """
    mp = ctx.client("mediapackagev2")
    s3 = ctx.client("s3")
    labels = {"sim2real": CHECK}
    group = ctx.unique_name("sim2real-pce-group-")
    channel = ctx.unique_name("sim2real-pce-chan-")
    endpoint = ctx.unique_name("sim2real-pce-origin-")
    bucket = ctx.unique_name("sim2real-pce-vod-").lower()

    make = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        make["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**make)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=_service_policy(
            "AssetWrite",
            ["s3:GetBucketLocation", "s3:PutObject", "s3:ListBucket"],
            [f"arn:aws:s3:::{bucket}/*", f"arn:aws:s3:::{bucket}"],
            ctx.account,
        ),
    )

    mp.create_channel_group(ChannelGroupName=group, Tags=labels)
    ctx.on_cleanup(
        _teardown(lambda: mp.delete_channel_group(ChannelGroupName=group), "ResourceNotFoundException")
    )
    mp.create_channel(ChannelGroupName=group, ChannelName=channel, Tags=labels)
    ctx.on_cleanup(
        _teardown(
            lambda: mp.delete_channel(ChannelGroupName=group, ChannelName=channel),
            "ResourceNotFoundException",
        )
    )
    where = {"ChannelGroupName": group, "ChannelName": channel, "OriginEndpointName": endpoint}
    created = mp.create_origin_endpoint(
        ContainerType="TS",
        HlsManifests=[{"ManifestName": "feed"}],
        StartoverWindowSeconds=5400,
        Tags=labels,
        **where,
    )
    ctx.on_cleanup(_teardown(lambda: mp.delete_origin_endpoint(**where), "ResourceNotFoundException"))
    expected_arn = (
        rf"arn:[^:]+:mediapackagev2:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
        rf"channelGroup/{re.escape(group)}/channel/{re.escape(channel)}/originEndpoint/{re.escape(endpoint)}"
    )
    assert re.fullmatch(expected_arn, created["Arn"]), (
        "the origin endpoint Arn does not carry this Region, account and the names sent"
    )
    mp.put_origin_endpoint_policy(
        Policy=_service_policy(
            "AssetRead", ["mediapackagev2:HarvestObject", "mediapackagev2:GetObject"], created["Arn"], ctx.account
        ),
        **where,
    )

    job = ctx.unique_name("sim2real-pce-job-")
    opens = datetime.now(timezone.utc) - timedelta(minutes=2)
    # A window that ends in the future keeps the job open until the check cancels it.
    mp.create_harvest_job(
        HarvestJobName=job,
        HarvestedManifests={"HlsManifests": [{"ManifestName": "feed"}]},
        ScheduleConfiguration={"StartTime": opens, "EndTime": opens + timedelta(minutes=40)},
        Destination={"S3Destination": {"BucketName": bucket, "DestinationPath": "replay/feed.m3u8"}},
        Tags=labels,
        **where,
    )
    ctx.on_cleanup(lambda: _end_job(ctx, mp, where, job))

    before = mp.get_harvest_job(HarvestJobName=job, **where)
    first_tag = before.get("ETag")
    _etag_shape(first_tag, "pre-cancel")
    assert before["Status"] in _RUNNING, f"new harvest job Status is {before['Status']!r}"

    mp.cancel_harvest_job(HarvestJobName=job, ETag=first_tag, **where)
    cancelled = _until_status(ctx, mp, where, job, _DONE)
    assert cancelled["Status"] == "CANCELLED", f"cancel ended the job as {cancelled['Status']!r}"
    second_tag = cancelled.get("ETag")
    _etag_shape(second_tag, "post-cancel")
    assert second_tag != first_tag, "cancelling the job left its ETag unchanged"

    got = _refusal_of(lambda: mp.cancel_harvest_job(HarvestJobName=job, ETag=first_tag, **where))
    assert got == ("ConflictException", _STALE_TAG_MESSAGE, "CONFLICTING_OPERATION"), (
        f"repeat cancel with the pre-cancel ETag answered {got!r}"
    )

    held = mp.get_harvest_job(HarvestJobName=job, **where)
    assert (held["Status"], held["ETag"]) == ("CANCELLED", second_tag), (
        f"the refused repeat cancel left the job at {(held['Status'], held['ETag'] == second_tag)!r}"
    )

    mp.cancel_harvest_job(HarvestJobName=job, ETag=second_tag, **where)
    final = mp.get_harvest_job(HarvestJobName=job, **where)
    assert final["Status"] == "CANCELLED", (
        f"a repeat cancel with the current ETag moved the job to {final['Status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
