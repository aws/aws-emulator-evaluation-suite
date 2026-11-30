"""cancel-harvest-job-stale-etag-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-harvest-job-stale-etag-rejected"
GROUP = "concurrency-control"
SERVICES = ["mediapackagev2"]

_OPEN = ("QUEUED", "IN_PROGRESS")
_TERMINAL = ("CANCELLED", "COMPLETED", "FAILED")
_ETAG_MISMATCH = (
    "You’ve specified an entity tag with your request that does not match the resource’s"
    " current entity tag. This can occur if the resource has been updated by another request"
    " between the time you retrieved the ETag and when you made your update request"
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo, *codes: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _await_status(ctx, mp, ids: dict, name: str, accept: tuple, budget_s: float = 120.0) -> dict:
    """Poll GetHarvestJob until its Status is one of ``accept``; raise when the budget runs out."""
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, max(left - 30.0, 5.0))
    deadline = time.monotonic() + budget_s
    while True:
        job = mp.get_harvest_job(HarvestJobName=name, **ids)
        if job["Status"] in accept:
            return job
        if time.monotonic() >= deadline:
            raise AssertionError(f"harvest job stayed {job['Status']!r}, never one of {accept!r}")
        time.sleep(2)


def _drain_and_drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors", [])
            if errors:
                raise AssertionError(f"{len(errors)} object(s) could not be deleted: {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _cancelled_names(mp, group: str, channel: str) -> list:
    pages = mp.get_paginator("list_harvest_jobs").paginate(
        ChannelGroupName=group, ChannelName=channel, Status="CANCELLED"
    )
    return [j["HarvestJobName"] for page in pages for j in page.get("Items", [])]


def _settle_job(ctx, mp, ids: dict, name: str) -> None:
    """Leave the job terminal before its endpoint and bucket go, cancelling it if still open."""
    if mp.get_harvest_job(HarvestJobName=name, **ids)["Status"] in _OPEN:
        mp.cancel_harvest_job(HarvestJobName=name, **ids)
    _await_status(ctx, mp, ids, name, _TERMINAL, budget_s=40.0)


def _service_grant(principal_actions: list, resources, account: str, sid: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": sid,
                    "Effect": "Allow",
                    "Principal": {"Service": "mediapackagev2.amazonaws.com"},
                    "Action": principal_actions,
                    "Resource": resources,
                    "Condition": {"StringEquals": {"aws:SourceAccount": account}},
                }
            ],
        }
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CancelHarvestJob with an ETag other than the job's current one is refused with
    ConflictException and leaves the job uncancelled with its ETag intact; the current ETag cancels it.

    Reference: https://docs.aws.amazon.com/mediapackage/latest/APIReference/API_CancelHarvestJob.html
    """
    mp = ctx.client("mediapackagev2")
    s3 = ctx.client("s3")
    label = {"sim2real": CHECK}
    group = ctx.unique_name("sim2real-etg-grp-")
    channel = ctx.unique_name("sim2real-etg-chn-")
    endpoint = ctx.unique_name("sim2real-etg-ep-")
    bucket = ctx.unique_name("sim2real-etg-vod-").lower()

    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_gone_ok(lambda: _drain_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=_service_grant(
            ["s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
            [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            ctx.account,
            "HarvestOutput",
        ),
    )

    mp.create_channel_group(ChannelGroupName=group, Tags=label)
    ctx.on_cleanup(
        _gone_ok(lambda: mp.delete_channel_group(ChannelGroupName=group), "ResourceNotFoundException")
    )
    mp.create_channel(ChannelGroupName=group, ChannelName=channel, Tags=label)
    ctx.on_cleanup(
        _gone_ok(
            lambda: mp.delete_channel(ChannelGroupName=group, ChannelName=channel),
            "ResourceNotFoundException",
        )
    )
    ids = {"ChannelGroupName": group, "ChannelName": channel, "OriginEndpointName": endpoint}
    origin = mp.create_origin_endpoint(
        ContainerType="TS",
        HlsManifests=[{"ManifestName": "live"}],
        StartoverWindowSeconds=3600,
        Tags=label,
        **ids,
    )
    ctx.on_cleanup(_gone_ok(lambda: mp.delete_origin_endpoint(**ids), "ResourceNotFoundException"))
    mp.put_origin_endpoint_policy(
        Policy=_service_grant(
            ["mediapackagev2:GetObject", "mediapackagev2:HarvestObject"],
            origin["Arn"],
            ctx.account,
            "HarvestInput",
        ),
        **ids,
    )

    job = ctx.unique_name("sim2real-etg-job-")
    now = datetime.now(timezone.utc)
    # The window starts in the past and ends in the future, so the job is still open when cancelled.
    mp.create_harvest_job(
        HarvestJobName=job,
        HarvestedManifests={"HlsManifests": [{"ManifestName": "live"}]},
        ScheduleConfiguration={"StartTime": now - timedelta(minutes=2), "EndTime": now + timedelta(minutes=20)},
        Destination={"S3Destination": {"BucketName": bucket, "DestinationPath": "clip/live.m3u8"}},
        Tags=label,
        **ids,
    )
    ctx.on_cleanup(lambda: _settle_job(ctx, mp, ids, job))

    current = mp.get_harvest_job(HarvestJobName=job, **ids)
    etag = current.get("ETag")
    assert etag, f"GetHarvestJob returned no ETag for an open job: {sorted(current)!r}"
    stale = f"{etag}x"

    got = _refusal(lambda: mp.cancel_harvest_job(HarvestJobName=job, ETag=stale, **ids))
    assert got == ("ConflictException", _ETAG_MISMATCH), f"cancel with a stale ETag answered {got!r}"

    held = mp.get_harvest_job(HarvestJobName=job, **ids)
    assert held["Status"] != "CANCELLED", "the refused cancel still cancelled the job"
    assert held["ETag"] == etag, "the refused cancel changed the job's ETag"

    mp.cancel_harvest_job(HarvestJobName=job, ETag=etag, **ids)
    final = _await_status(ctx, mp, ids, job, _TERMINAL)
    assert final["Status"] == "CANCELLED", (
        f"cancel with the current ETag left the job {final['Status']!r}, expected 'CANCELLED'"
    )
    # The listing may trail the job's own read; poll it until it converges.
    deadline = time.monotonic() + 60
    while True:
        listed = _cancelled_names(mp, group, channel)
        if listed == [job] or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert listed == [job], f"ListHarvestJobs(Status=CANCELLED) on the channel named {listed!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
