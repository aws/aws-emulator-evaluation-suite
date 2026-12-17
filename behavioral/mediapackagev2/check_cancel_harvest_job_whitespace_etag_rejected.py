"""cancel-harvest-job-whitespace-etag-rejected."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-harvest-job-whitespace-etag-rejected"
GROUP = "validation"
SERVICES = ["mediapackagev2"]

_LIVE_STATES = ("QUEUED", "IN_PROGRESS")
_END_STATES = ("CANCELLED", "COMPLETED", "FAILED")
_ETAG_PATTERN_MESSAGE = (
    "Validation error encountered at request.eTag: Member must not contain any whitespace."
    " Check the value you specified in your request and then try again"
)


def _assert_etag(tag, label: str) -> None:
    """An EntityTag is a str of 1 to 256 non-whitespace characters."""
    assert isinstance(tag, str) and re.fullmatch(r"\S{1,256}", tag), (
        f"{label} ETag is not 1-256 non-whitespace characters: {type(tag).__name__}, "
        f"length {len(tag) if isinstance(tag, str) else None}"
    )


def _refused(call) -> tuple[str, str]:
    """Code and message of the refusal ``call`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted where a refusal was expected: {result!r}")


def _teardown(undo, *not_found: str):
    """Cleanup running ``undo``; only the resource's own not-found codes count as gone."""

    def _undo() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in not_found:
                raise

    return _undo


def _poll_job(ctx, mp, path: dict, job: str, until: tuple, cap_s: float = 120.0) -> dict:
    """Re-read the harvest job every 2 s until its Status is in ``until``; fail at the cap."""
    left = ctx.time_left()
    cap_s = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    give_up = time.monotonic() + cap_s
    while True:
        record = mp.get_harvest_job(HarvestJobName=job, **path)
        if record["Status"] in until:
            return record
        if time.monotonic() >= give_up:
            raise AssertionError(f"harvest job Status stuck at {record['Status']!r}, wanted {until!r}")
        time.sleep(2)


def _empty_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": obj["Key"]} for obj in page.get("Contents", [])]
        if keys:
            bad = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors", [])
            if bad:
                raise AssertionError(f"{len(bad)} object(s) survived deletion: {bad[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _close_job(ctx, mp, path: dict, job: str) -> None:
    """Cancel a job left running, then wait for an end state before its endpoint is deleted."""
    if mp.get_harvest_job(HarvestJobName=job, **path)["Status"] in _LIVE_STATES:
        mp.cancel_harvest_job(HarvestJobName=job, **path)
    _poll_job(ctx, mp, path, job, _END_STATES, cap_s=40.0)


def _grant(sid: str, actions: list, resource, account: str) -> str:
    """A policy letting the MediaPackage v2 principal act for this account only."""
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": sid,
                    "Effect": "Allow",
                    "Principal": {"Service": "mediapackagev2.amazonaws.com"},
                    "Action": actions,
                    "Resource": resource,
                    "Condition": {"StringEquals": {"aws:SourceAccount": account}},
                }
            ],
        }
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CancelHarvestJob whose ETag header holds whitespace is refused with ValidationException at
    request.eTag and leaves the job open with its ETag unchanged; the job's own ETag cancels it.

    Reference: https://docs.aws.amazon.com/mediapackage/latest/APIReference/API_CancelHarvestJob.html
    """
    mp = ctx.client("mediapackagev2")
    s3 = ctx.client("s3")
    marker = {"sim2real": CHECK}
    group = ctx.unique_name("sim2real-wse-group-")
    channel = ctx.unique_name("sim2real-wse-chan-")
    endpoint = ctx.unique_name("sim2real-wse-origin-")
    bucket = ctx.unique_name("sim2real-wse-out-").lower()

    request = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        request["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**request)
    ctx.on_cleanup(_teardown(lambda: _empty_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=_grant(
            "VodWrite",
            ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket"],
            [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            ctx.account,
        ),
    )

    mp.create_channel_group(ChannelGroupName=group, Tags=marker)
    ctx.on_cleanup(
        _teardown(lambda: mp.delete_channel_group(ChannelGroupName=group), "ResourceNotFoundException")
    )
    mp.create_channel(ChannelGroupName=group, ChannelName=channel, Tags=marker)
    ctx.on_cleanup(
        _teardown(
            lambda: mp.delete_channel(ChannelGroupName=group, ChannelName=channel),
            "ResourceNotFoundException",
        )
    )
    path = {"ChannelGroupName": group, "ChannelName": channel, "OriginEndpointName": endpoint}
    origin = mp.create_origin_endpoint(
        ContainerType="CMAF",
        HlsManifests=[{"ManifestName": "main"}],
        StartoverWindowSeconds=3600,
        Tags=marker,
        **path,
    )
    ctx.on_cleanup(_teardown(lambda: mp.delete_origin_endpoint(**path), "ResourceNotFoundException"))
    arn_shape = (
        rf"arn:[^:]+:mediapackagev2:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
        rf"channelGroup/{re.escape(group)}/channel/{re.escape(channel)}/originEndpoint/{re.escape(endpoint)}"
    )
    assert re.fullmatch(arn_shape, origin["Arn"]), (
        "CreateOriginEndpoint Arn does not name this Region, account, group, channel and endpoint"
    )
    mp.put_origin_endpoint_policy(
        Policy=_grant(
            "VodRead", ["mediapackagev2:GetObject", "mediapackagev2:HarvestObject"], origin["Arn"], ctx.account
        ),
        **path,
    )

    job = ctx.unique_name("sim2real-wse-job-")
    begin = datetime.now(timezone.utc) - timedelta(minutes=1)
    # The window reaches into the future so the job is still open when it is cancelled.
    mp.create_harvest_job(
        HarvestJobName=job,
        HarvestedManifests={"HlsManifests": [{"ManifestName": "main"}]},
        ScheduleConfiguration={"StartTime": begin, "EndTime": begin + timedelta(minutes=30)},
        Destination={"S3Destination": {"BucketName": bucket, "DestinationPath": "highlights/main.m3u8"}},
        Tags=marker,
        **path,
    )
    ctx.on_cleanup(lambda: _close_job(ctx, mp, path, job))

    opened = mp.get_harvest_job(HarvestJobName=job, **path)
    current = opened.get("ETag")
    _assert_etag(current, "the open job's")
    assert opened["Status"] in _LIVE_STATES, f"new harvest job Status is {opened['Status']!r}"

    spaced = f"{current} {current}"
    code, message = _refused(lambda: mp.cancel_harvest_job(HarvestJobName=job, ETag=spaced, **path))
    assert (code, message) == ("ValidationException", _ETAG_PATTERN_MESSAGE), (
        f"cancel with a whitespace ETag answered {(code, message)!r}"
    )

    after = mp.get_harvest_job(HarvestJobName=job, **path)
    assert after["Status"] in _LIVE_STATES, f"the refused cancel moved the job to {after['Status']!r}"
    assert after.get("ETag") == current, "the refused cancel replaced the job's ETag"

    mp.cancel_harvest_job(HarvestJobName=job, ETag=current, **path)
    final = _poll_job(ctx, mp, path, job, _END_STATES)
    assert final["Status"] == "CANCELLED", (
        f"cancel with the job's own ETag ended in {final['Status']!r}, expected 'CANCELLED'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
