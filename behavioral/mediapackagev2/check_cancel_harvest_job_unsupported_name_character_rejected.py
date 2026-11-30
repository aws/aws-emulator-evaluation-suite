"""cancel-harvest-job-unsupported-name-character-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-harvest-job-unsupported-name-character-rejected"
GROUP = "validation"
SERVICES = ["mediapackagev2"]

_STILL_RUNNING = ("QUEUED", "IN_PROGRESS")
_FINISHED = ("CANCELLED", "COMPLETED", "FAILED")
_BAD_CHARS = (
    "Validation error encountered at request.harvestJobName: Member must contain only supported"
    " characters. Supported characters are A-Z, a-z, 0-9, _ (underscore), and - (hyphen)."
    " Check the value you specified in your request and then try again"
)


def _error_of(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; raises when the call succeeds."""
    try:
        outcome = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a success: {outcome!r}")


def _delete_unless_gone(delete, *missing: str):
    """A teardown that ignores only the codes saying the resource is already gone."""

    def _go() -> None:
        try:
            delete()
        except ClientError as err:
            if err.response["Error"]["Code"] not in missing:
                raise

    return _go


def _wait_for(ctx, mp, where: dict, job: str, wanted: tuple, limit_s: float = 120.0) -> dict:
    """GetHarvestJob, re-read every 2 s until Status is in ``wanted``, failing past ``limit_s``."""
    remaining = ctx.time_left()
    if remaining is not None:
        limit_s = min(limit_s, max(remaining - 30.0, 5.0))
    stop_at = time.monotonic() + limit_s
    while True:
        seen = mp.get_harvest_job(HarvestJobName=job, **where)
        if seen["Status"] in wanted:
            return seen
        if time.monotonic() >= stop_at:
            raise AssertionError(f"job Status was {seen['Status']!r} at the deadline, wanted {wanted!r}")
        time.sleep(2)


def _remove_bucket(s3, name: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        objects = [{"Key": item["Key"]} for item in page.get("Contents", [])]
        if objects:
            failed = s3.delete_objects(Bucket=name, Delete={"Objects": objects}).get("Errors", [])
            if failed:
                raise AssertionError(f"could not delete {len(failed)} object(s): {failed[:2]!r}")
    s3.delete_bucket(Bucket=name)


def _finish_job(ctx, mp, where: dict, job: str) -> None:
    """Cancel the job if it is still running and wait for a final Status before parents go."""
    if mp.get_harvest_job(HarvestJobName=job, **where)["Status"] in _STILL_RUNNING:
        mp.cancel_harvest_job(HarvestJobName=job, **where)
    _wait_for(ctx, mp, where, job, _FINISHED, limit_s=40.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CancelHarvestJob naming the job with a character outside [A-Za-z0-9_-] is refused with
    ValidationException at request.harvestJobName and cancels nothing; the valid name cancels the job.

    Reference: https://docs.aws.amazon.com/mediapackage/latest/APIReference/API_CancelHarvestJob.html
    """
    mp = ctx.client("mediapackagev2")
    s3 = ctx.client("s3")
    tag_map = {"sim2real": CHECK}
    suffix = ctx.unique_name("")
    group = f"sim2real-vnc-cg-{suffix}"
    channel = f"sim2real-vnc-ch-{suffix}"
    origin = f"sim2real-vnc-oe-{suffix}"
    out_bucket = f"sim2real-vnc-dest-{suffix}"

    bucket_req = {"Bucket": out_bucket}
    if ctx.region != "us-east-1":
        bucket_req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_req)
    ctx.on_cleanup(_delete_unless_gone(lambda: _remove_bucket(s3, out_bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=out_bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    harvester = {"Service": "mediapackagev2.amazonaws.com"}
    own_account = {"StringEquals": {"aws:SourceAccount": ctx.account}}
    s3.put_bucket_policy(
        Bucket=out_bucket,
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "LiveToVodWrite",
                        "Effect": "Allow",
                        "Principal": harvester,
                        "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:PutObject"],
                        "Resource": [f"arn:aws:s3:::{out_bucket}/*", f"arn:aws:s3:::{out_bucket}"],
                        "Condition": own_account,
                    }
                ],
            }
        ),
    )

    mp.create_channel_group(ChannelGroupName=group, Tags=tag_map)
    ctx.on_cleanup(
        _delete_unless_gone(
            lambda: mp.delete_channel_group(ChannelGroupName=group), "ResourceNotFoundException"
        )
    )
    mp.create_channel(ChannelGroupName=group, ChannelName=channel, Tags=tag_map)
    ctx.on_cleanup(
        _delete_unless_gone(
            lambda: mp.delete_channel(ChannelGroupName=group, ChannelName=channel),
            "ResourceNotFoundException",
        )
    )
    where = {"ChannelGroupName": group, "ChannelName": channel, "OriginEndpointName": origin}
    made = mp.create_origin_endpoint(
        ContainerType="TS",
        HlsManifests=[{"ManifestName": "program"}],
        StartoverWindowSeconds=7200,
        Tags=tag_map,
        **where,
    )
    ctx.on_cleanup(
        _delete_unless_gone(lambda: mp.delete_origin_endpoint(**where), "ResourceNotFoundException")
    )
    mp.put_origin_endpoint_policy(
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "LiveToVodRead",
                        "Effect": "Allow",
                        "Principal": harvester,
                        "Action": ["mediapackagev2:HarvestObject", "mediapackagev2:GetObject"],
                        "Resource": made["Arn"],
                        "Condition": own_account,
                    }
                ],
            }
        ),
        **where,
    )

    job = f"sim2real-vnc-hj-{suffix}"
    started = datetime.now(timezone.utc) - timedelta(minutes=3)
    # An end time in the future keeps the job open long enough to be cancelled by the check.
    mp.create_harvest_job(
        HarvestJobName=job,
        HarvestedManifests={"HlsManifests": [{"ManifestName": "program"}]},
        ScheduleConfiguration={"StartTime": started, "EndTime": started + timedelta(minutes=25)},
        Destination={"S3Destination": {"BucketName": out_bucket, "DestinationPath": "asset/program.m3u8"}},
        Tags=tag_map,
        **where,
    )
    ctx.on_cleanup(lambda: _finish_job(ctx, mp, where, job))
    before = mp.get_harvest_job(HarvestJobName=job, **where)

    dotted = job.replace("-hj-", ".hj.")
    answer = _error_of(lambda: mp.cancel_harvest_job(HarvestJobName=dotted, **where))
    assert answer == ("ValidationException", _BAD_CHARS), f"cancel of {dotted!r} answered {answer!r}"

    untouched = mp.get_harvest_job(HarvestJobName=job, **where)
    assert untouched["Status"] != "CANCELLED", "a refused cancel under another name cancelled the job"
    assert untouched["ETag"] == before["ETag"], "a refused cancel under another name changed the job"

    mp.cancel_harvest_job(HarvestJobName=job, **where)
    ended = _wait_for(ctx, mp, where, job, _FINISHED)
    assert ended["Status"] == "CANCELLED", (
        f"cancel by the valid name left the job {ended['Status']!r}, expected 'CANCELLED'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
