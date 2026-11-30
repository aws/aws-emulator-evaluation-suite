"""delete-schedule-empties-the-schedule-and-absent-deletes-are-no-ops."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-schedule-empties-the-schedule-and-absent-deletes-are-no-ops"
GROUP = "schedule"
SERVICES = ["medialive", "iam", "s3"]

_TAG = {"sim2real": CHECK}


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


def _empty_bucket_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _channel_gone(ml, channel_id: str, budget_s: float) -> None:
    """Delete the channel and poll until it reads DELETED or is not found."""
    try:
        ml.delete_channel(ChannelId=channel_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = ml.describe_channel(ChannelId=channel_id)["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if state == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"channel still {state!r} after {budget_s:.0f}s of waiting")
        time.sleep(2)


def _schedule(ml, channel_id: str) -> dict[str, str]:
    """Every scheduled action's name mapped to its fixed start time."""
    pages = ml.get_paginator("describe_schedule").paginate(ChannelId=channel_id)
    return {
        a["ActionName"]: a["ScheduleActionStartSettings"]["FixedModeScheduleActionStartSettings"]["Time"]
        for page in pages
        for a in page["ScheduleActions"]
    }


def _deactivate(name: str, at: str) -> dict:
    return {
        "ActionName": name,
        "ScheduleActionSettings": {"StaticImageDeactivateSettings": {}},
        "ScheduleActionStartSettings": {"FixedModeScheduleActionStartSettings": {"Time": at}},
    }


def _encoder() -> dict:
    return {
        "AudioDescriptions": [
            {
                "Name": "aud",
                "AudioSelectorName": "default",
                "CodecSettings": {
                    "AacSettings": {"Bitrate": 96000.0, "CodingMode": "CODING_MODE_2_0", "SampleRate": 48000.0}
                },
            }
        ],
        "VideoDescriptions": [
            {
                "Name": "vid",
                "Width": 480,
                "Height": 270,
                "CodecSettings": {
                    "H264Settings": {
                        "Bitrate": 500000,
                        "RateControlMode": "CBR",
                        "FramerateControl": "SPECIFIED",
                        "FramerateNumerator": 25,
                        "FramerateDenominator": 1,
                        "ParControl": "SPECIFIED",
                        "ParNumerator": 1,
                        "ParDenominator": 1,
                    }
                },
            }
        ],
        "OutputGroups": [
            {
                "Name": "archive",
                "OutputGroupSettings": {"ArchiveGroupSettings": {"Destination": {"DestinationRefId": "dest"}}},
                "Outputs": [
                    {
                        "OutputName": "ts",
                        "VideoDescriptionName": "vid",
                        "AudioDescriptionNames": ["aud"],
                        "OutputSettings": {"ArchiveOutputSettings": {"ContainerSettings": {"M2tsSettings": {}}}},
                    }
                ],
            }
        ],
        "TimecodeConfig": {"Source": "SYSTEMCLOCK"},
    }


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to time left less ``reserve_s``, never under half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A schedule delete naming an absent action is accepted, deletes nothing and lets its batch's
    creates land; DeleteSchedule then removes every action and frees their names for reuse.
    """
    ml = ctx.client("medialive")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-mldel-").lower()[:63]
    bucket_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_args)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_and_delete(s3, bucket), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-behav-mldel-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "medialive.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            }
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="archive-output", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="archive-output"), "NoSuchEntity")
    )

    input_id = ml.create_input(
        Name=ctx.unique_name("sim2real-behav-mldel-in-"),
        Type="MP4_FILE",
        Sources=[{"Url": f"s3ssl://{bucket}/source.mp4"}],
        Tags=_TAG,
    )["Input"]["Id"]
    ctx.on_cleanup(_teardown(lambda: ml.delete_input(InputId=input_id), "NotFoundException"))

    channel_args = dict(
        Name=ctx.unique_name("sim2real-behav-mldel-ch-"),
        ChannelClass="SINGLE_PIPELINE",
        RoleArn=role_arn,
        InputAttachments=[{"InputAttachmentName": "primary", "InputId": input_id}],
        InputSpecification={"Codec": "AVC", "MaximumBitrate": "MAX_10_MBPS", "Resolution": "SD"},
        Destinations=[{"Id": "dest", "Settings": [{"Url": f"s3ssl://{bucket}/out/archive"}]}],
        EncoderSettings=_encoder(),
        Tags=_TAG,
    )
    channel = None
    for attempt in range(8):
        try:
            channel = ml.create_channel(**channel_args)["Channel"]
            break
        except ClientError as exc:
            # A new role is not assumable by MediaLive until IAM propagates it.
            if exc.response["Error"]["Code"] != "UnprocessableEntityException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    channel_id = channel["Id"]
    ctx.on_cleanup(lambda: _channel_gone(ml, channel_id, min(240.0, max(30.0, ctx.time_left() - 30))))

    timeout_s = _budget_s(ctx, 180.0, 60.0)
    deadline = time.monotonic() + timeout_s
    while (state := ml.describe_channel(ChannelId=channel_id)["State"]) == "CREATING":
        expired = time.monotonic() >= deadline
        if expired and timeout_s < 180.0:
            raise TimeoutError(f"channel still {state!r}: the run budget ended first; not graded")
        assert not expired, f"channel still {state!r} when the wait ran out"
        time.sleep(2)
    assert state == "IDLE", f"a new channel settled in {state!r}, expected 'IDLE'"

    base = datetime.now(timezone.utc) + timedelta(hours=2)
    at = [(base + timedelta(minutes=i)).strftime("%Y-%m-%dT%H:%M:%S.000Z") for i in range(3)]
    early, late, extra = (f"{word}-{channel_id}" for word in ("early", "late", "extra"))
    ghost = f"ghost-{channel_id}"

    ml.batch_update_schedule(
        ChannelId=channel_id,
        Creates={"ScheduleActions": [_deactivate(early, at[0]), _deactivate(late, at[1])]},
    )
    seeded = _schedule(ml, channel_id)
    assert seeded == {early: at[0], late: at[1]}, f"after seeding two actions the schedule is {seeded!r}"

    reply = ml.batch_update_schedule(
        ChannelId=channel_id,
        Creates={"ScheduleActions": [_deactivate(extra, at[2])]},
        Deletes={"ActionNames": [ghost]},
    )
    removed = [a["ActionName"] for a in reply["Deletes"]["ScheduleActions"]]
    created = [a["ActionName"] for a in reply["Creates"]["ScheduleActions"]]
    assert removed == [], f"deleting an absent action reported removing {removed!r}"
    assert created == [extra], f"the batch beside the absent delete reported creating {created!r}"
    widened = _schedule(ml, channel_id)
    expected = {early: at[0], late: at[1], extra: at[2]}
    assert widened == expected, f"after the absent delete the schedule is {widened!r}, expected {expected!r}"

    ml.delete_schedule(ChannelId=channel_id)
    cleared = _schedule(ml, channel_id)
    assert cleared == {}, f"DeleteSchedule left {cleared!r} in the schedule"

    ml.batch_update_schedule(
        ChannelId=channel_id,
        Creates={"ScheduleActions": [_deactivate(early, at[1]), _deactivate(late, at[2])]},
    )
    reused = _schedule(ml, channel_id)
    expected = {early: at[1], late: at[2]}
    assert reused == expected, f"re-creating the names DeleteSchedule removed left {reused!r}, expected {expected!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
