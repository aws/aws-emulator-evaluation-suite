"""fuota-task-restart-after-start-time-set-rejected."""
from __future__ import annotations

import datetime
import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fuota-task-restart-after-start-time-set-rejected"
GROUP = "fuota-session-scheduling"
SERVICES = ["iotwireless"]

_TAGS = [{"Key": "sim2real", "Value": "fuota-restart"}]
# Messages StartFuotaTask answers while a just-created role or its policy is not yet usable.
_PROPAGATING = ("Failed to assume role", "Unable to find S3 bucket and key")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_task_and_wait(iotw, task_id: str) -> None:
    """Delete the task, then wait until a read no longer finds it."""
    try:
        iotw.delete_fuota_task(Id=task_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(20):
        try:
            iotw.get_fuota_task(Id=task_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"FUOTA task {task_id} still readable after its delete")


def _start_when_role_usable(iotw, task_id: str, start_at: datetime.datetime) -> None:
    """StartFuotaTask, waiting out the propagation of the task's freshly created role."""
    delay = 2.0
    for attempt in range(10):
        try:
            iotw.start_fuota_task(Id=task_id, LoRaWAN={"StartTime": start_at})
            return
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "ValidationException" and (
                err.get("Message") or ""
            ).startswith(_PROPAGATING)
            if not propagating or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


def _poll_status(iotw, task_id: str, *, leaving: str) -> dict:
    """GetFuotaTask until its Status is no longer ``leaving``."""
    for _ in range(20):
        task = iotw.get_fuota_task(Id=task_id)
        if task["Status"] != leaving:
            return task
        time.sleep(2)
    raise AssertionError(f"FUOTA task {task_id} stayed {leaving!r} after its start was accepted")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once StartFuotaTask has set a task's start time, a second start is refused with
    ConflictException and leaves the scheduled time unchanged, while a fresh task accepts it.

    Reference: https://docs.aws.amazon.com/iot-wireless/latest/developerguide/lorawan-fuota-add-devices.html
    """
    iotw = ctx.client("iotwireless")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-iotw-fw-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAGS})
    image_key = "firmware/image.bin"
    s3.put_object(Bucket=bucket, Key=image_key, Body=secrets.token_bytes(128))
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key=image_key))

    role_name = ctx.unique_name("sim2real-behav-iotw-fwrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "iotwireless.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAGS
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    read_image = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:ListBucket", "s3:GetObject"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/{image_key}"],
        }],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="read-firmware-image", PolicyDocument=json.dumps(read_image)
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read-firmware-image"),
        "NoSuchEntity",
    ))

    def create_task(prefix: str) -> str:
        task_id = iotw.create_fuota_task(
            Name=ctx.unique_name(prefix),
            FirmwareUpdateImage=f"s3://{bucket}/{image_key}",
            FirmwareUpdateRole=role_arn,
            LoRaWAN={"RfRegion": "US915"},
            Tags=_TAGS,
        )["Id"]
        ctx.on_cleanup(lambda tid=task_id: _delete_task_and_wait(iotw, tid))
        return task_id

    task_id = create_task("sim2real-behav-iotw-fuota-")
    fresh = iotw.get_fuota_task(Id=task_id)
    assert fresh["Status"] == "Pending", f"a new FUOTA task reported Status {fresh['Status']!r}"
    assert "StartTime" not in fresh.get("LoRaWAN", {}), (
        f"a never-started task already carries a start time: {fresh['LoRaWAN']!r}"
    )

    # The API takes whole seconds; the session start must lie at least 30 minutes ahead.
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    first_start = now + datetime.timedelta(minutes=45)
    second_start = now + datetime.timedelta(minutes=55)

    _start_when_role_usable(iotw, task_id, first_start)
    scheduled = _poll_status(iotw, task_id, leaving="Pending")
    assert scheduled["Status"] == "FuotaSession_Waiting", (
        f"a started task reported Status {scheduled['Status']!r}, expected 'FuotaSession_Waiting'"
    )
    assert scheduled["LoRaWAN"].get("StartTime") == first_start, (
        f"the task's start time reads {scheduled['LoRaWAN'].get('StartTime')!r}, "
        f"expected {first_start!r}"
    )

    got = _refusal(lambda: iotw.start_fuota_task(Id=task_id, LoRaWAN={"StartTime": second_start}))
    assert got == (
        "ConflictException",
        "Can not complete step because startTime is already set for resource type FuotaTask, "
        f"resource Id {task_id}",
    ), f"a second start of a scheduled task answered {got!r}"

    after = iotw.get_fuota_task(Id=task_id)
    assert after["LoRaWAN"].get("StartTime") == first_start, (
        f"the refused start moved the start time to {after['LoRaWAN'].get('StartTime')!r}"
    )
    assert after["Status"] == "FuotaSession_Waiting", (
        f"the refused start changed the task's Status to {after['Status']!r}"
    )

    twin_id = create_task("sim2real-behav-iotw-fuota-twin-")
    _start_when_role_usable(iotw, twin_id, second_start)
    twin = _poll_status(iotw, twin_id, leaving="Pending")
    assert twin["LoRaWAN"].get("StartTime") == second_start, (
        f"a fresh task started at the refused time reads {twin['LoRaWAN'].get('StartTime')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
