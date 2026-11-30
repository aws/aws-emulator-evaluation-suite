"""fuota-start-rejected-until-role-can-read-image."""
from __future__ import annotations

import datetime
import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fuota-start-rejected-until-role-can-read-image"
GROUP = "fuota-session-scheduling"
SERVICES = ["iotwireless"]

_TAGS = [{"Key": "sim2real", "Value": "fuota-image-access"}]
_ASSUMING = "Failed to assume role"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gone(iotw, task_id: str) -> None:
    """Delete the FUOTA task and wait until it can no longer be read."""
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


def _start_refusal(iotw, task_id: str, start_at) -> tuple[str, str]:
    """The (code, message) StartFuotaTask is refused with once the role itself is assumable."""
    delay = 2.0
    attempt = 0
    while True:
        try:
            result = iotw.start_fuota_task(Id=task_id, LoRaWAN={"StartTime": start_at})
        except ClientError as exc:
            err = exc.response["Error"]
            message = err.get("Message") or ""
            attempt += 1
            if message.startswith(_ASSUMING) and attempt < 10:
                time.sleep(delay)
                delay = min(delay * 2, 16.0)
                continue
            return err["Code"], message
        raise AssertionError(f"StartFuotaTask was accepted with an unreadable image: {result!r}")


def _start_accepted(iotw, task_id: str, start_at, refused_message: str) -> None:
    """StartFuotaTask, waiting out the propagation of the policy that grants the image read."""
    delay = 2.0
    for attempt in range(10):
        try:
            iotw.start_fuota_task(Id=task_id, LoRaWAN={"StartTime": start_at})
            return
        except ClientError as exc:
            err = exc.response["Error"]
            message = err.get("Message") or ""
            still_propagating = message == refused_message or message.startswith(_ASSUMING)
            if not still_propagating or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartFuotaTask refuses with ValidationException while the task's role cannot read the
    firmware image and leaves the task unscheduled; once a read policy is attached it starts.

    Reference: https://docs.aws.amazon.com/iot-wireless/latest/developerguide/lorawan-upload-firmware-s3bucket.html
    """
    iotw = ctx.client("iotwireless")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-iotw-img-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAGS})
    key = "images/update.bin"
    s3.put_object(Bucket=bucket, Key=key, Body=secrets.token_bytes(96))
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key=key))

    role_name = ctx.unique_name("sim2real-behav-iotw-imgrole-")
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
    # The read policy is attached later; its delete runs only after the task is gone.
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read-update-image"),
        "NoSuchEntity",
    ))

    task_id = iotw.create_fuota_task(
        Name=ctx.unique_name("sim2real-behav-iotw-fuimg-"),
        FirmwareUpdateImage=f"s3://{bucket}/{key}",
        FirmwareUpdateRole=role_arn,
        LoRaWAN={"RfRegion": "US915"},
        Tags=_TAGS,
    )["Id"]
    ctx.on_cleanup(lambda: _gone(iotw, task_id))

    # Whole seconds; a FUOTA session starts at least 30 minutes from now.
    start_at = (
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=50)
    ).replace(microsecond=0)

    got = _start_refusal(iotw, task_id, start_at)
    refused = (
        f"Unable to find S3 bucket and key, {bucket} and key {key} using IAM role {role_arn}. "
        "Please verify the S3 bucket permissions and the trust relationships configured for "
        "the role assigned to the FUOTA task."
    )
    assert got == ("ValidationException", refused), (
        f"starting a task whose role has no S3 access answered {got!r}"
    )
    unscheduled = iotw.get_fuota_task(Id=task_id)
    assert unscheduled["Status"] == "Pending", (
        f"the refused start moved the task to Status {unscheduled['Status']!r}"
    )
    assert "StartTime" not in unscheduled.get("LoRaWAN", {}), (
        f"the refused start recorded a start time: {unscheduled['LoRaWAN']!r}"
    )

    read_image = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:ListBucket", "s3:GetObject"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/{key}"],
        }],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="read-update-image", PolicyDocument=json.dumps(read_image)
    )
    _start_accepted(iotw, task_id, start_at, refused)
    for _ in range(20):
        started = iotw.get_fuota_task(Id=task_id)
        if started["Status"] != "Pending":
            break
        time.sleep(2)
    assert started["Status"] == "FuotaSession_Waiting", (
        f"the accepted start left the task at Status {started['Status']!r}"
    )
    assert started["LoRaWAN"].get("StartTime") == start_at, (
        f"the accepted start reads start time {started['LoRaWAN'].get('StartTime')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
