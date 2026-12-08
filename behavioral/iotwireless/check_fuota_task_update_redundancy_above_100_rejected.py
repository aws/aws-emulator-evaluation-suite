"""fuota-task-update-redundancy-above-100-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fuota-task-update-redundancy-above-100-rejected"
GROUP = "fuota-task-update"
SERVICES = ["iotwireless"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SETTINGS = ("Name", "Description", "FirmwareUpdateImage", "RedundancyPercent",
             "FragmentSizeBytes", "FragmentIntervalMS")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_remove(s3, bucket: str) -> None:
    for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delete_task_and_wait(iotw, task_id: str, budget_s: float) -> None:
    """Remove the task, then read it until the service answers not found."""
    try:
        iotw.delete_fuota_task(Id=task_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = iotw.get_fuota_task(Id=task_id).get("Status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"FUOTA task still present after delete in state {state!r}")
        time.sleep(2)


def _refusal(fn) -> tuple:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the update to be refused, it returned {result!r}")


def _to_second(ms: int) -> int:
    """The interval as stored: milliseconds rounded to the nearest whole second (no ties used)."""
    return round(ms / 1000) * 1000


def _listed_name(iotw, task_id: str):
    """The Name ListFuotaTasks shows for the task, read in full pages until it is found."""
    req = {"MaxResults": 250}
    while True:
        page = iotw.list_fuota_tasks(**req)
        for item in page["FuotaTaskList"]:
            if item["Id"] == task_id:
                return item.get("Name")
        token = page.get("NextToken")
        if not token:
            return None
        assert token != req.get("NextToken"), "ListFuotaTasks returned the same NextToken"
        req["NextToken"] = token


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateFuotaTask applies a new name, description, image and fragment settings (interval
    rounded to the nearest second) with RedundancyPercent at its limit of 100, and refuses 101
    without changing any stored setting.

    Reference: https://docs.aws.amazon.com/iot-wireless/latest/apireference/API_UpdateFuotaTask.html
    """
    iotw = ctx.client("iotwireless")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    labels = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-fwu-").lower()[:63]
    create_args = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_remove(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": labels})
    for key in ("v1.bin", "v2.bin"):
        s3.put_object(Bucket=bucket, Key=key, Body=(key.encode() + b"-payload-") * 16)

    role_name = ctx.unique_name("sim2real-fwu-role-")[:64]
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iotwireless.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(assume), Tags=labels
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:GetObject",
        "Resource": f"arn:{partition}:s3:::{bucket}/*"}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="firmware-get",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="firmware-get"),
        "NoSuchEntity"))

    first_name = ctx.unique_name("sim2real-fwu-task-")
    out = iotw.create_fuota_task(
        Name=first_name, Description="initial settings",
        FirmwareUpdateImage=f"s3://{bucket}/v1.bin", FirmwareUpdateRole=role_arn,
        LoRaWAN={"RfRegion": "EU868"}, RedundancyPercent=20,
        FragmentSizeBytes=40, FragmentIntervalMS=1700, Tags=labels,
    )
    task_id = out["Id"]
    ctx.on_cleanup(
        lambda: _delete_task_and_wait(iotw, task_id, max(20.0, min(120.0, ctx.time_left() / 3)))
    )
    assert _UUID.match(task_id), f"FUOTA task id is not a UUID: {task_id!r}"
    arn = f"arn:{partition}:iotwireless:{ctx.region}:{ctx.account}:FuotaTask/{task_id}"
    assert out["Arn"] == arn, f"create returned Arn {out['Arn']!r}, expected {arn!r}"
    created = iotw.get_fuota_task(Id=task_id)
    stored = (created.get("RedundancyPercent"), created.get("FragmentIntervalMS"))
    assert stored == (20, _to_second(1700)), (
        f"created task stores redundancy/interval {stored!r}, expected {(20, _to_second(1700))!r}"
    )

    changed = {
        "Name": ctx.unique_name("sim2real-fwu-renamed-"),
        "Description": "updated settings",
        "FirmwareUpdateImage": f"s3://{bucket}/v2.bin",
        "RedundancyPercent": 100,
        "FragmentSizeBytes": 120,
        "FragmentIntervalMS": 3400,
    }
    iotw.update_fuota_task(Id=task_id, **changed)
    changed["FragmentIntervalMS"] = _to_second(3400)
    deadline = time.monotonic() + max(15.0, min(60.0, ctx.time_left() / 5))
    while True:
        task = iotw.get_fuota_task(Id=task_id)
        got = {k: task.get(k) for k in _SETTINGS}
        if got == changed or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert got == changed, f"GetFuotaTask after the update shows {got!r}, expected {changed!r}"
    untouched = (task.get("Arn"), task.get("FirmwareUpdateRole"), task["LoRaWAN"].get("RfRegion"))
    assert untouched == (arn, role_arn, "EU868"), (
        f"fields the update did not name changed: Arn/role/RfRegion now {untouched!r}"
    )
    deadline = time.monotonic() + max(15.0, min(60.0, ctx.time_left() / 5))
    while True:
        listed = _listed_name(iotw, task_id)
        if listed == changed["Name"] or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert listed == changed["Name"], f"ListFuotaTasks names the task {listed!r} after the update"

    refused = _refusal(lambda: iotw.update_fuota_task(
        Id=task_id, Name=ctx.unique_name("sim2real-fwu-never-"), RedundancyPercent=101))
    want = (
        "ValidationException",
        "1 validation error detected: Value '101' at 'redundancyPercent' failed to satisfy "
        "constraint: Member must have value less than or equal to 100",
    )
    assert refused == want, f"RedundancyPercent 101 gave {refused!r}, expected {want!r}"

    after = iotw.get_fuota_task(Id=task_id)
    kept = {k: after.get(k) for k in _SETTINGS}
    assert kept == changed, f"the refused update altered the task: {kept!r}, expected {changed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
