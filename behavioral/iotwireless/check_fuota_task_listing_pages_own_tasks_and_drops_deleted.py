"""fuota-task-listing-pages-own-tasks-and-drops-deleted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fuota-task-listing-pages-own-tasks-and-drops-deleted"
GROUP = "fuota-task-listing"
SERVICES = ["iotwireless"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_UUID_IN_TEXT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_FULL_PAGE = 250


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _firmware_bucket(ctx, s3, labels) -> str:
    """A private bucket holding one small firmware image; emptied and removed in cleanup."""
    bucket = ctx.unique_name("sim2real-fwl-").lower()[:63]
    params = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def _drop() -> None:
        listing = s3.list_objects_v2(Bucket=bucket)
        for obj in listing.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": labels})
    s3.put_object(Bucket=bucket, Key="image.bin", Body=b"\x00\x01firmware-block\x02\x03" * 8)
    return bucket


def _update_role(ctx, iam, bucket, labels) -> str:
    """A role the service assumes, allowed only to read objects from the firmware bucket."""
    name = ctx.unique_name("sim2real-fwl-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "iotwireless.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=labels
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    read = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"],
                       "Resource": f"arn:{arn.split(':')[1]}:s3:::{bucket}/*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read-firmware", PolicyDocument=json.dumps(read))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-firmware"),
                  "NoSuchEntity")
    )
    return arn


def _all_tasks(iotw) -> dict:
    """ListFuotaTasks keyed by Id: a one-task first page, then full pages along NextToken to the
    end of the listing."""
    seen: dict = {}
    kwargs = {"MaxResults": 1}
    while True:
        page = iotw.list_fuota_tasks(**kwargs)
        for item in page["FuotaTaskList"]:
            assert item["Id"] not in seen, f"task listed on two pages: {item!r}"
            seen[item["Id"]] = item
        token = page.get("NextToken")
        if not token:
            return seen
        assert token != kwargs.get("NextToken"), "ListFuotaTasks returned the same NextToken"
        kwargs.update(NextToken=token, MaxResults=_FULL_PAGE)


def _gone_task(iotw, task_id: str, budget_s: float) -> None:
    """Delete one task and poll GetFuotaTask until it reports not found."""
    try:
        iotw.delete_fuota_task(Id=task_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = iotw.get_fuota_task(Id=task_id).get("Status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"FUOTA task still readable after delete, status {status!r}")
        time.sleep(2)


def _refusal(fn) -> tuple:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListFuotaTasks, followed along NextToken from a one-task first page, returns each FUOTA task the caller created with its
    Name and Arn exactly once, and stops returning a task once it is deleted while its sibling stays.
    """
    iotw = ctx.client("iotwireless")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    labels = [{"Key": "sim2real", "Value": CHECK}]

    bucket = _firmware_bucket(ctx, s3, labels)
    role_arn = _update_role(ctx, iam, bucket, labels)

    made: dict = {}
    for _ in range(2):
        name = ctx.unique_name("sim2real-fwl-task-")
        out = iotw.create_fuota_task(
            Name=name,
            FirmwareUpdateImage=f"s3://{bucket}/image.bin",
            FirmwareUpdateRole=role_arn,
            LoRaWAN={"RfRegion": "US915"},
            Tags=labels,
        )
        tid = out["Id"]
        ctx.on_cleanup(lambda t=tid: _gone_task(iotw, t, max(20.0, min(120.0, ctx.time_left() / 3))))
        assert _UUID.match(tid), f"FUOTA task id is not a UUID: {tid!r}"
        arn = f"arn:{partition}:iotwireless:{ctx.region}:{ctx.account}:FuotaTask/{tid}"
        assert out["Arn"] == arn, f"create returned Arn {out['Arn']!r}, expected {arn!r}"
        made[tid] = {"Id": tid, "Arn": arn, "Name": name}

    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() / 4))
    while True:
        listed = _all_tasks(iotw)
        if set(made) <= set(listed) or time.monotonic() > deadline:
            break
        time.sleep(2)
    for tid, want in made.items():
        assert tid in listed, f"own FUOTA task missing from {len(listed)} listed task(s)"
        got = {k: listed[tid].get(k) for k in ("Id", "Arn", "Name")}
        assert got == want, f"ListFuotaTasks shows {got!r}, expected {want!r}"

    gone, kept = list(made)
    iotw.delete_fuota_task(Id=gone)
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() / 4))
    while True:
        after = _all_tasks(iotw)
        if gone not in after or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert gone not in after, "deleted FUOTA task is still listed"
    assert kept in after, "the FUOTA task that was not deleted vanished from the listing"
    assert after[kept].get("Name") == made[kept]["Name"], (
        f"surviving task now listed as {after[kept].get('Name')!r}, expected {made[kept]['Name']!r}"
    )

    code, message = _refusal(lambda: iotw.get_fuota_task(Id=gone))
    got = (code, _UUID_IN_TEXT.sub("<id>", message or ""))
    want = (
        "ResourceNotFoundException",
        "Cannot complete the step because resource is not found, with resource type "
        "FuotaTask, resource Id <id>",
    )
    assert got == want, f"GetFuotaTask on the deleted task gave {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
