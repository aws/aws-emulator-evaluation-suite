"""replace-root-volume-task-client-token-retry-replaces-the-root-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replace-root-volume-task-client-token-retry-replaces-the-root-once"
GROUP = "idempotency"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_TERMINAL_TASK = ("succeeded", "failed", "failed-detached")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float, reserve: float) -> float:
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return max(10.0, min(cap, left - reserve))


def _until(read, done, budget_s: float, what: str):
    """Call ``read()`` until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last {value!r}")
        time.sleep(2)


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [
        {"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK},
    ]}]


def _retry_dependency(fn, budget_s: float) -> None:
    """Run a delete, waiting out a DependencyViolation while released interfaces drain."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    for _ in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation":
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    fn()


def _subnet(ctx, ec2, name: str) -> str:
    """An own VPC and a subnet in an available zone that offers the instance type."""
    vpc_id = ec2.create_vpc(CidrBlock="10.93.0.0/16", TagSpecifications=_tag_spec("vpc", name))[
        "Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc_id), 120),
                             "InvalidVpcID.NotFound"))
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE!r}; offered {sorted(offered)!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.93.4.0/24", AvailabilityZone=zones[0],
        TagSpecifications=_tag_spec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(
        lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet_id), 120),
        "InvalidSubnetID.NotFound"))
    return subnet_id


def _image(ec2) -> str:
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
        {"Name": "state", "Values": ["available"]},
    ])["Images"]
    assert images, "no Amazon Linux 2023 x86_64 image is published in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _instance(ec2, instance_id: str) -> dict:
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _root_volume(inst: dict) -> str | None:
    for m in inst.get("BlockDeviceMappings", []):
        if m["DeviceName"] == inst["RootDeviceName"]:
            return m["Ebs"]["VolumeId"]
    return None


def _terminate(ec2, instance_id: str, budget_s: float) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id],
        WaiterConfig={"Delay": 2, "MaxAttempts": int(budget_s // 2)},
    )


def _tasks_for(ec2, instance_id: str) -> list:
    out = []
    token = None
    while True:
        kwargs = {"Filters": [{"Name": "instance-id", "Values": [instance_id]}]}
        if token:
            kwargs["NextToken"] = token
        page = ec2.describe_replace_root_volume_tasks(**kwargs)
        out.extend(page["ReplaceRootVolumeTasks"])
        token = page.get("NextToken")
        if not token:
            return out


def _volume_gone(ec2, volume_id: str) -> bool:
    try:
        vols = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return True
        raise
    return not vols


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateReplaceRootVolumeTask retried with its client token and identical parameters returns
    the first task: the instance holds one task, its root is replaced once, the old root deleted.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/replace-root.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-rrv-idem-")
    subnet_id = _subnet(ctx, ec2, name)

    launched = ec2.run_instances(
        ImageId=_image(ec2), InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=_tag_spec("instance", name) + _tag_spec("volume", name),
    )["Instances"][0]
    instance_id = launched["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id, _budget(ctx, 600, 60)),
                             "InvalidInstanceID.NotFound"))
    assert instance_id.startswith("i-"), "the launch returned an instance id without the i- prefix"

    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    original_root = _until(lambda: _root_volume(_instance(ec2, instance_id)), bool,
                           _budget(ctx, 120, 600), "the root volume attaching")
    assert original_root.startswith("vol-"), "the original root volume id lacks the vol- prefix"

    request = {
        "InstanceId": instance_id,
        "ClientToken": ctx.unique_name("tok-"),
        "DeleteReplacedRootVolume": True,
        "TagSpecifications": _tag_spec("replace-root-volume-task", name),
    }
    first = ec2.create_replace_root_volume_task(**request)["ReplaceRootVolumeTask"]
    second = ec2.create_replace_root_volume_task(**request)["ReplaceRootVolumeTask"]
    task_id = first["ReplaceRootVolumeTaskId"]
    assert task_id.startswith("replacevol-"), "the task id lacks the replacevol- prefix"
    assert second["ReplaceRootVolumeTaskId"] == task_id, (
        "the retry with the same client token returned another task id, not the first task's"
    )
    assert second["InstanceId"] == instance_id, "the retried task names another instance"

    done = _until(lambda: _tasks_for(ec2, instance_id),
                  lambda ts: any(t["ReplaceRootVolumeTaskId"] == task_id
                                 and t["TaskState"] in _TERMINAL_TASK for t in ts),
                  _budget(ctx, 600, 600), "the replace-root-volume task finishing")
    ids = sorted(t["ReplaceRootVolumeTaskId"] for t in done)
    assert ids == [task_id], f"the instance holds {len(ids)} replace-root-volume tasks; expected 1"
    state = done[0]["TaskState"]
    assert state == "succeeded", f"the replace-root-volume task ended in {state!r}"
    assert done[0]["DeleteReplacedRootVolume"] is True, (
        f"the task read back DeleteReplacedRootVolume={done[0].get('DeleteReplacedRootVolume')!r}"
    )

    new_root = _root_volume(_instance(ec2, instance_id))
    assert new_root and new_root != original_root, (
        f"after the task the root volume is unchanged (replaced={new_root != original_root!r})"
    )
    assert new_root.startswith("vol-"), "the new root volume id lacks the vol- prefix"
    vol = ec2.describe_volumes(VolumeIds=[new_root])["Volumes"][0]
    assert vol["State"] == "in-use", f"the new root volume is {vol['State']!r}, expected in-use"
    links = [(a["InstanceId"] == instance_id, a["State"]) for a in vol["Attachments"]]
    assert links == [(True, "attached")], (
        f"the new root volume's attachments read (this instance, state) {links!r}"
    )
    _until(lambda: _volume_gone(ec2, original_root), bool, _budget(ctx, 300, 600),
           "the replaced root volume being deleted")

    settled = _tasks_for(ec2, instance_id)
    again = sorted(t["ReplaceRootVolumeTaskId"] for t in settled)
    assert again == [task_id], (
        f"once settled the instance holds {len(again)} replace-root-volume tasks; expected 1"
    )
    assert _root_volume(_instance(ec2, instance_id)) == new_root, (
        "the root volume changed again after the single task finished"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
