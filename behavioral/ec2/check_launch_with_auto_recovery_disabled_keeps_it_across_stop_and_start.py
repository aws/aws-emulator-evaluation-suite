"""launch-with-auto-recovery-disabled-keeps-it-across-stop-and-start."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-with-auto-recovery-disabled-keeps-it-across-stop-and-start"
GROUP = "instance-maintenance"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_TAG = {"Key": "sim2real", "Value": CHECK}


def _tagspec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [_TAG, {"Key": "Name", "Value": name}]}]


def _settle(read, done, *, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 180.0))


def _latest_al2023(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "DescribeImages found no Amazon-owned AL2023 x86_64 image"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _zone_for(ec2, itype: str) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available Availability Zone offers {itype!r}; offered in {sorted(offered)!r}"
    return usable[0]


def _gone_ok(undo, code: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return run_undo


def _terminate_all(ec2, ids: list) -> None:
    """Terminate every instance, then wait until each reads terminated."""
    if not ids:
        return
    try:
        ec2.terminate_instances(InstanceIds=ids)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=ids, WaiterConfig={"Delay": 2, "MaxAttempts": 240}
    )


def _auto_recovery(ec2, iid: str) -> str:
    inst = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
    return inst["MaintenanceOptions"]["AutoRecovery"]


def _state(ec2, iid: str) -> str:
    try:
        resp = ec2.describe_instances(InstanceIds=[iid])
    except ClientError as exc:
        # A just-launched id can be unknown to reads for a moment.
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "unknown"
        raise
    return resp["Reservations"][0]["Instances"][0]["State"]["Name"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RunInstances with MaintenanceOptions AutoRecovery disabled launches an instance whose
    simplified automatic recovery stays disabled through a stop and start, while a twin launched
    without the option reports default.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-configuration-recovery.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-autorec-")

    vpc = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert vpc.startswith("vpc-"), f"CreateVpc returned id {vpc!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.73.1.0/24", AvailabilityZone=_zone_for(ec2, _TYPE),
        TagSpecifications=_tagspec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert subnet.startswith("subnet-"), f"CreateSubnet returned id {subnet!r}"
    image = _latest_al2023(ec2)

    launched: list = []
    ctx.on_cleanup(lambda: _terminate_all(ec2, list(launched)), holds_earlier=True)
    common = dict(
        ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
        TagSpecifications=_tagspec("instance", name) + _tagspec("volume", name),
    )
    off = ec2.run_instances(MaintenanceOptions={"AutoRecovery": "disabled"}, **common)["Instances"][0]
    launched.append(off["InstanceId"])
    twin = ec2.run_instances(**common)["Instances"][0]
    launched.append(twin["InstanceId"])
    off_id, twin_id = launched
    assert off_id.startswith("i-") and twin_id.startswith("i-"), f"instance ids {launched!r}"
    assert off["MaintenanceOptions"]["AutoRecovery"] == "disabled", (
        f"RunInstances with AutoRecovery disabled answered MaintenanceOptions {off['MaintenanceOptions']!r}"
    )
    assert twin["MaintenanceOptions"]["AutoRecovery"] == "default", (
        f"RunInstances without MaintenanceOptions answered {twin['MaintenanceOptions']!r}"
    )

    for iid in launched:
        state = _settle(lambda i=iid: _state(ec2, i), lambda s: s in ("running", "terminated"),
                        what=f"{iid} running", budget_s=_cap(ctx, 300.0))
        assert state == "running", f"instance {iid} ended {state!r}, expected 'running'"

    running = {iid: _auto_recovery(ec2, iid) for iid in launched}
    assert running == {off_id: "disabled", twin_id: "default"}, (
        f"DescribeInstances AutoRecovery by instance while running: {running!r}"
    )

    ec2.stop_instances(InstanceIds=[off_id])
    stopped = _settle(lambda: _state(ec2, off_id), lambda s: s in ("stopped", "terminated"),
                      what=f"{off_id} stopped", budget_s=_cap(ctx, 420.0))
    assert stopped == "stopped", f"instance {off_id} ended {stopped!r} after StopInstances"
    ec2.start_instances(InstanceIds=[off_id])
    restarted = _settle(lambda: _state(ec2, off_id), lambda s: s in ("running", "terminated"),
                        what=f"{off_id} running again", budget_s=_cap(ctx, 300.0))
    assert restarted == "running", f"instance {off_id} ended {restarted!r} after StartInstances"

    after = {iid: _auto_recovery(ec2, iid) for iid in launched}
    assert after == {off_id: "disabled", twin_id: "default"}, (
        f"DescribeInstances AutoRecovery by instance after the stop and start: {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
