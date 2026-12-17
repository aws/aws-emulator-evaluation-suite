"""terminated-instance-refuses-stop-and-start-and-an-accepted-reboot-leaves-it-terminated."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminated-instance-refuses-stop-and-start-and-an-accepted-reboot-leaves-it-terminated"
GROUP = "instance-lifecycle"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_VPC_CIDR = "10.83.0.0/16"
_SUBNET_CIDR = "10.83.4.0/24"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it returned {out!r}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _states(ec2, ids: list[str]) -> dict[str, str]:
    found = ec2.describe_instances(InstanceIds=ids)["Reservations"]
    return {i["InstanceId"]: i["State"]["Name"] for r in found for i in r["Instances"]}


def _await_states(ec2, ids: list[str], wanted: str, budget_s: float) -> None:
    """Poll until every instance in ``ids`` is ``wanted``, backing off from 2 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    seen: dict[str, str] = {}
    while True:
        try:
            seen = _states(ec2, ids)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
        if len(seen) == len(ids) and all(s == wanted for s in seen.values()):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instances never all reached {wanted!r}; last states {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _terminate_all(ec2, ids: list[str]) -> None:
    ec2.terminate_instances(InstanceIds=ids)
    _await_states(ec2, ids, "terminated", 420.0)


def _delete_after_release(delete) -> None:
    """Retry a network delete while a terminated instance still holds its interface."""
    pause = 2.0
    for attempt in range(8):
        try:
            delete()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _zone_for(ec2, instance_type: str) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {instance_type!r}; offered in {sorted(offered)!r}"
    return zones[0]


def _latest_amazon_linux(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
                 {"Name": "architecture", "Values": ["x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert images, "no Amazon-owned Amazon Linux 2023 x86_64 image is listed"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A terminated instance is beyond recovery: StopInstances and StartInstances on it are refused
    IncorrectInstanceState, and a RebootInstances AWS accepts leaves it terminated beside a live twin.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_TerminateInstances.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-term-")

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: _delete_after_release(lambda: ec2.delete_vpc(VpcId=v)),
                             "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=_zone_for(ec2, _TYPE),
        TagSpecifications=_tagged("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(
        lambda s=subnet_id: _delete_after_release(lambda: ec2.delete_subnet(SubnetId=s)),
        "InvalidSubnetID.NotFound"))

    launched = ec2.run_instances(
        ImageId=_latest_amazon_linux(ec2), InstanceType=_TYPE, MinCount=2, MaxCount=2,
        SubnetId=subnet_id,
        TagSpecifications=_tagged("instance", name) + _tagged("volume", name),
    )["Instances"]
    ids = [i["InstanceId"] for i in launched]
    ctx.on_cleanup(_teardown(lambda got=tuple(ids): _terminate_all(ec2, list(got)),
                             "InvalidInstanceID.NotFound"))
    assert len(ids) == 2, f"asked for two instances, RunInstances returned {len(ids)}"
    for iid in ids:
        assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"instance id has an unexpected shape: {iid!r}"
    gone, twin = ids

    _await_states(ec2, ids, "running", 300.0)
    ec2.terminate_instances(InstanceIds=[gone])
    _await_states(ec2, [gone], "terminated", 420.0)

    stop = _refusal(lambda: ec2.stop_instances(InstanceIds=[gone]))
    assert stop == ("IncorrectInstanceState",
                    f"This instance '{gone}' is not in a state from which it can be stopped."), (
        f"StopInstances on the terminated instance answered {stop!r}"
    )
    start = _refusal(lambda: ec2.start_instances(InstanceIds=[gone]))
    assert start == ("IncorrectInstanceState",
                     f"The instance '{gone}' is not in a state from which it can be started."), (
        f"StartInstances on the terminated instance answered {start!r}"
    )

    ec2.reboot_instances(InstanceIds=[gone])
    ec2.reboot_instances(InstanceIds=[twin])
    after = _states(ec2, ids)
    assert after == {gone: "terminated", twin: "running"}, (
        f"after the refused calls and both reboots the states are {after!r}"
    )
    survivors = ec2.describe_instances(
        Filters=[{"Name": "tag:sim2real", "Values": [name]},
                 {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}],
    )["Reservations"]
    live = sorted(i["InstanceId"] for r in survivors for i in r["Instances"])
    assert live == [twin], f"instances of this launch outside 'terminated' are {live!r}, expected only the twin"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
