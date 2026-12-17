"""terminate-naming-an-unknown-instance-id-rejected-and-terminates-none."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminate-naming-an-unknown-instance-id-rejected-and-terminates-none"
GROUP = "instance-lifecycle"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
# Well-formed but never issued: refused by lookup, not by syntax. Arbitrary hex suffixes can
# fail EC2's id syntax check, so the suffix is a low serial.
_UNKNOWN = "i-00000000000000011"
_INSTANCE_ID = re.compile(r"i-[0-9a-f]{17}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found codes pass."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tag_spec(resource_type: str, name: str) -> dict:
    return {"ResourceType": resource_type,
            "Tags": [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]}


def _state(ec2, instance_id: str) -> str:
    reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return reservations[0]["Instances"][0]["State"]["Name"]


def _wait_state(ec2, instance_id: str, want: str, budget_s: float) -> None:
    """Poll the instance until it reports ``want``; a not-yet-visible id counts as not there."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        try:
            seen = _state(ec2, instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance never reached {want!r} in {budget_s}s; last {seen!r}")
        time.sleep(2)


def _terminate_and_wait(ec2, instance_id: str, budget_s: float = 420.0) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _wait_state(ec2, instance_id, "terminated", budget_s)


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 120.0))


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TerminateInstances naming a live instance beside an unknown id is refused as not found and
    terminates neither; the same call without the unknown id then terminates the live one.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-term-unknown-")

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.72.0.0/16", TagSpecifications=[_tag_spec("vpc", name)]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.72.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[_tag_spec("subnet", name)],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))

    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    launched = ec2.run_instances(
        ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=[_tag_spec("instance", name), _tag_spec("volume", name)],
    )["Instances"]
    instance_id = launched[0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda i=instance_id: _terminate_and_wait(ec2, i),
                             "InvalidInstanceID.NotFound"))
    assert _INSTANCE_ID.fullmatch(instance_id), f"instance id {instance_id!r} is not i- + 17 hex"
    _wait_state(ec2, instance_id, "running", _budget(ctx, 300.0))

    code, msg = _error(lambda: ec2.terminate_instances(InstanceIds=[instance_id, _UNKNOWN]))
    assert (code, msg) == (
        "InvalidInstanceID.NotFound", f"The instance ID '{_UNKNOWN}' does not exist"
    ), f"terminating a live and an unknown id answered {(code, msg)!r}"

    # The refused request terminated nothing: the live instance keeps running across reads.
    # fixed-wait: three spaced reads are the freeze detector, not a wait for a condition.
    for _ in range(3):
        state = _state(ec2, instance_id)
        assert state == "running", f"after the refused terminate the instance is {state!r}"
        time.sleep(2)

    done = ec2.terminate_instances(InstanceIds=[instance_id])["TerminatingInstances"]
    assert [t["InstanceId"] for t in done] == [instance_id], (
        f"the control terminate reported instances {[t['InstanceId'] for t in done]!r}"
    )
    assert done[0]["PreviousState"]["Name"] == "running", (
        f"the control terminate's previous state was {done[0]['PreviousState']!r}"
    )
    assert done[0]["CurrentState"]["Name"] in ("shutting-down", "terminated"), (
        f"the control terminate's current state was {done[0]['CurrentState']!r}"
    )
    _wait_state(ec2, instance_id, "terminated", _budget(ctx, 420.0))

    again = ec2.terminate_instances(InstanceIds=[instance_id])["TerminatingInstances"]
    assert [(t["InstanceId"], t["PreviousState"]["Name"], t["CurrentState"]["Name"])
            for t in again] == [(instance_id, "terminated", "terminated")], (
        f"terminating the terminated instance again answered {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
