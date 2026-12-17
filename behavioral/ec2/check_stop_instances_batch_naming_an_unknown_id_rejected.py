"""stop-instances-batch-naming-an-unknown-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-instances-batch-naming-an-unknown-id-rejected"
GROUP = "instance-state"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
# A well-formed id in the short (8 hex digit) form, which no instance in the account carries;
# EC2 refuses many hand-made 17-digit ids as malformed rather than unknown.
_UNKNOWN = "i-1a2b3c4d"


def _tag_spec(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK},
                                             {"Key": "Name", "Value": name}]}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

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
    raise AssertionError(f"expected StopInstances to be refused, but it returned {result!r}")


def _state(ec2, instance_id: str) -> str:
    found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    assert len(found) == 1 and len(found[0]["Instances"]) == 1, (
        f"DescribeInstances for the launched instance returned {len(found)} reservation(s)"
    )
    return found[0]["Instances"][0]["State"]["Name"]


def _await_state(ec2, instance_id: str, want: str, budget_s: float) -> None:
    """Poll the instance until it reports ``want``; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            last = _state(ec2, instance_id)
        except ClientError as exc:
            # A just-launched id can be unknown to reads for a moment.
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
        if last == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance never reached {want!r} in {budget_s:.0f}s; last {last!r}")
        time.sleep(2)


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _await_state(ec2, instance_id, "terminated", 600)


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet, waiting out the terminated instance's interface release."""
    delay = 2.0
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120))


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopInstances naming a running instance beside an unknown id is refused whole with
    InvalidInstanceID.NotFound and stops nothing; the same call without the unknown id stops it.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    name = ctx.unique_name("sim2real-stopbatch-")
    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/16",
                            TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, subnet_id))

    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"the public AMI parameter held {ami!r}"
    launched = ec2.run_instances(
        ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=_tag_spec("instance", name) + _tag_spec("volume", name),
    )["Instances"]
    instance_id = launched[0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert len(launched) == 1 and re.fullmatch(r"i-[0-9a-f]{17}", instance_id), (
        f"RunInstances returned {len(launched)} instance(s), first id shaped {len(instance_id)} chars"
    )
    _await_state(ec2, instance_id, "running", _budget(ctx, 600))

    code, msg = _refusal(lambda: ec2.stop_instances(InstanceIds=[instance_id, _UNKNOWN]))
    assert (code, msg) == ("InvalidInstanceID.NotFound", f"The instance ID '{_UNKNOWN}' does not exist"), (
        f"a batch naming an unknown id must be refused as not found, got {(code, msg)!r}"
    )

    # The refused batch must not have started stopping its known member: three reads agree.
    seen = []
    for _ in range(3):
        seen.append(_state(ec2, instance_id))
        if seen[-1] != "running":
            break
        time.sleep(2)
    assert seen == ["running"] * 3, f"after the refused batch the instance reported {seen!r}"

    stopped = ec2.stop_instances(InstanceIds=[instance_id])["StoppingInstances"]
    assert [s["InstanceId"] for s in stopped] == [instance_id], (
        f"StopInstances without the unknown id reported {len(stopped)} change(s) for other ids"
    )
    assert stopped[0]["PreviousState"]["Name"] == "running", (
        f"the stop's PreviousState was {stopped[0]['PreviousState']['Name']!r}, expected 'running'"
    )
    _await_state(ec2, instance_id, "stopped", _budget(ctx, 600))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
