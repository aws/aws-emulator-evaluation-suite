"""report-instance-status-with-unlisted-status-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "report-instance-status-with-unlisted-status-rejected"
GROUP = "instance-health-feedback"
SERVICES = ["ec2"]

_TYPE = "t3.micro"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the report was accepted though it should be refused: {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 120.0))


def _instance_state(ec2, instance_id: str) -> str:
    reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return reservations[0]["Instances"][0]["State"]["Name"]


def _wait_running(ctx, ec2, instance_id: str) -> None:
    end = _deadline(ctx, 600.0)
    state = "unknown"
    while time.monotonic() < end:
        try:
            state = _instance_state(ec2, instance_id)
        except ClientError as exc:
            # A just-launched id can be briefly unknown to Describe.
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
        if state == "running":
            return
        if state in ("shutting-down", "terminated", "stopping", "stopped"):
            raise AssertionError(f"instance left the launch path in state {state!r}")
        time.sleep(2)
    raise AssertionError(f"instance never reached running; last state {state!r}")


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    end = time.monotonic() + 480.0
    state = "unknown"
    while time.monotonic() < end:
        state = _instance_state(ec2, instance_id)
        if state == "terminated":
            return
        time.sleep(2)
    raise AssertionError(f"instance still {state!r} after its terminate")


def _usable_zone(ec2) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {_TYPE!r}; offered: {sorted(offered)!r}"
    return usable[0]


def _amazon_linux_image(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "no available Amazon Linux 2023 x86_64 image is published by amazon"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A health report on a running instance is accepted with status ok or impaired, and a status
    outside those two, including a different letter case, is refused with a validation error.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-ris-")

    def tag_spec(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                                {"Key": "Name", "Value": name}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.51.0.0/16", TagSpecifications=tag_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), (
        f"CreateVpc returned VpcId {vpc_id!r}"
    )

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.51.1.0/24", AvailabilityZone=_usable_zone(ec2),
        TagSpecifications=tag_spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
        f"CreateSubnet returned SubnetId {subnet_id!r}"
    )

    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real instance status report", VpcId=vpc_id,
        TagSpecifications=tag_spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=group_id: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), (
        f"CreateSecurityGroup returned GroupId {group_id!r}"
    )

    launched = ec2.run_instances(
        ImageId=_amazon_linux_image(ec2), InstanceType=_TYPE, MinCount=1, MaxCount=1,
        SubnetId=subnet_id, SecurityGroupIds=[group_id],
        TagSpecifications=tag_spec("instance") + tag_spec("volume"),
    )
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda i=instance_id: _terminate(ec2, i), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"RunInstances returned InstanceId {instance_id!r}"
    )

    _wait_running(ctx, ec2, instance_id)

    for status in ("ok", "impaired"):
        answer = ec2.report_instance_status(
            Instances=[instance_id], Status=status, ReasonCodes=["unresponsive"]
        )
        code = answer["ResponseMetadata"]["HTTPStatusCode"]
        assert code == 200, f"a report with status {status!r} answered HTTP {code!r}"

    for status in ("degraded", "OK"):
        got = _refusal(lambda s=status: ec2.report_instance_status(
            Instances=[instance_id], Status=s, ReasonCodes=["unresponsive"]))
        want = ("InvalidParameterValue", f"status {status} is neither ok nor impaired")
        assert got == want, f"a report with status {status!r} was refused with {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
