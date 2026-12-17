"""spot-fleet-request-id-without-its-resource-type-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "spot-fleet-request-id-without-its-resource-type-rejected"
GROUP = "validation"
SERVICES = ["application-autoscaling"]

_NS = "ec2"
_DIM = "ec2:spot-fleet-request:TargetCapacity"
_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "spotfleet.amazonaws.com"}}],
})
_GRANTS = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
        "ec2:RunInstances", "ec2:CreateTags", "ec2:TerminateInstances", "ec2:DescribeImages",
        "ec2:DescribeSubnets", "ec2:DescribeInstances", "ec2:DescribeInstanceStatus"]}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises, naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _tags(kind: str, label: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]


def _state(ec2, sfr: str) -> dict:
    return ec2.describe_spot_fleet_requests(SpotFleetRequestIds=[sfr])["SpotFleetRequestConfigs"][0]


def _cancel(ec2, sfr: str) -> None:
    """Cancel the request and wait until it reads cancelled with no instance left."""
    if not _state(ec2, sfr)["SpotFleetRequestState"].startswith("cancelled"):
        ec2.cancel_spot_fleet_requests(SpotFleetRequestIds=[sfr], TerminateInstances=True)
    deadline = time.monotonic() + 120
    while True:
        held = ec2.describe_spot_fleet_instances(SpotFleetRequestId=sfr)["ActiveInstances"]
        if _state(ec2, sfr)["SpotFleetRequestState"].startswith("cancelled") and not held:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"fleet request still holds {len(held)} instance(s)")
        time.sleep(2)


def _empty_fleet(ctx, ec2, iam, ssm, label: str) -> str:
    """A maintain-type Spot Fleet request of our own at TargetCapacity 0, active."""
    iam.create_role(RoleName=label, AssumeRolePolicyDocument=_ASSUME,
                    Tags=[{"Key": "sim2real", "Value": label}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=label), "NoSuchEntity"))
    iam.put_role_policy(RoleName=label, PolicyName="launch", PolicyDocument=_GRANTS)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=label, PolicyName="launch"),
                             "NoSuchEntity"))
    role = iam.get_role(RoleName=label)["Role"]["Arn"]

    vpc = ec2.create_vpc(CidrBlock="10.84.0.0/16", TagSpecifications=_tags("vpc", label))
    vpc_id = vpc["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    offered = sorted({o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}])["InstanceTypeOfferings"]})
    up = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    zones = [z for z in offered if z in up]
    assert zones, f"no available zone offers t3.micro; offered {offered!r}"
    sub = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.84.0.0/24", AvailabilityZone=zones[0],
                            TagSpecifications=_tags("subnet", label))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=sub), "InvalidSubnetID.NotFound"))

    image = ssm.get_parameter(Name=_AMI)["Parameter"]["Value"]
    config = {"IamFleetRole": role, "TargetCapacity": 0, "Type": "maintain",
              "LaunchSpecifications": [{"ImageId": image, "InstanceType": "t3.micro",
                                        "SubnetId": sub}],
              "TagSpecifications": _tags("spot-fleet-request", label)}
    sfr = None
    for attempt in range(10):  # the new role may not be assumable by Spot Fleet yet
        try:
            sfr = ec2.request_spot_fleet(SpotFleetRequestConfig=config)["SpotFleetRequestId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSpotFleetRequestConfig" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _cancel(ec2, sfr), "InvalidSpotFleetRequestId.NotFound"))
    deadline = time.monotonic() + 180
    while True:
        status = _state(ec2, sfr)["SpotFleetRequestState"]
        if status == "active":
            return sfr
        if time.monotonic() > deadline:
            raise AssertionError(f"fleet request is {status!r} after 180s, not active")
        time.sleep(2)


def _registered(aas, *ids: str) -> list:
    found = aas.describe_scalable_targets(ServiceNamespace=_NS, ResourceIds=list(ids))
    return [(t["ResourceId"], t["MinCapacity"], t["MaxCapacity"]) for t in found["ScalableTargets"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A live Spot Fleet request id passed without its spot-fleet-request/ resource type is refused
    and registers nothing, while the same id with the type registers and reads back.
    """
    ec2 = ctx.client("ec2")
    aas = ctx.client("application-autoscaling")
    label = ctx.unique_name("sim2real-aas-sfrbare-")
    sfr = _empty_fleet(ctx, ec2, ctx.client("iam"), ctx.client("ssm"), label)
    typed = f"spot-fleet-request/{sfr}"

    got = _refusal(lambda: aas.register_scalable_target(
        ServiceNamespace=_NS, ResourceId=sfr, ScalableDimension=_DIM, MinCapacity=0, MaxCapacity=0))
    assert got == ("ValidationException",
                   "Unsupported service namespace, resource type or scalable dimension"), (
        f"a bare request id gave {got!r}")
    assert _registered(aas, sfr, typed) == [], "the refused registration left a scalable target"

    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=typed, ScalableDimension=_DIM,
                                 MinCapacity=0, MaxCapacity=0)
    ctx.on_cleanup(_teardown(lambda: aas.deregister_scalable_target(
        ServiceNamespace=_NS, ResourceId=typed, ScalableDimension=_DIM), "ObjectNotFoundException"))
    rows = _registered(aas, sfr, typed)
    assert rows == [(typed, 0, 0)], f"after the typed registration the scoped read gave {rows!r}"
    capacity = _state(ec2, sfr)["SpotFleetRequestConfig"]["TargetCapacity"]
    assert capacity == 0, f"a 0..0 registration moved the request's TargetCapacity to {capacity!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
