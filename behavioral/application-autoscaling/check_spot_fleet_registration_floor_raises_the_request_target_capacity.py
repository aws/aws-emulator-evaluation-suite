"""spot-fleet-registration-floor-raises-the-request-target-capacity."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "spot-fleet-registration-floor-raises-the-request-target-capacity"
GROUP = "data-plane"
SERVICES = ["application-autoscaling"]

_DIM = "ec2:spot-fleet-request:TargetCapacity"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPES = ("t3.micro", "t3a.micro")
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "spotfleet.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_FLEET_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
        "ec2:RunInstances", "ec2:CreateTags", "ec2:TerminateInstances", "ec2:DescribeImages",
        "ec2:DescribeSubnets", "ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
        "ec2:RequestSpotInstances", "ec2:DescribeSpotInstanceRequests",
        "ec2:CancelSpotInstanceRequests"]}],
}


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


def _poll(read, done, what: str, budget_s: float = 240.0):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s}s waiting for {what}; last {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)  # backs off from 1 s to keep the read count low


def _tag_spec(kind: str, label: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label},
                                             {"Key": "Name", "Value": label}]}]


def _subnet(ctx, ec2, label: str) -> str:
    """A tagged VPC and subnet of our own, in a zone that offers the fleet's instance types."""
    vpc = ec2.create_vpc(CidrBlock="10.83.0.0/16",
                         TagSpecifications=_tag_spec("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPES[0]]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_TYPES[0]!r}; offerings {sorted(offered)!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.83.1.0/24", AvailabilityZone=usable[0],
                               TagSpecifications=_tag_spec("subnet", label))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _delete_subnet(ec2, subnet), "InvalidSubnetID.NotFound"))
    return subnet


def _delete_subnet(ec2, subnet: str) -> None:
    """Delete the subnet, waiting out network interfaces a terminating instance still holds."""
    for attempt in range(8):
        try:
            ec2.delete_subnet(SubnetId=subnet)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(2 ** min(attempt, 4))


def _fleet_role(ctx, iam, label: str) -> str:
    iam.create_role(RoleName=label, AssumeRolePolicyDocument=json.dumps(_TRUST),
                    Tags=[{"Key": "sim2real", "Value": label}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=label), "NoSuchEntity"))
    iam.put_role_policy(RoleName=label, PolicyName="fleet", PolicyDocument=json.dumps(_FLEET_POLICY))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=label, PolicyName="fleet"),
                             "NoSuchEntity"))
    return iam.get_role(RoleName=label)["Role"]["Arn"]


def _request_fleet(ec2, config: dict) -> str:
    """RequestSpotFleet, retried while a role created moments ago is not yet assumable."""
    for attempt in range(10):
        try:
            return ec2.request_spot_fleet(SpotFleetRequestConfig=config)["SpotFleetRequestId"]
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidSpotFleetRequestConfig" or "role" not in msg.lower() \
                    or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _fleet(ec2, sfr: str) -> dict:
    return ec2.describe_spot_fleet_requests(SpotFleetRequestIds=[sfr])["SpotFleetRequestConfigs"][0]


def _fleet_instances(ec2, sfr: str) -> list:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:aws:ec2spot:fleet-request-id", "Values": [sfr]}])
    return [(i["InstanceId"], i["State"]["Name"]) for p in pages for r in p["Reservations"]
            for i in r["Instances"]]


def _retire_fleet(ec2, sfr: str) -> None:
    """Cancel the request with its instances, and wait until every one is terminated."""
    if not _fleet(ec2, sfr)["SpotFleetRequestState"].startswith("cancelled"):
        ec2.cancel_spot_fleet_requests(SpotFleetRequestIds=[sfr], TerminateInstances=True)
    _poll(lambda: _fleet_instances(ec2, sfr),
          lambda insts: all(state == "terminated" for _, state in insts),
          "the fleet's instances to terminate", budget_s=300)


def _targets(aas, resource_id: str) -> list:
    return aas.describe_scalable_targets(ServiceNamespace="ec2", ResourceIds=[resource_id],
                                         ScalableDimension=_DIM)["ScalableTargets"]


def _activities(aas, resource_id: str) -> list:
    return aas.describe_scaling_activities(ServiceNamespace="ec2", ResourceId=resource_id,
                                           ScalableDimension=_DIM)["ScalingActivities"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Spot Fleet registered as spot-fleet-request/<request id> with a MinCapacity above its
    target capacity has that request's TargetCapacity raised to the floor by Application Auto Scaling.
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    aas = ctx.client("application-autoscaling")
    label = ctx.unique_name("sim2real-aas-sfr-")

    role_arn = _fleet_role(ctx, iam, label)
    subnet = _subnet(ctx, ec2, label)
    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    config = {
        "IamFleetRole": role_arn, "TargetCapacity": 0, "Type": "maintain",
        "AllocationStrategy": "priceCapacityOptimized", "TerminateInstancesWithExpiration": True,
        "LaunchSpecifications": [
            {"ImageId": ami, "InstanceType": t, "SubnetId": subnet,
             "TagSpecifications": _tag_spec("instance", label)} for t in _TYPES],
        "TagSpecifications": _tag_spec("spot-fleet-request", label),
    }
    sfr = _request_fleet(ec2, config)
    ctx.on_cleanup(_teardown(lambda: _retire_fleet(ec2, sfr), "InvalidSpotFleetRequestId.NotFound"))
    _poll(lambda: _fleet(ec2, sfr)["SpotFleetRequestState"], lambda s: s == "active",
          "the fleet request to become active")
    before = _fleet(ec2, sfr)["SpotFleetRequestConfig"]["TargetCapacity"]
    assert before == 0, f"the request was created with TargetCapacity 0 but reads {before!r}"

    resource_id = f"spot-fleet-request/{sfr}"
    arn = aas.register_scalable_target(ServiceNamespace="ec2", ResourceId=resource_id,
                                       ScalableDimension=_DIM, MinCapacity=1,
                                       MaxCapacity=2)["ScalableTargetARN"]
    ctx.on_cleanup(_teardown(lambda: aas.deregister_scalable_target(
        ServiceNamespace="ec2", ResourceId=resource_id, ScalableDimension=_DIM),
        "ObjectNotFoundException"))
    prefix = f"arn:aws:application-autoscaling:{ctx.region}:{ctx.account}:scalable-target/"
    assert arn.startswith(prefix), f"ScalableTargetARN {arn!r} does not start with {prefix!r}"

    targets = _targets(aas, resource_id)
    got = [(t["ResourceId"], t["MinCapacity"], t["MaxCapacity"], t["ScalableTargetARN"])
           for t in targets]
    assert got == [(resource_id, 1, 2, arn)], f"scoped read gave {got!r}"

    acts = _poll(lambda: _activities(aas, resource_id),
                 lambda a: bool(a) and all(x["StatusCode"] == "Successful" for x in a),
                 "the registration activity to succeed")
    shapes = [(a["Cause"], a["Description"]) for a in acts]
    assert shapes == [("minimum capacity was set to 1", "Setting target capacity to 1.")], (
        f"registration activities were {shapes!r}")

    capacity = _poll(lambda: _fleet(ec2, sfr)["SpotFleetRequestConfig"]["TargetCapacity"],
                     lambda c: c == 1, "the request's TargetCapacity to reach the floor 1")
    assert capacity == 1, f"the request's TargetCapacity is {capacity!r}, expected the floor 1"

    aas.deregister_scalable_target(ServiceNamespace="ec2", ResourceId=resource_id,
                                   ScalableDimension=_DIM)
    assert _targets(aas, resource_id) == [], "the deregistered target still reads back"
    _retire_fleet(ec2, sfr)
    state = _fleet(ec2, sfr)["SpotFleetRequestState"]
    assert state.startswith("cancelled"), f"the retired request reads state {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
