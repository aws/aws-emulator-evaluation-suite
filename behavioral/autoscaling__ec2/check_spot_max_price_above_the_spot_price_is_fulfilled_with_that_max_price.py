"""spot-max-price-above-the-spot-price-is-fulfilled-with-that-max-price."""
from __future__ import annotations

import datetime
import time
from decimal import ROUND_UP, Decimal

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "spot-max-price-above-the-spot-price-is-fulfilled-with-that-max-price"
GROUP = "spot"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TAG = {"Key": "sim2real", "Value": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup that returns only when ``undo`` succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, ready, what: str, budget_s: float):
    """Read until ``ready(value)`` holds; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f} s; last read {value!r}")
        time.sleep(2)


def _zone(ec2) -> str:
    """The first available zone, by name, that offers the instance type."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE!r}; offerings were {sorted(offered)!r}"
    return zones[0]


def _spot_price(ec2, zone: str) -> Decimal:
    """The zone's current Linux Spot price for the instance type."""
    rows = ec2.describe_spot_price_history(
        InstanceTypes=[_TYPE], ProductDescriptions=["Linux/UNIX"], AvailabilityZone=zone,
        StartTime=datetime.datetime.now(datetime.timezone.utc))["SpotPriceHistory"]
    prices = [Decimal(r["SpotPrice"]) for r in rows if r["AvailabilityZone"] == zone]
    assert prices, f"no current Spot price for {_TYPE} in {zone}: {rows!r}"
    return max(prices)


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet, waiting with backoff while a terminated instance's interface detaches."""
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
            time.sleep(min(30, 2 ** attempt))


def _delete_group(asc, ec2, name: str) -> None:
    """Force-delete the group, then wait until it and every instance it launched are gone."""
    ids = [i["InstanceId"] for g in asc.describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"] for i in g["Instances"]]
    _teardown(lambda: asc.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True),
              "ValidationError")()
    _until(lambda: asc.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
           lambda groups: groups == [], f"group {name} deletion", 900)
    if ids:
        _until(lambda: {r["InstanceId"]: r["State"]["Name"]
                        for res in ec2.describe_instances(InstanceIds=ids)["Reservations"]
                        for r in res["Instances"]},
               lambda states: all(s == "terminated" for s in states.values()),
               "instance termination", 600)


def _members(asc, name: str) -> list[dict]:
    """The group's InService members."""
    groups = asc.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"group {name} describes as {groups!r}"
    return [i for i in groups[0]["Instances"] if i["LifecycleState"] == "InService"]


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A group asking only for Spot capacity with a SpotMaxPrice above the current Spot price gets
    its instance as a fulfilled Spot request whose price is that maximum, not an On-Demand one.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/spot-request-status.html
    """
    ec2 = ctx.client("ec2")
    asc = ctx.client("autoscaling")
    ssm = ctx.client("ssm")
    left = ctx.time_left()
    wait_s = 600.0 if left is None else max(60.0, min(600.0, left / 3))

    zone = _zone(ec2)
    current = _spot_price(ec2, zone)
    # Twice the current price, rounded up to the cent fraction Spot quotes, keeps the maximum above it.
    max_price = max(Decimal("0.001"), (current * 2).quantize(Decimal("0.0001"), rounding=ROUND_UP))
    assert max_price > current, f"maximum {max_price} is not above the Spot price {current}"
    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"{_AMI_PARAM} resolved to {ami!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [_TAG]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.72.0.0/24", AvailabilityZone=zone,
                                  TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}],
                                  )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, subnet_id))

    lt_name = ctx.unique_name("sim2real-xsvc-spotlt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={
            "ImageId": ami, "InstanceType": _TYPE,
            "TagSpecifications": [{"ResourceType": "instance", "Tags": [_TAG]},
                                  {"ResourceType": "volume", "Tags": [_TAG]}],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_TAG]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))

    name = ctx.unique_name("sim2real-xsvc-spotasg-")
    asc.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=1, DesiredCapacity=1,
        MixedInstancesPolicy={
            "LaunchTemplate": {"LaunchTemplateSpecification": {"LaunchTemplateId": lt_id,
                                                               "Version": "1"}},
            "InstancesDistribution": {
                "OnDemandBaseCapacity": 0, "OnDemandPercentageAboveBaseCapacity": 0,
                "SpotAllocationStrategy": "price-capacity-optimized",
                "SpotMaxPrice": str(max_price),
            },
        },
        VPCZoneIdentifier=subnet_id,
        Tags=[{**_TAG, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(asc, ec2, name))

    group = asc.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0]
    stored = group["MixedInstancesPolicy"]["InstancesDistribution"]["SpotMaxPrice"]
    assert Decimal(stored) == max_price, f"the group stores SpotMaxPrice {stored!r}, sent {max_price}"

    members = _until(lambda: _members(asc, name), lambda m: len(m) == 1,
                     "the Spot instance reaching InService", wait_s)
    instance_id = members[0]["InstanceId"]
    instance = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    assert instance.get("InstanceLifecycle") == "spot", (
        f"EC2 reports lifecycle {instance.get('InstanceLifecycle')!r} for the group's instance, "
        "expected 'spot'"
    )
    request_id = instance.get("SpotInstanceRequestId", "")
    assert request_id.startswith("sir-"), f"the Spot instance names request id {request_id!r}"

    request = ec2.describe_spot_instance_requests(
        SpotInstanceRequestIds=[request_id])["SpotInstanceRequests"][0]
    seen = (request["State"], request["Status"]["Code"], request["InstanceId"],
            Decimal(request["SpotPrice"]))
    assert seen == ("active", "fulfilled", instance_id, max_price), (
        f"the Spot request reads (state, status, instance, price) {seen!r}; expected "
        f"('active', 'fulfilled', the group's instance, {max_price})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
