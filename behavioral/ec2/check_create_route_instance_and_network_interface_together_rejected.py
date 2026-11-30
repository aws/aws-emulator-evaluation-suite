"""create-route-instance-and-network-interface-together-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-route-instance-and-network-interface-together-rejected"
GROUP = "vpc-networking"
SERVICES = ["ec2", "ssm"]

_VPC_CIDR = "10.90.0.0/16"
_SUBNET_CIDR = "10.90.1.0/24"
_DESTINATION = "192.168.40.0/24"
_INSTANCE_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_COMBO_REFUSED = (
    "InvalidParameterCombination",
    "The request must contain exactly one of gatewayId, localGatewayId, carrierGatewayId, "
    "natGatewayId, networkInterfaceId, vpcPeeringConnectionId, egressOnlyInternetGatewayId, "
    "transitGatewayId, vpcEndpointId, coreNetworkArn or instanceId",
)


def expect_error(fn, code: str, message: str) -> None:
    """Assert ``fn()`` raises a ClientError with exactly this code and message."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        actual = (err.get("Code"), err.get("Message"))
        assert actual == (code, message), f"expected {(code, message)!r}, got {actual!r}"
        return
    raise AssertionError(f"expected refusal {(code, message)!r}, call succeeded: {result!r}")


def _wait_for_state(ec2, instance_id: str, target: str, *, budget_s: float = 300.0, poll_s: float = 5.0) -> None:
    """Poll until ``instance_id`` reaches state ``target``; raise if the budget runs out.

    A DescribeInstances call made immediately after RunInstances can still answer
    InvalidInstanceID.NotFound while the instance propagates; that is retried, not raised.
    """
    deadline = time.monotonic() + budget_s
    state = None
    while True:
        try:
            instance = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
            state = instance["State"]["Name"]
            if state == target:
                return
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "InvalidInstanceID.NotFound":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"instance {instance_id!r} still {state!r} after {budget_s}s, wanted {target!r}")
        time.sleep(poll_s)


def _zone_hosting(ec2, instance_type: str) -> str:
    """The alphabetically first zone in state ``available`` where ``instance_type`` launches."""
    live_zones = [
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    ]
    hosting = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[
            {"Name": "instance-type", "Values": [instance_type]},
            {"Name": "location", "Values": live_zones},
        ],
    )["InstanceTypeOfferings"]
    candidates = sorted(o["Location"] for o in hosting)
    assert candidates, (
        f"{instance_type!r} is launchable in none of the live zones {live_zones!r}"
    )
    return candidates[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateRoute naming both InstanceId and NetworkInterfaceId for one destination is refused
    with InvalidParameterCombination and creates no route; naming InstanceId alone for the same
    route table and destination then succeeds.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-rtcombo-")

    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": name}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc_id))

    zone = _zone_hosting(ec2, _INSTANCE_TYPE)

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": name}]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: ec2.delete_subnet(SubnetId=subnet_id))

    rtb_id = ec2.create_route_table(
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "route-table", "Tags": [{"Key": "Name", "Value": name}]}],
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: ec2.delete_route_table(RouteTableId=rtb_id))

    ami_id = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    instance = ec2.run_instances(
        ImageId=ami_id, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}],
    )["Instances"][0]
    instance_id = instance["InstanceId"]
    eni_id = instance["NetworkInterfaces"][0]["NetworkInterfaceId"]

    def _teardown_instance() -> None:
        ec2.terminate_instances(InstanceIds=[instance_id])
        _wait_for_state(ec2, instance_id, "terminated")

    ctx.on_cleanup(_teardown_instance)

    _wait_for_state(ec2, instance_id, "running")

    expect_error(
        lambda: ec2.create_route(
            RouteTableId=rtb_id, DestinationCidrBlock=_DESTINATION,
            InstanceId=instance_id, NetworkInterfaceId=eni_id,
        ),
        *_COMBO_REFUSED,
    )

    before = ec2.describe_route_tables(RouteTableIds=[rtb_id])["RouteTables"][0]["Routes"]
    before_destinations = {r.get("DestinationCidrBlock") for r in before}
    assert _DESTINATION not in before_destinations, (
        f"the refused CreateRoute left a route for {_DESTINATION!r} in {sorted(d for d in before_destinations if d)!r}"
    )

    result = ec2.create_route(RouteTableId=rtb_id, DestinationCidrBlock=_DESTINATION, InstanceId=instance_id)
    assert result["Return"] is True, f"expected Return True from the InstanceId-only CreateRoute, got {result['Return']!r}"

    after = ec2.describe_route_tables(RouteTableIds=[rtb_id])["RouteTables"][0]["Routes"]
    after_route = next((r for r in after if r.get("DestinationCidrBlock") == _DESTINATION), None)
    assert after_route is not None, f"expected a route for {_DESTINATION!r} in {sorted(r.get('DestinationCidrBlock') for r in after)!r}"
    assert after_route.get("InstanceId") == instance_id, (
        f"expected InstanceId {instance_id!r} on the route, got {after_route.get('InstanceId')!r}"
    )
    assert after_route.get("State") == "active", f"expected route State 'active', got {after_route.get('State')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
