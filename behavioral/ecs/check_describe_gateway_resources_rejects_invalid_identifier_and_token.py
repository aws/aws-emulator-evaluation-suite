"""describe-gateway-resources-rejects-invalid-identifier-and-token."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-gateway-resources-rejects-invalid-identifier-and-token"
GROUP = "gateway"
SERVICES = ["ecs", "iam", "ec2"]

_ECS_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
# A gateway with no routes provisions no load balancer; ECS reads the network it is placed in.
_READ_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "elasticloadbalancing:DescribeLoadBalancers",
                "elasticloadbalancing:DescribeTargetGroups",
                "elasticloadbalancing:DescribeListeners",
                "elasticloadbalancing:DescribeRules",
                "ec2:DescribeSecurityGroups",
                "ec2:DescribeSubnets",
                "ec2:DescribeRouteTables",
                "ec2:DescribeVpcs",
            ],
            "Resource": "*",
        }
    ],
}
_TAG = [{"Key": "sim2real", "Value": CHECK}]
_GATEWAY_ARN = r"^arn:{partition}:ecs:{region}:{account}:gateway/{name}/[0-9a-f-]{{36}}$"


def _wait_budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(15.0, min(cap_s, left - 20.0))


def _refusal(fn):
    """(code, message, HTTP status) of the ClientError fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-ecsgw-dr-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_ECS_TRUST), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.put_role_policy(RoleName=name, PolicyName="gateway-reads", PolicyDocument=json.dumps(_READ_POLICY))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="gateway-reads"))
    return arn


def _make_network(ctx, ec2, live_gateways: set) -> list:
    """A VPC with two subnets in two zones; its teardown refuses while a gateway may still use it."""
    vpc = ec2.create_vpc(
        CidrBlock="10.76.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}],
    )["Vpc"]["VpcId"]

    def _drop_vpc():
        if live_gateways:
            raise AssertionError(f"left VPC in place: gateways {sorted(live_gateways)!r} not confirmed deleted")
        ec2.delete_vpc(VpcId=vpc)

    ctx.on_cleanup(_drop_vpc)
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"expected two available zones, got {zones!r}"
    subnets = []
    for index, zone in enumerate(zones[:2]):
        subnet = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=f"10.76.{index}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
        )["Subnet"]["SubnetId"]

        def _drop_subnet(subnet_id=subnet):
            if live_gateways:
                raise AssertionError(
                    f"left subnet in place: gateways {sorted(live_gateways)!r} not confirmed deleted"
                )
            ec2.delete_subnet(SubnetId=subnet_id)

        ctx.on_cleanup(_drop_subnet)
        subnets.append(subnet)
    return subnets


def _make_gateway(ctx, ecs, *, role_arn: str, subnets: list, live_gateways: set) -> dict:
    """An internal gateway in the check's own subnets, retried while the new role propagates."""
    name = ctx.unique_name("sim2real-ecsgw-dr-")
    created = None
    for attempt in range(10):
        try:
            created = ecs.create_gateway(
                name=name,
                infrastructureRoleArn=role_arn,
                deletionProtection=False,
                configuration={"hostSharedAlb": {"scheme": "internal", "networkConfiguration": {"subnets": subnets}}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            message = err.get("Message") or ""
            propagating = err.get("Code") == "AccessDeniedException" and (
                "Could not assume" in message or "not able to validate the provided access credentials" in message
            )
            propagating = propagating or (
                err.get("Code") == "ClientException" and "is not authorized to perform" in message
            )
            if not propagating or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 12.0))
    arn = created["gatewayArn"]
    live_gateways.add(arn)

    def _drop_gateway(gateway_arn=arn, gateway_name=name):
        try:
            ecs.delete_gateway(gateway=gateway_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "GatewayNotFoundException":
                raise
        deadline = time.monotonic() + _wait_budget(ctx, 120.0)
        while ecs.list_gateways(names=[gateway_name])["gateways"]:
            if time.monotonic() > deadline:
                raise AssertionError(f"gateway {gateway_name!r} still listed after its delete")
            time.sleep(2)
        live_gateways.discard(gateway_arn)

    ctx.on_cleanup(_drop_gateway)
    assert re.match(_GATEWAY_ARN.format(partition=re.escape(role_arn.split(":")[1]), region=ctx.region, account=ctx.account, name=re.escape(name)), arn), (
        f"CreateGateway returned an ARN of unexpected shape: {arn!r}"
    )
    assert created["status"] == "ACTIVE", f"expected a new gateway to be ACTIVE, got {created['status']!r}"
    return created


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeGatewayResources answers an own gateway by name or ARN and refuses a malformed identifier
    and an unissued nextToken; deleting a sibling gateway drops its name and leaves the kept one as it was.
    """
    ecs, iam, ec2 = ctx.client("ecs"), ctx.client("iam"), ctx.client("ec2")
    live_gateways: set = set()
    role_arn = _make_role(ctx, iam)
    subnets = _make_network(ctx, ec2, live_gateways)
    kept = _make_gateway(ctx, ecs, role_arn=role_arn, subnets=subnets, live_gateways=live_gateways)
    doomed = _make_gateway(ctx, ecs, role_arn=role_arn, subnets=subnets, live_gateways=live_gateways)
    empty = {"gatewayArn": kept["gatewayArn"], "resources": {"hostSharedAlb": []}}

    by_arn = ecs.describe_gateway_resources(gateway=kept["gatewayArn"])
    assert by_arn["gatewayResources"] == empty, f"expected a route-less gateway to own no load balancer, got {by_arn!r}"
    assert "nextToken" not in by_arn, f"expected no nextToken for an empty resource set, got {by_arn.get('nextToken')!r}"
    by_name = ecs.describe_gateway_resources(gateway=kept["name"])
    assert by_name["gatewayResources"] == empty, f"expected the name to resolve to the same gateway, got {by_name!r}"

    no_id = f"arn:{kept['gatewayArn'].split(':')[1]}:ecs:{ctx.region}:{ctx.account}:gateway/"
    got = _refusal(lambda: ecs.describe_gateway_resources(gateway=no_id))
    assert got == ("InvalidParameterException", "The gateway identifier is invalid", 400), (
        f"expected a gateway ARN without a name to be refused, got {got!r}"
    )
    got = _refusal(lambda: ecs.describe_gateway_resources(gateway=kept["gatewayArn"], nextToken="dW5pc3N1ZWQtdG9rZW4="))
    assert got == ("InvalidParameterException", "Invalid nextToken", 400), (
        f"expected a nextToken the service never issued to be refused, got {got!r}"
    )

    gone = ecs.delete_gateway(gateway=doomed["gatewayArn"])
    assert gone["status"] == "DELETED", f"expected DeleteGateway to report DELETED, got {gone['status']!r}"
    deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    while ecs.list_gateways(names=[doomed["name"]])["gateways"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted gateway {doomed['name']!r} still listed")
        time.sleep(2)
    named = ecs.list_gateways(names=[doomed["name"], kept["name"]])["gateways"]
    assert [row["gatewayArn"] for row in named] == [kept["gatewayArn"]], (
        f"expected only the kept gateway to resolve by name after the delete, got {named!r}"
    )

    again = ecs.describe_gateway_resources(gateway=kept["gatewayArn"])
    assert again["gatewayResources"] == empty, f"expected the kept gateway to be unaffected, got {again!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
