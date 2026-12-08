"""list-gateways-pages-by-max-results-with-next-token."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-gateways-pages-by-max-results-with-next-token"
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
    name = ctx.unique_name("sim2real-ecsgw-lg-role-")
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
        CidrBlock="10.72.0.0/16",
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
            CidrBlock=f"10.72.{index}.0/24",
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
    name = ctx.unique_name("sim2real-ecsgw-lg-")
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListGateways with maxResults 1 over two own gateways returns a full first page and a nextToken,
    and the token yields the other gateway on a last page without a token; 101 is refused, 100 is not.
    """
    ecs, iam, ec2 = ctx.client("ecs"), ctx.client("iam"), ctx.client("ec2")
    live_gateways: set = set()
    role_arn = _make_role(ctx, iam)
    subnets = _make_network(ctx, ec2, live_gateways)
    first = _make_gateway(ctx, ecs, role_arn=role_arn, subnets=subnets, live_gateways=live_gateways)
    second = _make_gateway(ctx, ecs, role_arn=role_arn, subnets=subnets, live_gateways=live_gateways)
    own = {first["gatewayArn"]: first["name"], second["gatewayArn"]: second["name"]}
    names = sorted(own.values())

    page_one = ecs.list_gateways(names=names, maxResults=1)
    rows_one = page_one["gateways"]
    assert len(rows_one) == 1, f"expected maxResults 1 to return one gateway, got {rows_one!r}"
    token = page_one.get("nextToken")
    assert isinstance(token, str) and token, f"expected a nextToken on the full first page, got {token!r}"

    page_two = ecs.list_gateways(names=names, maxResults=1, nextToken=token)
    rows_two = page_two["gateways"]
    assert len(rows_two) == 1, f"expected the second page to hold the remaining gateway, got {rows_two!r}"
    assert "nextToken" not in page_two, f"expected no nextToken on the last page, got {page_two.get('nextToken')!r}"

    seen = [row["gatewayArn"] for row in rows_one + rows_two]
    assert len(set(seen)) == 2, f"expected two distinct gateways across the pages, got {seen!r}"
    assert set(seen) == set(own), f"pages listed {sorted(seen)!r}, expected the own gateways {sorted(own)!r}"
    for row in rows_one + rows_two:
        assert row["name"] == own[row["gatewayArn"]], f"gateway row names {row['name']!r}, expected {own[row['gatewayArn']]!r}"
        assert row["status"] == "ACTIVE", f"expected ACTIVE in the listing, got {row['status']!r}"

    whole = ecs.list_gateways(names=names, maxResults=100)
    assert {row["gatewayArn"] for row in whole["gateways"]} == set(own), (
        f"maxResults 100 listed {whole['gateways']!r}, expected both own gateways on one page"
    )
    assert "nextToken" not in whole, f"expected no nextToken when one page holds both, got {whole.get('nextToken')!r}"

    got = _refusal(lambda: ecs.list_gateways(names=names, maxResults=101))
    assert got == ("ClientException", "maxResults must be between 1 and 100", 400), (
        f"expected maxResults 101 to be refused as a ClientException, got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
