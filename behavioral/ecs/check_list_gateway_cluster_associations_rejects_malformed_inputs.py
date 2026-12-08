"""list-gateway-cluster-associations-rejects-malformed-inputs."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-gateway-cluster-associations-rejects-malformed-inputs"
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
    name = ctx.unique_name("sim2real-ecsgw-rj-role-")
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
        CidrBlock="10.75.0.0/16",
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
            CidrBlock=f"10.75.{index}.0/24",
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
    name = ctx.unique_name("sim2real-ecsgw-rj-")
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


def _make_cluster(ctx, ecs, prefix: str, partition: str) -> str:
    name = ctx.unique_name(prefix)
    arn = ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])["cluster"]["clusterArn"]
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=arn))
    assert arn == f"arn:{partition}:ecs:{ctx.region}:{ctx.account}:cluster/{name}", f"unexpected cluster ARN {arn!r}"
    return arn


def _associate(ctx, ecs, gateway_arn: str, cluster_arn: str, associated: set) -> dict:
    """Associates the gateway with the cluster; teardown disassociates it unless the body already did."""
    result = ecs.associate_gateway_with_cluster(gateway=gateway_arn, cluster=cluster_arn)
    associated.add(cluster_arn)

    def _undo(cluster=cluster_arn):
        if cluster in associated:
            ecs.disassociate_gateway_from_cluster(gateway=gateway_arn, cluster=cluster)
            associated.discard(cluster)

    ctx.on_cleanup(_undo)
    return result


def _associations(ecs, **request) -> list:
    rows, token = [], None
    for _ in range(20):
        page = ecs.list_gateway_cluster_associations(**request, **({"nextToken": token} if token else {}))
        rows.extend(page["gatewayClusterAssociations"])
        token = page.get("nextToken")
        if not token:
            return rows
    raise AssertionError(f"ListGatewayClusterAssociations still paging after 20 pages for {request!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListGatewayClusterAssociations refuses a malformed gateway or cluster identifier, an unissued
    nextToken, maxResults 101 and an unknown status, while the well-formed call lists the association.
    """
    ecs, iam, ec2 = ctx.client("ecs"), ctx.client("iam"), ctx.client("ec2")
    live_gateways: set = set()
    associated: set = set()
    role_arn = _make_role(ctx, iam)
    subnets = _make_network(ctx, ec2, live_gateways)
    gateway_arn = _make_gateway(ctx, ecs, role_arn=role_arn, subnets=subnets, live_gateways=live_gateways)["gatewayArn"]
    partition = role_arn.split(":")[1]
    cluster_arn = _make_cluster(ctx, ecs, "sim2real-ecsgw-rj-c-", partition)
    _associate(ctx, ecs, gateway_arn, cluster_arn, associated)
    expected = [{"gatewayArn": gateway_arn, "clusterArn": cluster_arn, "status": "ACTIVE"}]

    control = ecs.list_gateway_cluster_associations(gateway=gateway_arn, cluster=cluster_arn, maxResults=100)
    assert control["gatewayClusterAssociations"] == expected, (
        f"expected the well-formed call to list the one association, got {control!r}"
    )

    no_id = f"arn:{partition}:ecs:{ctx.region}:{ctx.account}:gateway/"
    got = _refusal(lambda: ecs.list_gateway_cluster_associations(gateway=no_id))
    assert got == ("InvalidParameterException", "The gateway identifier is invalid", 400), (
        f"expected a gateway ARN without a name to be refused, got {got!r}"
    )
    got = _refusal(lambda: ecs.list_gateway_cluster_associations(cluster=f"arn:{partition}:ecs:{ctx.region}"))
    assert got == ("InvalidParameterException", "The cluster identifier is invalid", 400), (
        f"expected a truncated cluster ARN to be refused, got {got!r}"
    )
    got = _refusal(
        lambda: ecs.list_gateway_cluster_associations(gateway=gateway_arn, nextToken="dW5pc3N1ZWQtdG9rZW4=")
    )
    assert got == ("ClientException", "Invalid nextToken", 400), (
        f"expected a nextToken the service never issued to be refused, got {got!r}"
    )
    got = _refusal(lambda: ecs.list_gateway_cluster_associations(gateway=gateway_arn, maxResults=101))
    assert got == ("ClientException", "maxResults must be between 1 and 100", 400), (
        f"expected maxResults 101 to be refused, got {got!r}"
    )
    got = _refusal(lambda: ecs.list_gateway_cluster_associations(gateway=gateway_arn, status=["PENDING"]))
    assert got == ("ClientException", "Invalid status filter value: PENDING", 400), (
        f"expected a status outside the association states to be refused, got {got!r}"
    )

    after = _associations(ecs, gateway=gateway_arn)
    assert after == expected, f"expected the refused calls to leave the association as it was, got {after!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
