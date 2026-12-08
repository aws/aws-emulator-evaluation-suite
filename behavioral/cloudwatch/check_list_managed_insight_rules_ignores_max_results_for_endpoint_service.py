"""list-managed-insight-rules-ignores-max-results-for-endpoint-service."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-managed-insight-rules-ignores-max-results-for-endpoint-service"
GROUP = "contributor-insights"
SERVICES = ["cloudwatch"]

_PROVISION_BUDGET_S = 600
_TEARDOWN_BUDGET_S = 600

# The built-in Contributor Insights rules AWS PrivateLink documents for an endpoint service.
_DOCUMENTED = {
    "VpcEndpointService-ActiveConnectionsByEndpointId-v1",
    "VpcEndpointService-BytesByEndpointId-v1",
    "VpcEndpointService-NewConnectionsByEndpointId-v1",
    "VpcEndpointService-RstPacketsByEndpointId-v1",
}


def _tag_spec(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                             {"Key": "sim2real", "Value": CHECK}]}]


def _wait(ctx, cond, what: str, budget_s: float, floor_s: float = 10.0) -> None:
    """Poll ``cond`` until it holds, within ``budget_s`` and the check's remaining time."""
    deadline = time.monotonic() + min(budget_s, max(floor_s, ctx.time_left() - 30))
    pause = 1.0
    while True:
        if cond():
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _nlb_state(elb, arn: str) -> str | None:
    """The load balancer's state code, or None once it no longer exists."""
    try:
        lbs = elb.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
            return None
        raise
    return lbs[0]["State"]["Code"] if lbs else None


def _service_state(ec2, service_id: str) -> str | None:
    """The endpoint service's state, or None once it no longer exists."""
    try:
        cfgs = ec2.describe_vpc_endpoint_service_configurations(ServiceIds=[service_id])[
            "ServiceConfigurations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointServiceId.NotFound":
            return None
        raise
    if not cfgs or cfgs[0]["ServiceState"] == "Deleted":
        return None
    return cfgs[0]["ServiceState"]


def _network_guard(elb, held: dict) -> None:
    """Refuse to delete the network while the load balancer placed in it still exists."""
    arn = held.get("nlb")
    if arn and _nlb_state(elb, arn) is not None:
        raise AssertionError(
            f"load balancer still present in state {_nlb_state(elb, arn)!r}; network left in place"
        )


def _delete_subnet(ctx, ec2, elb, held: dict, subnet_id: str) -> None:
    _network_guard(elb, held)

    def no_interfaces() -> bool:
        return not ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"]

    _wait(ctx, no_interfaces, "network interfaces in the subnet to be released", _TEARDOWN_BUDGET_S,
          floor_s=_TEARDOWN_BUDGET_S)
    try:
        ec2.delete_subnet(SubnetId=subnet_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
            raise


def _delete_vpc(ec2, elb, held: dict, vpc_id: str) -> None:
    _network_guard(elb, held)
    try:
        ec2.delete_vpc(VpcId=vpc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


def _delete_nlb(ctx, elb, arn: str) -> None:
    try:
        elb.delete_load_balancer(LoadBalancerArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    _wait(ctx, lambda: _nlb_state(elb, arn) is None, "the load balancer to be deleted",
          _TEARDOWN_BUDGET_S, floor_s=_TEARDOWN_BUDGET_S)


def _delete_service(ctx, ec2, service_id: str) -> None:
    resp = ec2.delete_vpc_endpoint_service_configurations(ServiceIds=[service_id])
    if resp.get("Unsuccessful"):
        raise AssertionError(f"endpoint service delete refused: {resp['Unsuccessful']!r}")
    _wait(ctx, lambda: _service_state(ec2, service_id) is None,
          "the endpoint service to be deleted", _TEARDOWN_BUDGET_S, floor_s=_TEARDOWN_BUDGET_S)


def _page(cw, arn: str, size: int | None, token: str | None) -> dict:
    kwargs: dict = {"ResourceARN": arn}
    if size is not None:
        kwargs["MaxResults"] = size
    if token is not None:
        kwargs["NextToken"] = token
    return cw.list_managed_insight_rules(**kwargs)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListManagedInsightRules returns every built-in rule template of an endpoint service in one
    answer with no NextToken, even when MaxResults asks for fewer than there are.

    Reference: https://docs.aws.amazon.com/vpc/latest/privatelink/privatelink-cloudwatch-metrics.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_ListManagedInsightRules.html
    """
    cw = ctx.client("cloudwatch")
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    held: dict = {}

    net_name = ctx.unique_name("sim2real-behav-cw-mir-")
    vpc_id = ec2.create_vpc(CidrBlock="10.73.0.0/24",
                            TagSpecifications=_tag_spec("vpc", net_name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _delete_vpc(ec2, elb, held, v))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned id {vpc_id!r}"

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the Region reports no available Availability Zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.73.0.0/26", AvailabilityZone=zones[0],
        TagSpecifications=_tag_spec("subnet", net_name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet_id: _delete_subnet(ctx, ec2, elb, held, s))

    lb_name = ctx.unique_name("sim2real-cw-mir-")[:32]
    nlb_arn = elb.create_load_balancer(
        Name=lb_name, Type="network", Scheme="internal", Subnets=[subnet_id],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    held["nlb"] = nlb_arn
    ctx.on_cleanup(lambda a=nlb_arn: _delete_nlb(ctx, elb, a))
    _wait(ctx, lambda: _nlb_state(elb, nlb_arn) == "active", "the load balancer to be active",
          _PROVISION_BUDGET_S)

    service_id = ec2.create_vpc_endpoint_service_configuration(
        NetworkLoadBalancerArns=[nlb_arn], AcceptanceRequired=True,
        TagSpecifications=_tag_spec("vpc-endpoint-service", net_name),
    )["ServiceConfiguration"]["ServiceId"]
    ctx.on_cleanup(lambda i=service_id: _delete_service(ctx, ec2, i))
    assert service_id.startswith("vpce-svc-"), f"endpoint service id {service_id!r}"
    _wait(ctx, lambda: _service_state(ec2, service_id) == "Available",
          "the endpoint service to be Available", _PROVISION_BUDGET_S)
    service_arn = f"arn:aws:ec2:{ctx.region}:{ctx.account}:vpc-endpoint-service/{service_id}"

    full: list[dict] = []

    def listed() -> bool:
        full.clear()
        token = None
        while True:
            resp = _page(cw, service_arn, None, token)
            full.extend(resp.get("ManagedRules", []))
            token = resp.get("NextToken")
            if not token:
                return bool(full)

    _wait(ctx, listed, "the endpoint service's managed rule templates to be listed", 120)
    names = [r["TemplateName"] for r in full]
    assert len(names) == len(set(names)), f"an unpaged walk repeated a template: {names!r}"
    assert _DOCUMENTED <= set(names), (
        f"the documented templates {sorted(_DOCUMENTED - set(names))!r} are missing from {names!r}"
    )
    for rule in full:
        assert rule["ResourceARN"] == service_arn, (
            f"template {rule['TemplateName']!r} names resource {rule['ResourceARN']!r}, "
            f"not the endpoint service queried"
        )
        assert not rule.get("RuleState"), (
            f"template {rule['TemplateName']!r} reports a rule state {rule['RuleState']!r} "
            f"though no managed rule was enabled"
        )

    for size in (1, len(names) - 1):
        page = _page(cw, service_arn, size, None)
        got = [r["TemplateName"] for r in page.get("ManagedRules", [])]
        assert sorted(got) == sorted(names), (
            f"MaxResults={size} returned {got!r}, not every template {sorted(names)!r}"
        )
        assert "NextToken" not in page, (
            f"MaxResults={size} returned all {len(got)} templates yet carried a NextToken"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
