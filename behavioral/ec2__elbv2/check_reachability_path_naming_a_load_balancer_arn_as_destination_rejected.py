"""reachability-path-naming-a-load-balancer-arn-as-destination-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reachability-path-naming-a-load-balancer-arn-as-destination-rejected"
GROUP = "reachability"
SERVICES = ["ec2", "elbv2"]

_LABEL = "ra-lb-arn-dest"
_NOT_A_DESTINATION = (
    "loadbalancer is not a valid resource type for a path destination. Retry the request using "
    "one of the following destination types: [instance, network-interface, internet-gateway, "
    "vpn-gateway, vpc-endpoint, vpc-endpoint-service, vpc-peering-connection, transit-gateway, "
    "transit-gateway-attachment]")


def _spec(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": _LABEL},
                                             {"Key": "Name", "Value": name}]}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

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
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait_for(read, ok, *, budget_s: float, what: str):
    """Poll ``read`` until ``ok(value)``; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120.0))


def _interfaces_of(ec2, lb_arn: str) -> list[dict]:
    """Interfaces whose description names the load balancer, as Elastic Load Balancing labels them."""
    label = "ELB " + lb_arn.split(":loadbalancer/", 1)[1]
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "description", "Values": [label]}])
    return [n for page in pages for n in page["NetworkInterfaces"]]


def _remove_lb(ctx, elbv2, ec2, lb_arn: str) -> None:
    """Delete the load balancer, then wait until Elastic Load Balancing releases its interfaces."""
    try:
        elbv2.delete_load_balancer(LoadBalancerArn=lb_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    _wait_for(lambda: _interfaces_of(ec2, lb_arn), lambda left: left == [],
              budget_s=_cap(ctx, 900.0), what="interfaces released")


def _paths_named(ec2, name: str) -> list[str]:
    pages = ec2.get_paginator("describe_network_insights_paths").paginate(
        Filters=[{"Name": "tag:Name", "Values": [name]}])
    return [p["NetworkInsightsPathId"] for page in pages for p in page["NetworkInsightsPaths"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A load balancer is not a path endpoint: a path naming its ARN as the destination is refused,
    while a path to the network interface the load balancer placed in the subnet is accepted.

    Reference: https://docs.aws.amazon.com/vpc/latest/reachability/how-reachability-analyzer-works.html
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    net = ctx.network()
    zones = list(net.availability_zones)[:2]
    assert len(zones) == 2, f"the run network offers zones {zones!r}; two are needed"

    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-ralb-"), Description="sim2real no ingress",
        VpcId=net.vpc_id, TagSpecifications=_spec("security-group", "ralb-sg"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg),
                             "InvalidGroup.NotFound"))

    lb_name = ctx.unique_name("sim2real-ralb-")
    lb_arn = elbv2.create_load_balancer(
        Name=lb_name, Type="application", Scheme="internal",
        Subnets=[net.subnets[z] for z in zones], SecurityGroups=[sg],
        Tags=[{"Key": "sim2real", "Value": _LABEL}])["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _remove_lb(ctx, elbv2, ec2, lb_arn), holds_earlier=True)
    assert re.fullmatch(
        rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
        rf"loadbalancer/app/{re.escape(lb_name)}/[0-9a-f]{{16}}", lb_arn), (
        "the load balancer ARN does not have the application load balancer form")
    elbv2.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 300})

    lb_eni = _wait_for(lambda: _interfaces_of(ec2, lb_arn), bool,
                       budget_s=_cap(ctx, 300.0), what="a load balancer interface")[0]
    assert re.fullmatch(r"eni-[0-9a-f]+", lb_eni["NetworkInterfaceId"]), (
        "the load balancer interface id does not have the eni- form")
    assert lb_eni["SubnetId"] in {net.subnets[z] for z in zones}, (
        "the load balancer interface sits outside the load balancer's subnets")

    source = ec2.create_network_interface(
        SubnetId=lb_eni["SubnetId"], Groups=[sg], Description="sim2real path source",
        TagSpecifications=_spec("network-interface", "ralb-source"),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=source),
                             "InvalidNetworkInterfaceID.NotFound"))
    assert re.fullmatch(r"eni-[0-9a-f]+", source), "the source interface id does not have the eni- form"

    control_name = ctx.unique_name("sim2real-ralb-ok-")
    control = ec2.create_network_insights_path(
        Source=source, Destination=lb_eni["NetworkInterfaceId"], Protocol="tcp",
        DestinationPort=80, TagSpecifications=_spec("network-insights-path", control_name),
    )["NetworkInsightsPath"]
    ctx.on_cleanup(_teardown(
        lambda c=control["NetworkInsightsPathId"]: ec2.delete_network_insights_path(
            NetworkInsightsPathId=c), "InvalidNetworkInsightsPathId.NotFound"))
    assert re.fullmatch(r"nip-[0-9a-f]+", control["NetworkInsightsPathId"]), (
        "the accepted path id does not have the nip- form")
    assert (control["Source"], control["Destination"]) == (source, lb_eni["NetworkInterfaceId"]), (
        f"the accepted path echoes endpoints {(control['Source'], control['Destination'])!r}")

    refused_name = ctx.unique_name("sim2real-ralb-arn-")
    refused = _refusal(lambda: ec2.create_network_insights_path(
        Source=source, Destination=lb_arn, Protocol="tcp", DestinationPort=80,
        TagSpecifications=_spec("network-insights-path", refused_name)))
    assert refused == ("InvalidParameterValue", _NOT_A_DESTINATION), (
        f"a load balancer ARN as the destination was refused with {refused!r}")

    listed = _wait_for(lambda: _paths_named(ec2, control_name), bool,
                       budget_s=_cap(ctx, 60.0), what="the accepted path listed")
    assert listed == [control["NetworkInsightsPathId"]], f"the accepted path lists as {listed!r}"
    assert _paths_named(ec2, refused_name) == [], "the refused path was stored anyway"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
