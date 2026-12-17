"""reachability-path-to-a-deleted-load-balancer-interface-reports-no-source-or-destination."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reachability-path-to-a-deleted-load-balancer-interface-reports-no-source-or-destination"
GROUP = "reachability"
SERVICES = ["ec2", "elbv2"]

_TAG_KEY = "sim2real"
_TAG_VALUE = "ra-lb-gone"
_PORT = 80


def _tags(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": _TAG_KEY, "Value": _TAG_VALUE},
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


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120.0))


def _lb_interfaces(ec2, lb_arn: str) -> list[dict]:
    """The network interfaces Elastic Load Balancing placed for the load balancer."""
    label = "ELB " + lb_arn.split(":loadbalancer/", 1)[1]
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "description", "Values": [label]}])
    return [n for page in pages for n in page["NetworkInterfaces"]]


def _interface_gone(ec2, eni: str) -> bool:
    try:
        ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidNetworkInterfaceID.NotFound":
            return True
        raise
    return False


def _delete_lb(ctx, elbv2, ec2, lb_arn: str) -> None:
    """Delete the load balancer and wait until its interfaces are released."""
    try:
        elbv2.delete_load_balancer(LoadBalancerArn=lb_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    _until(lambda: _lb_interfaces(ec2, lb_arn), lambda found: found == [],
           budget_s=_budget(ctx, 900.0), what="load balancer interfaces released")


def _analyse(ctx, ec2, path_id: str) -> dict:
    """Run one analysis of ``path_id`` to a terminal status."""
    aid = ec2.start_network_insights_analysis(
        NetworkInsightsPathId=path_id,
        TagSpecifications=_tags("network-insights-analysis", ctx.unique_name("sim2real-ra-")),
    )["NetworkInsightsAnalysis"]["NetworkInsightsAnalysisId"]
    ctx.on_cleanup(_teardown(
        lambda a=aid: ec2.delete_network_insights_analysis(NetworkInsightsAnalysisId=a),
        "InvalidNetworkInsightsAnalysisId.NotFound"))
    assert re.fullmatch(r"nia-[0-9a-f]+", aid), "the analysis id does not have the nia- form"
    return _until(
        lambda: ec2.describe_network_insights_analyses(
            NetworkInsightsAnalysisIds=[aid])["NetworkInsightsAnalyses"][0],
        lambda a: a["Status"] != "running", budget_s=_budget(ctx, 600.0),
        what="analysis finished")


@tags("axis:negative-delivery", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once its load balancer is deleted, a path to that load balancer's interface analyses as
    NO_SOURCE_OR_DESTINATION, though the same path found a route while the load balancer ran.

    Reference: https://docs.aws.amazon.com/vpc/latest/reachability/explanation-codes.html
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    net = ctx.network()
    zones = list(net.availability_zones)[:2]
    assert len(zones) == 2, f"the run network offers zones {zones!r}; two are needed"

    client_sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-ra-client-"), Description="sim2real path source",
        VpcId=net.vpc_id, TagSpecifications=_tags("security-group", "ra-client"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=client_sg),
                             "InvalidGroup.NotFound"))
    lb_sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-ra-lb-"), Description="sim2real lb from source only",
        VpcId=net.vpc_id, TagSpecifications=_tags("security-group", "ra-lb"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=lb_sg),
                             "InvalidGroup.NotFound"))
    ec2.authorize_security_group_ingress(GroupId=lb_sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": _PORT, "ToPort": _PORT,
        "UserIdGroupPairs": [{"GroupId": client_sg}]}])

    lb_name = ctx.unique_name("sim2real-ra-")
    lb = elbv2.create_load_balancer(
        Name=lb_name, Type="application", Scheme="internal",
        Subnets=[net.subnets[z] for z in zones], SecurityGroups=[lb_sg],
        Tags=[{"Key": _TAG_KEY, "Value": _TAG_VALUE}])["LoadBalancers"][0]
    lb_arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _delete_lb(ctx, elbv2, ec2, lb_arn), holds_earlier=True)
    assert re.fullmatch(
        rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
        rf"loadbalancer/app/{re.escape(lb_name)}/[0-9a-f]{{16}}", lb_arn), (
        "the load balancer ARN does not have the application load balancer form")
    elbv2.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 300})

    interfaces = _until(lambda: _lb_interfaces(ec2, lb_arn), bool,
                        budget_s=_budget(ctx, 300.0), what="a load balancer interface")
    target = interfaces[0]
    target_id = target["NetworkInterfaceId"]
    assert re.fullmatch(r"eni-[0-9a-f]+", target_id), (
        "the load balancer interface id does not have the eni- form")
    assert target["SubnetId"] in {net.subnets[z] for z in zones}, (
        f"the load balancer interface sits outside the load balancer's subnets: {target['SubnetId']!r}")
    assert target["RequesterManaged"] is True and target["VpcId"] == net.vpc_id, (
        f"the load balancer interface is not a requester-managed interface in the VPC: "
        f"{(target['RequesterManaged'], target['VpcId'] == net.vpc_id)!r}")
    assert {g["GroupId"] for g in target["Groups"]} == {lb_sg}, (
        f"the load balancer interface carries groups {target['Groups']!r}, not its own group")

    source = ec2.create_network_interface(
        SubnetId=target["SubnetId"], Groups=[client_sg], Description="sim2real path source",
        TagSpecifications=_tags("network-interface", "ra-source"),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=source),
                             "InvalidNetworkInterfaceID.NotFound"))
    assert re.fullmatch(r"eni-[0-9a-f]+", source), "the source interface id does not have the eni- form"

    path_id = ec2.create_network_insights_path(
        Source=source, Destination=target_id, Protocol="tcp", DestinationPort=_PORT,
        TagSpecifications=_tags("network-insights-path", "ra-lb-path"),
    )["NetworkInsightsPath"]["NetworkInsightsPathId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_insights_path(NetworkInsightsPathId=path_id),
        "InvalidNetworkInsightsPathId.NotFound"))
    assert re.fullmatch(r"nip-[0-9a-f]+", path_id), "the path id does not have the nip- form"

    live = _analyse(ctx, ec2, path_id)
    assert (live["Status"], live.get("NetworkPathFound")) == ("succeeded", True), (
        f"with the load balancer running the path was not found: "
        f"{(live['Status'], live.get('NetworkPathFound'), live.get('Explanations'))!r}")

    elbv2.delete_load_balancer(LoadBalancerArn=lb_arn)
    _until(lambda: _interface_gone(ec2, target_id), bool, budget_s=_budget(ctx, 900.0),
           what="the load balancer interface released")
    gone = _error(lambda: elbv2.describe_load_balancers(LoadBalancerArns=[lb_arn]))
    assert gone == ("LoadBalancerNotFound", "One or more load balancers not found"), (
        f"the deleted load balancer still answers: {gone!r}")

    dead = _analyse(ctx, ec2, path_id)
    codes = sorted({e.get("ExplanationCode") for e in dead.get("Explanations") or []})
    assert (dead["Status"], dead.get("NetworkPathFound"), codes) == (
        "succeeded", False, ["NO_SOURCE_OR_DESTINATION"]), (
        f"the path to the released interface analysed as "
        f"{(dead['Status'], dead.get('NetworkPathFound'), codes, dead.get('StatusMessage'))!r}")

    missing = [e.get("MissingComponent") for e in dead["Explanations"]]
    assert missing == [target_id], (
        f"the explanation names missing components {missing!r}, not the released interface")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
