"""firewall-endpoint-route-narrower-than-subnet-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "firewall-endpoint-route-narrower-than-subnet-rejected"
GROUP = "reachability"
SERVICES = ["ec2", "network-firewall"]

_READY_BUDGET_S = 900.0
_ANALYSIS_BUDGET_S = 600.0
_GONE_BUDGET_S = 600.0
_VPC_CIDR = "10.42.0.0/16"
_FW_CIDR = "10.42.0.0/28"
_SRC_CIDR = "10.42.1.0/24"
_DST_CIDR = "10.42.2.0/24"
_PORT = 443
_NARROW_CIDR = "10.42.2.0/25"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_in_use(undo, label: str) -> None:
    """Delete a policy or rule group, waiting out the short spell it still reads as in use."""
    delay = 2.0
    for attempt in range(8):
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "InvalidOperationException" or attempt == 7:
                raise
        time.sleep(delay)  # backs off: the firewall's release of it lands after the firewall is gone
        delay = min(delay * 2, 30.0)
    raise AssertionError(f"{label} still in use after repeated deletes")


def _shaped(value: str, pattern: str, what: str) -> str:
    """Return ``value`` once it matches its documented form in full."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{what} has shape {value!r}"
    return value


def _ec2_tags(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - 120.0))


def _drop_firewall(nfw, arn: str, budget_s: float) -> None:
    """Delete the firewall and wait until it no longer describes, so its subnet can go."""
    try:
        nfw.delete_firewall(FirewallArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        try:
            nfw.describe_firewall(FirewallArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"firewall still present {budget_s}s after DeleteFirewall")
        time.sleep(delay)  # backs off from 1 s: a slow resource is read rarely
        delay = min(delay * 2, 20.0)


def _drop_subnet(ec2, subnet_id: str, budget_s: float) -> None:
    """Delete the subnet once no interface (the firewall endpoint's included) remains in it."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"interfaces still in the subnet after {budget_s}s")
        time.sleep(delay)  # backs off from 1 s: a slow resource is read rarely
        delay = min(delay * 2, 20.0)
    try:
        ec2.delete_subnet(SubnetId=subnet_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
            raise


def _endpoint_when_ready(nfw, arn: str, zone: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        status = nfw.describe_firewall(FirewallArn=arn)["FirewallStatus"]
        attachment = (status.get("SyncStates") or {}).get(zone, {}).get("Attachment") or {}
        if status.get("Status") == "READY" and attachment.get("Status") == "READY":
            return attachment["EndpointId"]
        if time.monotonic() > deadline:
            raise AssertionError(f"firewall not READY in {budget_s}s: {status!r}")
        time.sleep(delay)  # backs off from 1 s: a slow resource is read rarely
        delay = min(delay * 2, 20.0)


def _analyses(ec2, ids: list, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        found = ec2.describe_network_insights_analyses(
            NetworkInsightsAnalysisIds=ids)["NetworkInsightsAnalyses"]
        done = {a["NetworkInsightsAnalysisId"]: a for a in found if a["Status"] != "running"}
        if len(done) == len(ids):
            return done
        if time.monotonic() > deadline:
            raise AssertionError(f"analyses still running after {budget_s}s")
        time.sleep(delay)  # backs off from 1 s: a slow resource is read rarely
        delay = min(delay * 2, 20.0)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A route to a firewall endpoint whose destination is narrower than a subnet CIDR is refused and
    absent; the route naming the whole subnet CIDR is accepted and the path then crosses the firewall.

    Reference: https://docs.aws.amazon.com/vpc/latest/reachability/additional-detail-codes.html
    """
    ec2 = ctx.client("ec2")
    nfw = ctx.client("network-firewall")
    base = ctx.unique_name("sim2real-xsvc-fwrt")

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reports no available Availability Zone"
    zone = zones[0]

    vpc = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_ec2_tags("vpc", base))["Vpc"]["VpcId"]
    _shaped(vpc, r"vpc-[0-9a-f]{8,17}", "the VPC id")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    subnets = {}
    for role, cidr in (("fw", _FW_CIDR), ("src", _SRC_CIDR), ("dst", _DST_CIDR)):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=zone,
                                TagSpecifications=_ec2_tags("subnet", f"{base}-{role}"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _drop_subnet(ec2, s, _GONE_BUDGET_S))
        subnets[role] = _shaped(sid, r"subnet-[0-9a-f]{8,17}", f"the {role} subnet id")

    tables = {}
    for role in ("src", "dst"):
        rtb = ec2.create_route_table(
            VpcId=vpc, TagSpecifications=_ec2_tags("route-table", f"{base}-{role}"))["RouteTable"]["RouteTableId"]
        _shaped(rtb, r"rtb-[0-9a-f]{8,17}", f"the {role} route table id")
        ctx.on_cleanup(_teardown(lambda r=rtb: ec2.delete_route_table(RouteTableId=r),
                                 "InvalidRouteTableID.NotFound"))
        assoc = ec2.associate_route_table(RouteTableId=rtb, SubnetId=subnets[role])["AssociationId"]
        ctx.on_cleanup(_teardown(lambda a=assoc: ec2.disassociate_route_table(AssociationId=a),
                                 "InvalidAssociationID.NotFound"))
        tables[role] = rtb

    sg = ec2.create_security_group(
        GroupName=base, Description="sim2real reachability target", VpcId=vpc,
        TagSpecifications=_ec2_tags("security-group", base))["GroupId"]
    _shaped(sg, r"sg-[0-9a-f]{8,17}", "the security group id")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": p, "ToPort": p, "IpRanges": [{"CidrIp": _SRC_CIDR}]}
        for p in (_PORT,)])

    enis = {}
    for role in ("src", "dst"):
        eni = ec2.create_network_interface(
            SubnetId=subnets[role], Groups=[sg], Description=f"{base}-{role}",
            TagSpecifications=_ec2_tags("network-interface", f"{base}-{role}"))["NetworkInterface"]["NetworkInterfaceId"]
        ctx.on_cleanup(_teardown(lambda e=eni: ec2.delete_network_interface(NetworkInterfaceId=e),
                                 "InvalidNetworkInterfaceID.NotFound"))
        enis[role] = _shaped(eni, r"eni-[0-9a-f]{8,17}", f"the {role} network interface id")

    nfw_tags = [{"Key": "sim2real", "Value": CHECK}]
    policy_arn = nfw.create_firewall_policy(
        FirewallPolicyName=f"{base}-policy", Tags=nfw_tags,
        FirewallPolicy={"StatelessDefaultActions": ["aws:pass"],
                        "StatelessFragmentDefaultActions": ["aws:pass"]},
    )["FirewallPolicyResponse"]["FirewallPolicyArn"]
    _shaped(policy_arn, rf"arn:aws[a-z-]*:network-firewall:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"firewall-policy/{re.escape(base)}-policy", "the firewall policy ARN")
    ctx.on_cleanup(lambda: _drop_in_use(
        lambda: nfw.delete_firewall_policy(FirewallPolicyArn=policy_arn), "firewall policy"))

    fw_arn = nfw.create_firewall(
        FirewallName=f"{base}-fw", FirewallPolicyArn=policy_arn, VpcId=vpc,
        SubnetMappings=[{"SubnetId": subnets["fw"]}], DeleteProtection=False, Tags=nfw_tags,
    )["Firewall"]["FirewallArn"]
    _shaped(fw_arn, rf"arn:aws[a-z-]*:network-firewall:{re.escape(ctx.region)}:{ctx.account}:"
                    rf"firewall/{re.escape(base)}-fw", "the firewall ARN")
    ctx.on_cleanup(lambda: _drop_firewall(nfw, fw_arn, _GONE_BUDGET_S))
    endpoint = _endpoint_when_ready(nfw, fw_arn, zone, _cap(ctx, _READY_BUDGET_S))
    _shaped(endpoint, r"vpce-[0-9a-f]{8,17}", "the firewall endpoint id")

    try:
        narrow = ec2.create_route(RouteTableId=tables["src"], DestinationCidrBlock=_NARROW_CIDR,
                                  VpcEndpointId=endpoint)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_teardown(lambda: ec2.delete_route(
            RouteTableId=tables["src"], DestinationCidrBlock=_NARROW_CIDR), "InvalidRoute.NotFound"))
        raise AssertionError(f"a route narrower than the subnet CIDR was accepted: {narrow!r}")

    for role, dest in (("src", _DST_CIDR), ("dst", _SRC_CIDR)):
        ec2.create_route(RouteTableId=tables[role], DestinationCidrBlock=dest, VpcEndpointId=endpoint)
        ctx.on_cleanup(_teardown(
            lambda r=tables[role], d=dest: ec2.delete_route(RouteTableId=r, DestinationCidrBlock=d),
            "InvalidRoute.NotFound"))

    path = ec2.create_network_insights_path(
        Source=enis["src"], Destination=enis["dst"], Protocol="tcp", DestinationPort=_PORT,
        TagSpecifications=_ec2_tags("network-insights-path", base),
    )["NetworkInsightsPath"]["NetworkInsightsPathId"]
    _shaped(path, r"nip-[0-9a-f]{8,17}", "the network insights path id")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_insights_path(NetworkInsightsPathId=path),
                             "InvalidNetworkInsightsPathId.NotFound"))
    aid = ec2.start_network_insights_analysis(
        NetworkInsightsPathId=path, TagSpecifications=_ec2_tags("network-insights-analysis", base),
    )["NetworkInsightsAnalysis"]["NetworkInsightsAnalysisId"]
    _shaped(aid, r"nia-[0-9a-f]{8,17}", "the network insights analysis id")
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_insights_analysis(NetworkInsightsAnalysisId=aid),
        "InvalidNetworkInsightsAnalysisId.NotFound"))
    analysis = _analyses(ec2, [aid], _cap(ctx, _ANALYSIS_BUDGET_S))[aid]
    routes = ec2.describe_route_tables(RouteTableIds=[tables["src"]])["RouteTables"][0]["Routes"]
    assert refused == ("InvalidParameterValue",
                       "Route destination doesn't match any subnet CIDR blocks."), (
        f"a {_NARROW_CIDR} route to the endpoint was refused with {refused!r}")
    held = {r.get("DestinationCidrBlock"): r.get("GatewayId") for r in routes}
    assert _NARROW_CIDR not in held, f"the refused {_NARROW_CIDR} route is in the table: {held!r}"
    assert held.get(_DST_CIDR) == endpoint, (
        f"the {_DST_CIDR} route targets {held.get(_DST_CIDR)!r}, expected the firewall endpoint")

    assert (analysis["Status"], analysis.get("NetworkPathFound")) == ("succeeded", True), (
        f"{(analysis['Status'], analysis.get('NetworkPathFound'))!r}, expected a path through the firewall")
    hops = [c for c in analysis.get("ForwardPathComponents") or [] if c["Component"].get("Arn") == fw_arn]
    assert len(hops) == 1 and "FirewallStatelessRule" in hops[0], (
        f"the path's firewall hops were {[sorted(h) for h in hops]!r}, expected one stateless verdict")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
