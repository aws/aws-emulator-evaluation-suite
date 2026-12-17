"""reachability-through-firewall-ignores-higher-priority-domain-list-group."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reachability-through-firewall-ignores-higher-priority-domain-list-group"
GROUP = "reachability"
SERVICES = ["ec2", "network-firewall"]

_READY_BUDGET_S = 900.0
_ANALYSIS_BUDGET_S = 600.0
_GONE_BUDGET_S = 600.0
_VPC_CIDR = "10.42.0.0/16"
_FW_CIDR = "10.42.0.0/28"
_SRC_CIDR = "10.42.1.0/24"
_DST_CIDR = "10.42.2.0/24"
_PASSED_PORT = 443
_UNLISTED_PORT = 8443
_DETAIL = "FIREWALL_UNSUPPORTED_HIGHER_PRIORITY_RULE_GROUP_TYPE"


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


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Reachability Analyzer finds a path a lower-priority 5-tuple pass rule admits through a firewall,
    noting the higher-priority domain-list group it ignored; a port no rule passes stays unreachable.

    Reference: https://docs.aws.amazon.com/vpc/latest/reachability/additional-detail-codes.html
    """
    ec2 = ctx.client("ec2")
    nfw = ctx.client("network-firewall")
    base = ctx.unique_name("sim2real-xsvc-rafw")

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
        for p in (_PASSED_PORT, _UNLISTED_PORT)])

    enis = {}
    for role in ("src", "dst"):
        eni = ec2.create_network_interface(
            SubnetId=subnets[role], Groups=[sg], Description=f"{base}-{role}",
            TagSpecifications=_ec2_tags("network-interface", f"{base}-{role}"))["NetworkInterface"]["NetworkInterfaceId"]
        ctx.on_cleanup(_teardown(lambda e=eni: ec2.delete_network_interface(NetworkInterfaceId=e),
                                 "InvalidNetworkInterfaceID.NotFound"))
        enis[role] = _shaped(eni, r"eni-[0-9a-f]{8,17}", f"the {role} network interface id")

    nfw_tags = [{"Key": "sim2real", "Value": CHECK}]
    domains = nfw.create_rule_group(
        RuleGroupName=f"{base}-domains", Type="STATEFUL", Capacity=10, Tags=nfw_tags,
        RuleGroup={"RulesSource": {"RulesSourceList": {
            "Targets": [".example.com"], "TargetTypes": ["TLS_SNI", "HTTP_HOST"],
            "GeneratedRulesType": "DENYLIST"}},
            "StatefulRuleOptions": {"RuleOrder": "STRICT_ORDER"}})["RuleGroupResponse"]
    domains_arn = _shaped(domains["RuleGroupArn"], rf"arn:aws[a-z-]*:network-firewall:{re.escape(ctx.region)}:"
                          rf"{ctx.account}:stateful-rulegroup/{re.escape(base)}-domains", "the domain-list rule group ARN")
    ctx.on_cleanup(lambda: _drop_in_use(
        lambda: nfw.delete_rule_group(RuleGroupArn=domains_arn), "domain-list rule group"))
    five_tuple = nfw.create_rule_group(
        RuleGroupName=f"{base}-pass", Type="STATEFUL", Capacity=10, Tags=nfw_tags,
        RuleGroup={"RulesSource": {"StatefulRules": [{
            "Action": "PASS",
            "Header": {"Protocol": "TCP", "Source": _SRC_CIDR, "SourcePort": "ANY",
                       "Direction": "FORWARD", "Destination": _DST_CIDR,
                       "DestinationPort": str(_PASSED_PORT)},
            "RuleOptions": [{"Keyword": "sid", "Settings": ["1"]}]}]},
            "StatefulRuleOptions": {"RuleOrder": "STRICT_ORDER"}})["RuleGroupResponse"]
    pass_arn = _shaped(five_tuple["RuleGroupArn"], rf"arn:aws[a-z-]*:network-firewall:{re.escape(ctx.region)}:"
                       rf"{ctx.account}:stateful-rulegroup/{re.escape(base)}-pass", "the pass rule group ARN")
    ctx.on_cleanup(lambda: _drop_in_use(
        lambda: nfw.delete_rule_group(RuleGroupArn=pass_arn), "pass rule group"))

    policy_arn = nfw.create_firewall_policy(
        FirewallPolicyName=f"{base}-policy", Tags=nfw_tags,
        FirewallPolicy={
            "StatelessDefaultActions": ["aws:forward_to_sfe"],
            "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
            "StatefulRuleGroupReferences": [{"ResourceArn": domains_arn, "Priority": 1},
                                            {"ResourceArn": pass_arn, "Priority": 2}],
            "StatefulDefaultActions": ["aws:drop_strict"],
            "StatefulEngineOptions": {"RuleOrder": "STRICT_ORDER"}},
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

    for role, dest in (("src", _DST_CIDR), ("dst", _SRC_CIDR)):
        ec2.create_route(RouteTableId=tables[role], DestinationCidrBlock=dest, VpcEndpointId=endpoint)
        ctx.on_cleanup(_teardown(
            lambda r=tables[role], d=dest: ec2.delete_route(RouteTableId=r, DestinationCidrBlock=d),
            "InvalidRoute.NotFound"))

    analysis_ids = {}
    for port in (_PASSED_PORT, _UNLISTED_PORT):
        path = ec2.create_network_insights_path(
            Source=enis["src"], Destination=enis["dst"], Protocol="tcp", DestinationPort=port,
            TagSpecifications=_ec2_tags("network-insights-path", f"{base}-{port}"),
        )["NetworkInsightsPath"]["NetworkInsightsPathId"]
        _shaped(path, r"nip-[0-9a-f]{8,17}", f"the port {port} network insights path id")
        ctx.on_cleanup(_teardown(lambda p=path: ec2.delete_network_insights_path(NetworkInsightsPathId=p),
                                 "InvalidNetworkInsightsPathId.NotFound"))
        aid = ec2.start_network_insights_analysis(
            NetworkInsightsPathId=path,
            TagSpecifications=_ec2_tags("network-insights-analysis", f"{base}-{port}"),
        )["NetworkInsightsAnalysis"]["NetworkInsightsAnalysisId"]
        _shaped(aid, r"nia-[0-9a-f]{8,17}", f"the port {port} network insights analysis id")
        ctx.on_cleanup(_teardown(
            lambda a=aid: ec2.delete_network_insights_analysis(NetworkInsightsAnalysisId=a),
            "InvalidNetworkInsightsAnalysisId.NotFound"))
        analysis_ids[port] = aid

    done = _analyses(ec2, list(analysis_ids.values()), _cap(ctx, _ANALYSIS_BUDGET_S))
    passed = done[analysis_ids[_PASSED_PORT]]
    unlisted = done[analysis_ids[_UNLISTED_PORT]]
    assert (passed["Status"], passed.get("NetworkPathFound")) == ("succeeded", True), (
        f"port {_PASSED_PORT}: {(passed['Status'], passed.get('NetworkPathFound'))!r}, expected a path")
    hops = [c for c in passed.get("ForwardPathComponents") or [] if c["Component"].get("Arn") == fw_arn]
    assert len(hops) == 1, f"the path crosses the firewall {len(hops)} time(s), expected once"
    rule = hops[0].get("FirewallStatefulRule") or {}
    assert (rule.get("RuleGroupArn"), rule.get("RuleAction"), rule.get("DestinationPorts")) == (
        pass_arn, "pass", [{"From": _PASSED_PORT, "To": _PASSED_PORT}]), (
        f"the firewall hop matched {rule!r}, expected the 5-tuple pass rule on port {_PASSED_PORT}")
    details = [d for d in hops[0].get("AdditionalDetails") or [] if d.get("AdditionalDetailType") == _DETAIL]
    assert [d.get("RuleGroupTypePairs") for d in details] == [
        [{"RuleGroupArn": domains_arn, "RuleGroupType": "Domain List"}]], (
        f"the firewall hop's {_DETAIL} details were {details!r}, expected one naming the domain list")

    assert (unlisted["Status"], unlisted.get("NetworkPathFound")) == ("succeeded", False), (
        f"port {_UNLISTED_PORT}: {(unlisted['Status'], unlisted.get('NetworkPathFound'))!r}, "
        "expected no path past the strict default drop")
    hints = [h.get("ComponentArn") for h in unlisted.get("AlternatePathHints") or []]
    assert hints == [fw_arn], f"the unreachable path hinted {len(hints)} component(s), expected the firewall"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
