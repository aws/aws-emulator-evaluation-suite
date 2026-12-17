"""access-scope-analysis-finds-only-paths-security-groups-admit."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-scope-analysis-finds-only-paths-security-groups-admit"
GROUP = "network-access-analyzer"
SERVICES = ["ec2"]

_PORT = 443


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


def _tagspec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _wait_for(read, done, *, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _analyse(ctx, ec2, scope_id: str, label: str) -> tuple[dict, list]:
    """Run one analysis of ``scope_id`` to its terminal status; return it and its findings."""
    started = ec2.start_network_insights_access_scope_analysis(
        NetworkInsightsAccessScopeId=scope_id,
        ClientToken=ctx.unique_name(f"sim2real-nisa-{label}-"),
        TagSpecifications=_tagspec("network-insights-access-scope-analysis", ctx.unique_name("sim2real-nisa-")),
    )["NetworkInsightsAccessScopeAnalysis"]
    analysis_id = started["NetworkInsightsAccessScopeAnalysisId"]
    ctx.on_cleanup(_teardown(
        lambda aid=analysis_id: ec2.delete_network_insights_access_scope_analysis(
            NetworkInsightsAccessScopeAnalysisId=aid),
        "InvalidNetworkInsightsAccessScopeAnalysisId.NotFound",
    ))
    left = ctx.time_left()
    budget = 600.0 if left is None else max(30.0, min(600.0, left - 120.0))
    final = _wait_for(
        lambda: ec2.describe_network_insights_access_scope_analyses(
            NetworkInsightsAccessScopeAnalysisIds=[analysis_id])["NetworkInsightsAccessScopeAnalyses"][0],
        lambda a: a["Status"] in ("succeeded", "failed"),
        budget_s=budget, what=f"terminal status of analysis {label}",
    )
    findings: list = []
    token = None
    while True:
        kwargs = {"NetworkInsightsAccessScopeAnalysisId": analysis_id}
        if token:
            kwargs["NextToken"] = token
        page = ec2.get_network_insights_access_scope_analysis_findings(**kwargs)
        findings.extend(page["AnalysisFindings"])
        token = page.get("NextToken")
        if not token:
            break
    return final, findings


def _endpoints(findings: list) -> list:
    """(first component id, last component id, last inbound port ranges) of each finding's path."""
    out = []
    for finding in findings:
        comps = sorted(finding["FindingComponents"], key=lambda c: c["SequenceNumber"])
        assert comps, f"a finding carried no components: {finding!r}"
        last = comps[-1]
        ports = [(r["From"], r["To"]) for r in last.get("InboundHeader", {}).get("DestinationPortRanges", [])]
        out.append((comps[0]["Component"]["Id"], last["Component"]["Id"], ports))
    return sorted(out)


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An access-scope analysis reports a path to the interface whose security group admits the
    source, none to the twin whose group admits nothing, and finds the twin once its rule exists.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-naa-")

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "no available Availability Zone in the region"

    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=_tagspec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    groups = {}
    for role in ("client", "admitted", "shut"):
        gid = ec2.create_security_group(
            GroupName=f"{name}-{role}", Description=f"sim2real {role} interface", VpcId=vpc_id,
            TagSpecifications=_tagspec("security-group", f"{name}-{role}"),
        )["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=gid: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))
        groups[role] = gid
    ec2.authorize_security_group_ingress(
        GroupId=groups["admitted"],
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": _PORT, "ToPort": _PORT,
                        "UserIdGroupPairs": [{"GroupId": groups["client"]}]}],
    )

    enis = {}
    for role in ("client", "admitted", "shut"):
        eid = ec2.create_network_interface(
            SubnetId=subnet_id, Groups=[groups[role]], Description=f"sim2real {role}",
            TagSpecifications=_tagspec("network-interface", f"{name}-{role}"),
        )["NetworkInterface"]["NetworkInterfaceId"]
        ctx.on_cleanup(_teardown(
            lambda e=eid: ec2.delete_network_interface(NetworkInterfaceId=e),
            "InvalidNetworkInterfaceID.NotFound"))
        enis[role] = eid

    scope = ec2.create_network_insights_access_scope(
        ClientToken=ctx.unique_name("sim2real-nis-"),
        MatchPaths=[{
            "Source": {"ResourceStatement": {"Resources": [enis["client"]]}},
            "Destination": {"ResourceStatement": {"Resources": [enis["admitted"], enis["shut"]]}},
        }],
        TagSpecifications=_tagspec("network-insights-access-scope", name),
    )["NetworkInsightsAccessScope"]
    scope_id = scope["NetworkInsightsAccessScopeId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_insights_access_scope(NetworkInsightsAccessScopeId=scope_id),
        "InvalidNetworkInsightsAccessScopeId.NotFound"))

    first, first_findings = _analyse(ctx, ec2, scope_id, "a")
    assert first["Status"] == "succeeded", f"first analysis ended {first['Status']!r}: {first!r}"
    assert first["FindingsFound"] == "true", f"first analysis FindingsFound was {first.get('FindingsFound')!r}"
    assert first["AnalyzedEniCount"] == len(enis), (
        f"first analysis counted {first.get('AnalyzedEniCount')!r} interfaces, expected the scope's {len(enis)}")
    paths = _endpoints(first_findings)
    want = [(enis["client"], enis["admitted"], [(_PORT, _PORT)])]
    assert paths == want, (
        f"first analysis paths (source, destination, ports) were {paths!r}; expected only the admitted "
        f"interface on port {_PORT}, never the one whose group admits nothing")

    ec2.authorize_security_group_ingress(
        GroupId=groups["shut"],
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": _PORT, "ToPort": _PORT,
                        "UserIdGroupPairs": [{"GroupId": groups["client"]}]}],
    )
    _wait_for(
        lambda: [(r["FromPort"], r["ToPort"]) for r in ec2.describe_security_group_rules(
            Filters=[{"Name": "group-id", "Values": [groups["shut"]]}])["SecurityGroupRules"]
            if not r["IsEgress"]],
        lambda inbound: inbound == [(_PORT, _PORT)],
        budget_s=60.0, what=f"the twin group's port {_PORT} inbound rule",
    )

    second, second_findings = _analyse(ctx, ec2, scope_id, "b")
    assert second["Status"] == "succeeded", f"second analysis ended {second['Status']!r}: {second!r}"
    paths = _endpoints(second_findings)
    want = sorted([(enis["client"], enis["admitted"], [(_PORT, _PORT)]),
                   (enis["client"], enis["shut"], [(_PORT, _PORT)])])
    assert paths == want, (
        f"after the rule was added the paths were {paths!r}; expected both interfaces on port {_PORT}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
