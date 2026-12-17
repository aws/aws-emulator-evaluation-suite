"""access-scope-finding-components-trace-the-path-in-sequence-order."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-scope-finding-components-trace-the-path-in-sequence-order"
GROUP = "network-access-analyzer"
SERVICES = ["ec2"]

_CIDR = "10.75.0.0/16"
_SUBNET_CIDR = "10.75.4.0/24"
_PORT = 443


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _analysis(ec2, analysis_id: str) -> dict:
    return ec2.describe_network_insights_access_scope_analyses(
        NetworkInsightsAccessScopeAnalysisIds=[analysis_id]
    )["NetworkInsightsAccessScopeAnalyses"][0]


def _findings(ec2, analysis_id: str) -> list:
    found = []
    for page in ec2.get_paginator("get_network_insights_access_scope_analysis_findings").paginate(
        NetworkInsightsAccessScopeAnalysisId=analysis_id
    ):
        found.extend(page["AnalysisFindings"])
    return found


@tags(
    "axis:happy-path",
    "cap:c7",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A Network Access Analyzer finding lists its components in increasing SequenceNumber order from
    the path's source to its destination, and reports no path a security group blocks.

    Reference: https://docs.aws.amazon.com/vpc/latest/network-access-analyzer/getting-started-cli.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-naa-")

    def spec(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}]

    vpc_id = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, TagSpecifications=spec("subnet"))[
        "Subnet"
    ]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    def group(suffix: str) -> str:
        gid = ec2.create_security_group(
            GroupName=f"{label}-{suffix}", Description=f"{label} {suffix}", VpcId=vpc_id,
            TagSpecifications=spec("security-group"),
        )["GroupId"]
        ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=gid), "InvalidGroup.NotFound"))
        assert gid.startswith("sg-"), f"security group id {gid!r} lacks the sg- prefix"
        return gid

    open_sg = group("open")
    closed_sg = group("closed")
    ec2.authorize_security_group_ingress(
        GroupId=open_sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": _PORT, "ToPort": _PORT, "IpRanges": [{"CidrIp": _CIDR}]}],
    )

    def interface(sg: str) -> str:
        eni = ec2.create_network_interface(
            SubnetId=subnet_id, Groups=[sg], Description=label, TagSpecifications=spec("network-interface")
        )["NetworkInterface"]["NetworkInterfaceId"]
        ctx.on_cleanup(
            _teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni),
                      "InvalidNetworkInterfaceID.NotFound")
        )
        assert eni.startswith("eni-"), f"network interface id {eni!r} lacks the eni- prefix"
        return eni

    source = interface(closed_sg)
    reachable = interface(open_sg)
    blocked = interface(closed_sg)

    scope = ec2.create_network_insights_access_scope(
        MatchPaths=[
            {
                "Source": {"ResourceStatement": {"Resources": [source]}},
                "Destination": {"ResourceStatement": {"Resources": [reachable, blocked]}},
            }
        ],
        ClientToken=label,
        TagSpecifications=spec("network-insights-access-scope"),
    )["NetworkInsightsAccessScope"]["NetworkInsightsAccessScopeId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_network_insights_access_scope(NetworkInsightsAccessScopeId=scope),
            "InvalidNetworkInsightsAccessScopeId.NotFound",
        )
    )
    assert scope.startswith("nis-"), f"access scope id {scope!r} lacks the nis- prefix"

    analysis_id = ec2.start_network_insights_access_scope_analysis(
        NetworkInsightsAccessScopeId=scope, TagSpecifications=spec("network-insights-access-scope-analysis")
    )["NetworkInsightsAccessScopeAnalysis"]["NetworkInsightsAccessScopeAnalysisId"]

    def drop_analysis() -> None:
        _wait(lambda: _analysis(ec2, analysis_id)["Status"], lambda s: s != "running", "analysis finished", 600)
        _teardown(
            lambda: ec2.delete_network_insights_access_scope_analysis(
                NetworkInsightsAccessScopeAnalysisId=analysis_id
            ),
            "InvalidNetworkInsightsAccessScopeAnalysisId.NotFound",
        )()

    ctx.on_cleanup(drop_analysis)
    assert analysis_id.startswith("nisa-"), f"analysis id {analysis_id!r} lacks the nisa- prefix"

    left = ctx.time_left()
    left = 1200.0 if left is None else left
    done = _wait(lambda: _analysis(ec2, analysis_id), lambda a: a["Status"] != "running",
                 "analysis finished", max(60.0, min(900.0, left - 300.0)))
    assert done["Status"] == "succeeded", f"the analysis ended {done['Status']!r}: {done.get('StatusMessage')!r}"
    assert done["FindingsFound"] == "true", f"the analysis reports FindingsFound {done['FindingsFound']!r}"

    findings = _findings(ec2, analysis_id)
    assert findings, "the analysis reports findings but GetNetworkInsightsAccessScopeAnalysisFindings returned none"
    for finding in findings:
        assert finding["NetworkInsightsAccessScopeAnalysisId"] == analysis_id, "a finding names another analysis"
        assert finding["NetworkInsightsAccessScopeId"] == scope, "a finding names another access scope"
        parts = finding["FindingComponents"]
        numbers = [p["SequenceNumber"] for p in parts]
        ids = [p["Component"]["Id"] for p in parts]
        assert len(parts) >= 2, f"a finding has {len(parts)} component(s): {ids!r}"
        assert all(a < b for a, b in zip(numbers, numbers[1:])), (
            f"finding components are not in increasing SequenceNumber order: {numbers!r}"
        )
        assert ids[0] == source, f"the path starts at component {ids[0]!r}, not the source interface"
        assert ids[-1] == reachable, f"the path ends at component {ids[-1]!r}, not the reachable interface"
        assert blocked not in ids, "a reported path reaches the interface whose security group admits nothing"
        assert open_sg in ids, f"the path does not pass the security group that admits it: {ids!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
