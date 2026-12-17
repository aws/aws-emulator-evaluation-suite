"""access-scope-findings-page-by-max-results-and-next-token."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-scope-findings-page-by-max-results-and-next-token"
GROUP = "network-access-analyzer"
SERVICES = ["ec2"]


def _tags(kind: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _id_form(value, prefix: str) -> str:
    """``value`` unchanged once it matches the documented ``<prefix>-<hex>`` id form."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value), (
        f"expected a {prefix}- id, got {value!r}"
    )
    return value


def _analysis_status(ec2, analysis_id: str) -> str:
    return ec2.describe_network_insights_access_scope_analyses(
        NetworkInsightsAccessScopeAnalysisIds=[analysis_id]
    )["NetworkInsightsAccessScopeAnalyses"][0]["Status"]


def _finding_enis(finding: dict) -> set:
    """Network interface ids a finding's path passes through."""
    out = set()
    for comp in finding["FindingComponents"]:
        for key in ("Component", "SourceVpc", "DestinationVpc"):
            rid = (comp.get(key) or {}).get("Id", "")
            if rid.startswith("eni-"):
                out.add(rid)
    return out


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An access scope analysis with more findings than MaxResults answers one page with a
    NextToken, and following the token returns the remaining findings with no repeat.

    Reference: https://docs.aws.amazon.com/vpc/latest/network-access-analyzer/getting-started-cli.html
    """
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    budget = 900.0 if left is None else max(60.0, min(900.0, left - 180.0))

    vpc = ec2.create_vpc(CidrBlock="10.83.0.0/16", TagSpecifications=_tags("vpc"))["Vpc"]["VpcId"]
    _id_form(vpc, "vpc")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zone, "no available zone in the region"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.83.1.0/24", AvailabilityZone=zone[0],
                               TagSpecifications=_tags("subnet"))["Subnet"]["SubnetId"]
    _id_form(subnet, "subnet")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-nis-"), Description="sim2real members reach each other",
        VpcId=vpc, TagSpecifications=_tags("security-group"))["GroupId"]
    _id_form(sg, "sg")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg),
                             "InvalidGroup.NotFound"))

    # Members of the group admit HTTPS from each other only, so each interface reaches the other.
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "UserIdGroupPairs": [{"GroupId": sg}]}])

    enis = []
    for _ in range(2):
        eni = ec2.create_network_interface(
            SubnetId=subnet, Groups=[sg], TagSpecifications=_tags("network-interface")
        )["NetworkInterface"]["NetworkInterfaceId"]
        _id_form(eni, "eni")
        ctx.on_cleanup(_teardown(lambda e=eni: ec2.delete_network_interface(NetworkInterfaceId=e),
                                 "InvalidNetworkInterfaceID.NotFound"))
        enis.append(eni)

    scope = ec2.create_network_insights_access_scope(
        MatchPaths=[{
            "Source": {"ResourceStatement": {"Resources": enis}},
            "Destination": {"ResourceStatement": {"Resources": enis}},
        }],
        ClientToken=ctx.unique_name("sim2real-nis-"),
        TagSpecifications=_tags("network-insights-access-scope"),
    )["NetworkInsightsAccessScope"]["NetworkInsightsAccessScopeId"]
    _id_form(scope, "nis")
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_insights_access_scope(NetworkInsightsAccessScopeId=scope),
        "InvalidNetworkInsightsAccessScopeId.NotFound"))

    analysis = ec2.start_network_insights_access_scope_analysis(
        NetworkInsightsAccessScopeId=scope, ClientToken=ctx.unique_name("sim2real-nisa-"),
        TagSpecifications=_tags("network-insights-access-scope-analysis"),
    )["NetworkInsightsAccessScopeAnalysis"]["NetworkInsightsAccessScopeAnalysisId"]
    _id_form(analysis, "nisa")
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_insights_access_scope_analysis(
            NetworkInsightsAccessScopeAnalysisId=analysis),
        "InvalidNetworkInsightsAccessScopeAnalysisId.NotFound"))

    deadline = time.monotonic() + budget
    status = _analysis_status(ec2, analysis)
    while status == "running":
        if time.monotonic() > deadline:
            raise AssertionError(f"analysis still running after {budget:.0f}s")
        time.sleep(2)
        status = _analysis_status(ec2, analysis)
    assert status == "succeeded", f"the access scope analysis ended {status!r}"

    whole = ec2.get_network_insights_access_scope_analysis_findings(
        NetworkInsightsAccessScopeAnalysisId=analysis)
    assert "NextToken" not in whole, f"an unbounded read paged with {whole.get('NextToken')!r}"
    all_findings = whole["AnalysisFindings"]
    reached = [_finding_enis(f) for f in all_findings]
    assert len(all_findings) >= 2 and set().union(*reached) == set(enis), (
        f"findings passed through {reached!r}; expected paths between {sorted(enis)!r}"
    )
    all_ids = sorted(f.get("FindingId") for f in all_findings)
    assert all(isinstance(i, str) and i for i in all_ids), f"finding ids were {all_ids!r}"
    assert len(all_ids) == len(set(all_ids)), f"the unbounded read repeated an id: {all_ids!r}"

    first = ec2.get_network_insights_access_scope_analysis_findings(
        NetworkInsightsAccessScopeAnalysisId=analysis, MaxResults=1)
    assert len(first["AnalysisFindings"]) == 1, (
        f"MaxResults=1 returned {len(first['AnalysisFindings'])} findings"
    )
    assert first.get("NextToken"), "a page smaller than the findings carried no NextToken"

    paged = [f["FindingId"] for f in first["AnalysisFindings"]]
    token = first["NextToken"]
    for _ in range(len(enis) + 2):
        page = ec2.get_network_insights_access_scope_analysis_findings(
            NetworkInsightsAccessScopeAnalysisId=analysis, MaxResults=1, NextToken=token)
        paged.extend(f["FindingId"] for f in page["AnalysisFindings"])
        token = page.get("NextToken")
        if not token:
            break
    assert token is None, f"paging did not end after {len(paged)} findings"
    assert len(paged) == len(set(paged)), f"a finding repeated across pages: {paged!r}"
    assert sorted(paged) == all_ids, (
        f"pages of one held {sorted(paged)!r}; the unbounded read held {all_ids!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
