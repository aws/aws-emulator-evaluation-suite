"""asgssh-reachability-path-blocked-by-security-group-until-authorized."""

from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-reachability-path-blocked-by-security-group-until-authorized"
GROUP = "derived-reachability"
SERVICES = ["ec2"]

_ANALYSIS_DEADLINE_S = 300.0


@tags("axis:negative-delivery", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Under an open ACL, a security group with no tcp/22 ingress blocks the path (ENI_SG_RULES_MISMATCH
    naming that group) until tcp/22 from the VPC CIDR is authorized."""
    ec2 = ctx.client("ec2")
    vpc = _vpc(ctx, ec2, "10.80.0.0/16")
    az = _usable_az(ec2)
    client_subnet = _subnet(ctx, ec2, vpc, "10.80.1.0/24", az)
    private_subnet = _subnet(ctx, ec2, vpc, "10.80.2.0/24", az)
    closed = _sg(ctx, ec2, vpc)
    src = _eni(ctx, ec2, client_subnet, closed)
    dst = _eni(ctx, ec2, private_subnet, closed)

    blocked = _analyse(ctx, ec2, src, dst, 22)
    assert (blocked["Status"], blocked.get("NetworkPathFound")) == ("succeeded", False), (
        f"no SG rule admits tcp/22, so the path must be unreachable; analysis reads "
        f"{(blocked['Status'], blocked.get('NetworkPathFound'), blocked.get('StatusMessage'))!r}")
    why = [(e.get("ExplanationCode"), e.get("Direction"),
            [g.get("Id") for g in e.get("SecurityGroups") or []],
            e.get("NetworkInterface", {}).get("Id"))
           for e in blocked.get("Explanations") or []]
    assert why == [("ENI_SG_RULES_MISMATCH", "ingress", [closed], dst)], (
        f"the block must be explained by {closed}'s ingress on {dst}; explanations were {why!r}")

    # Repair: tcp/22 from the VPC CIDR.
    ec2.authorize_security_group_ingress(GroupId=closed, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "IpRanges": [{"CidrIp": "10.80.0.0/16"}]}])
    opened = _analyse(ctx, ec2, src, dst, 22)
    assert (opened["Status"], opened.get("NetworkPathFound")) == ("succeeded", True), (
        f"after authorizing tcp/22 from the VPC CIDR the path must be reachable; analysis reads "
        f"{(opened['Status'], opened.get('NetworkPathFound'), opened.get('Explanations'))!r}")

# ===== helpers =====
def _poll(probe, predicate, *, timeout_s: float, interval_s: float = 3.0,
          description: str = "condition"):
    """Poll probe() until predicate(result); return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last: {last!r}")
        time.sleep(interval_s)


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call: an id-only EC2 resource is found for cleanup by its tag only."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, what: str, *, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, then raise.

    A NotFound counts as done. Anything else, or a dependency that never drains, raises, so the
    runner records the failure in cleanup_detail.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ResourceInUse", "ScalingActivityInProgress")
            if not retryable or time.monotonic() > deadline:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
        time.sleep(5.0)


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-asgssh-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _usable_az(ec2, instance_type: str = "t3.micro") -> str:
    """An available AZ that offers the instance type — never a literal, never left to chance."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {instance_type!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str) -> str:
    name = ctx.unique_name("sim2real-asgssh-subnet-")
    sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=sid), f"subnet {sid}"))
    return sid


def _sg(ctx, ec2, vpc: str, ssh_from: str | None = None) -> str:
    """A security group with no ingress, or with tcp/22 from `ssh_from` only (never 0.0.0.0/0)."""
    name = ctx.unique_name("sim2real-asgssh-sg-")
    sg = ec2.create_security_group(VpcId=vpc, GroupName=name, Description="sim2real asgssh",
                                   TagSpecifications=_tagspec("security-group", name))["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg),
                                     f"security group {sg}"))
    if ssh_from:
        ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
            "IpRanges": [{"CidrIp": ssh_from}]}])
    return sg


def _eni(ctx, ec2, subnet: str, sg: str) -> str:
    """A bare ENI: a reachability endpoint that costs nothing and boots nothing."""
    name = ctx.unique_name("sim2real-asgssh-eni-")
    eni = ec2.create_network_interface(
        SubnetId=subnet, Groups=[sg],
        TagSpecifications=_tagspec("network-interface", name))["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni),
                                     f"eni {eni}"))
    return eni


def _analyse(ctx, ec2, src: str, dst: str, port: int) -> dict:
    """Run one Reachability Analyzer analysis src -> dst:port/tcp to a terminal status."""
    name = ctx.unique_name("sim2real-asgssh-path-")
    path = ec2.create_network_insights_path(
        Source=src, Destination=dst, Protocol="tcp", DestinationPort=port,
        TagSpecifications=_tagspec("network-insights-path", name),
    )["NetworkInsightsPath"]["NetworkInsightsPathId"]
    ctx.on_cleanup(lambda: _teardown(
        lambda: ec2.delete_network_insights_path(NetworkInsightsPathId=path), f"path {path}"))
    aid = ec2.start_network_insights_analysis(
        NetworkInsightsPathId=path,
        TagSpecifications=_tagspec("network-insights-analysis", name),
    )["NetworkInsightsAnalysis"]["NetworkInsightsAnalysisId"]
    ctx.on_cleanup(lambda: _teardown(
        lambda: ec2.delete_network_insights_analysis(NetworkInsightsAnalysisId=aid),
        f"analysis {aid}"))
    return _poll(
        lambda: ec2.describe_network_insights_analyses(
            NetworkInsightsAnalysisIds=[aid])["NetworkInsightsAnalyses"][0],
        lambda a: a["Status"] != "running", timeout_s=_ANALYSIS_DEADLINE_S, interval_s=5.0,
        description=f"analysis {aid} finished")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
