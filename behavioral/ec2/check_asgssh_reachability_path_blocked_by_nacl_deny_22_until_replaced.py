"""asgssh-reachability-path-blocked-by-nacl-deny-22-until-replaced."""

from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-reachability-path-blocked-by-nacl-deny-22-until-replaced"
GROUP = "derived-reachability"
SERVICES = ["ec2"]

_ANALYSIS_DEADLINE_S = 300.0


@tags("axis:negative-delivery", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Reachability Analyzer finds tcp/22 blocked at the destination subnet's ACL rule 50 (deny, ingress)
    although the security group allows it, and the same path reachable once that entry is replaced."""
    ec2 = ctx.client("ec2")
    vpc = _vpc(ctx, ec2, "10.80.0.0/16")
    az = _usable_az(ec2)
    client_subnet = _subnet(ctx, ec2, vpc, "10.80.1.0/24", az)
    private_subnet = _subnet(ctx, ec2, vpc, "10.80.2.0/24", az)
    acl_id = _nacl(ctx, ec2, vpc)
    _ssh_fault_entries(ec2, acl_id)
    _associate(ctx, ec2, vpc, private_subnet, acl_id)
    sg = _sg(ctx, ec2, vpc, ssh_from="10.80.0.0/16")
    src = _eni(ctx, ec2, client_subnet, sg)
    dst = _eni(ctx, ec2, private_subnet, sg)

    blocked = _analyse(ctx, ec2, src, dst, 22)
    assert (blocked["Status"], blocked.get("NetworkPathFound")) == ("succeeded", False), (
        f"tcp/22 into the deny-SSH subnet must be unreachable; analysis reads "
        f"{(blocked['Status'], blocked.get('NetworkPathFound'), blocked.get('StatusMessage'))!r}")
    why = [(e.get("ExplanationCode"), e.get("Acl", {}).get("Id"),
            e.get("AclRule", {}).get("RuleNumber"), e.get("AclRule", {}).get("RuleAction"),
            e.get("Direction"), e.get("Subnet", {}).get("Id"))
           for e in blocked.get("Explanations") or []]
    assert why == [("SUBNET_ACL_RESTRICTION", acl_id, 50, "deny", "ingress", private_subnet)], (
        f"the block must be explained by {acl_id} rule 50 (deny, ingress) on {private_subnet}; "
        f"explanations were {why!r}")

    # Repair exactly the one broken thing: rule 50 becomes an allow.
    ec2.replace_network_acl_entry(
        NetworkAclId=acl_id, RuleNumber=50, Protocol="6", RuleAction="allow", Egress=False,
        CidrBlock="0.0.0.0/0", PortRange={"From": 22, "To": 22})
    opened = _analyse(ctx, ec2, src, dst, 22)
    assert (opened["Status"], opened.get("NetworkPathFound")) == ("succeeded", True), (
        f"after replacing rule 50 with an allow the same path must be reachable; analysis reads "
        f"{(opened['Status'], opened.get('NetworkPathFound'), opened.get('Explanations'))!r}")
    hops = [(c.get("Component", {}).get("Id"), c.get("AclRule", {}).get("RuleNumber"))
            for c in opened.get("ForwardPathComponents") or [] if c.get("AclRule")]
    assert (acl_id, 50) in hops, (
        f"the forward path should cross {acl_id} at rule 50 (now allow); ACL hops were {hops!r}")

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


def _nacl(ctx, ec2, vpc: str) -> str:
    name = ctx.unique_name("sim2real-asgssh-nacl-")
    acl = ec2.create_network_acl(VpcId=vpc, TagSpecifications=_tagspec("network-acl", name))
    acl_id = acl["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_network_acl(NetworkAclId=acl_id),
                                     f"network acl {acl_id}"))
    return acl_id


def _ssh_fault_entries(ec2, acl_id: str, deny_rule: int = 50) -> None:
    """The scenario's NACL: deny inbound tcp/22 at `deny_rule`, allow all at 100, allow all out."""
    ec2.create_network_acl_entry(NetworkAclId=acl_id, RuleNumber=deny_rule, Protocol="6",
                                 RuleAction="deny", Egress=False, CidrBlock="0.0.0.0/0",
                                 PortRange={"From": 22, "To": 22})
    ec2.create_network_acl_entry(NetworkAclId=acl_id, RuleNumber=100, Protocol="-1",
                                 RuleAction="allow", Egress=False, CidrBlock="0.0.0.0/0")
    ec2.create_network_acl_entry(NetworkAclId=acl_id, RuleNumber=100, Protocol="-1",
                                 RuleAction="allow", Egress=True, CidrBlock="0.0.0.0/0")


def _default_acl(ec2, vpc: str) -> dict:
    acls = ec2.describe_network_acls(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                              {"Name": "default", "Values": ["true"]}])["NetworkAcls"]
    assert len(acls) == 1, f"a VPC has exactly one default network ACL; {vpc} reports {acls!r}"
    return acls[0]


def _associate(ctx, ec2, vpc: str, subnet: str, acl_id: str) -> str:
    """Move `subnet` onto `acl_id` (what CDK's NetworkAcl subnetSelection does); return the new id.

    The cleanup moves it back to the default ACL BY THE NEW ASSOCIATION ID, so the custom ACL is
    deletable — an ACL with an association refuses DeleteNetworkAcl with DependencyViolation, and
    the association.subnet-id filter is eventually consistent, so it is no handle for a teardown.
    """
    default_id = _default_acl(ec2, vpc)["NetworkAclId"]
    old = _subnet_association(ec2, default_id, subnet)
    new = ec2.replace_network_acl_association(AssociationId=old,
                                              NetworkAclId=acl_id)["NewAssociationId"]
    ctx.on_cleanup(lambda: _teardown(
        lambda: ec2.replace_network_acl_association(AssociationId=new, NetworkAclId=default_id),
        f"subnet {subnet} back onto the default ACL"))
    return new


def _subnet_association(ec2, acl_id: str, subnet: str) -> str:
    """The association id tying `subnet` to `acl_id`, read off the ACL itself (not the filter)."""
    acl = ec2.describe_network_acls(NetworkAclIds=[acl_id])["NetworkAcls"][0]
    ids = [a["NetworkAclAssociationId"] for a in acl["Associations"] if a["SubnetId"] == subnet]
    assert len(ids) == 1, f"{subnet} should have exactly one association on {acl_id}; got {ids!r}"
    return ids[0]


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
