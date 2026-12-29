"""cluster-node-private-address-is-held-by-an-interface-in-its-own-subnet."""
from __future__ import annotations

import ipaddress
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-node-private-address-is-held-by-an-interface-in-its-own-subnet"
GROUP = "networking"
SERVICES = ["ec2", "redshift"]

_NODE_CHOICES = ("ra3.large", "ra3.xlplus")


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


def _left(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return max(5.0, min(cap, left - 60.0))


def _wait(read, done, budget_s: float, what: str):
    """Poll ``read`` until ``done(value)``, backing off from 2 s; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _retry_dependency(fn, gone: str) -> None:
    """Delete, waiting out DependencyViolation while released interfaces drain (10 attempts)."""
    pause = 2.0
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _network(ctx, ec2, rs, node_type: str) -> tuple[str, list[str], str]:
    """A VPC of the check's own with two subnets in zones offering ``node_type``, and a group."""
    label = [{"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(
        CidrBlock="10.72.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": label}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(
        lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned VpcId {vpc!r}"
    zones = _zones(ec2, rs, node_type)
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.72.{i + 1}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _retry_dependency(
            lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", sid), f"CreateSubnet returned SubnetId {sid!r}"
        subnets.append(sid)
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"), Description="sim2real node address check",
        VpcId=vpc, TagSpecifications=[{"ResourceType": "security-group", "Tags": label}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_dependency(
        lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg), f"CreateSecurityGroup returned GroupId {sg!r}"
    return vpc, subnets, sg


def _zones(ec2, rs, node_type: str) -> list[str]:
    offered = set()
    for page in rs.get_paginator("describe_orderable_cluster_options").paginate(NodeType=node_type):
        for opt in page["OrderableClusterOptions"]:
            if opt.get("ClusterType") == "single-node":
                offered |= {z["Name"] for z in opt.get("AvailabilityZones", [])}
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert len(usable) >= 2, f"fewer than two available zones offer {node_type!r}: {usable!r}"
    return usable


def _node_type(rs) -> str:
    for choice in _NODE_CHOICES:
        pages = rs.get_paginator("describe_orderable_cluster_options").paginate(NodeType=choice)
        if any(o.get("ClusterType") == "single-node"
               for p in pages for o in p["OrderableClusterOptions"]):
            return choice
    raise AssertionError(f"none of {_NODE_CHOICES!r} is orderable as a single node here")


def _cluster(rs, cid: str) -> dict:
    return rs.describe_clusters(ClusterIdentifier=cid)["Clusters"][0]


def _delete_cluster(rs, cid: str, budget_s: float) -> None:
    """Delete the cluster without a final snapshot and wait until DescribeClusters 404s."""
    try:
        rs.delete_cluster(ClusterIdentifier=cid, SkipFinalClusterSnapshot=True)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ClusterNotFound":
            return
        if code != "InvalidClusterState":
            raise
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            status = _cluster(rs, cid)["ClusterStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFound":
                return
            raise
        if status == "available":
            rs.delete_cluster(ClusterIdentifier=cid, SkipFinalClusterSnapshot=True)
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster still {status!r} after {budget_s:.0f}s of deletion")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _interfaces(ec2, subnets: list[str]) -> list[dict]:
    out = []
    for page in ec2.get_paginator("describe_network_interfaces").paginate(
            Filters=[{"Name": "subnet-id", "Values": subnets}]):
        out.extend(page["NetworkInterfaces"])
    return out


def _owner_of(interfaces: list[dict], ip: str) -> dict | None:
    for eni in interfaces:
        if any(a["PrivateIpAddress"] == ip for a in eni.get("PrivateIpAddresses", [])):
            return eni
    return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A node's private IP lies in the cluster's subnets, held by an EC2 interface in its security
    group and released after deletion; a cluster that is not publicly accessible still lists a
    public IPv4 PublicIPAddress for the node, which that interface does not carry.

    Reference: https://docs.aws.amazon.com/redshift/latest/dg/loading-data-from-remote-hosts.html
    """
    ec2, rs = ctx.client("ec2"), ctx.client("redshift")
    node_type = _node_type(rs)
    vpc, subnets, sg = _network(ctx, ec2, rs, node_type)
    cidrs = {
        s["SubnetId"]: ipaddress.ip_network(s["CidrBlock"])
        for s in ec2.describe_subnets(SubnetIds=subnets)["Subnets"]
    }
    group = ctx.unique_name("sim2real-xsvc-sng-").lower()
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=group, Description="sim2real node address check",
        SubnetIds=subnets, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=group),
        "ClusterSubnetGroupNotFoundFault"))

    cid = ctx.unique_name("sim2real-xsvc-rs-").lower()[:63]
    rs.create_cluster(
        ClusterIdentifier=cid, ClusterType="single-node", NodeType=node_type, DBName="dev",
        MasterUsername="node_probe", MasterUserPassword=f"N{secrets.token_hex(12)}k4",
        ClusterSubnetGroupName=group, VpcSecurityGroupIds=[sg], PubliclyAccessible=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_cluster(rs, cid, _left(ctx, 1200.0)))

    up = _wait(lambda: _cluster(rs, cid), lambda c: c["ClusterStatus"] == "available",
               _left(ctx, 1200.0), "cluster available")
    nodes = up.get("ClusterNodes") or []
    assert len(nodes) == 1, f"a single-node cluster lists {len(nodes)} nodes: {nodes!r}"
    assert up["VpcId"] == vpc, f"cluster VpcId {up['VpcId']!r} is not the check's VPC"
    ip = nodes[0].get("PrivateIPAddress")
    assert ip, f"the node lists no PrivateIPAddress: {nodes[0]!r}"
    homes = [sid for sid, net in cidrs.items() if ipaddress.ip_address(ip) in net]
    assert len(homes) == 1, (
        f"node address {ip!r} lies in none of the check's subnets {sorted(map(str, cidrs.values()))!r}")

    eni = _wait(lambda: _owner_of(_interfaces(ec2, subnets), ip), lambda e: e is not None,
                _left(ctx, 120.0), f"an interface holding {ip}")
    assert eni["SubnetId"] == homes[0], (
        "the interface holding the node address sits in another subnet of the VPC")
    assert eni["VpcId"] == vpc, "the interface holding the node address is in another VPC"
    groups = sorted(g["GroupId"] for g in eni.get("Groups", []))
    assert groups == [sg], f"the node's interface carries {len(groups)} other group(s), not the cluster's"
    assert eni.get("RequesterManaged") is True, "the node's interface is not managed by the service"
    assert "Association" not in eni, "a cluster that is not publicly accessible got a public address on its interface"
    public = nodes[0].get("PublicIPAddress")
    assert public, f"the node lists no PublicIPAddress: {nodes[0]!r}"
    parsed = ipaddress.ip_address(public)
    assert parsed.version == 4 and parsed.is_global, f"PublicIPAddress {public!r} is not a public IPv4 address"
    assert all(parsed not in net for net in cidrs.values()), "PublicIPAddress lies inside the check's subnets"

    _delete_cluster(rs, cid, _left(ctx, 1200.0))
    try:
        _cluster(rs, cid)
        raise AssertionError("DescribeClusters still answers for the deleted cluster")
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert err == ("ClusterNotFound", f"Cluster {cid} not found."), f"after delete got {err!r}"
    _wait(lambda: _owner_of(_interfaces(ec2, subnets), ip), lambda e: e is None,
          _left(ctx, 600.0), f"the interface holding {ip} released")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
