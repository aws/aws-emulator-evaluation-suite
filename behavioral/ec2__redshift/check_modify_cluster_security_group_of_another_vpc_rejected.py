"""modify-cluster-security-group-of-another-vpc-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-cluster-security-group-of-another-vpc-rejected"
GROUP = "cluster-network"
SERVICES = ["ec2", "redshift"]

NODE = "ra3.large"
_SETTLED = ("available", "incompatible-network", "incompatible-parameters", "insufficient-capacity",
            "hardware-failure")
_FOREIGN_CIDR = "10.214.0.0/24"


def _code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return _code(exc), exc.response.get("Error", {}).get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _wait(ctx, read, done, *, cap_s: float, what: str):
    """Re-read until ``done``; back off from 2 s, bounded by ``cap_s`` and the time the run has left."""
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(cap_s, left - 30.0))
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _cluster(rs, cid):
    try:
        return rs.describe_clusters(ClusterIdentifier=cid)["Clusters"][0]
    except ClientError as exc:
        if _code(exc) == "ClusterNotFound":
            return None
        raise


def _group_ids(cluster) -> set:
    return {g["VpcSecurityGroupId"] for g in cluster["VpcSecurityGroups"]}


def _drop_cluster(ctx, rs, cid) -> None:
    """Delete without a final snapshot once the cluster is idle, then wait until it is gone."""
    pause = 2.0
    for attempt in range(10):
        try:
            rs.delete_cluster(ClusterIdentifier=cid, SkipFinalClusterSnapshot=True)
            break
        except ClientError as exc:
            if _code(exc) == "ClusterNotFound":
                return
            if _code(exc) != "InvalidClusterState" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    _wait(ctx, lambda: _cluster(rs, cid), lambda c: c is None, cap_s=1500.0,
          what=f"cluster {cid} to be deleted")


def _drop_subnet_group(rs, name) -> None:
    try:
        rs.delete_cluster_subnet_group(ClusterSubnetGroupName=name)
    except ClientError as exc:
        if _code(exc) != "ClusterSubnetGroupNotFoundFault":
            raise


def _drop_ec2(call, not_found: str) -> None:
    """Run an EC2 delete, waiting out interfaces a deleted cluster still holds; bounded backoff."""
    pause = 2.0
    for attempt in range(10):
        try:
            call()
            return
        except ClientError as exc:
            if _code(exc) == not_found:
                return
            if _code(exc) != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 90.0)


def _addresses_on(ec2, gid) -> set:
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "group-id", "Values": [gid]}])
    return {a["PrivateIpAddress"] for page in pages for ni in page["NetworkInterfaces"]
            for a in ni.get("PrivateIpAddresses", [])}


def _new_group(ctx, ec2, vpc_id, label, marker):
    gid = ec2.create_security_group(
        GroupName=ctx.unique_name(f"sim2real-rs-{label}-"), VpcId=vpc_id,
        Description=f"sim2real {label} group",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marker}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=gid: _drop_ec2(lambda: ec2.delete_security_group(GroupId=g),
                                           "InvalidGroup.NotFound"))
    assert gid.startswith("sg-"), f"CreateSecurityGroup returned {gid!r}"
    return gid


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyCluster refuses a VPC security group from a VPC other than the cluster's and keeps its
    group; a group of the cluster's own VPC is applied, and EC2 moves the node address onto it.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/managing-vpc-security-groups.html
    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_ModifyCluster.html
    """
    rs = ctx.client("redshift")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    marker = [{"Key": "sim2real", "Value": CHECK}]

    foreign_vpc = ec2.create_vpc(
        CidrBlock=_FOREIGN_CIDR,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": marker}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=foreign_vpc: _drop_ec2(lambda: ec2.delete_vpc(VpcId=v),
                                                   "InvalidVpcID.NotFound"))
    assert foreign_vpc != net.vpc_id, "the new VPC reused the network's VPC id"
    foreign = _new_group(ctx, ec2, foreign_vpc, "foreign", marker)
    first = _new_group(ctx, ec2, net.vpc_id, "first", marker)
    second = _new_group(ctx, ec2, net.vpc_id, "second", marker)

    offered = {
        z["Name"]
        for page in rs.get_paginator("describe_orderable_cluster_options").paginate(NodeType=NODE)
        for opt in page["OrderableClusterOptions"]
        for z in opt.get("AvailabilityZones", [])
    }
    subnets = [net.subnets[az] for az in net.availability_zones if az in offered]
    assert subnets, f"no subnet of the network sits in a zone offering {NODE}: {sorted(offered)!r}"
    subnet_group = ctx.unique_name("sim2real-rs-sgswap-net-").lower()
    rs.create_cluster_subnet_group(ClusterSubnetGroupName=subnet_group, SubnetIds=subnets,
                                   Description="sim2real security group swap", Tags=marker)
    ctx.on_cleanup(lambda n=subnet_group: _drop_subnet_group(rs, n))

    cid = ctx.unique_name("sim2real-rs-sgswap-").lower()
    rs.create_cluster(
        ClusterIdentifier=cid, ClusterType="single-node", NodeType=NODE,
        MasterUsername="swapowner", MasterUserPassword="Sg" + secrets.token_hex(10) + "W4",
        DBName="swapdb", PubliclyAccessible=False, ClusterSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[first], Tags=marker,
    )
    ctx.on_cleanup(lambda c=cid: _drop_cluster(ctx, rs, c))
    ready = _wait(ctx, lambda: _cluster(rs, cid),
                  lambda c: c is not None and c["ClusterStatus"] in _SETTLED,
                  cap_s=1500.0, what=f"cluster {cid} to settle")
    assert ready["ClusterStatus"] == "available", f"the cluster settled at {ready['ClusterStatus']!r}"
    assert _group_ids(ready) == {first}, f"the new cluster lists groups {sorted(_group_ids(ready))!r}"
    node_ips = {n["PrivateIPAddress"] for n in ready.get("ClusterNodes", []) if n.get("PrivateIPAddress")}
    assert node_ips, f"the cluster lists no node addresses: {ready.get('ClusterNodes')!r}"

    code, message = _refusal(lambda: rs.modify_cluster(
        ClusterIdentifier=cid, VpcSecurityGroupIds=[foreign]))
    assert (code, message) == (
        "InvalidParameterValue",
        f"Security group {foreign} does not exist in VPC {net.vpc_id}",
    ), f"a group of another VPC drew {code!r}: {message!r}"
    unchanged = _cluster(rs, cid)
    assert unchanged is not None and _group_ids(unchanged) == {first}, (
        f"after the refusal the cluster lists groups {sorted(_group_ids(unchanged)) if unchanged else None!r}"
    )
    assert not (node_ips & _addresses_on(ec2, foreign)), "a node address landed on the refused group"

    rs.modify_cluster(ClusterIdentifier=cid, VpcSecurityGroupIds=[second])
    moved = _wait(ctx, lambda: _cluster(rs, cid),
                  lambda c: c is not None and c["ClusterStatus"] == "available"
                  and _group_ids(c) == {second}
                  and all(g["Status"] == "active" for g in c["VpcSecurityGroups"]),
                  cap_s=900.0, what=f"cluster {cid} to run behind the second group")
    assert _group_ids(moved) == {second}, f"the cluster lists groups {sorted(_group_ids(moved))!r}"
    _wait(ctx, lambda: (_addresses_on(ec2, second), _addresses_on(ec2, first)),
          lambda pair: node_ips <= pair[0] and not (node_ips & pair[1]), cap_s=300.0,
          what="the node address to move from the first group's interface to the second's")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
