"""describe-clusters-returns-each-create-cluster-member."""
from __future__ import annotations

import ipaddress
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-clusters-returns-each-create-cluster-member"
GROUP = "clusters"
SERVICES = ["dax"]

_NODE = "dax.t3.small"
_WINDOW = "tue:06:00-tue:07:00"
_READY_WAIT_S = 1500.0
_GONE_WAIT_S = 720.0


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once available, DescribeClusters returns each member CreateCluster set as given (role, node
    type, groups, window, endpoint encryption, the non-default dual_stack network type), so a
    customer reads back the cluster they asked for.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_dax_CreateCluster.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_dax_DescribeClusters.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/DAX.create-cluster.DAX_and_IPV6.html
    """
    dax, ec2, iam = ctx.client("dax"), ctx.client("ec2"), ctx.client("iam")
    name = ctx.unique_name("sim2real")

    role_arn = _service_role(ctx, iam, name)
    vpc_id, subnet_ids = _dual_stack_network(ctx, ec2, name)
    sg = ec2.create_security_group(
        GroupName=name,
        Description="sim2real dax cluster group without ingress",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg: _delete_ec2(lambda: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))
    dax.create_subnet_group(SubnetGroupName=name, SubnetIds=subnet_ids)
    ctx.on_cleanup(_teardown(lambda n=name: dax.delete_subnet_group(SubnetGroupName=n), "SubnetGroupNotFoundFault"))
    dax.create_parameter_group(ParameterGroupName=name, Description="cluster settings group")
    ctx.on_cleanup(
        _teardown(lambda n=name: dax.delete_parameter_group(ParameterGroupName=n), "ParameterGroupNotFoundFault")
    )

    description = f"order lookups cache {name}"
    created = _create_cluster(
        dax,
        ClusterName=name,
        NodeType=_NODE,
        ReplicationFactor=1,
        Description=description,
        IamRoleArn=role_arn,
        SubnetGroupName=name,
        SecurityGroupIds=[sg],
        ParameterGroupName=name,
        PreferredMaintenanceWindow=_WINDOW,
        ClusterEndpointEncryptionType="TLS",
        NetworkType="dual_stack",
        Tags=[{"Key": "sim2real", "Value": name}],
    )
    ctx.on_cleanup(lambda n=name: _delete_cluster(dax, n))
    assert created["ClusterArn"] == f"arn:aws:dax:{ctx.region}:{ctx.account}:cache/{name}", (
        f"ClusterArn has an unexpected form: {created['ClusterArn']!r}"
    )
    _wait_available(ctx, dax, name)

    cluster = dax.describe_clusters(ClusterNames=[name])["Clusters"][0]
    got = {
        "ClusterName": cluster.get("ClusterName"),
        "Description": cluster.get("Description"),
        "IamRoleArn": cluster.get("IamRoleArn"),
        "NodeType": cluster.get("NodeType"),
        "ParameterGroupName": (cluster.get("ParameterGroup") or {}).get("ParameterGroupName"),
        "PreferredMaintenanceWindow": cluster.get("PreferredMaintenanceWindow"),
        "ClusterEndpointEncryptionType": cluster.get("ClusterEndpointEncryptionType"),
        "NetworkType": cluster.get("NetworkType"),
        "SubnetGroup": cluster.get("SubnetGroup"),
        "SecurityGroupIds": sorted(g["SecurityGroupIdentifier"] for g in cluster.get("SecurityGroups") or []),
        "TotalNodes": cluster.get("TotalNodes"),
    }
    want = {
        "ClusterName": name,
        "Description": description,
        "IamRoleArn": role_arn,
        "NodeType": _NODE,
        "ParameterGroupName": name,
        "PreferredMaintenanceWindow": _WINDOW,
        "ClusterEndpointEncryptionType": "TLS",
        "NetworkType": "dual_stack",
        "SubnetGroup": name,
        "SecurityGroupIds": [sg],
        "TotalNodes": 1,
    }
    differ = {k: (want[k], got[k]) for k in want if got[k] != want[k]}
    assert not differ, f"DescribeClusters members differing from the create (expected, got): {differ!r}"


def _service_role(ctx, iam, name):
    """A role DAX can assume, allowed only to describe a table that does not exist."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "dax.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    reads = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["dynamodb:DescribeTable", "dynamodb:GetItem"],
                "Resource": f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{name}",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": name}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="table-reads", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="table-reads"), "NoSuchEntity")
    )
    return arn


def _create_cluster(dax, **request):
    """CreateCluster, retried while a new role is not yet assumable by DAX."""
    delay = 2.0
    for attempt in range(10):
        try:
            return dax.create_cluster(**request)["Cluster"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _status(dax, name):
    """The cluster's Status, or None once DescribeClusters no longer finds it."""
    try:
        return dax.describe_clusters(ClusterNames=[name])["Clusters"][0]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFoundFault":
            return None
        raise


def _wait_for(dax, name, done, budget_s):
    """Poll the cluster's status until ``done(status)``, backing off from 2 s; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        status = _status(dax, name)
        if done(status):
            return status
        if time.monotonic() >= deadline:
            raise AssertionError(f"cluster {name!r} still {status!r} after {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _wait_available(ctx, dax, name):
    left = ctx.time_left()
    budget_s = _READY_WAIT_S if left is None else max(5.0, min(_READY_WAIT_S, left - 120.0))
    status = _wait_for(dax, name, lambda s: s in ("available", None), budget_s)
    assert status == "available", f"cluster {name!r} reached {status!r}, expected 'available'"


def _delete_cluster(dax, name):
    """Delete once the cluster is out of creating, then wait until it is gone."""
    status = _wait_for(dax, name, lambda s: s != "creating", _READY_WAIT_S)
    if status is None:
        return
    if status != "deleting":
        try:
            dax.delete_cluster(ClusterName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClusterNotFoundFault":
                raise
    _wait_for(dax, name, lambda s: s is None, _GONE_WAIT_S)


def _dual_stack_network(ctx, ec2, name):
    """A VPC of the check's own with an Amazon-provided IPv6 block and two dual-stack subnets."""
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the region lists {len(zones)} availability zone(s), need 2"
    vpc_id = ec2.create_vpc(
        CidrBlock="10.40.0.0/16",
        AmazonProvidedIpv6CidrBlock=True,
        TagSpecifications=[
            {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": name}]}
        ],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _delete_ec2(lambda: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    blocks = ipaddress.IPv6Network(_ipv6_block(ec2, vpc_id)).subnets(new_prefix=64)
    subnet_ids = []
    for index, (zone, ipv6) in enumerate(zip(zones[:2], blocks)):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            AvailabilityZone=zone,
            CidrBlock=f"10.40.{index}.0/24",
            Ipv6CidrBlock=str(ipv6),
            TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": name}]}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            lambda s=subnet_id: _delete_ec2(lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
        )
        subnet_ids.append(subnet_id)
    return vpc_id, subnet_ids


def _ipv6_block(ec2, vpc_id):
    """The VPC's Amazon-provided IPv6 /56 once its association reports associated."""
    delay = 2.0
    for _ in range(12):
        vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
        for assoc in vpc.get("Ipv6CidrBlockAssociationSet") or []:
            if assoc["Ipv6CidrBlockState"]["State"] == "associated":
                return assoc["Ipv6CidrBlock"]
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError(f"VPC {vpc_id!r} has no associated IPv6 block")


def _delete_ec2(delete, not_found):
    """Run an EC2 delete, waiting out the network interfaces a deleted cluster releases."""
    delay = 2.0
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 40.0)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
