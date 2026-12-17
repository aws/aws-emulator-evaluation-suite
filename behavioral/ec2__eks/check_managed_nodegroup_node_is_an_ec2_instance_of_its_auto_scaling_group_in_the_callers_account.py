"""managed-nodegroup-node-is-an-ec2-instance-of-its-auto-scaling-group-in-the-callers-account."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-nodegroup-node-is-an-ec2-instance-of-its-auto-scaling-group-in-the-callers-account"
GROUP = "propagation"
SERVICES = ["ec2", "eks"]

_INSTANCE_TYPE = "t3.small"
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_NODE_POLICIES = (
    "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy",
    "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy",
    "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly",
)


def _tag_spec(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "sim2real", "Value": "eks-node-asg"}, {"Key": "Name", "Value": name}]}]


def _left(ctx, margin: float = 120.0) -> float:
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return max(30.0, left - margin)


def _wait(probe, done, *, budget_s: float, what: str, interval_s: float = 2.0):
    """Read until ``done(value)``; raises naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = min(interval_s, 2.0)
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _role(ctx, service: str, policies) -> tuple[str, str]:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-eksng-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "eks-node-asg"}])["Role"]["Arn"]

    def drop_role(n=name, pols=tuple(policies)):
        for p in pols:
            try:
                iam.detach_role_policy(RoleName=n, PolicyArn=p)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise
        try:
            iam.delete_role(RoleName=n)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop_role)
    assert re.fullmatch(rf"arn:aws:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of shape {arn!r}, expected arn:aws:iam::<account>:role/<name>")
    for p in policies:
        iam.attach_role_policy(RoleName=name, PolicyArn=p)
    return name, arn


def _usable_zones(ec2) -> list[str]:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert len(zones) >= 2, f"need two available zones offering {_INSTANCE_TYPE}; got {zones!r}"
    return zones[:2]


def _drop_network(ec2, vpc: str, igw: str, budget_s: float = 600.0) -> None:
    """Detach and delete the gateway, then every subnet, route table and group, then the VPC.
    EKS releases its cluster security group and ENIs after the cluster is gone, so a
    DependencyViolation is waited through until the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            vf = [{"Name": "vpc-id", "Values": [vpc]}]
            try:
                ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("Gateway.NotAttached",
                                                         "InvalidInternetGatewayID.NotFound"):
                    raise
            try:
                ec2.delete_internet_gateway(InternetGatewayId=igw)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidInternetGatewayID.NotFound":
                    raise
            for sn in ec2.describe_subnets(Filters=vf)["Subnets"]:
                ec2.delete_subnet(SubnetId=sn["SubnetId"])
            for rt in ec2.describe_route_tables(Filters=vf)["RouteTables"]:
                if not any(a.get("Main") for a in rt.get("Associations", [])):
                    ec2.delete_route_table(RouteTableId=rt["RouteTableId"])
            for g in ec2.describe_security_groups(Filters=vf)["SecurityGroups"]:
                if g["GroupName"] != "default":
                    ec2.delete_security_group(GroupId=g["GroupId"])
            ec2.delete_vpc(VpcId=vpc)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code not in ("DependencyViolation", "InvalidGroup.InUse") or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _network(ctx, ec2) -> tuple[str, list[str]]:
    name = ctx.unique_name("sim2real-eksng-net-")
    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16",
                         TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    igw = ec2.create_internet_gateway(
        TagSpecifications=_tag_spec("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda v=vpc, g=igw: _drop_network(ec2, v, g))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned VpcId {vpc!r}"
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    rt = ec2.create_route_table(VpcId=vpc, TagSpecifications=_tag_spec("route-table", name))
    rt_id = rt["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    subnets = []
    for i, zone in enumerate(_usable_zones(ec2)):
        sn = ec2.create_subnet(VpcId=vpc, AvailabilityZone=zone, CidrBlock=f"10.71.{i}.0/24",
                               TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", sn), f"CreateSubnet returned SubnetId {sn!r}"
        # Nodes reach the cluster endpoint and the registry through the gateway; no ingress opens.
        ec2.modify_subnet_attribute(SubnetId=sn, MapPublicIpOnLaunch={"Value": True})
        ec2.associate_route_table(RouteTableId=rt_id, SubnetId=sn)
        subnets.append(sn)
    return vpc, subnets


def _drop_cluster(eks, name: str, budget_s: float) -> None:
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _wait(lambda: _code(lambda: eks.describe_cluster(name=name)),
          lambda c: c[0] == "ResourceNotFoundException", budget_s=budget_s,
          what=f"cluster {name} deleted", interval_s=2.0)


def _drop_nodegroup(eks, cluster: str, ng: str, budget_s: float) -> None:
    try:
        eks.delete_nodegroup(clusterName=cluster, nodegroupName=ng)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _wait(lambda: _code(lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=ng)),
          lambda c: c[0] == "ResourceNotFoundException", budget_s=budget_s,
          what=f"node group {ng} deleted", interval_s=2.0)


def _code(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises, or ("<present>", "") when it answers."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "<present>", ""


def _create_cluster(ctx, eks, name: str, role_arn: str, subnets: list[str]) -> None:
    """CreateCluster, retrying only while IAM has not yet made the new role assumable."""
    ctx.on_cleanup(lambda n=name: _drop_cluster(eks, n, 900.0))
    for attempt in range(8):
        try:
            eks.create_cluster(name=name, roleArn=role_arn,
                               resourcesVpcConfig={"subnetIds": subnets},
                               accessConfig={"authenticationMode": "API"},
                               tags={"sim2real": "eks-node-asg"})
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterException" or "assume" not in err.get("Message", "") \
                    or attempt == 7:
                raise
        time.sleep(2 ** min(attempt, 4))


def _instances_of(ec2, asg_name: str) -> list[dict]:
    found = []
    pages = ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "tag:aws:autoscaling:groupName", "Values": [asg_name]},
        {"Name": "instance-state-name", "Values": ["running"]}])
    for page in pages:
        for res in page["Reservations"]:
            for inst in res["Instances"]:
                found.append({**inst, "_owner": res["OwnerId"]})
    return found


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy",
      "depends:aws-managed-policy:AmazonEKSWorkerNodePolicy",
      "depends:aws-managed-policy:AmazonEKS_CNI_Policy",
      "depends:aws-managed-policy:AmazonEC2ContainerRegistryReadOnly")
def run(ctx) -> None:
    """A managed node runs as an EC2 instance of the node group's Auto Scaling group in the caller's
    account and subnets, tagged aws:eks:cluster-name with its cluster; deleting the group ends it.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/managed-node-groups.html
    Reference: https://docs.aws.amazon.com/eks/latest/userguide/eks-using-tags.html
    """
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")
    _, cluster_role = _role(ctx, "eks.amazonaws.com", [_CLUSTER_POLICY])
    _, node_role = _role(ctx, "ec2.amazonaws.com", list(_NODE_POLICIES))
    vpc, subnets = _network(ctx, ec2)

    # The launch template only tags the node so the instance carries an owner handle of its own.
    lt_name = ctx.unique_name("sim2real-eksng-lt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"TagSpecifications": _tag_spec("instance", lt_name)
                            + _tag_spec("volume", lt_name)},
        TagSpecifications=_tag_spec("launch-template", lt_name))["LaunchTemplate"]["LaunchTemplateId"]

    def drop_lt(i=lt_id):
        try:
            ec2.delete_launch_template(LaunchTemplateId=i)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
                raise

    ctx.on_cleanup(drop_lt)
    assert re.fullmatch(r"lt-[0-9a-f]{17}", lt_id), f"CreateLaunchTemplate returned id {lt_id!r}"

    cluster = ctx.unique_name("sim2real-eksng-")
    _create_cluster(ctx, eks, cluster, cluster_role, subnets)
    _wait(lambda: eks.describe_cluster(name=cluster)["cluster"]["status"],
          lambda s: s in ("ACTIVE", "FAILED"), budget_s=_left(ctx, 900.0),
          what=f"cluster {cluster} ACTIVE")
    status = eks.describe_cluster(name=cluster)["cluster"]["status"]
    assert status == "ACTIVE", f"cluster {cluster} ended {status!r}, expected 'ACTIVE'"

    ng = ctx.unique_name("sim2real-eksng-ng-")
    ctx.on_cleanup(lambda c=cluster, n=ng: _drop_nodegroup(eks, c, n, 900.0))
    eks.create_nodegroup(
        clusterName=cluster, nodegroupName=ng, nodeRole=node_role, subnets=subnets,
        amiType="AL2023_x86_64_STANDARD", instanceTypes=[_INSTANCE_TYPE],
        scalingConfig={"minSize": 1, "maxSize": 1, "desiredSize": 1},
        launchTemplate={"id": lt_id}, tags={"sim2real": "eks-node-asg"})
    final = _wait(lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=ng)["nodegroup"],
                  lambda g: g["status"] in ("ACTIVE", "CREATE_FAILED"),
                  budget_s=_left(ctx, 700.0), what=f"node group {ng} ACTIVE")
    assert final["status"] == "ACTIVE", (
        f"node group ended {final['status']!r}, expected 'ACTIVE'; health {final.get('health')!r}")

    groups = [g["name"] for g in final["resources"]["autoScalingGroups"]]
    assert len(groups) == 1, f"expected one Auto Scaling group behind the node group; got {groups!r}"
    asg_name = groups[0]
    assert isinstance(asg_name, str) and asg_name, (
        f"the node group's Auto Scaling group name is {asg_name!r}, expected a non-empty string")

    # EC2 is the independent reader: the node is an instance the caller's account owns.
    nodes = _wait(lambda: _instances_of(ec2, asg_name), lambda xs: len(xs) == 1,
                  budget_s=300.0, what=f"one running instance of group {asg_name}")
    node = nodes[0]
    assert node["_owner"] == ctx.account, (
        f"the node's reservation is owned by an account of shape {len(node['_owner'])} digits, "
        f"not the caller's")
    assert node["VpcId"] == vpc and node["SubnetId"] in subnets, (
        f"the node sits in vpc {node['VpcId']!r} subnet {node['SubnetId']!r}; "
        f"expected vpc {vpc!r} and one of {subnets!r}")
    assert node["InstanceType"] == _INSTANCE_TYPE, (
        f"the node runs {node['InstanceType']!r}, expected {_INSTANCE_TYPE!r}")
    node_tags = {t["Key"]: t["Value"] for t in node.get("Tags", [])}
    assert node_tags.get("aws:eks:cluster-name") == cluster, (
        f"the node's aws:eks:cluster-name tag is {node_tags.get('aws:eks:cluster-name')!r}, "
        f"expected {cluster!r}; tag keys {sorted(node_tags)!r}")
    node_id = node["InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", node_id), f"the node's InstanceId is {node_id!r}"

    # Deleting the node group takes its Auto Scaling group's instance with it.
    _drop_nodegroup(eks, cluster, ng, _left(ctx, 500.0))
    state = _wait(lambda: ec2.describe_instances(InstanceIds=[node_id])
                  ["Reservations"][0]["Instances"][0]["State"]["Name"],
                  lambda s: s == "terminated", budget_s=_left(ctx, 450.0),
                  what=f"instance {node_id} terminated")
    assert state == "terminated", f"the node instance is {state!r}, expected 'terminated'"
    assert _instances_of(ec2, asg_name) == [], f"group {asg_name} still runs instances"
    gone = _code(lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=ng))
    want = ("ResourceNotFoundException", "The requested resource does not exist.")
    assert gone == want, f"DescribeNodegroup after the delete answered {gone!r}, expected {want!r}"
    _drop_cluster(eks, cluster, _left(ctx, 60.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
