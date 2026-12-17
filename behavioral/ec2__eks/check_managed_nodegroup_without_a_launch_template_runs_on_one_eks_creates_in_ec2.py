"""managed-nodegroup-without-a-launch-template-runs-on-one-eks-creates-in-ec2."""

from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-nodegroup-without-a-launch-template-runs-on-one-eks-creates-in-ec2"
GROUP = "propagation"
SERVICES = ["ec2", "eks"]

_NODE_POLICIES = (
    "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy",
    "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy",
)
_CONTROL_PLANE_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy",
      "depends:aws-managed-policy:AmazonEKSWorkerNodePolicy",
      "depends:aws-managed-policy:AmazonEKS_CNI_Policy")
def run(ctx) -> None:
    """A managed node group created with no launch template still runs on one: EKS creates it in
    EC2, tagged for the group, carrying the cluster security group and bootstrap user data naming the
    cluster, and removes it with the group.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/launch-templates.html"""
    eks = ctx.client("eks")
    ec2 = ctx.client("ec2")
    subnets = _network(ctx, ec2)
    cluster_role = _role(ctx, "eks.amazonaws.com", (_CONTROL_PLANE_POLICY,))
    node_role = _role(ctx, "ec2.amazonaws.com", _NODE_POLICIES)

    cluster = ctx.unique_name("sim2real-ngtpl-")
    ctx.on_cleanup(lambda: _remove_cluster(eks, cluster))
    eks.create_cluster(name=cluster, roleArn=cluster_role,
                       resourcesVpcConfig={"subnetIds": subnets}, tags={"sim2real": CHECK})
    described = _wait(lambda: eks.describe_cluster(name=cluster)["cluster"],
                      lambda c: c["status"] != "CREATING", ctx, f"cluster {cluster} leaves CREATING")
    assert described["status"] == "ACTIVE", f"cluster ended {described['status']!r}, not ACTIVE"
    cluster_sg = described["resourcesVpcConfig"]["clusterSecurityGroupId"]
    assert re.fullmatch(r"sg-[0-9a-f]+", cluster_sg), f"cluster security group id {cluster_sg!r}"

    group = ctx.unique_name("sim2real-ngtpl-ng-")
    ctx.on_cleanup(lambda: _remove_nodegroup(eks, cluster, group))
    eks.create_nodegroup(
        clusterName=cluster, nodegroupName=group, nodeRole=node_role, subnets=subnets,
        scalingConfig={"minSize": 0, "maxSize": 1, "desiredSize": 0},
        amiType="AL2023_x86_64_STANDARD", instanceTypes=["t3.small"], tags={"sim2real": CHECK})
    ng = _wait(lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=group)["nodegroup"],
               lambda n: n["status"] != "CREATING", ctx, f"node group {group} leaves CREATING")
    assert ng["status"] == "ACTIVE", f"node group ended {ng['status']!r}: {ng.get('health')!r}"
    assert "launchTemplate" not in ng, f"no launch template was given; got {ng.get('launchTemplate')!r}"

    owned = [{"Name": "tag:eks:nodegroup-name", "Values": [group]},
             {"Name": "tag:eks:cluster-name", "Values": [cluster]}]
    found = ec2.describe_launch_templates(Filters=owned)["LaunchTemplates"]
    broad = ec2.describe_launch_templates(
        Filters=[{"Name": "tag-value", "Values": [group, cluster]}])["LaunchTemplates"]
    assert len(found) == 1, f"one EC2 launch template tagged for the group; got {found!r} {broad!r}"
    template_id = found[0]["LaunchTemplateId"]
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), f"launch template id {template_id!r}"
    versions = ec2.describe_launch_template_versions(
        LaunchTemplateId=template_id, Versions=["$Default"])["LaunchTemplateVersions"]
    data = versions[0]["LaunchTemplateData"]
    groups = set(data.get("SecurityGroupIds", []))
    for eni in data.get("NetworkInterfaces", []):
        groups.update(eni.get("Groups", []))
    assert cluster_sg in groups, (
        f"the template carries the cluster security group; groups {sorted(groups)!r}, data {data!r}")
    assert "UserData" in data, f"the template carries the node bootstrap user data; got {data!r}"
    bootstrap = base64.b64decode(data["UserData"]).decode("utf-8")
    assert cluster in bootstrap, (
        f"the bootstrap user data names the cluster; got {bootstrap[:2000]!r}")

    eks.delete_nodegroup(clusterName=cluster, nodegroupName=group)
    code, message = _wait(lambda: _answer(lambda: eks.describe_nodegroup(clusterName=cluster,
                                                                         nodegroupName=group)),
                          lambda a: a[0] != "<ok>", ctx, f"node group {group} is deleted")
    assert code == "ResourceNotFoundException", f"the deleted group describes with {code!r}"
    assert message == "The requested resource does not exist.", f"the deleted group's not-found message was {message!r}"
    code, message = _wait(lambda: _answer(lambda: ec2.describe_launch_templates(
        LaunchTemplateIds=[template_id])), lambda a: a[0] != "<ok>", ctx,
        f"launch template {template_id} is removed with the group")
    assert code == "InvalidLaunchTemplateId.NotFound", (
        f"the group's launch template outlives it; describing it gave {code!r}")
    assert message == ("At least one of the launch templates specified in the request does not "
                       "exist."), f"the template's not-found message was {message!r}"
    _remove_cluster(eks, cluster)


def _answer(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises, or ("<ok>", "") when it returns."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "<ok>", ""


def _code_of(fn) -> str:
    """The error code fn() raises, or "<ok>" when it returns."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<ok>"


def _wait(read, done, ctx, what: str, cap_s: float = 1500.0):
    """Read until done(value); backs off from 2 s to 30 s, bounded by the check's time left."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    deadline = time.monotonic() + limit
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {limit:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(30.0, pause * 2)


def _network(ctx, ec2) -> list[str]:
    """A VPC of the check's own with one subnet in each of two zones."""
    label = ctx.unique_name("sim2real-ngtpl-net-")
    spec = lambda kind: [{"ResourceType": kind, "Tags": [  # noqa: E731
        {"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}]
    vpc = ec2.create_vpc(CidrBlock="10.64.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zones = sorted(z["ZoneId"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                 {"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"two available zones are needed; the region lists {zones!r}"
    subnets = []
    for index, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.64.{index * 32}.0/19",
                                AvailabilityZoneId=zone,
                                TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda sid=sid: _delete_net(lambda: ec2.delete_subnet(SubnetId=sid),
                                                   "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    return subnets


def _delete_net(delete, missing: str) -> None:
    """Delete a network piece, waiting out EKS's own interfaces as they are released."""
    pause = 2.0
    for _ in range(12):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == missing:
                return
            if code != "DependencyViolation":
                raise
        time.sleep(pause)
        pause = min(60.0, pause * 1.6)
    delete()


def _role(ctx, principal: str, policies) -> str:
    """A role the given service principal assumes, with its canonical managed policies."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ngtpl-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _ignore_missing(lambda: iam.delete_role(RoleName=name)))
    for policy in policies:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(lambda policy=policy: _ignore_missing(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy)))
    return arn


def _ignore_missing(undo) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _remove_nodegroup(eks, cluster: str, group: str) -> None:
    """Delete the node group and wait until it no longer describes."""
    try:
        eks.delete_nodegroup(clusterName=cluster, nodegroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _await_absent(lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=group))


def _remove_cluster(eks, cluster: str) -> None:
    """Delete the cluster and wait until it no longer describes, so its role and subnets can go."""
    try:
        eks.delete_cluster(name=cluster)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _await_absent(lambda: eks.describe_cluster(name=cluster))


def _await_absent(describe, budget_s: float = 900.0) -> None:
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while _code_of(describe) != "ResourceNotFoundException":
        if time.monotonic() > deadline:
            raise AssertionError(f"still present after {budget_s:.0f}s of waiting for the delete")
        time.sleep(pause)
        pause = min(30.0, pause * 2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
