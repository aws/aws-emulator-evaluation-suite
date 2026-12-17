"""update-nodegroup-config-desired-above-max-rejected-and-auto-scaling-group-unchanged."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-nodegroup-config-desired-above-max-rejected-and-auto-scaling-group-unchanged"
GROUP = "negative-boundary"
SERVICES = ["autoscaling", "eks"]

_INSTANCE_TYPE = "t3.small"
_CLUSTER_POLICIES = ("arn:aws:iam::aws:policy/AmazonEKSClusterPolicy",)
_NODE_POLICIES = (
    "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy",
    "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy",
    "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly",
)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@tags(
    "axis:rejection",
    "concern:negative-classes",
    "plane:control",
    "cap:c1",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "depends:aws-managed-policy:AmazonEKSWorkerNodePolicy",
    "depends:aws-managed-policy:AmazonEKS_CNI_Policy",
    "depends:aws-managed-policy:AmazonEC2ContainerRegistryReadOnly",
)
def run(ctx) -> None:
    """A node group scaling update reaches its Auto Scaling group's MaxSize, while one asking a
    desired size above the maximum is refused and the Auto Scaling group keeps its sizes.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_UpdateNodegroupConfig.html"""
    eks = ctx.client("eks")
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    subnets = _network(ctx, ec2)
    cluster_role = _role(ctx, "eks.amazonaws.com", _CLUSTER_POLICIES)
    node_role = _role(ctx, "ec2.amazonaws.com", _NODE_POLICIES)
    cluster = _create_cluster(ctx, eks, cluster_role, subnets)

    group = ctx.unique_name("sim2real-scng-")
    ctx.on_cleanup(lambda: _delete_nodegroup(ctx, eks, cluster, group))
    eks.create_nodegroup(
        clusterName=cluster, nodegroupName=group, nodeRole=node_role, subnets=subnets,
        instanceTypes=[_INSTANCE_TYPE], amiType="AL2023_x86_64_STANDARD",
        scalingConfig={"minSize": 0, "maxSize": 1, "desiredSize": 0}, tags={"sim2real": CHECK},
    )
    ng = _wait(ctx, lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=group)[
        "nodegroup"], lambda n: n["status"] in ("ACTIVE", "CREATE_FAILED"), 900.0,
        f"node group {group} settles")
    assert ng["status"] == "ACTIVE", f"node group must become ACTIVE; got {ng!r}"
    names = [g["name"] for g in ng.get("resources", {}).get("autoScalingGroups", [])]
    assert len(names) == 1, f"the node group is backed by one Auto Scaling group; got {names!r}"
    assert isinstance(names[0], str) and names[0].startswith(f"eks-{group}-"), (
        f"the Auto Scaling group is named eks-<node group>-...; got {names[0]!r}")

    def sizes():
        found = asg.describe_auto_scaling_groups(AutoScalingGroupNames=names)["AutoScalingGroups"]
        assert len(found) == 1, f"the node group's Auto Scaling group must describe; got {found!r}"
        return {k: found[0][k] for k in ("MinSize", "MaxSize", "DesiredCapacity")}

    # Positive control: a legal scaling change reaches the Auto Scaling group.
    legal = {"minSize": 0, "maxSize": 2, "desiredSize": 0}
    update = eks.update_nodegroup_config(clusterName=cluster, nodegroupName=group,
                                         scalingConfig=legal)["update"]
    assert _UUID.fullmatch(str(update.get("id"))), f"update id is UUID-shaped; got {update!r}"
    done = _wait(ctx, lambda: eks.describe_update(name=cluster, nodegroupName=group,
                                                  updateId=update["id"])["update"],
                 lambda u: u["status"] in ("Successful", "Failed", "Cancelled"), 600.0,
                 f"scaling update of {group}")
    assert done["status"] == "Successful", f"the legal scaling update succeeds; got {done!r}"
    want = {"MinSize": 0, "MaxSize": 2, "DesiredCapacity": 0}
    seen = _wait(ctx, sizes, lambda s: s == want, 300.0, "Auto Scaling group sizes follow")
    assert seen == want, f"the Auto Scaling group takes the new sizes; got {seen!r}"
    _wait(ctx, lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=group)[
        "nodegroup"]["status"], lambda s: s == "ACTIVE", 300.0, f"node group {group} active again")
    before = eks.list_updates(name=cluster, nodegroupName=group)["updateIds"]

    # The same request with only the desired size past the maximum is refused.
    refused = dict(legal, desiredSize=legal["maxSize"] + 1)
    code, message = _refusal(lambda: eks.update_nodegroup_config(
        clusterName=cluster, nodegroupName=group, scalingConfig=refused))
    assert code == "InvalidParameterException", f"expected InvalidParameterException; got {code!r}"
    expected = (f"desired capacity {refused['desiredSize']} can't be greater than "
                f"max size {refused['maxSize']}")
    assert message == expected, f"refusal message {message!r}; expected {expected!r}"
    assert sizes() == want, "the Auto Scaling group keeps its sizes after the refusal"
    after = eks.list_updates(name=cluster, nodegroupName=group)["updateIds"]
    assert sorted(after) == sorted(before), f"the refusal starts no update; {before!r} -> {after!r}"
    kept = eks.describe_nodegroup(clusterName=cluster, nodegroupName=group)["nodegroup"]
    assert kept["scalingConfig"] == legal, (
        f"the node group keeps its scaling config; got {kept['scalingConfig']!r}")

    _delete_nodegroup(ctx, eks, cluster, group)
    _delete_cluster(ctx, eks, cluster)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; RAISES when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the request was accepted; a refusal was expected")




def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 120.0))


def _wait(ctx, probe, done, cap_s: float, what: str):
    """Poll probe() until done(result); backs off from 2 s and raises at the deadline."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    pause = 2.0
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached; last read {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _code(fn) -> str:
    """The error code fn() raises, or "<succeeded>"."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _network(ctx, ec2) -> list[str]:
    """A VPC of the check's own with two subnets in distinct zones that offer the instance type."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(
        (z for z in ec2.describe_availability_zones(Filters=[
            {"Name": "state", "Values": ["available"]},
            {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
         if z["ZoneName"] in offered), key=lambda z: z["ZoneId"])
    assert len(zones) >= 2, f"two available zones must offer {_INSTANCE_TYPE}; got {zones!r}"
    label = ctx.unique_name("sim2real-scng-net-")

    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": label},
                                                {"Key": "sim2real", "Value": CHECK}]}]

    vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _release(ctx, lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.62.{i * 16}.0/20",
                                AvailabilityZoneId=zone["ZoneId"],
                                TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda sid=sid: _release(ctx, lambda: ec2.delete_subnet(SubnetId=sid),
                                                "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    return subnets


def _release(ctx, delete, not_found: str) -> None:
    """Delete a network resource, waiting out ENIs EKS is still releasing."""

    def attempt() -> bool:
        try:
            delete()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DependencyViolation":
                return False
            if code != not_found:
                raise
        return True

    _wait(ctx, attempt, bool, 600.0, "network resource released")


def _role(ctx, principal: str, policies: tuple[str, ...]) -> str:
    """A role trusting one service principal with the given AWS managed policies attached."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scng-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in policies:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(lambda p=policy: _gone_ok(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _gone_ok(fn, not_found: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != not_found:
            raise


def _create_cluster(ctx, eks, role_arn: str, subnets: list[str]) -> str:
    """An ACTIVE cluster at the default Kubernetes version; the role may still be propagating."""
    versions = eks.describe_cluster_versions(defaultOnly=True)["clusterVersions"]
    assert len(versions) == 1, f"exactly one default Kubernetes version; got {versions!r}"
    name = ctx.unique_name("sim2real-scng-")
    ctx.on_cleanup(lambda: _delete_cluster(ctx, eks, name))

    def attempt() -> bool:
        try:
            eks.create_cluster(name=name, version=versions[0]["clusterVersion"], roleArn=role_arn,
                               resourcesVpcConfig={"subnetIds": subnets}, tags={"sim2real": CHECK})
        except ClientError as exc:
            # A role created moments ago is refused until EKS can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterException":
                raise
            return False
        return True

    _wait(ctx, attempt, bool, 120.0, f"cluster {name} accepted")
    cluster = _wait(ctx, lambda: eks.describe_cluster(name=name)["cluster"],
                    lambda c: c["status"] in ("ACTIVE", "FAILED"), 1200.0, f"cluster {name} settles")
    assert cluster["status"] == "ACTIVE", f"cluster must become ACTIVE; got {cluster!r}"
    return name


def _delete_nodegroup(ctx, eks, cluster: str, group: str) -> None:
    """Delete the node group and wait until it no longer describes."""
    try:
        eks.delete_nodegroup(clusterName=cluster, nodegroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait(ctx, lambda: _code(lambda: eks.describe_nodegroup(clusterName=cluster,
                                                            nodegroupName=group)),
          lambda c: c == "ResourceNotFoundException", 900.0, f"node group {group} deleted")


def _delete_cluster(ctx, eks, name: str) -> None:
    """Delete the cluster and wait until it no longer describes."""
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait(ctx, lambda: _code(lambda: eks.describe_cluster(name=name)),
          lambda c: c == "ResourceNotFoundException", 900.0, f"cluster {name} deleted")




if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
