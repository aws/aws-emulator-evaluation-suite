"""spot-node-group-auto-scaling-group-enables-capacity-rebalance."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "spot-node-group-auto-scaling-group-enables-capacity-rebalance"
GROUP = "propagation"
SERVICES = ["autoscaling", "eks"]

_VERSION = "1.35"
_SPOT_TYPES = ["t3.small", "t3a.small"]
_ONDEMAND_TYPES = ["t3.small"]
_CLUSTER_POLICIES = ["AmazonEKSClusterPolicy"]
_NODE_POLICIES = ["AmazonEKSWorkerNodePolicy", "AmazonEKS_CNI_Policy",
                  "AmazonEC2ContainerRegistryReadOnly"]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy",
      "depends:aws-managed-policy:AmazonEKSWorkerNodePolicy",
      "depends:aws-managed-policy:AmazonEKS_CNI_Policy",
      "depends:aws-managed-policy:AmazonEC2ContainerRegistryReadOnly")
def run(ctx) -> None:
    """A SPOT managed node group's Auto Scaling group has Capacity Rebalancing on and a spot-only,
    price-capacity-optimized distribution of the requested types; an ON_DEMAND twin's has it on too.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/managed-node-groups.html"""
    eks = ctx.client("eks")
    asg = ctx.client("autoscaling")
    subnets = _network(ctx)
    cluster_role = _role(ctx, "eks.amazonaws.com", _CLUSTER_POLICIES)
    node_role = _role(ctx, "ec2.amazonaws.com", _NODE_POLICIES)

    cluster = ctx.unique_name("sim2real-xsvc-spotrb-")
    ctx.on_cleanup(lambda: _delete_cluster(eks, cluster))
    _retry_role(lambda: eks.create_cluster(
        name=cluster, version=_VERSION, roleArn=cluster_role,
        resourcesVpcConfig={"subnetIds": subnets}, tags={"sim2real": CHECK}))
    _settle(ctx, lambda: eks.describe_cluster(name=cluster)["cluster"]["status"],
            lambda s: s == "ACTIVE", f"cluster {cluster} ACTIVE", 1500.0)

    spot_ng = ctx.unique_name("sim2real-spot-")
    od_ng = ctx.unique_name("sim2real-od-")
    for ng, capacity, types in ((spot_ng, "SPOT", _SPOT_TYPES),
                                (od_ng, "ON_DEMAND", _ONDEMAND_TYPES)):
        ctx.on_cleanup(lambda ng=ng: _delete_nodegroup(eks, cluster, ng))
        _retry_role(lambda ng=ng, capacity=capacity, types=types: eks.create_nodegroup(
            clusterName=cluster, nodegroupName=ng, nodeRole=node_role, subnets=subnets,
            capacityType=capacity, instanceTypes=types, amiType="AL2023_x86_64_STANDARD",
            scalingConfig={"minSize": 0, "maxSize": 1, "desiredSize": 0},
            tags={"sim2real": CHECK}))
    groups = {}
    for ng in (spot_ng, od_ng):
        described = _settle(
            ctx, lambda ng=ng: eks.describe_nodegroup(clusterName=cluster, nodegroupName=ng)[
                "nodegroup"],
            lambda n: n["status"] in ("ACTIVE", "CREATE_FAILED"), f"node group {ng} settled", 900.0)
        assert described["status"] == "ACTIVE", (
            f"node group {ng} should reach ACTIVE; got {described['status']!r} "
            f"health {described.get('health')!r}")
        names = [g["name"] for g in described["resources"]["autoScalingGroups"]]
        assert len(names) == 1 and re.fullmatch(r"eks-.+", names[0]), (
            f"node group {ng} should report one eks-* Auto Scaling group; got {names!r}")
        groups[ng] = (described["capacityType"], names[0])
    assert groups[spot_ng][0] == "SPOT", f"spot node group capacityType {groups[spot_ng][0]!r}"
    assert groups[od_ng][0] == "ON_DEMAND", f"on-demand capacityType {groups[od_ng][0]!r}"

    found = asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[groups[spot_ng][1], groups[od_ng][1]])["AutoScalingGroups"]
    by_name = {g["AutoScalingGroupName"]: g for g in found}
    assert set(by_name) == {groups[spot_ng][1], groups[od_ng][1]}, (
        f"Auto Scaling should hold both node group groups; got {sorted(by_name)!r}")
    spot = by_name[groups[spot_ng][1]]
    ondemand = by_name[groups[od_ng][1]]
    mixed = spot.get("MixedInstancesPolicy") or {}
    dist = mixed.get("InstancesDistribution") or {}
    overrides = (mixed.get("LaunchTemplate") or {}).get("Overrides") or []
    observed = {
        "spot_capacity_rebalance": spot.get("CapacityRebalance"),
        "spot_allocation": dist.get("SpotAllocationStrategy"),
        "spot_on_demand_base": dist.get("OnDemandBaseCapacity"),
        "spot_on_demand_above_base": dist.get("OnDemandPercentageAboveBaseCapacity"),
        "spot_types": sorted(o.get("InstanceType") for o in overrides),
        "ondemand_capacity_rebalance": ondemand.get("CapacityRebalance"),
        "sizes": sorted((g["MinSize"], g["MaxSize"], g["DesiredCapacity"])
                        for g in (spot, ondemand)),
    }
    expected = {
        "spot_capacity_rebalance": True,
        "spot_allocation": "price-capacity-optimized",
        "spot_on_demand_base": 0,
        "spot_on_demand_above_base": 0,
        "spot_types": sorted(_SPOT_TYPES),
        "ondemand_capacity_rebalance": True,
        "sizes": [(0, 1, 0), (0, 1, 0)],
    }
    assert observed == expected, (
        f"node group Auto Scaling groups: expected {expected!r}; got {observed!r}")

    # Deleting the node group removes its Auto Scaling group.
    _delete_nodegroup(eks, cluster, spot_ng)
    left = _settle(ctx, lambda: asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[groups[spot_ng][1]])["AutoScalingGroups"],
        lambda g: g == [], "the SPOT node group's Auto Scaling group removed", 600.0)
    assert left == [], f"the deleted node group's Auto Scaling group remains: {left!r}"


def _settle(ctx, read, done, what: str, cap_s: float):
    """Read until done(value); back off from 2 s to 30 s; raise at the deadline."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    deadline = time.monotonic() + budget
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget:.0f}s; last {value!r}")
        time.sleep(delay)
        delay = min(30.0, delay * 1.5)


def _retry_role(call):
    """EKS refuses a role IAM has not propagated yet; retry that refusal a bounded number of times."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterException" or "role" not in err["Message"].lower() \
                    or attempt == 7:
                raise
        time.sleep(5 * (attempt + 1))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, principal: str, policies: list[str]) -> str:
    """A role trusting ``principal`` with the named AWS managed policies attached."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in policies:
        policy_arn = f"arn:{arn.split(':')[1]}:iam::aws:policy/{policy}"
        iam.attach_role_policy(RoleName=name, PolicyArn=policy_arn)
        ctx.on_cleanup(_teardown(
            lambda p=policy_arn: iam.detach_role_policy(RoleName=name, PolicyArn=p),
            "NoSuchEntity"))
    return arn


def _network(ctx) -> list[str]:
    """A VPC of the check's own with one subnet in each of two available zones."""
    ec2 = ctx.client("ec2")
    marks = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": CHECK}]
    zones = sorted(z["ZoneId"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"two available zones are needed; got {zones!r}"
    vpc = ec2.create_vpc(CidrBlock="10.63.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": marks}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_held(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.63.{i * 32}.0/19", AvailabilityZoneId=zone,
                                TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}]
                                )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda sid=sid: _delete_held(
            lambda: ec2.delete_subnet(SubnetId=sid), "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    return subnets


def _delete_held(delete, not_found: str) -> None:
    """Delete while EKS still releases its network interfaces; bounded, backing off."""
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
        delay = min(60.0, delay * 1.8)


def _gone(read, not_found: str, cap_s: float) -> None:
    """Poll ``read`` until it raises ``not_found``; raise when it still answers at the deadline."""
    deadline = time.monotonic() + cap_s
    delay = 2.0
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"still present {cap_s:.0f}s after its delete")
        time.sleep(delay)
        delay = min(30.0, delay * 1.5)


def _delete_nodegroup(eks, cluster: str, ng: str) -> None:
    try:
        eks.delete_nodegroup(clusterName=cluster, nodegroupName=ng)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _gone(lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=ng),
          "ResourceNotFoundException", 900.0)


def _delete_cluster(eks, cluster: str) -> None:
    try:
        eks.delete_cluster(name=cluster)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _gone(lambda: eks.describe_cluster(name=cluster), "ResourceNotFoundException", 900.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
