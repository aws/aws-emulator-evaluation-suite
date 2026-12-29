"""create-cluster-tags-stay-on-the-cluster-not-its-ec2-security-group."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-tags-stay-on-the-cluster-not-its-ec2-security-group"
GROUP = "tagging"
SERVICES = ["ec2", "eks"]

_POLICY_ARN = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_LABEL_KEY = "cost-centre"


def _gone(fn, code: str):
    """Wrap a delete so only ``code`` (the resource's not-found) counts as already done."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return undo


def _until(read, ok, *, what: str, limit_s: float, step_s: float = 2.0):
    """Read until ``ok(value)``; raise naming ``what`` and the last value when ``limit_s`` passes."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached in {limit_s:.0f}s; last read {value!r}")
        time.sleep(step_s)


def _delete_while(fn, busy: str, *, limit_s: float = 600.0) -> None:
    """Delete, waiting while an EKS-owned dependant still holds ``busy``; not-found is done."""
    stop = time.monotonic() + limit_s
    pause = 2.0
    for _ in range(30):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != busy or time.monotonic() > stop:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"delete still refused with {busy} after 30 attempts")


def _network(ctx, ec2) -> tuple[str, list[str]]:
    """A VPC of this check with one subnet in each of two zones."""
    label = ctx.unique_name("sim2real-xsvc-net-")
    spec = lambda kind: [{"ResourceType": kind, "Tags": [  # noqa: E731
        {"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}]
    zones = sorted(
        z["ZoneId"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"two available zones are needed; the region lists {zones!r}"
    vpc = ec2.create_vpc(CidrBlock="10.92.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc: _delete_while(lambda: ec2.delete_vpc(VpcId=v), "DependencyViolation"))
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sn = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.92.{i * 32}.0/19", AvailabilityZoneId=zone,
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sn: _delete_while(lambda: ec2.delete_subnet(SubnetId=s),
                                                  "DependencyViolation"))
        subnets.append(sn)
    return vpc, subnets


def _cluster_role(ctx) -> str:
    """A role EKS can assume for the control plane, carrying the cluster service policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-cp-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_POLICY_ARN)
    ctx.on_cleanup(_gone(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_POLICY_ARN),
                         "NoSuchEntity"))
    return arn


def _create(eks, **kw) -> dict:
    """CreateCluster, retrying only while a new role is not yet assumable by EKS."""
    pause = 2.0
    for attempt in range(10):
        try:
            return eks.create_cluster(**kw)["cluster"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterException" or "assume" not in err["Message"] \
                    or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _drop(eks, name: str) -> None:
    """Delete the cluster and wait until DescribeCluster answers not-found."""
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _describe_code(eks, name), lambda c: c == "ResourceNotFoundException",
           what=f"cluster {name} gone", limit_s=900.0, step_s=2.0)


def _describe_code(eks, name: str) -> str:
    try:
        eks.describe_cluster(name=name)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<present>"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy")
def run(ctx) -> None:
    """Tags passed to CreateCluster are on the cluster at once, yet stay off the cluster security
    group EKS mints in EC2, which carries only its Name and the EKS ownership tags.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/eks-using-tags.html
    Reference: https://docs.aws.amazon.com/eks/latest/userguide/sec-group-reqs.html"""
    eks = ctx.client("eks")
    ec2 = ctx.client("ec2")
    vpc, subnets = _network(ctx, ec2)
    role = _cluster_role(ctx)
    name = ctx.unique_name("sim2real-xsvc-tg-")
    label = ctx.unique_name("cc-")
    sent = {"sim2real": CHECK, _LABEL_KEY: label}

    ctx.on_cleanup(lambda n=name: _drop(eks, n))
    made = _create(eks, name=name, roleArn=role, resourcesVpcConfig={"subnetIds": subnets},
                   tags=sent)
    arn = made["arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:eks:{re.escape(ctx.region)}:{ctx.account}:cluster/"
                        rf"{re.escape(name)}", arn), f"cluster ARN has an unexpected form: {arn!r}"
    assert made.get("tags") == sent, f"CreateCluster echoed tags {made.get('tags')!r}, sent {sent!r}"

    listed = _until(lambda: eks.list_tags_for_resource(resourceArn=arn)["tags"],
                    lambda t: t == sent, what="ListTagsForResource showing the create's tags",
                    limit_s=120.0)
    assert listed == sent, f"ListTagsForResource on the new cluster gave {listed!r}, sent {sent!r}"
    described = _until(lambda: eks.describe_cluster(name=name)["cluster"].get("tags"),
                       lambda t: t == sent, what="DescribeCluster showing the create's tags",
                       limit_s=120.0)
    assert described == sent, f"DescribeCluster tags are {described!r}, sent {sent!r}"

    owned = [{"Name": "tag:aws:eks:cluster-name", "Values": [name]}]
    groups = _until(lambda: ec2.describe_security_groups(Filters=owned)["SecurityGroups"],
                    lambda g: len(g) >= 1 and all(
                        any(t["Key"] == "Name" for t in x.get("Tags", [])) for x in g),
                    what=f"the named cluster security group of {name}",
                    limit_s=600.0)
    assert len(groups) == 1, f"one cluster security group expected; EC2 holds {len(groups)}"
    group = groups[0]
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group["GroupId"]), (
        f"the cluster security group id has an unexpected form: {group['GroupId']!r}")
    assert group["VpcId"] == vpc, f"the group sits in VPC {group['VpcId']!r}, not the cluster's"
    on_group = {t["Key"]: t["Value"] for t in group.get("Tags", [])}
    assert on_group.get(f"kubernetes.io/cluster/{name}") == "owned", (
        f"the group lacks the cluster ownership tag; its tags are {on_group!r}")
    assert on_group.get("aws:eks:cluster-name") == name, (
        f"aws:eks:cluster-name on the group is {on_group.get('aws:eks:cluster-name')!r}")
    assert _LABEL_KEY not in on_group and "sim2real" not in on_group, (
        f"a cluster tag propagated onto the EC2 security group: {on_group!r}")
    foreign = sorted(k for k in on_group if k not in ("Name", f"kubernetes.io/cluster/{name}")
                     and not k.startswith("aws:"))
    assert foreign == [], f"the group carries tag keys beyond its EKS tags: {foreign!r}"
    assert on_group.get("Name") == group["GroupName"], (
        f"the group's Name tag {on_group.get('Name')!r} differs from its name {group['GroupName']!r}")
    assert group["GroupName"].startswith(f"eks-cluster-sg-{name}-"), (
        f"the cluster security group is named {group['GroupName']!r}")

    by_label = ec2.describe_security_groups(
        Filters=[{"Name": f"tag:{_LABEL_KEY}", "Values": [label]}])["SecurityGroups"]
    assert by_label == [], f"EC2 finds {len(by_label)} group(s) by the cluster's own tag"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
