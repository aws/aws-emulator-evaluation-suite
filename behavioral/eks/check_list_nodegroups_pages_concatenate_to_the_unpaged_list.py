"""list-nodegroups-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-nodegroups-pages-concatenate-to-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["eks"]

_CLUSTER_POLICY = "AmazonEKSClusterPolicy"
_UNSUPPORTED_AZ_IDS = {"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3", "cac1-az4"}
_NODE_POLICIES = ("AmazonEKSWorkerNodePolicy", "AmazonEKS_CNI_Policy", "AmazonEC2ContainerRegistryReadOnly")


def _left(ctx, cap_s: float) -> float:
    """cap_s, shortened to the runner's remaining time less a margin."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(1.0, min(cap_s, left - 10.0))


def _poll(read, done, what: str, cap_s: float, ctx):
    """Read until done(value) holds, backing off from 2 s to 30 s; raise when the window ends."""
    deadline = time.monotonic() + _left(ctx, cap_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not hold before the wait ended; last read {value!r}")
        time.sleep(pause)
        pause = min(30.0, pause * 1.5)


def _two_subnets(ctx) -> list[str]:
    """Two of the run network's subnets, in distinct Availability Zones EKS places control planes in."""
    ec2 = ctx.client("ec2")
    subnets = ec2.describe_subnets(SubnetIds=list(ctx.network().subnet_ids))["Subnets"]
    by_zone: dict[str, str] = {}
    for sn in sorted(subnets, key=lambda s: s["AvailabilityZoneId"]):
        if sn["AvailabilityZoneId"] not in _UNSUPPORTED_AZ_IDS:
            by_zone.setdefault(sn["AvailabilityZoneId"], sn["SubnetId"])
    if len(by_zone) < 2:
        raise AssertionError(f"the run network offers {len(by_zone)} usable zones; a cluster needs two")
    return list(by_zone.values())[:2]


def _cluster_role(ctx) -> str:
    """A role the EKS service may assume, carrying the canonical cluster policy; deleted last."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-eksngp-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    policy_arn = arn.split(":iam::")[0] + ":iam::aws:policy/" + _CLUSTER_POLICY

    def _drop_role() -> None:
        try:
            iam.detach_role_policy(RoleName=name, PolicyArn=policy_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_role)
    iam.attach_role_policy(RoleName=name, PolicyArn=policy_arn)
    return arn


def _delete_cluster(ctx, eks, name: str) -> None:
    """Delete the cluster and wait until DescribeCluster no longer finds it."""
    pause = 2.0
    for attempt in range(10):
        try:
            eks.delete_cluster(name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # A nodegroup removal or cluster update still settling holds the delete: wait it out.
            if code != "ResourceInUseException" or attempt == 9:
                raise
        _poll(lambda: eks.list_nodegroups(clusterName=name)["nodegroups"], lambda ngs: not ngs,
              f"cluster {name} holding no nodegroups", 600.0, ctx)
        time.sleep(pause)
        pause = min(60.0, pause * 2)

    def _gone() -> bool:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(_gone, bool, f"cluster {name} deletion", 1200.0, ctx)


def _active_cluster(ctx, eks) -> str:
    """Create a cluster of the check's own, register its delete, and wait until it is ACTIVE."""
    role_arn = _cluster_role(ctx)
    subnets = _two_subnets(ctx)
    name = ctx.unique_name("sim2real-eksngp-")
    pause = 2.0
    for attempt in range(10):
        try:
            created = eks.create_cluster(name=name, roleArn=role_arn, resourcesVpcConfig={"subnetIds": subnets})
            break
        except ClientError as exc:
            # A role created a moment ago may not yet be assumable by EKS.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(20.0, pause * 2)
    ctx.on_cleanup(lambda: _delete_cluster(ctx, eks, name))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:eks:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(name)}",
        created["cluster"]["arn"],
    ), f"CreateCluster returned an ARN of an unexpected shape: {created['cluster']['arn']!r}"
    final = _poll(
        lambda: eks.describe_cluster(name=name)["cluster"]["status"],
        lambda s: s in ("ACTIVE", "FAILED"),
        f"cluster {name} reaching a terminal status",
        1500.0,
        ctx,
    )
    assert final == "ACTIVE", f"cluster {name} ended {final!r}, expected ACTIVE"
    return name



def _node_role(ctx, prefix: str) -> str:
    """A role EC2 instances may assume, carrying the canonical node policies; deleted after the nodegroups."""
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    base = arn.split(":iam::")[0] + ":iam::aws:policy/"

    def _drop() -> None:
        for policy in _NODE_POLICIES:
            try:
                iam.detach_role_policy(RoleName=name, PolicyArn=base + policy)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop)
    for policy in _NODE_POLICIES:
        iam.attach_role_policy(RoleName=name, PolicyArn=base + policy)
    return arn


def _nodegroup_status(eks, cluster: str, name: str):
    """The nodegroup's status, or None once DescribeNodegroup no longer finds it."""
    try:
        return eks.describe_nodegroup(clusterName=cluster, nodegroupName=name)["nodegroup"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _delete_nodegroups(ctx, eks, cluster: str, names: list[str]) -> None:
    """Delete every listed nodegroup once it settles, then wait until none is found."""
    busy = ("CREATING", "UPDATING")
    for name in names:
        settled = _poll(lambda n=name: _nodegroup_status(eks, cluster, n), lambda s: s not in busy,
                        f"nodegroup {name} settling", 900.0, ctx)
        if settled not in (None, "DELETING"):
            try:
                eks.delete_nodegroup(clusterName=cluster, nodegroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
    for name in names:
        _poll(lambda n=name: _nodegroup_status(eks, cluster, n), lambda s: s is None,
              f"nodegroup {name} deletion", 1200.0, ctx)


def _empty_group(cluster: str, name: str, role_arn: str, subnets: list[str]) -> dict:
    """A CreateNodegroup request for a group scaled to zero nodes, so no instance launches."""
    return {
        "clusterName": cluster,
        "nodegroupName": name,
        "nodeRole": role_arn,
        "subnets": subnets,
        "scalingConfig": {"minSize": 0, "maxSize": 1, "desiredSize": 0},
        "instanceTypes": ["t3.small"],
        "amiType": "AL2023_x86_64_STANDARD",
    }


def _pages(eks, cluster: str, size: int) -> list[list[str]]:
    """Every page ListNodegroups returns at the given page size, following nextToken to the end."""
    pages: list[list[str]] = []
    kwargs = {"clusterName": cluster, "maxResults": size}
    for _ in range(10):
        resp = eks.list_nodegroups(**kwargs)
        pages.append(resp["nodegroups"])
        token = resp.get("nextToken")
        if not token:
            return pages
        kwargs["nextToken"] = token
    raise AssertionError(f"ListNodegroups at page size {size} was still paging after 10 pages: {pages}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy", "depends:aws-managed-policy:AmazonEKSWorkerNodePolicy",
      "depends:aws-managed-policy:AmazonEKS_CNI_Policy", "depends:aws-managed-policy:AmazonEC2ContainerRegistryReadOnly")
def run(ctx) -> None:
    """ListNodegroups paged at sizes 1 and 2 returns full pages whose concatenation equals the
    unpaged list of the cluster's three nodegroups, each exactly once, and ends without a token."""
    eks = ctx.client("eks")
    cluster = _active_cluster(ctx, eks)
    subnets = _two_subnets(ctx)
    role_arn = _node_role(ctx, "sim2real-eksngp-node-")
    names = [ctx.unique_name(f"ng{i}-") for i in range(3)]
    made: list[str] = []
    ctx.on_cleanup(lambda: _delete_nodegroups(ctx, eks, cluster, made))

    for name in names:
        pause = 2.0
        for attempt in range(10):
            try:
                eks.create_nodegroup(**_empty_group(cluster, name, role_arn, subnets))
                break
            except ClientError as exc:
                # EKS may not yet see a node role created a moment ago.
                if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                    raise
                time.sleep(pause)
                pause = min(20.0, pause * 2)
        made.append(name)
        status = _poll(lambda n=name: _nodegroup_status(eks, cluster, n), lambda s: s in ("ACTIVE", "CREATE_FAILED"),
                       f"nodegroup {name} reaching a terminal status", 900.0, ctx)
        assert status == "ACTIVE", f"nodegroup {name} ended {status!r}"

    unpaged = eks.list_nodegroups(clusterName=cluster)
    assert not unpaged.get("nextToken"), "an unpaged list of three nodegroups offered a nextToken"
    whole = unpaged["nodegroups"]
    assert sorted(whole) == sorted(names), f"the cluster lists {whole}, expected exactly {sorted(names)}"

    for size, shape in ((1, [1, 1, 1]), (2, [2, 1])):
        pages = _pages(eks, cluster, size)
        assert [len(p) for p in pages] == shape, f"page size {size} gave page lengths {[len(p) for p in pages]}"
        joined = [n for page in pages for n in page]
        assert len(set(joined)) == len(joined), f"page size {size} returned a nodegroup twice: {joined}"
        assert joined == whole, f"page size {size} concatenates to {joined}, the unpaged list is {whole}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
