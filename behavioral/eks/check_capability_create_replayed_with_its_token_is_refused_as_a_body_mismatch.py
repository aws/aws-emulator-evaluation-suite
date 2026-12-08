"""capability-create-replayed-with-its-token-is-refused-as-a-body-mismatch."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capability-create-replayed-with-its-token-is-refused-as-a-body-mismatch"
GROUP = "error-semantics"
SERVICES = ["eks"]

_CLUSTER_POLICY = "AmazonEKSClusterPolicy"
_UNSUPPORTED_AZ_IDS = {"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3", "cac1-az4"}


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
    name = ctx.unique_name("sim2real-ekscap-role-")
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
    name = ctx.unique_name("sim2real-ekscap-")
    pause = 2.0
    for attempt in range(10):
        try:
            created = eks.create_cluster(name=name, roleArn=role_arn, resourcesVpcConfig={"subnetIds": subnets},
                accessConfig={"authenticationMode": "API_AND_CONFIG_MAP"},
            )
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



def _capability_role(ctx) -> str:
    """A role the EKS capabilities principal may assume and tag sessions with; deleted after the capability."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ekscap-kro-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "capabilities.eks.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]

    def _drop() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop)
    return arn


def _delete_capability(ctx, eks, cluster: str, name: str) -> None:
    """Delete the capability once it settles, and wait until DescribeCapability no longer finds it."""
    def _status():
        try:
            return eks.describe_capability(clusterName=cluster, capabilityName=name)["capability"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    settled = _poll(_status, lambda s: s not in ("CREATING", "UPDATING"), f"capability {name} settling", 900.0, ctx)
    if settled is None:
        return
    if settled != "DELETING":
        try:
            eks.delete_capability(clusterName=cluster, capabilityName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _poll(_status, lambda s: s is None, f"capability {name} deletion", 900.0, ctx)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy")
def run(ctx) -> None:
    """CreateCapability sent again with the same client token and identical parameters is refused
    InvalidParameterException as a body mismatch, and the cluster keeps the one capability the
    first call made, which still settles ACTIVE."""
    eks = ctx.client("eks")
    cluster = _active_cluster(ctx, eks)
    role_arn = _capability_role(ctx)
    name = ctx.unique_name("kro-")
    request = {
        "clusterName": cluster,
        "capabilityName": name,
        "type": "KRO",
        "roleArn": role_arn,
        "deletePropagationPolicy": "RETAIN",
    }

    pause = 2.0
    for attempt in range(10):
        try:
            # Each attempt carries its own token, so the replay names only the call that succeeded.
            request["clientRequestToken"] = str(uuid.uuid4())
            first = eks.create_capability(**request)["capability"]
            break
        except ClientError as exc:
            # The capabilities principal may not yet see a role created a moment ago.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(20.0, pause * 2)
    ctx.on_cleanup(lambda: _delete_capability(ctx, eks, cluster, name))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:eks:{re.escape(ctx.region)}:{ctx.account}:capability/{re.escape(cluster)}/kro/{re.escape(name)}/[0-9a-f-]+",
        first["arn"],
    ), f"CreateCapability returned an ARN of an unexpected shape: {first['arn']!r}"
    assert first["type"] == "KRO" and first["roleArn"] == role_arn, f"the created capability echoes {first!r}"

    try:
        replay = eks.create_capability(**request)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"the identical replay was accepted: {replay!r}")
    assert got[0] == "InvalidParameterException", f"the identical replay was refused {got[0]!r}"
    assert got[1] == "request body mismatch for client token", f"the identical replay was refused with {got[1]!r}"

    listed = eks.list_capabilities(clusterName=cluster)["capabilities"]
    assert [c["capabilityName"] for c in listed] == [name], (
        f"after a create and its refused replay the cluster lists {[c['capabilityName'] for c in listed]}"
    )
    assert listed[0]["arn"] == first["arn"], "the listed capability is not the one the first call created"

    final = _poll(
        lambda: eks.describe_capability(clusterName=cluster, capabilityName=name)["capability"],
        lambda c: c["status"] in ("ACTIVE", "CREATE_FAILED"),
        f"capability {name} reaching a terminal status",
        900.0,
        ctx,
    )
    assert final["status"] == "ACTIVE", f"capability {name} ended {final['status']!r}"
    assert final["arn"] == first["arn"] and final["createdAt"] == first["createdAt"], (
        "the settled capability is not the one the first call created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
