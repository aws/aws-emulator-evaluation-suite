"""ekscc-create-cluster-round-trips-declared-version-subnets-and-endpoint-access."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-create-cluster-round-trips-declared-version-subnets-and-endpoint-access"
GROUP = "config-round-trip"
SERVICES = ["eks"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A cluster created with a version, two subnets and public-only access describes as declared.

    DescribeCluster reports the same version, subnet set, role and endpoint flags, and a vpcId
    derived from the subnets; ListClusters names the cluster once.
    """
    eks = ctx.client("eks")
    vpc_id, _cidr, subnets = _default_subnets(ctx)
    role_arn = _role(ctx)
    name = ctx.unique_name("sim2real-ekscc-")
    # The declared version is the catalogue's current default, so it is always offered for create.
    default = eks.describe_cluster_versions(defaultOnly=True)["clusterVersions"]
    assert len(default) == 1, f"defaultOnly must list exactly one version; got {default!r}"
    version = default[0]["clusterVersion"]

    created = _cluster(ctx, eks, name, role_arn, subnets, version=version, vpc_extra={
        "endpointPublicAccess": True, "endpointPrivateAccess": False})
    assert created["status"] == "CREATING", (
        f"CreateCluster reports status {created['status']!r}; a new cluster starts CREATING")
    assert created["name"] == name, f"CreateCluster echoed name {created['name']!r}, sent {name!r}"
    assert created["arn"].endswith(f":cluster/{name}"), (
        f"the cluster ARN {created['arn']!r} must end in ':cluster/{name}'")

    got = eks.describe_cluster(name=name)["cluster"]
    assert got["version"] == version, (
        f"declared Kubernetes {version!r}, DescribeCluster reports {got.get('version')!r}")
    vpc = got["resourcesVpcConfig"]
    assert sorted(vpc["subnetIds"]) == sorted(subnets), (
        f"declared subnets {sorted(subnets)!r}, DescribeCluster reports {vpc.get('subnetIds')!r}")
    assert vpc["vpcId"] == vpc_id, (
        f"vpcId is derived from the subnets, which live in {vpc_id!r}; got {vpc.get('vpcId')!r}")
    assert vpc["endpointPublicAccess"] is True, (
        f"declared endpointPublicAccess=true, got {vpc.get('endpointPublicAccess')!r}")
    assert vpc["endpointPrivateAccess"] is False, (
        f"declared endpointPrivateAccess=false, got {vpc.get('endpointPrivateAccess')!r}")
    assert got["roleArn"] == role_arn, f"declared role {role_arn!r}, got {got.get('roleArn')!r}"
    assert got["arn"] == created["arn"], (
        f"DescribeCluster ARN {got['arn']!r} differs from CreateCluster's {created['arn']!r}")

    listed = []
    for page in eks.get_paginator("list_clusters").paginate():
        listed.extend(page["clusters"])
    assert listed.count(name) == 1, f"ListClusters should name {name!r} exactly once; got {listed!r}"


#: The managed policy an EKS cluster service role needs.
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
#: The Kubernetes version every cluster here is created with.
_K8S_VERSION = "1.33"
#: Bounded wait for a deleted cluster to stop describing. A cluster deleted while CREATING is gone
#: in ~20 s; an ACTIVE one takes minutes, so the bound is sized for the latter.
_GONE_DEADLINE_S = 900


def _error_code(fn) -> str:
    """The AWS error code fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it succeeds — for asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _role(ctx, *, service: str = "eks.amazonaws.com", policy: bool = True) -> str:
    """A cluster service role trusting `service`, plus the cluster policy when `policy` is set.

    Detach is registered after delete so LIFO teardown runs it first.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ekscc-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service))["Role"]["Arn"]
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=name), f"role {name}"))
    if policy:
        iam.attach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)
        ctx.on_cleanup(lambda: _quiet(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY),
            f"policy on {name}"))
    return arn


def _default_subnets(ctx) -> tuple[str, str, list[str]]:
    """(VPC id, its CIDR, two subnets in distinct AZs) from the run's shared network.

    Ordered by AZ id so every run picks the same pair.
    """
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    assert len(vpcs) == 1, f"the task runs in the region's shared network; describe_vpcs found {vpcs!r}"
    vpc = vpcs[0]
    subnets = ec2.describe_subnets(Filters=[
        {"Name": "vpc-id", "Values": [vpc["VpcId"]]},
        {"Name": "subnet-id", "Values": ctx.network().subnet_ids},
    ])["Subnets"]
    by_az: dict[str, str] = {}
    for sn in sorted(subnets, key=lambda s: s["AvailabilityZoneId"]):
        by_az.setdefault(sn["AvailabilityZoneId"], sn["SubnetId"])
    assert len(by_az) >= 2, (
        f"the run's shared network {vpc['VpcId']!r} needs shared-network subnets in >= 2 AZs; got {by_az!r}")
    return vpc["VpcId"], vpc["CidrBlock"], [by_az[k] for k in sorted(by_az)][:2]


def _cluster(ctx, eks, name: str, role_arn: str, subnets: list[str], **extra) -> dict:
    """create_cluster with the teardown registered BEFORE the create; returns the created cluster."""
    ctx.on_cleanup(lambda: _drop_cluster_net(eks, name))
    vpc_config = {"subnetIds": subnets}
    vpc_config.update(extra.pop("vpc_extra", {}))
    return eks.create_cluster(name=name, version=extra.pop("version", _K8S_VERSION),
                              roleArn=role_arn, resourcesVpcConfig=vpc_config,
                              **extra)["cluster"]


def _drop_cluster(eks, name: str) -> bool:
    """Delete the cluster and wait until it no longer describes. True when it is gone.

    EKS accepts DeleteCluster while the cluster is still CREATING, which is what keeps a
    create-and-inspect check cheap. ResourceInUseException (an update in flight) is retried.
    """
    deadline = time.monotonic() + _GONE_DEADLINE_S
    while True:
        try:
            eks.delete_cluster(name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return True
            if code == "InvalidParameterException":
                return True  # the name never passed validation, so there is no cluster
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    while time.monotonic() < deadline:
        if _absent_code(lambda: eks.describe_cluster(name=name)) == "ResourceNotFoundException":
            return True
        time.sleep(2)
    return False


def _drop_cluster_net(eks, name: str) -> None:
    """The on_cleanup slot for _drop_cluster: a cluster left behind raises."""
    try:
        if not _drop_cluster(eks, name):
            raise RuntimeError(
                f"eks cluster {name} still describes {_GONE_DEADLINE_S}s after delete"
            )
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            teardown_code not in ("ResourceNotFoundException",)
            and not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"eks cluster {name}: {type(exc).__name__}: {exc}") from exc


def _quiet(fn, what: str) -> None:
    """Run one teardown call; a not-found counts as done, anything else raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if "NotFound" not in code and code != "NoSuchEntity":
            raise RuntimeError(f"{what}: {code}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
