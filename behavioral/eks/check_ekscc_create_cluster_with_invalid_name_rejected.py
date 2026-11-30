"""ekscc-create-cluster-with-invalid-name-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-create-cluster-with-invalid-name-rejected"
GROUP = "negative-boundary"
SERVICES = ["eks"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A 101-character cluster name is refused with the length-specific message and leaves nothing
    behind; a name of exactly 100 characters, the documented maximum, is accepted and persists.
    """
    eks = ctx.client("eks")
    subnets = _subnets(ctx)
    role_arn = _role(ctx)
    stem = ctx.unique_name("sim2real-ekscc-")

    too_long = (stem + "x" * 101)[:101]
    code, message = _error(lambda: _cluster(ctx, eks, too_long, role_arn, subnets))
    assert code == "InvalidParameterException", (
        f"a 101-character name must be refused with InvalidParameterException; got {code!r}")
    assert message == "The parameter name should not be greater than 100 characters.", (
        f"the length-violation message must be exact; got {message!r}")
    # DescribeCluster validates the name too (InvalidParameterException), so the absence is
    # read from ListClusters instead.
    listed = [n for p in eks.get_paginator("list_clusters").paginate() for n in p["clusters"]]
    assert too_long not in listed, f"the refused 101-character name must leave no cluster; got {listed!r}"

    # Positive control at the boundary: exactly 100 characters is accepted.
    edge = (stem + "y" * 100)[:100]
    created = _cluster(ctx, eks, edge, role_arn, subnets)
    assert created["name"] == edge and len(created["name"]) == 100, (
        f"a 100-character name is the documented maximum and must be kept verbatim; got "
        f"{created.get('name')!r}")
    assert eks.describe_cluster(name=edge)["cluster"]["name"] == edge, (
        "the 100-character cluster must describe under its own name")


#: The managed policy the task's solve attaches to the estate's EKS service role.
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
#: The Kubernetes version the task pins.
_K8S_VERSION = "1.33"
#: Bounded wait for a deleted cluster to stop describing. A cluster deleted while CREATING is gone
#: in ~20 s; an ACTIVE one takes minutes, so the bound is sized for the latter.
_GONE_DEADLINE_S = 900


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it succeeds — for asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _role(ctx, *, service: str = "eks.amazonaws.com", policy: bool = True) -> str:
    """A cluster service role of our own: trust for `service`, plus the cluster policy if asked.

    The estate's role is created WITHOUT the policy and the task's solve attaches it; `policy=False`
    reproduces the estate as deployed. Detach is registered after delete so LIFO runs it first.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ekscc-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy:
        iam.attach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)
        ctx.on_cleanup(_teardown(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY),
            "NoSuchEntity"))
    return arn


#: Zone IDs EKS documents as lacking control-plane capacity (UnsupportedAvailabilityZone).
_NO_EKS_AZS = {"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3", "cac1-az4"}


def _subnets(ctx) -> list[str]:
    """Two subnets of the run's shared network, in distinct AZs that host EKS control planes."""
    by_az = ctx.network().subnets
    ec2 = ctx.client("ec2")
    zone_ids = {
        z["ZoneName"]: z["ZoneId"]
        for z in ec2.describe_availability_zones(ZoneNames=list(by_az))["AvailabilityZones"]
    }
    subnets = [by_az[az] for az in sorted(by_az) if zone_ids[az] not in _NO_EKS_AZS]
    assert len(subnets) >= 2, f"the shared network has {len(subnets)} EKS-capable AZs; EKS needs two"
    return subnets[:2]


def _cluster(ctx, eks, name: str, role_arn: str, subnets: list[str], **extra) -> dict:
    """create_cluster with the teardown registered BEFORE the create; returns the created cluster."""
    ctx.on_cleanup(lambda: _drop_cluster_or_raise(eks, name))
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


def _drop_cluster_or_raise(eks, name: str) -> None:
    """The on_cleanup slot for _drop_cluster: raises when the cluster still describes."""
    if not _drop_cluster(eks, name):
        raise AssertionError(f"eks cluster {name} still describes {_GONE_DEADLINE_S}s after delete")


def _teardown(fn, *not_found: str):
    """A cleanup running fn() where a failed delete raises; only `not_found` codes mean it is gone."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
