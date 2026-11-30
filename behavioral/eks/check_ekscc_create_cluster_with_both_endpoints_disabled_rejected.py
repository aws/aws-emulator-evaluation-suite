"""ekscc-create-cluster-with-both-endpoints-disabled-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-create-cluster-with-both-endpoints-disabled-rejected"
GROUP = "negative-boundary"
SERVICES = ["eks"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A create disabling both the public and the private API endpoint is refused.

    Neither flag alone is invalid: the control accepts public=false, private=true and reads it back.
    """
    eks = ctx.client("eks")
    subnets = _subnets(ctx)
    role_arn = _role(ctx)
    bad = ctx.unique_name("sim2real-ekscc-")
    got = _expect_error(lambda: _cluster(ctx, eks, bad, role_arn, subnets, vpc_extra={"endpointPublicAccess": False, "endpointPrivateAccess": False}))
    assert got == ("InvalidParameterException", _BOTH_ENDPOINTS_DISABLED_MESSAGE), (
        f"public=false, private=false: CreateCluster must refuse with InvalidParameterException "
        f"and its exact message; got {got!r}")
    gone = _expect_error(lambda: eks.describe_cluster(name=bad))
    assert gone == ("ResourceNotFoundException", f"No cluster found for name: {bad}."), (
        f"the refused create must leave no cluster {bad!r}; describe returned {gone!r}")

    # Positive control: the same create with the one broken input fixed is accepted.
    good = ctx.unique_name("sim2real-ekscc-")
    created = _cluster(ctx, eks, good, role_arn, subnets, vpc_extra={"endpointPublicAccess": False, "endpointPrivateAccess": True})
    assert created["status"] == "CREATING", (
        f"the control create should start CREATING; got {created.get('status')!r}")
    vpc = eks.describe_cluster(name=good)["cluster"]["resourcesVpcConfig"]
    assert (vpc["endpointPublicAccess"], vpc["endpointPrivateAccess"]) == (False, True), (
        f"the private-only control must read back private-only; got {vpc!r}")


#: The managed policy the task's solve attaches to the estate's EKS service role.
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
#: The Kubernetes version the task pins.
_K8S_VERSION = "1.33"
#: Bounded wait for a deleted cluster to stop describing. A cluster deleted while CREATING is gone
#: in ~20 s; an ACTIVE one takes minutes, so the bound is sized for the latter.
_GONE_DEADLINE_S = 900
#: CreateCluster's exact InvalidParameterException message when both endpoints are disabled.
_BOTH_ENDPOINTS_DISABLED_MESSAGE = "Private and public endpoint access cannot be false"


def _expect_error(fn) -> tuple[str, str]:
    """(ErrorCode, Message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error")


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
    """A cluster service role of our own: trust for `service`, plus the cluster policy if asked.

    The estate's role is created WITHOUT the policy and the task's solve attaches it; `policy=False`
    reproduces the estate as deployed. Detach is registered after delete so LIFO runs it first.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ekscc-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service))["Role"]["Arn"]
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy:
        iam.attach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)
        ctx.on_cleanup(lambda: _quiet(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY), "NoSuchEntity"))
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
    """The on_cleanup slot for _drop_cluster: raises if the cluster still describes after delete."""
    if not _drop_cluster(eks, name):
        raise AssertionError(f"eks cluster {name} still describes {_GONE_DEADLINE_S}s after delete")


def _quiet(fn, *not_found: str) -> None:
    """Run one teardown call; only the resource's own not-found codes mean it is gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
