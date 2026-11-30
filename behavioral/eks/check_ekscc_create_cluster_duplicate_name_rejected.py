"""ekscc-create-cluster-duplicate-name-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-create-cluster-duplicate-name-rejected"
GROUP = "negative-boundary"
SERVICES = ["eks"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateCluster naming a DIFFERENT role and version than a live cluster is refused
    with the exact message, and the live cluster still carries the first create's role and
    version — a name-keyed upsert passes the code and fails the state.
    """
    eks = ctx.client("eks")
    subnets = _eks_subnets(ctx)
    first_role = _role(ctx)
    other_role = _role(ctx)
    name = ctx.unique_name("sim2real-ekscc-")

    # Positive control: the first create is accepted.
    created = _cluster(ctx, eks, name, first_role, subnets)
    assert created["status"] == "CREATING", f"the first create starts CREATING; got {created!r}"

    got = _error(lambda: eks.create_cluster(
        name=name, version="1.34", roleArn=other_role, resourcesVpcConfig={"subnetIds": subnets}))
    expected = ("ResourceInUseException", f"Cluster already exists with name: {name}")
    assert got == expected, f"reusing a live cluster's name must be refused with {expected!r}; got {got!r}"

    after = eks.describe_cluster(name=name)["cluster"]
    assert (after["roleArn"], after["version"]) == (first_role, _K8S_VERSION), (
        f"the refused duplicate must not alter the existing cluster; it now carries role "
        f"{after.get('roleArn')!r} version {after.get('version')!r}")


#: Managed policy attached to the EKS cluster service role.
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
#: Control-plane version of the live cluster the refused duplicate must not alter.
_K8S_VERSION = "1.33"
#: Bounded wait for a deleted cluster to stop describing. A cluster deleted while CREATING is gone
#: in ~20 s; an ACTIVE one takes minutes, so the bound is sized for the latter.
_GONE_DEADLINE_S = 900


def _error(fn) -> tuple[str, str | None]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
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


def _role(ctx, *, service: str = "eks.amazonaws.com") -> str:
    """An IAM role trusted by `service`, with the EKS cluster managed policy attached.

    Detach is registered after delete so LIFO runs it first.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ekscc-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service),
                          Tags=[{"Key": "sim2real", "Value": "1"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY), "NoSuchEntity"))
    return arn


#: Zone IDs EKS refuses for a cluster's control-plane subnets.
_BAD_AZS = {"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3", "cac1-az4"}


def _eks_subnets(ctx) -> list[str]:
    """Two of the run's own network's subnets, in distinct EKS-supported availability zones."""
    net = ctx.network()
    ec2 = ctx.client("ec2")
    zone_ids = {
        z["ZoneName"]: z["ZoneId"]
        for z in ec2.describe_availability_zones(ZoneNames=list(net.availability_zones))["AvailabilityZones"]
    }
    azs = sorted(az for az in net.availability_zones if zone_ids[az] not in _BAD_AZS)
    assert len(azs) >= 2, f"need subnets in >= 2 EKS-supported AZs; got {net.availability_zones!r}"
    return [net.subnets[az] for az in azs[:2]]


def _cluster(ctx, eks, name: str, role_arn: str, subnets: list[str], **extra) -> dict:
    """create_cluster with the teardown registered BEFORE the create; returns the created cluster."""
    ctx.on_cleanup(lambda: _drop_cluster(eks, name))
    vpc_config = {"subnetIds": subnets}
    vpc_config.update(extra.pop("vpc_extra", {}))
    return eks.create_cluster(name=name, version=extra.pop("version", _K8S_VERSION),
                              roleArn=role_arn, resourcesVpcConfig=vpc_config,
                              tags={"sim2real": "1"}, **extra)["cluster"]


def _drop_cluster(eks, name: str) -> None:
    """Delete the cluster and wait until it no longer describes.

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
                return
            if code == "InvalidParameterException":
                return  # the name never passed validation, so there is no cluster
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
        time.sleep(10)
    while time.monotonic() < deadline:
        if _absent_code(lambda: eks.describe_cluster(name=name)) == "ResourceNotFoundException":
            return
        time.sleep(10)
    raise AssertionError(f"eks cluster {name} still describes {_GONE_DEADLINE_S}s after delete")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only its own not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
