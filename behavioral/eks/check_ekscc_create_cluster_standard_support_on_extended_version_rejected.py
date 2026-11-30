"""ekscc-create-cluster-standard-support-on-extended-version-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-create-cluster-standard-support-on-extended-version-rejected"
GROUP = "negative-boundary"
SERVICES = ["eks"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """STANDARD support on a version the catalogue lists as extended-only is refused with the
    exact message built from that version; the same version under EXTENDED is created and reads
    back correctly."""
    eks = ctx.client("eks")
    subnets = _subnets(ctx)
    role_arn = _role(ctx)
    versions = eks.describe_cluster_versions()["clusterVersions"]
    extended = sorted(v["clusterVersion"] for v in versions
                      if v["versionStatus"] == "EXTENDED_SUPPORT")
    assert extended, f"the catalogue must list a version in extended support; got {versions!r}"
    version = extended[-1]

    bad = ctx.unique_name("sim2real-ekscc-")
    code, message = _expect_error(lambda: _cluster(ctx, eks, bad, role_arn, subnets, version=version,
                                        upgradePolicy={"supportType": "STANDARD"}))
    assert code == "InvalidParameterException", (
        f"STANDARD support on extended-only {version} must be refused with "
        f"InvalidParameterException; got {code!r}")
    expected_message = (
        f'The requested Kubernetes version "{version}" is only supported under extended support. '
        "Please change the supportType to extended support to create the cluster.")
    assert message == expected_message, f"expected {expected_message!r}; got {message!r}"
    gone_code, gone_message = _absent_error(lambda: eks.describe_cluster(name=bad))
    assert gone_code == "ResourceNotFoundException", f"the refused create left a cluster: {gone_code!r}"
    assert gone_message == f"No cluster found for name: {bad}.", gone_message

    # Positive control: the same create asking for EXTENDED is accepted and keeps it.
    good = ctx.unique_name("sim2real-ekscc-")
    _cluster(ctx, eks, good, role_arn, subnets, version=version,
             upgradePolicy={"supportType": "EXTENDED"})
    got = eks.describe_cluster(name=good)["cluster"]
    assert (got["version"], got["upgradePolicy"]["supportType"]) == (version, "EXTENDED"), (
        f"the control must read back {version} under EXTENDED; got {got.get('version')!r} "
        f"{got.get('upgradePolicy')!r}")


#: The managed policy the task's solve attaches to the estate's EKS service role.
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
#: The Kubernetes version the task pins.
_K8S_VERSION = "1.33"
#: Bounded wait for a deleted cluster to stop describing. A cluster deleted while CREATING is gone
#: in ~20 s; an ACTIVE one takes minutes, so the bound is sized for the latter.
_GONE_DEADLINE_S = 900


def _expect_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises, or ("<succeeded>", "") — for asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    return "<succeeded>", ""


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
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=name)))
    if policy:
        iam.attach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)
        ctx.on_cleanup(lambda: _quiet(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)))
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
    ctx.on_cleanup(lambda: _drop_cluster(eks, name))
    vpc_config = {"subnetIds": subnets}
    vpc_config.update(extra.pop("vpc_extra", {}))
    return eks.create_cluster(name=name, version=extra.pop("version", _K8S_VERSION),
                              roleArn=role_arn, resourcesVpcConfig=vpc_config,
                              **extra)["cluster"]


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
        time.sleep(2)
    while time.monotonic() < deadline:
        if _absent_error(lambda: eks.describe_cluster(name=name))[0] == "ResourceNotFoundException":
            return
        time.sleep(2)
    raise AssertionError(f"EKS cluster {name} still describes {_GONE_DEADLINE_S}s after delete")


def _quiet(fn) -> None:
    """Run one teardown call; a not-found counts as done, anything else raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if "NotFound" not in code and code != "NoSuchEntity":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
