"""ekscc-list-access-entries-on-config-map-cluster-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-list-access-entries-on-config-map-cluster-rejected"
GROUP = "negative-boundary"
SERVICES = ["eks"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Access entries are refused on a CONFIG_MAP cluster and list the creator's bootstrap grant on
    an API_AND_CONFIG_MAP one: the refusal follows the cluster's stored authentication mode, not a
    blanket block on the operation.
    """
    eks = ctx.client("eks")
    subnets = _subnets(ctx)
    role_arn = _role(ctx)
    plain = ctx.unique_name("sim2real-ekscc-")
    _cluster(ctx, eks, plain, role_arn, subnets)
    code, msg = _expect_error(lambda: eks.list_access_entries(clusterName=plain))
    assert code == "InvalidRequestException", (
        f"a CONFIG_MAP cluster must refuse ListAccessEntries with InvalidRequestException; got "
        f"{code!r}: {msg!r}")
    expected_msg = (
        "The cluster's authentication mode must be set to one of [API, API_AND_CONFIG_MAP] to "
        "perform this operation.")
    assert msg == expected_msg, f"expected message {expected_msg!r}; got {msg!r}"

    # Positive control: the same create with API_AND_CONFIG_MAP lists the creator's entry.
    api = ctx.unique_name("sim2real-ekscc-")
    _cluster(ctx, eks, api, role_arn, subnets,
             accessConfig={"authenticationMode": "API_AND_CONFIG_MAP"})
    mode = eks.describe_cluster(name=api)["cluster"]["accessConfig"]["authenticationMode"]
    assert mode == "API_AND_CONFIG_MAP", f"declared API_AND_CONFIG_MAP, got {mode!r}"
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    entries = _poll(lambda: eks.list_access_entries(clusterName=api)["accessEntries"],
                    lambda e: len(e) >= 1, timeout_s=120.0, interval_s=5.0,
                    description="the creator's bootstrap access entry")
    assert entries == [caller], (
        f"the bootstrap grant is one entry for the creating principal {caller!r}; got {entries!r}")


#: The managed policy an EKS cluster service role needs.
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
#: A currently-supported Kubernetes version.
_K8S_VERSION = "1.33"
#: Bounded wait for a deleted cluster to stop describing. A cluster deleted while CREATING is gone
#: in ~20 s; an ACTIVE one takes minutes, so the bound is sized for the latter.
_GONE_DEADLINE_S = 900


def _expect_error(fn) -> tuple[str, str]:
    """(code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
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


def _role(ctx, *, service: str = "eks.amazonaws.com") -> str:
    """A cluster service role of our own: trust for `service`, plus the cluster policy.

    Detach is registered after delete so LIFO runs it first.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ekscc-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service),
                           Tags=[{"Key": "sim2real", "Value": "1"}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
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
    ctx.on_cleanup(lambda: _drop_cluster(eks, name))
    vpc_config = {"subnetIds": subnets}
    vpc_config.update(extra.pop("vpc_extra", {}))
    return eks.create_cluster(name=name, version=extra.pop("version", _K8S_VERSION),
                              roleArn=role_arn, resourcesVpcConfig=vpc_config,
                              tags={"sim2real": "1"}, **extra)["cluster"]


def _drop_cluster(eks, name: str) -> None:
    """Delete the cluster and wait until it no longer describes. Raises if it never goes.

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
        if _absent_code(lambda: eks.describe_cluster(name=name)) == "ResourceNotFoundException":
            return
        time.sleep(2)
    raise AssertionError(f"eks cluster {name} still describes {_GONE_DEADLINE_S}s after delete")


def _quiet(fn, *not_found: str) -> None:
    """Run one teardown call; only the resource's own not-found codes mean it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
