"""ekscc-unknown-cluster-operations-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-unknown-cluster-operations-rejected"
GROUP = "negative-boundary"
SERVICES = ["eks"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeCluster, DeleteCluster, ListNodegroups and DescribeUpdate all reject a name one
    character off from a just-created real cluster, each with the exact cluster-scoped not-found
    message naming that unknown name — not a prefix or fuzzy match against the real cluster."""
    eks = ctx.client("eks")
    subnets = _subnets(ctx)
    name = ctx.unique_name("sim2real-ekscc-")
    _cluster(ctx, eks, name, _role(ctx), subnets)

    # Positive control: the real cluster resolves through the same operations.
    assert eks.describe_cluster(name=name)["cluster"]["name"] == name, "the real cluster describes"
    ngs = eks.list_nodegroups(clusterName=name)["nodegroups"]
    assert ngs == [], f"a new cluster has no nodegroups; got {ngs!r}"

    unknown = name[:-1] + ("0" if name[-1] != "0" else "1")
    probes = {
        "DescribeCluster": lambda: eks.describe_cluster(name=unknown),
        "DeleteCluster": lambda: eks.delete_cluster(name=unknown),
        "ListNodegroups": lambda: eks.list_nodegroups(clusterName=unknown),
        "DescribeUpdate": lambda: eks.describe_update(
            name=unknown, updateId="00000000-0000-0000-0000-000000000000"),
    }
    expected_message = f"No cluster found for name: {unknown}."
    for op, fn in probes.items():
        code, message = _expect_error(fn)
        assert code == "ResourceNotFoundException", (
            f"{op} on the unknown name {unknown!r}: expected ResourceNotFoundException, got "
            f"{code!r}")
        assert message == expected_message, (
            f"{op} on the unknown name {unknown!r}: expected {expected_message!r}, got "
            f"{message!r}")


_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_K8S_VERSION = "1.33"
#: Bounded wait for a deleted cluster to stop describing. A cluster deleted while CREATING is gone
#: in ~20 s; an ACTIVE one takes minutes, so the bound is sized for the latter.
_GONE_DEADLINE_S = 900


def _expect_error(fn) -> tuple[str, str]:
    """(ErrorCode, Message) from fn(). RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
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


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only a `not_found` code means it is gone."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _role(ctx, *, service: str = "eks.amazonaws.com") -> str:
    """A cluster service role of our own: trust for `service`, with the cluster policy attached.

    Detach is registered after delete so LIFO runs it first.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ekscc-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_trust(service),
        Tags=[{"Key": "sim2real:check", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)
    ctx.on_cleanup(_teardown(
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
                              tags={"sim2real:check": CHECK}, **extra)["cluster"]


def _drop_cluster(eks, name: str) -> None:
    """Delete the cluster and wait until it no longer describes; raises if either never completes.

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
            if code in ("ResourceNotFoundException", "InvalidParameterException"):
                return  # already gone, or the name never passed validation
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
        time.sleep(10)
    while time.monotonic() < deadline:
        if _absent_code(lambda: eks.describe_cluster(name=name)) == "ResourceNotFoundException":
            return
        time.sleep(10)
    raise AssertionError(f"eks cluster {name} still describes {_GONE_DEADLINE_S}s after delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
