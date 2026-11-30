"""ekscc-estate-role-without-cluster-policy-is-accepted-by-create-cluster."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-estate-role-without-cluster-policy-is-accepted-by-create-cluster"
GROUP = "environment-fidelity"
SERVICES = ["eks", "iam"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateCluster accepts an EKS service role holding no attached or inline policy at all, and
    records its ARN verbatim; EKS defers the role's permission check past creation time. Attaching
    AmazonEKSClusterPolicy afterward then appears in the role's policy list.
    """
    iam = ctx.client("iam")
    eks = ctx.client("eks")
    subnets = _own_subnets(ctx)
    role_arn = _role(ctx, policy=False)
    role_name = role_arn.rsplit("/", 1)[1]

    role = iam.get_role(RoleName=role_name)["Role"]
    assert role["Arn"] == role_arn, f"GetRole's Arn {role['Arn']!r} != CreateRole's {role_arn!r}"
    stmts = role["AssumeRolePolicyDocument"]["Statement"]
    assert [(s["Effect"], s["Principal"], s["Action"]) for s in stmts] == [
        ("Allow", {"Service": "eks.amazonaws.com"}, "sts:AssumeRole")], (
        f"the trust policy must round-trip as one EKS AssumeRole statement; got {stmts!r}")
    attached = iam.list_attached_role_policies(RoleName=role_name)["AttachedPolicies"]
    inline = iam.list_role_policies(RoleName=role_name)["PolicyNames"]
    assert (attached, inline) == ([], []), (
        f"the estate role holds no policy at all; got attached={attached!r} inline={inline!r}")

    name = ctx.unique_name("sim2real-ekscc-")
    created = _cluster(ctx, eks, name, role_arn, subnets)
    assert (created["status"], created["roleArn"]) == ("CREATING", role_arn), (
        f"CreateCluster accepts the policy-less role and records it; got status "
        f"{created.get('status')!r} roleArn {created.get('roleArn')!r}")
    # The independent read grades the recorded role; the cluster's status there is any state a
    # created cluster can move to, since the policy-less role may fail it or let it activate.
    seen = eks.describe_cluster(name=name)["cluster"]
    assert seen["roleArn"] == role_arn and seen["status"] in ("CREATING", "ACTIVE", "FAILED"), (
        f"an independent DescribeCluster must agree the policy-less role was accepted; got status "
        f"{seen.get('status')!r} roleArn {seen.get('roleArn')!r}")

    iam.attach_role_policy(RoleName=role_name, PolicyArn=_CLUSTER_POLICY)
    ctx.on_cleanup(lambda: _quiet(
        lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_CLUSTER_POLICY),
        f"policy on {role_name}"))
    attached = [p["PolicyArn"] for p in
                iam.list_attached_role_policies(RoleName=role_name)["AttachedPolicies"]]
    assert attached == [_CLUSTER_POLICY], f"after the attach the role holds {attached!r}"


#: The managed policy the task's solve attaches to the estate's EKS service role.
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
#: The Kubernetes version the task pins.
_K8S_VERSION = "1.33"
#: Bounded wait for a deleted cluster to stop describing. A cluster deleted while CREATING is gone
#: in ~20 s; an ACTIVE one takes minutes, so the bound is sized for the latter.
_GONE_DEADLINE_S = 900
#: Zone IDs where EKS refuses cluster or node subnets.
_EKS_UNSUPPORTED_ZONE_IDS = frozenset({"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3"})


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
    """A cluster service role of our own: trust for `service`, plus the cluster policy if asked.

    The estate's role is created WITHOUT the policy and the task's solve attaches it; `policy=False`
    reproduces the estate as deployed. Detach is registered after delete so LIFO runs it first.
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


def _own_subnets(ctx) -> list[str]:
    """Two subnets in distinct EKS-supported zones of the run's own network, ordered by zone id
    so every run picks the same pair."""
    ec2 = ctx.client("ec2")
    subnets = ec2.describe_subnets(
        Filters=[{"Name": "subnet-id", "Values": ctx.network().subnet_ids}])["Subnets"]
    by_az: dict[str, str] = {}
    for sn in sorted(subnets, key=lambda s: s["AvailabilityZoneId"]):
        if sn["AvailabilityZoneId"] not in _EKS_UNSUPPORTED_ZONE_IDS:
            by_az.setdefault(sn["AvailabilityZoneId"], sn["SubnetId"])
    assert len(by_az) >= 2, f"EKS needs subnets in >= 2 supported AZs; the network offers {by_az!r}"
    return [by_az[k] for k in sorted(by_az)][:2]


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
    if not _drop_cluster(eks, name):
        raise RuntimeError(f"eks cluster {name} still describes {_GONE_DEADLINE_S}s after delete")


def _quiet(fn, what: str) -> None:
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
