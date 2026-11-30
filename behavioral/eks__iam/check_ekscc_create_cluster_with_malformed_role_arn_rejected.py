"""ekscc-create-cluster-with-malformed-role-arn-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-create-cluster-with-malformed-role-arn-rejected"
GROUP = "negative-boundary"
SERVICES = ["eks", "iam"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A roleArn that is not an ARN is refused as a cross-account PassRole, not a validation error,
    since EKS cannot place it in the caller's account; the same create with this account's real role
    is accepted and records it."""
    eks = ctx.client("eks")
    subnets = _own_subnets(ctx)
    role_arn = _role(ctx)
    bad = ctx.unique_name("sim2real-ekscc-")
    code, message = _error(lambda: _cluster(ctx, eks, bad, "not-an-arn", subnets))
    want = ("AccessDeniedException", "Cross-account pass role is not allowed.")
    assert (code, message) == want, (
        f"a malformed roleArn must be refused with {want!r}; got {(code, message)!r}")
    gone = _absent(lambda: eks.describe_cluster(name=bad))
    want_gone = ("ResourceNotFoundException", f"No cluster found for name: {bad}.")
    assert gone == want_gone, f"the refused create left a cluster: {gone!r}, expected {want_gone!r}"

    # Positive control: the account's own role ARN is accepted.
    good = ctx.unique_name("sim2real-ekscc-")
    created = _cluster(ctx, eks, good, role_arn, subnets)
    assert created["roleArn"] == role_arn, f"the control must record {role_arn!r}; got {created!r}"


#: The managed policy an EKS cluster service role needs.
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
#: The Kubernetes version every cluster here is created with.
_K8S_VERSION = "1.33"
#: Bounded wait for a deleted cluster to stop describing. A cluster deleted while CREATING is gone
#: in ~20 s; an ACTIVE one takes minutes, so the bound is sized for the latter.
_GONE_DEADLINE_S = 900


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _absent(fn) -> tuple[str, str]:
    """The (code, message) fn() raises, or ("<succeeded>", "") when it succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "<succeeded>", ""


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


def _own_subnets(ctx) -> list[str]:
    """Two subnets in distinct AZs of a VPC this check creates (no gateway: nothing needs egress).

    The subnet deletes retry while the cluster's ENIs drain.
    """
    ec2 = ctx.client("ec2")
    tags = [{"Key": "sim2real", "Value": "true"}]
    vpc = ec2.create_vpc(CidrBlock="10.94.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tags}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"EKS needs subnets in two AZs; the region offers {zones!r}"
    subnets = []
    for i, az in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.94.{i}.0/24", AvailabilityZone=az,
                                TagSpecifications=[{"ResourceType": "subnet", "Tags": tags}])[
            "Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=s)))
        subnets.append(sid)
    return subnets


def _retry_dependency(fn, timeout_s: float = 600.0) -> None:
    """Teardown: retry only DependencyViolation (cluster ENIs still releasing); else raise."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(10)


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
