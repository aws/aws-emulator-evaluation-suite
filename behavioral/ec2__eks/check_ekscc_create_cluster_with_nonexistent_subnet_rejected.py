"""ekscc-create-cluster-with-nonexistent-subnet-rejected."""

from __future__ import annotations

import json
import re
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-create-cluster-with-nonexistent-subnet-rejected"
GROUP = "negative-boundary"
SERVICES = ["ec2", "eks"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster naming a well-formed but nonexistent subnet id is refused with EC2's relayed
    InvalidSubnetID.NotFound message and leaves no cluster; the same call with real subnets is
    accepted, so EKS resolves each subnet against EC2 rather than only pattern-checking it."""
    eks = ctx.client("eks")
    _vpc_id, _cidr, subnets = _minted_subnets(ctx)
    role_arn = _role(ctx)
    unknown = "subnet-0" + ctx.unique_name("")[:16].ljust(16, "0")
    assert ctx.client("ec2").describe_subnets(
        Filters=[{"Name": "subnet-id", "Values": [unknown]}])["Subnets"] == [], (
        f"{unknown} must not exist for this probe")
    bad = ctx.unique_name("sim2real-ekscc-")
    code, message = _error(lambda: _cluster(ctx, eks, bad, role_arn, [subnets[0], unknown]))
    # EKS relays EC2's own refusal verbatim, request id included; the id is per-call, so it is the
    # one token normalised before the exact comparison.
    message = re.sub(r"Request ID: [0-9a-f-]+;", "Request ID: <request-id>;", message)
    want = ("InvalidParameterException",
            f"The subnet ID '{unknown}' does not exist (Service: AmazonEC2; Status Code: 400; "
            f"Error Code: InvalidSubnetID.NotFound; Request ID: <request-id>; Proxy: null)")
    assert (code, message) == want, (
        f"an unknown subnet must be refused with {want!r}; got {(code, message)!r}")
    gone = _absent(lambda: eks.describe_cluster(name=bad))
    want_gone = ("ResourceNotFoundException", f"No cluster found for name: {bad}.")
    assert gone == want_gone, f"the refused create left a cluster: {gone!r}, expected {want_gone!r}"

    # Positive control: the two real subnets are accepted.
    good = ctx.unique_name("sim2real-ekscc-")
    created = _cluster(ctx, eks, good, role_arn, subnets)
    assert created["status"] == "CREATING", f"the control should start CREATING; got {created!r}"


# ===== helpers =====
#: The managed policy an EKS cluster service role needs.
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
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
    """A cluster service role trusting `service`, plus the cluster policy if asked.

    Detach is registered after delete so LIFO cleanup runs it first."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ekscc-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=name), f"role {name}"))
    if policy:
        iam.attach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)
        ctx.on_cleanup(lambda: _quiet(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY),
            f"policy on {name}"))
    return arn


def _minted_subnets(ctx) -> tuple[str, str, list[str]]:
    """(a VPC this check creates, its CIDR, two subnets of it in distinct AZs).

    AZs are ordered by id so every run picks the same pair. Teardown retries while EKS is still
    releasing its ENIs and cluster security group."""
    ec2 = ctx.client("ec2")
    tok = ctx.unique_name("sim2real-ekscc-net-")
    cidr = "10.91.0.0/16"
    zones = sorted(
        (z for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]),
        key=lambda z: z["ZoneId"])
    assert len(zones) >= 2, f"the region needs >= 2 available AZs; got {zones!r}"

    def _tagspec(kind: str) -> list[dict]:
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": tok},
                                                {"Key": "sim2real", "Value": CHECK}]}]

    vpc_id = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc_id), f"vpc {vpc_id}"))
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sn = ec2.create_subnet(VpcId=vpc_id, CidrBlock=f"10.91.{i * 16}.0/20",
                               AvailabilityZoneId=zone["ZoneId"],
                               TagSpecifications=_tagspec("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda sn=sn: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=sn),
                                                       f"subnet {sn}"))
        subnets.append(sn)
    return vpc_id, cidr, subnets


def _retry_dependency(fn, what: str, timeout_s: float = 600.0,
                      codes: tuple[str, ...] = ("DependencyViolation",)) -> None:
    """Delete, retrying only while a dependent (an EKS-owned ENI or security group) is releasing.
    A not-found counts as done; anything else, or the deadline, raises."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code not in codes or time.monotonic() >= deadline:
                raise AssertionError(f"{what}: {code}: {exc}") from exc
        time.sleep(10)

def _cluster(ctx, eks, name: str, role_arn: str, subnets: list[str], **extra) -> dict:
    """create_cluster with the teardown registered BEFORE the create; returns the created cluster."""
    ctx.on_cleanup(lambda: _drop_cluster_net(eks, name))
    vpc_config = {"subnetIds": subnets}
    vpc_config.update(extra.pop("vpc_extra", {}))
    return eks.create_cluster(name=name, version=extra.pop("version", _K8S_VERSION),
                              roleArn=role_arn, resourcesVpcConfig=vpc_config,
                              tags={"sim2real": CHECK}, **extra)["cluster"]


def _drop_cluster(eks, name: str) -> bool:
    """Delete the cluster and wait until it no longer describes; True when it is gone.

    EKS accepts DeleteCluster while CREATING; ResourceInUseException (an update in flight) retries."""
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
