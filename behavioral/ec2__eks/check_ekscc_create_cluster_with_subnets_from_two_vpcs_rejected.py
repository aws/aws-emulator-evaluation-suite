"""ekscc-create-cluster-with-subnets-from-two-vpcs-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-create-cluster-with-subnets-from-two-vpcs-rejected"
GROUP = "negative-boundary"
SERVICES = ["ec2", "eks"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A create whose two subnets sit in different VPCs is refused even though each sits in a
    distinct AZ; the identical AZ layout within one VPC is accepted."""
    eks = ctx.client("eks")
    az = _az_ids(ctx)
    role_arn = _role(ctx)
    _home_vpc, home_subnets = _own_vpc(ctx, "10.90.0.0/16", az)
    _foreign_vpc, (foreign,) = _own_vpc(ctx, "10.91.0.0/16", [az[1]])
    bad = ctx.unique_name("sim2real-ekscc-")
    code, message = _error(lambda: _cluster(ctx, eks, bad, role_arn, [home_subnets[0], foreign]))
    message = re.sub(r"Request ID: [0-9a-f-]+;", "Request ID: <request-id>;", message)
    want = ("InvalidParameterException", "Subnets specified must belong to the same VPC")
    assert (code, message) == want, (
        f"subnets from two VPCs must be refused with {want!r}; got {(code, message)!r}")
    gone = _absent(lambda: eks.describe_cluster(name=bad))
    want_gone = ("ResourceNotFoundException", f"No cluster found for name: {bad}.")
    assert gone == want_gone, f"the refused create left a cluster: {gone!r}, expected {want_gone!r}"

    # Positive control: the home VPC's own subnets in the same two AZs are accepted.
    good = ctx.unique_name("sim2real-ekscc-")
    created = _cluster(ctx, eks, good, role_arn, home_subnets)
    assert created["status"] == "CREATING", f"the control should start CREATING; got {created!r}"


def _az_ids(ctx) -> list[str]:
    """Two available AZ ids for this region, ordered so every run picks the same pair."""
    ec2 = ctx.client("ec2")
    zones = sorted(
        ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"],
        key=lambda z: z["ZoneId"])
    assert len(zones) >= 2, f"the region needs >= 2 available AZs; got {zones!r}"
    return [z["ZoneId"] for z in zones[:2]]


def _own_vpc(ctx, cidr: str, layout: list[str]) -> tuple[str, list[str]]:
    """A tagged VPC of our own with one /24 per entry of `layout` (an AZ id each).

    The VPC net is registered FIRST so it pops LAST, after every cluster that might still hold an
    EKS-managed security group or ENI inside it; each delete retries DependencyViolation.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ekscc-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _ec2_teardown(ctx, vpc))
    base = cidr.split(".")
    subnets = []
    for i, az_id in enumerate(layout):
        sn = ec2.create_subnet(VpcId=vpc, AvailabilityZoneId=az_id,
                               CidrBlock=f"{base[0]}.{base[1]}.{i + 1}.0/24",
                               TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
        subnets.append(sn)
    return vpc, subnets


def _tagspec(resource_type: str, name: str) -> list[dict]:
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "ekscc"}, {"Key": "Name", "Value": name}]}]


def _ec2_teardown(ctx, vpc: str, timeout_s: float = 600.0) -> None:
    """Delete every non-default SG and subnet in our VPC, then the VPC; retry while EKS drains.

    EKS removes its own cluster security group and ENIs asynchronously after DeleteCluster, so a
    first attempt can hit DependencyViolation.
    """
    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            vf = [{"Name": "vpc-id", "Values": [vpc]}]
            for g in ec2.describe_security_groups(Filters=vf)["SecurityGroups"]:
                if g["GroupName"] != "default":
                    ec2.delete_security_group(GroupId=g["GroupId"])
            for sn in ec2.describe_subnets(Filters=vf)["Subnets"]:
                ec2.delete_subnet(SubnetId=sn["SubnetId"])
            ec2.delete_vpc(VpcId=vpc)
            return
        except ClientError as exc:
            last = exc
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            draining = code == "DependencyViolation" or code == "InvalidGroup.InUse"
            if not draining:
                raise RuntimeError(f"vpc {vpc}: {code}: {exc}") from exc
        time.sleep(10)
    raise RuntimeError(f"vpc {vpc} still has dependents after {timeout_s}s: {last}")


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


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _role(ctx, *, service: str = "eks.amazonaws.com", policy: bool = True) -> str:
    """A cluster service role of our own: trust for `service`, plus the cluster policy if asked.

    Detach is registered after delete so LIFO cleanup runs it first.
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
            raise RuntimeError(f"{what}: {code}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
