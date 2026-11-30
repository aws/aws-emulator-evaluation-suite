"""ekscc-create-cluster-with-two-subnets-in-one-az-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-create-cluster-with-two-subnets-in-one-az-rejected"
GROUP = "negative-boundary"
SERVICES = ["ec2", "eks"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Two subnets of one VPC in the SAME AZ are refused; the same VPC across two AZs is accepted.

    EKS reads each subnet's AZ from EC2 rather than only counting subnets, so the control that
    differs only by AZ is accepted while this one, sharing the same VPC and subnet count, is not.
    """
    eks = ctx.client("eks")
    az = ctx.network().availability_zones
    assert len(az) >= 2, f"the run's shared network needs >= 2 AZs; got {az!r}"
    role_arn = _role(ctx)
    vpc, (a1, a2, b1) = _own_vpc(ctx, "10.92.0.0/16", [az[0], az[0], az[1]])
    bad = ctx.unique_name("sim2real-ekscc-")
    got = _error_code(lambda: _cluster(ctx, eks, bad, role_arn, [a1, a2]))
    want = ("InvalidParameterException", "Subnets specified must be in at least two different AZs")
    assert got == want, f"two subnets in one AZ must be refused with {want!r}; got {got!r}"
    gone = _absent_code(lambda: eks.describe_cluster(name=bad))
    want_gone = ("ResourceNotFoundException", f"No cluster found for name: {bad}.")
    assert gone == want_gone, f"the refused create left a cluster: {gone!r}, expected {want_gone!r}"

    # Positive control: the same VPC across two AZs is accepted and reports that VPC.
    good = ctx.unique_name("sim2real-ekscc-")
    _cluster(ctx, eks, good, role_arn, [a1, b1])
    got = eks.describe_cluster(name=good)["cluster"]["resourcesVpcConfig"]
    assert got["vpcId"] == vpc, f"the control cluster must sit in {vpc!r}; got {got!r}"

def _own_vpc(ctx, cidr: str, layout: list[str]) -> tuple[str, list[str]]:
    """A tagged VPC of our own with one /24 per entry of `layout` (an AZ name each).

    The VPC net is registered FIRST so it pops LAST, after every cluster that might still hold an
    EKS-managed security group or ENI inside it; each delete retries DependencyViolation.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ekscc-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _ec2_teardown(ctx, vpc))
    base = cidr.split(".")
    subnets = []
    for i, az in enumerate(layout):
        sn = ec2.create_subnet(VpcId=vpc, AvailabilityZone=az,
                               CidrBlock=f"{base[0]}.{base[1]}.{i + 1}.0/24",
                               TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
        subnets.append(sn)
    return vpc, subnets


def _tagspec(resource_type: str, name: str) -> list[dict]:
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "ekscc"}, {"Key": "Name", "Value": name}]}]


def _ec2_teardown(ctx, vpc: str, timeout_s: float = 600.0) -> None:
    """Delete every non-default SG and subnet in our VPC, then the VPC; retry what still drains.

    EKS removes its own cluster security group and ENIs asynchronously after DeleteCluster, so a
    first attempt can hit DependencyViolation; anything else raises.
    """
    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + timeout_s
    while True:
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
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            draining = code == "DependencyViolation" or code == "InvalidGroup.InUse"
            if not draining or time.monotonic() > deadline:
                raise
        time.sleep(10)


# ===== helpers =====
#: The managed policy the task's solve attaches to the estate's EKS service role.
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
#: The Kubernetes version the check pins.
_K8S_VERSION = "1.33"
#: Bounded wait for a deleted cluster to stop describing. A cluster deleted while CREATING is gone
#: in ~20 s; an ACTIVE one takes minutes, so the bound is sized for the latter.
_GONE_DEADLINE_S = 900


def _error_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises, or ("<succeeded>", "") — for asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    return "<succeeded>", ""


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
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=name)))
    if policy:
        iam.attach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)
        ctx.on_cleanup(lambda: _quiet(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)))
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
        if _absent_code(lambda: eks.describe_cluster(name=name))[0] == "ResourceNotFoundException":
            return True
        time.sleep(2)
    return False


def _drop_cluster_net(eks, name: str) -> None:
    """The on_cleanup slot for _drop_cluster: raises if the cluster never stops describing."""
    if not _drop_cluster(eks, name):
        raise AssertionError(
            f"eks cluster {name} still describes {_GONE_DEADLINE_S}s after delete")


def _quiet(fn) -> None:
    """Run one teardown call; a not-found counts as done, anything else raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if "NotFound" in code or code == "NoSuchEntity":
            return
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
