"""ekscc-update-cluster-config-security-group-from-another-vpc-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-update-cluster-config-security-group-from-another-vpc-rejected"
GROUP = "negative-boundary"
SERVICES = ["ec2", "eks"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateClusterConfig refuses a security group from another VPC than the cluster's
    subnets with InvalidRequestException and leaves the cluster's security groups
    unchanged; the identical call with a group from the subnets' own VPC is accepted.
    """
    eks = ctx.client("eks")
    ec2 = ctx.client("ec2")
    az = _az_ids(ec2)
    role_arn = _role(ctx)
    vpc, subnets = _own_vpc(ctx, "10.93.0.0/16", az)
    sg1 = _security_group(ctx, ec2, vpc, "sim2real-ekscc-sg1-")
    sg2 = _security_group(ctx, ec2, vpc, "sim2real-ekscc-sg2-")
    foreign_vpc, _foreign_subnets = _own_vpc(ctx, "10.94.0.0/16", [])
    foreign_sg = _security_group(ctx, ec2, foreign_vpc, "sim2real-ekscc-foreign-")

    name = ctx.unique_name("sim2real-ekscc-")
    _cluster(ctx, eks, name, role_arn, subnets, vpc_extra={"securityGroupIds": [sg1]})
    active = _wait_cluster_status(eks, name, "ACTIVE")
    assert active["resourcesVpcConfig"]["securityGroupIds"] == [sg1], (
        f"the cluster should come up with securityGroupIds [{sg1!r}]; got "
        f"{active['resourcesVpcConfig']!r}")

    # Positive control: swapping to another group of the SAME VPC succeeds.
    update = eks.update_cluster_config(name=name, resourcesVpcConfig={"securityGroupIds": [sg2]})["update"]
    assert update["type"] == "VpcConfigUpdate", f"the accepted update should be VpcConfigUpdate; got {update!r}"
    terminal = _wait_update_status(eks, name, update["id"], "Successful")
    assert terminal["status"] == "Successful", f"update {update['id']!r} should reach Successful; got {terminal!r}"
    cfg = eks.describe_cluster(name=name)["cluster"]["resourcesVpcConfig"]
    assert cfg["securityGroupIds"] == [sg2], f"expected securityGroupIds [{sg2!r}]; got {cfg!r}"

    # Break exactly one thing: swap to a group from the OTHER VPC.
    code, msg = _refusal(lambda: eks.update_cluster_config(
        name=name, resourcesVpcConfig={"securityGroupIds": [foreign_sg]}))
    assert code == "InvalidRequestException", (
        f"UpdateClusterConfig must refuse a security group from another VPC with "
        f"InvalidRequestException (CreateCluster uses InvalidParameterException for the same "
        f"check); got {code!r}: {msg!r}")
    expected = (f"Security group(s) [{foreign_sg}] are not (in/associated to) the same VPC as the "
                f"subnets. Please specify a security group that is associated with the VPC: {vpc}")
    assert msg == expected, f"expected the exact refusal {expected!r}, got {msg!r}"

    unchanged = eks.describe_cluster(name=name)["cluster"]["resourcesVpcConfig"]["securityGroupIds"]
    assert unchanged == [sg2], (
        f"the refused update must leave securityGroupIds at [{sg2!r}]; got {unchanged!r}")

    # Restore: the identical operation, with a group of the subnets' own VPC again, succeeds.
    update = eks.update_cluster_config(name=name, resourcesVpcConfig={"securityGroupIds": [sg1]})["update"]
    terminal = _wait_update_status(eks, name, update["id"], "Successful")
    assert terminal["status"] == "Successful", f"update {update['id']!r} should reach Successful; got {terminal!r}"
    restored = eks.describe_cluster(name=name)["cluster"]["resourcesVpcConfig"]["securityGroupIds"]
    assert restored == [sg1], f"expected securityGroupIds restored to [{sg1!r}]; got {restored!r}"


def _az_ids(ec2, *, unsupported: frozenset[str] = frozenset({"use1-az3", "usw1-az2", "cac1-az3"})) -> list[str]:
    """Two available AZ ids EKS places control planes in, ordered for a stable pick."""
    zones = [z["ZoneId"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneId"] not in unsupported]
    assert len(zones) >= 2, f"the region needs >= 2 EKS-supported AZs; got {zones!r}"
    return sorted(zones)[:2]


def _own_vpc(ctx, cidr: str, layout: list[str]) -> tuple[str, list[str]]:
    """A tagged VPC of our own with one /24 per entry of `layout` (an AZ id each)."""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ekscc-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _ec2_teardown(ec2, vpc))
    base = cidr.split(".")
    subnets = []
    for i, az_id in enumerate(layout):
        sn = ec2.create_subnet(VpcId=vpc, AvailabilityZoneId=az_id,
                               CidrBlock=f"{base[0]}.{base[1]}.{i + 1}.0/24",
                               TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
        subnets.append(sn)
    return vpc, subnets


def _security_group(ctx, ec2, vpc: str, name_prefix: str) -> str:
    name = ctx.unique_name(name_prefix)
    sg = ec2.create_security_group(VpcId=vpc, GroupName=name, Description="ekscc probe",
                                    TagSpecifications=_tagspec("security-group", name))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    return sg


def _tagspec(resource_type: str, name: str) -> list[dict]:
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "ekscc"}, {"Key": "Name", "Value": name}]}]


def _ec2_teardown(ec2, vpc: str, timeout_s: float = 600.0) -> None:
    """Delete every non-default SG and subnet in our VPC, then the VPC; retry what still drains.

    EKS removes its own cluster security group and ENIs asynchronously after DeleteCluster, so a
    first attempt can hit DependencyViolation; that is retried, everything else raises.
    """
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
            if code not in ("DependencyViolation", "InvalidGroup.InUse") or time.monotonic() > deadline:
                raise
        time.sleep(10)


def _teardown(undo, *not_found: str):
    """A cleanup running `undo()` where a failed delete raises; only `not_found` codes mean gone."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_K8S_VERSION = "1.33"
_ACTIVE_DEADLINE_S = 1500.0
_GONE_DEADLINE_S = 1500.0
_UPDATE_DEADLINE_S = 600.0


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises. RAISES when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it succeeds — for asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _wait_cluster_status(eks, name: str, target: str, timeout_s: float = _ACTIVE_DEADLINE_S) -> dict:
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = eks.describe_cluster(name=name)["cluster"]
        if last["status"] in (target, "FAILED"):
            break
        time.sleep(2)
    else:
        raise AssertionError(f"cluster {name} did not reach {target!r} within {timeout_s}s: {last!r}")
    assert last["status"] == target, f"cluster {name} landed in {last['status']!r}, expected {target!r}"
    return last


def _wait_update_status(eks, name: str, update_id: str, target: str, timeout_s: float = _UPDATE_DEADLINE_S) -> dict:
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = eks.describe_update(name=name, updateId=update_id)["update"]
        if last["status"] in ("Successful", "Failed", "Cancelled"):
            break
        time.sleep(2)
    else:
        raise AssertionError(f"update {update_id!r} did not reach a terminal state within {timeout_s}s: {last!r}")
    return last


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _role(ctx, *, service: str = "eks.amazonaws.com") -> str:
    """A cluster service role of our own: trusted by `service`, with the cluster policy attached."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ekscc-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY),
                             "NoSuchEntity"))
    return arn


def _cluster(ctx, eks, name: str, role_arn: str, subnets: list[str], **extra) -> dict:
    """create_cluster with the teardown registered BEFORE the create; returns the created cluster."""
    ctx.on_cleanup(lambda: _drop_cluster(eks, name))
    vpc_config = {"subnetIds": subnets}
    vpc_config.update(extra.pop("vpc_extra", {}))
    return eks.create_cluster(name=name, version=extra.pop("version", _K8S_VERSION),
                              roleArn=role_arn, resourcesVpcConfig=vpc_config,
                              **extra)["cluster"]


def _drop_cluster(eks, name: str, timeout_s: float = _GONE_DEADLINE_S) -> None:
    """Delete the cluster and wait until it no longer describes; a failed wait raises.

    EKS accepts DeleteCluster while the cluster is still CREATING or ACTIVE.
    ResourceInUseException (an update in flight) is retried.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            eks.delete_cluster(name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
        time.sleep(10)
    while time.monotonic() < deadline:
        if _absent_code(lambda: eks.describe_cluster(name=name)) == "ResourceNotFoundException":
            return
        time.sleep(10)
    raise AssertionError(f"cluster {name} still describes {timeout_s:.0f}s after its delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
