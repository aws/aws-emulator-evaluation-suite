"""create-local-cluster-in-a-regional-subnet-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-local-cluster-in-a-regional-subnet-rejected"
GROUP = "validation"
SERVICES = ["ec2", "eks"]

_CLUSTER_POLICY_ARN = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
# Zone ids where EKS refuses to place a control plane (UnsupportedAvailabilityZoneException).
_NO_CONTROL_PLANE_ZONE_IDS = {"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3", "cac1-az4"}
_ACTIVE_WAIT_S = 1200.0
_DELETE_WAIT_S = 1200.0


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the ClientError fn raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running undo(); only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_with_backoff(delete, not_found: str) -> None:
    """Retry a delete that a dependency still holds, at most ten times with backoff."""
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(30.0, 2.0 * 2**attempt))


def _wait(read, done, *, budget_s: float, every_s: float, what: str):
    """Read until done(); the pause backs off from 2 s to every_s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up after {budget_s:.0f}s waiting for {what}; last {seen!r}")
        time.sleep(pause)
        pause = min(every_s, pause * 2)


def _budget(ctx, want_s: float, keep_s: float) -> float:
    """want_s, shortened so keep_s of the check's budget stays for cleanup."""
    left = ctx.time_left()
    return want_s if left is None else max(30.0, min(want_s, left - keep_s))


def _delete_cluster(eks, name: str) -> None:
    """Delete the cluster if it exists and wait until it no longer resolves."""
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def gone() -> bool:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait(gone, bool, budget_s=_DELETE_WAIT_S, every_s=20.0, what=f"cluster {name} to be deleted")


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete a subnet once the network interfaces a deleted cluster held in it are released."""
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        _wait(
            lambda: ec2.describe_network_interfaces(
                Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
            )["NetworkInterfaces"],
            lambda enis: not enis,
            budget_s=180.0,
            every_s=10.0,
            what=f"network interfaces in subnet {subnet_id} to be released",
        )


def _two_zone_subnets(ctx, ec2) -> tuple[str, list[str]]:
    tag = [{"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.62.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    ctx.on_cleanup(lambda: _delete_with_backoff(
        lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
        if z["ZoneId"] not in _NO_CONTROL_PLANE_ZONE_IDS
    )
    assert len(zones) >= 2, f"need two zones EKS serves, found {zones!r}"
    subnets = []
    for index, zone in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.62.{index * 16}.0/20",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
            f"CreateSubnet returned SubnetId {subnet_id!r}"
        )
        ctx.on_cleanup(lambda s=subnet_id: _delete_subnet(ec2, s))
        subnets.append(subnet_id)
    return vpc_id, subnets


def _cluster_role(ctx) -> str:
    """One cluster role both a regional (eks) and a local (ec2) control plane may assume."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-ekslocal-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Principal": {"Service": ["eks.amazonaws.com", "ec2.amazonaws.com"]},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", arn), (
        f"CreateRole returned Arn {arn!r}"
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_CLUSTER_POLICY_ARN)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_CLUSTER_POLICY_ARN),
        "NoSuchEntity"))
    return arn


def _create_regional_cluster(eks, name: str, version: str, role_arn: str, subnets: list[str]):
    # A role made moments ago is refused until IAM propagates it; the retry is bounded.
    for attempt in range(10):
        try:
            return eks.create_cluster(
                name=name,
                version=version,
                roleArn=role_arn,
                resourcesVpcConfig={"subnetIds": subnets, "endpointPrivateAccess": True,
                                    "endpointPublicAccess": False},
                tags={"sim2real": CHECK},
            )["cluster"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(min(15.0, 2.0 * 2**attempt))


@tags(
    "axis:rejection",
    "cap:c4",
    "concern:negative-classes",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """CreateCluster for a local cluster whose subnets are ordinary regional EC2 subnets fails fast
    naming them as on no Outpost and creates no cluster, while a regional cluster with the same
    role and subnets is accepted and becomes ACTIVE.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/eks-outposts-local-cluster-create.html
    """
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")
    _vpc_id, subnets = _two_zone_subnets(ctx, ec2)
    role_arn = _cluster_role(ctx)
    partition = role_arn.split(":")[1]
    outpost_arn = (
        f"arn:{partition}:outposts:{ctx.region}:{ctx.account}:outpost/op-0000000000000000f"
    )

    defaults = eks.describe_cluster_versions(defaultOnly=True)["clusterVersions"]
    assert len(defaults) == 1, f"expected one default cluster version, got {defaults!r}"
    version = defaults[0]["clusterVersion"]

    placed = ec2.describe_subnets(SubnetIds=subnets)["Subnets"]
    assert [s.get("OutpostArn") for s in placed] == [None, None], (
        f"EC2 places the subnets on Outposts {[s.get('OutpostArn') for s in placed]!r}"
    )

    # Positive control: the same role, version and subnets without an outpostConfig.
    regional = ctx.unique_name("sim2real-xsvc-eksreg-")
    ctx.on_cleanup(lambda: _delete_cluster(eks, regional))
    started = _create_regional_cluster(eks, regional, version, role_arn, subnets)
    assert started["status"] in ("CREATING", "ACTIVE"), f"regional create answered {started!r}"
    active = _wait(
        lambda: eks.describe_cluster(name=regional)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "FAILED"),
        budget_s=_budget(ctx, _ACTIVE_WAIT_S, 600.0),
        every_s=20.0,
        what=f"cluster {regional} to become ACTIVE",
    )
    assert (active["status"], active["version"]) == ("ACTIVE", version), (
        f"the regional cluster ended {(active['status'], active['version'])!r}"
    )
    assert sorted(active["resourcesVpcConfig"]["subnetIds"]) == sorted(subnets), (
        "the regional cluster does not report the subnets it was created in"
    )

    local = ctx.unique_name("sim2real-xsvc-ekslocal-")
    ctx.on_cleanup(lambda: _delete_cluster(eks, local))
    code, message = _refusal(
        lambda: eks.create_cluster(
            name=local,
            version=version,
            roleArn=role_arn,
            resourcesVpcConfig={"subnetIds": subnets, "endpointPrivateAccess": True,
                                "endpointPublicAccess": False},
            outpostConfig={"outpostArns": [outpost_arn], "controlPlaneInstanceType": "m5.large"},
            tags={"sim2real": CHECK},
        )
    )
    # AWS lists the refused subnets in no fixed order, so the list is graded as a set.
    listed = message[len("Subnets("):message.find(")")].split(",")
    assert sorted(listed) == sorted(subnets), (
        f"the refusal names {len(listed)} subnet(s), not exactly the {len(subnets)} sent"
    )
    assert (code, message) == (
        "InvalidParameterException",
        f"Subnets({','.join(listed)}) are not part of any outpost",
    ), f"a local cluster in regional subnets answered {(code, message)!r}"

    absent = _refusal(lambda: eks.describe_cluster(name=local))
    assert absent == ("ResourceNotFoundException", f"No cluster found for name: {local}."), (
        f"after the refused create DescribeCluster answered {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
