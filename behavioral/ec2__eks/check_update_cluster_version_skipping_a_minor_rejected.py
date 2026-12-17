"""update-cluster-version-skipping-a-minor-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-cluster-version-skipping-a-minor-rejected"
GROUP = "state-machine"
SERVICES = ["ec2", "eks"]

_CLUSTER_POLICY_ARN = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
# Zone ids where EKS refuses to place a control plane (UnsupportedAvailabilityZoneException).
_NO_CONTROL_PLANE_ZONE_IDS = {"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3", "cac1-az4"}
_ACTIVE_WAIT_S = 1200.0
_UPDATE_WAIT_S = 1500.0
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


def _cap(ctx, want_s: float, keep_s: float) -> float:
    """want_s, shortened so keep_s of the check's budget stays for what follows."""
    left = ctx.time_left()
    return want_s if left is None else max(30.0, min(want_s, left - keep_s))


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


def _minor(version: str) -> tuple[int, int]:
    major, minor = version.split(".")
    return int(major), int(minor)


def _three_adjacent_versions(eks) -> tuple[str, str, str]:
    """The oldest standard-support version N for which N+1 and N+2 are standard-support too."""
    found: set[str] = set()
    kwargs = {"clusterType": "eks", "versionStatus": "STANDARD_SUPPORT"}
    while True:
        page = eks.describe_cluster_versions(**kwargs)
        found.update(
            v["clusterVersion"]
            for v in page["clusterVersions"]
            if v.get("versionStatus") == "STANDARD_SUPPORT"
        )
        if not page.get("nextToken"):
            break
        kwargs["nextToken"] = page["nextToken"]
    ordered = sorted(found, key=_minor)
    for base in ordered:
        major, minor = _minor(base)
        nxt, skip = f"{major}.{minor + 1}", f"{major}.{minor + 2}"
        if nxt in found and skip in found:
            return base, nxt, skip
    raise AssertionError(f"no three adjacent standard-support versions among {ordered!r}")


def _network(ctx, ec2) -> tuple[str, list[str]]:
    """A VPC of this check's own with one subnet in each of two zones EKS serves."""
    vpc_tags = [{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]
    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=vpc_tags)["Vpc"]["VpcId"]
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    ctx.on_cleanup(lambda: _delete_vpc(ec2, vpc_id))
    zones = sorted(
        (z for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"] if z["ZoneId"] not in _NO_CONTROL_PLANE_ZONE_IDS),
        key=lambda z: z["ZoneName"],
    )
    assert len(zones) >= 2, f"need two zones EKS serves, found {[z['ZoneName'] for z in zones]!r}"
    subnet_ids = []
    for index, zone in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.61.{index * 16}.0/20",
            AvailabilityZone=zone["ZoneName"],
            TagSpecifications=[
                {"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
            ],
        )["Subnet"]["SubnetId"]
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
            f"CreateSubnet returned SubnetId {subnet_id!r}"
        )
        ctx.on_cleanup(lambda s=subnet_id: _delete_subnet(ec2, s))
        subnet_ids.append(subnet_id)
    return vpc_id, subnet_ids


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete a subnet, waiting out the network interfaces EKS is still releasing in it."""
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


def _delete_vpc(ec2, vpc_id: str) -> None:
    """Delete the VPC once the security groups EKS made in it are gone."""
    for attempt in range(10):
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(30.0, 2.0 * 2**attempt))


def _cluster_role(ctx) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-eksver-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "eks.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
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
    ctx.on_cleanup(
        _teardown(
            lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_CLUSTER_POLICY_ARN),
            "NoSuchEntity",
        )
    )
    return arn


def _delete_cluster(eks, name: str) -> None:
    """Delete the cluster once no update holds it, then wait until it no longer resolves."""
    for attempt in range(10):
        try:
            eks.delete_cluster(name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
        time.sleep(min(120.0, 2.0 * 2**attempt))

    def gone() -> bool:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait(gone, bool, budget_s=_DELETE_WAIT_S, every_s=15.0, what=f"cluster {name} to be deleted")


def _create_cluster(ctx, eks, name: str, version: str, role_arn: str, subnet_ids: list[str]):
    # A role made moments ago is refused until IAM propagates it; the retry is bounded.
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=name,
                version=version,
                roleArn=role_arn,
                resourcesVpcConfig={
                    "subnetIds": subnet_ids,
                    "endpointPublicAccess": True,
                    "endpointPrivateAccess": False,
                },
                accessConfig={"authenticationMode": "API"},
                upgradePolicy={"supportType": "STANDARD"},
                tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(min(15.0, 2.0 * 2**attempt))


@tags(
    "axis:rejection",
    "cap:c4",
    "concern:negative-classes",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """A cluster moves one Kubernetes minor version at a time: N to N+2 is refused and records no
    update, while N to N+1 on the same cluster completes, keeping the cluster in its own VPC.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/update-cluster.html
    """
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")
    base, nxt, skip = _three_adjacent_versions(eks)

    vpc_id, subnet_ids = _network(ctx, ec2)
    role_arn = _cluster_role(ctx)
    name = ctx.unique_name("sim2real-xsvc-eksver-")
    ctx.on_cleanup(lambda: _delete_cluster(eks, name))
    _create_cluster(ctx, eks, name, base, role_arn, subnet_ids)

    cluster = _wait(
        lambda: eks.describe_cluster(name=name)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "FAILED"),
        budget_s=_cap(ctx, _ACTIVE_WAIT_S, 120.0),
        every_s=20.0,
        what=f"cluster {name} to become ACTIVE",
    )
    assert cluster["status"] == "ACTIVE", f"cluster ended {cluster['status']!r}, not 'ACTIVE'"
    assert cluster["version"] == base, f"cluster runs {cluster['version']!r}, created at {base!r}"
    vpc_config = cluster["resourcesVpcConfig"]
    assert vpc_config["vpcId"] == vpc_id, (
        f"cluster reports VPC {vpc_config['vpcId']!r}, not the VPC of its subnets"
    )
    sg_id = vpc_config["clusterSecurityGroupId"]
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg_id), f"cluster security group id is {sg_id!r}"
    groups = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"]
    assert [g["VpcId"] for g in groups] == [vpc_id], (
        f"EC2 places the cluster security group in {[g['VpcId'] for g in groups]!r}"
    )

    code, message = _refusal(lambda: eks.update_cluster_version(name=name, version=skip))
    assert (code, message) == (
        "InvalidParameterException",
        f"Unsupported Kubernetes minor version update from {base} to {skip}",
    ), f"skipping from {base} to {skip} answered {(code, message)!r}"

    held = eks.describe_cluster(name=name)["cluster"]
    assert (held["version"], held["status"]) == (base, "ACTIVE"), (
        f"after the refused update the cluster is {(held['version'], held['status'])!r}"
    )
    recorded = eks.list_updates(name=name)["updateIds"]
    assert recorded == [], f"the refused update left update ids {recorded!r}"

    # The legal neighbour: one minor step from the same cluster is accepted and completes.
    update = eks.update_cluster_version(name=name, version=nxt)["update"]
    assert re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", update["id"]
    ), f"UpdateClusterVersion returned update id {update['id']!r}"
    params = {p["type"]: p["value"] for p in update["params"]}
    assert (update["type"], params.get("Version")) == ("VersionUpdate", nxt), (
        f"the one-step update was recorded as {update!r}"
    )
    finished = _wait(
        lambda: eks.describe_update(name=name, updateId=update["id"])["update"],
        lambda u: u["status"] in ("Successful", "Failed", "Cancelled"),
        budget_s=_cap(ctx, _UPDATE_WAIT_S, 120.0),
        every_s=30.0,
        what=f"the update from {base} to {nxt} to finish",
    )
    assert finished["status"] == "Successful", (
        f"the update from {base} to {nxt} finished {finished['status']!r}: {finished.get('errors')!r}"
    )
    upgraded = _wait(
        lambda: eks.describe_cluster(name=name)["cluster"],
        lambda c: c["status"] == "ACTIVE",
        budget_s=_cap(ctx, 300.0, 60.0),
        every_s=10.0,
        what=f"cluster {name} to return to ACTIVE",
    )
    assert upgraded["version"] == nxt, f"after the update the cluster runs {upgraded['version']!r}"
    assert eks.list_updates(name=name)["updateIds"] == [update["id"]], (
        "ListUpdates must hold exactly the one accepted update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
