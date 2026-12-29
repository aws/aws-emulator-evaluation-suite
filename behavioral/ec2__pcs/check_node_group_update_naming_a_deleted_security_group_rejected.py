"""node-group-update-naming-a-deleted-security-group-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "node-group-update-naming-a-deleted-security-group-rejected"
GROUP = "cross-service"
SERVICES = ["ec2", "pcs"]

_BUDGET_S = 1800.0
_INSTANCE_TYPE = "t3.medium"
_PCS_ID = r"pcs_[a-zA-Z0-9]+"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float, margin_s: float = 120.0) -> float:
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - margin_s))
    return time.monotonic() + cap


def _poll(read, done, what: str, until: float, interval_s: float = 2.0):
    """Read until ``done(value)`` holds; raise naming the last value when ``until`` passes."""
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > until:
            raise AssertionError(f"{what}: still {value!r} when the wait ran out")
        time.sleep(interval_s)


def _sample_ami(ec2) -> tuple[str, str]:
    """The newest x86_64 PCS sample AMI and the highest Slurm version its description lists."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["aws-pcs-sample_ami-al2023-x86_64*"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no available PCS sample AMI for x86_64 in this Region"
    newest = max(images, key=lambda i: i["CreationDate"])
    listed = newest.get("Description", "").split(":", 1)[-1]
    versions = [v.strip().rstrip(".") for v in listed.split(",") if v.strip().rstrip(".")]
    assert versions, f"the sample AMI description lists no Slurm version: {newest.get('Description')!r}"
    return newest["ImageId"], max(versions, key=lambda v: tuple(int(p) for p in v.split(".")))


def _instances(ec2, group_id: str) -> dict:
    """Instance id to (state, security group ids) for every instance in ``group_id``."""
    found = {}
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "instance.group-id", "Values": [group_id]}]
    )
    for page in pages:
        for reservation in page["Reservations"]:
            for inst in reservation["Instances"]:
                groups = frozenset(g["GroupId"] for g in inst.get("SecurityGroups", []))
                found[inst["InstanceId"]] = (inst["State"]["Name"], groups)
    return found


def _security_group(ctx, ec2, vpc_id: str, label: str) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    sg = ec2.create_security_group(
        GroupName=name,
        Description="sim2real node group networking",
        VpcId=vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg: _delete_security_group(ctx, ec2, g))
    assert re.fullmatch(r"sg-[0-9a-f]+", sg), f"CreateSecurityGroup returned GroupId {sg!r}"
    return sg


def _delete_security_group(ctx, ec2, group_id: str) -> None:
    """Wait for every instance and interface in the group to go, then delete the group."""
    until = _deadline(ctx, 900.0, margin_s=10.0)

    def holders():
        live = [i for i, (s, _) in _instances(ec2, group_id).items() if s != "terminated"]
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "group-id", "Values": [group_id]}]
        )["NetworkInterfaces"]
        return live + [e["NetworkInterfaceId"] for e in enis]

    _poll(holders, lambda h: not h, f"users of security group {group_id}", until, 5.0)
    try:
        ec2.delete_security_group(GroupId=group_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
            raise


def _pcs_gone(read, what: str, until: float) -> None:
    def state():
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    _poll(state, lambda s: s is None, what, until, 5.0)


def _delete_cluster(ctx, pcs, cluster_id: str) -> None:
    until = _deadline(ctx, 1200.0, margin_s=10.0)
    _poll(
        lambda: pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]["status"],
        lambda s: s != "CREATING",
        f"cluster {cluster_id} leaving CREATING before its delete",
        until,
        5.0,
    )
    _teardown(lambda: pcs.delete_cluster(clusterIdentifier=cluster_id), "ResourceNotFoundException")()
    _pcs_gone(
        lambda: pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]["status"],
        f"cluster {cluster_id} after its delete",
        until,
    )


def _delete_node_group(ctx, pcs, cluster_id: str, group_id: str) -> None:
    until = _deadline(ctx, 900.0, margin_s=10.0)

    def status():
        return pcs.get_compute_node_group(
            clusterIdentifier=cluster_id, computeNodeGroupIdentifier=group_id
        )["computeNodeGroup"]["status"]

    try:
        _poll(status, lambda s: s not in ("CREATING", "UPDATING"), "node group settling", until, 5.0)
        pcs.delete_compute_node_group(
            clusterIdentifier=cluster_id, computeNodeGroupIdentifier=group_id
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _pcs_gone(status, f"node group {group_id} after its delete", until)


def _instance_profile(ctx, iam) -> str:
    """An instance profile whose role sits under /aws-pcs/ and may register nodes."""
    name = ctx.unique_name("sim2real-xsvc-pcsnode-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    iam.create_role(
        RoleName=name,
        Path="/aws-pcs/",
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    register = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "pcs:RegisterComputeNodeGroupInstance", "Resource": "*"}
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="register-node", PolicyDocument=json.dumps(register))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="register-node"), "NoSuchEntity"
        )
    )
    arn = iam.create_instance_profile(
        InstanceProfileName=name, Path="/aws-pcs/", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["InstanceProfile"]["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity")
    )
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
            "NoSuchEntity",
        )
    )
    return arn


def _create_node_group(pcs, until: float, **request):
    """CreateComputeNodeGroup, retried while a new instance profile is not yet visible to PCS."""
    attempt = 0
    while True:
        try:
            return pcs.create_compute_node_group(**request)["computeNodeGroup"]
        except ClientError as exc:
            err = exc.response["Error"]
            unseen = err["Code"] == "ValidationException" and "profile" in err.get("Message", "")
            attempt += 1
            if not unseen or attempt >= 8 or time.monotonic() > until:
                raise
            time.sleep(min(2.0 * 2**attempt, 30.0))


def _error(fn) -> tuple[str, str]:
    """The code and message ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _create_cluster(pcs, until: float, **request) -> dict:
    """CreateCluster, waiting out another cluster's creation while the concurrent-creation
    quota is held, with a bounded backoff."""
    attempt = 0
    while True:
        try:
            return pcs.create_cluster(**request)["cluster"]
        except ClientError as exc:
            held = exc.response["Error"]["Code"] == "ServiceQuotaExceededException" and (
                "concurrent cluster creation" in exc.response["Error"].get("Message", "")
            )
            attempt += 1
            if not held or attempt >= 10 or time.monotonic() > until:
                raise
            time.sleep(min(15.0 * 2 ** (attempt - 1), 60.0))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A node group update naming a security group EC2 has deleted is refused with
    ValidationException and leaves the groups unchanged; a live group in its place is accepted.
    """
    ec2, pcs, iam = ctx.client("ec2"), ctx.client("pcs"), ctx.client("iam")
    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_INSTANCE_TYPE}: {sorted(offered)!r}"
    subnet_id = net.subnets[zones[0]]
    ami_id, slurm_version = _sample_ami(ec2)

    profile_arn = _instance_profile(ctx, iam)
    cluster_sg = _security_group(ctx, ec2, net.vpc_id, "pcsctl")
    ec2.authorize_security_group_ingress(
        GroupId=cluster_sg, IpPermissions=[{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": cluster_sg}]}]
    )
    kept_sg = _security_group(ctx, ec2, net.vpc_id, "ng-kept")
    later_sg = _security_group(ctx, ec2, net.vpc_id, "ng-later")
    deleted_sg = _security_group(ctx, ec2, net.vpc_id, "ng-deleted")
    ec2.delete_security_group(GroupId=deleted_sg)

    def deleted_code():
        try:
            ec2.describe_security_groups(GroupIds=[deleted_sg])
        except ClientError as exc:
            return exc.response["Error"]["Code"]
        return "still listed"

    until = _deadline(ctx, _BUDGET_S)
    gone = _poll(deleted_code, lambda c: c != "still listed", "the deleted security group", until)
    assert gone == "InvalidGroup.NotFound", f"reading the deleted group gave {gone!r}"

    cluster_name = ctx.unique_name("sim2real-xsvc-ngsg-").replace("_", "-")[:40]
    cluster = _create_cluster(
        pcs,
        until,
        clusterName=cluster_name,
        scheduler={"type": "SLURM", "version": slurm_version},
        size="SMALL",
        networking={"subnetIds": [subnet_id], "securityGroupIds": [cluster_sg]},
        tags={"sim2real": CHECK},
    )
    cluster_id = cluster["id"]
    ctx.on_cleanup(lambda: _delete_cluster(ctx, pcs, cluster_id))
    assert re.fullmatch(_PCS_ID, cluster_id), f"CreateCluster returned id {cluster_id!r}"
    _poll(
        lambda: pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"),
        f"cluster {cluster_name} creating",
        until,
        10.0,
    )
    status = pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]["status"]
    assert status == "ACTIVE", f"cluster {cluster_name} ended {status!r}, expected ACTIVE"

    # No instance is launched: the group scales from zero, so only its configuration is graded.
    group = _create_node_group(
        pcs,
        until,
        clusterIdentifier=cluster_id,
        computeNodeGroupName="sim2real-ngsg",
        launchTemplateMode="MANAGED",
        amiId=ami_id,
        securityGroupIds=[cluster_sg, kept_sg],
        subnetIds=[subnet_id],
        iamInstanceProfileArn=profile_arn,
        scalingConfiguration={"minInstanceCount": 0, "maxInstanceCount": 1},
        instanceConfigs=[{"instanceType": _INSTANCE_TYPE}],
        tags={"sim2real": CHECK},
    )
    group_id = group["id"]
    ctx.on_cleanup(lambda: _delete_node_group(ctx, pcs, cluster_id, group_id))
    assert re.fullmatch(_PCS_ID, group_id), f"CreateComputeNodeGroup returned id {group_id!r}"

    def group_state():
        return pcs.get_compute_node_group(
            clusterIdentifier=cluster_id, computeNodeGroupIdentifier=group_id
        )["computeNodeGroup"]

    created = _poll(group_state, lambda g: g["status"] in ("ACTIVE", "CREATE_FAILED"),
                    "node group creating", until, 10.0)
    assert created["status"] == "ACTIVE", f"node group ended {created['status']!r}, expected ACTIVE"

    code, message = _error(
        lambda: pcs.update_compute_node_group(
            clusterIdentifier=cluster_id,
            computeNodeGroupIdentifier=group_id,
            securityGroupIds=[cluster_sg, deleted_sg],
        )
    )
    assert code == "ValidationException", f"updating with a deleted security group gave {code!r}"
    expected = "AWS PCS couldn't find 1 or more of the security groups you provided."
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    after = group_state()
    assert after["status"] == "ACTIVE", f"the refused update left the group {after['status']!r}"
    assert set(after["securityGroupIds"]) == {cluster_sg, kept_sg}, (
        "the refused update changed the node group's security groups"
    )

    pcs.update_compute_node_group(
        clusterIdentifier=cluster_id,
        computeNodeGroupIdentifier=group_id,
        securityGroupIds=[cluster_sg, later_sg],
    )
    settled = _poll(group_state, lambda g: g["status"] in ("ACTIVE", "UPDATE_FAILED"),
                    "node group updating", until, 5.0)
    assert settled["status"] == "ACTIVE", f"the accepted update ended {settled['status']!r}"
    assert set(settled["securityGroupIds"]) == {cluster_sg, later_sg}, (
        "GetComputeNodeGroup does not list the live security group the accepted update named"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
