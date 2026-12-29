"""login-node-group-security-group-update-replaces-its-running-instance."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "login-node-group-security-group-update-replaces-its-running-instance"
GROUP = "cross-service"
SERVICES = ["ec2", "pcs"]

_BUDGET_S = 1800.0
_INSTANCE_TYPE = "t3.medium"
_PCS_ID = r"pcs_[a-zA-Z0-9]+"
_LIVE = ("pending", "running", "stopping", "stopped")
_GONE = ("shutting-down", "terminated")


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
                assert re.fullmatch(r"i-[0-9a-f]+", inst["InstanceId"]), (
                    f"DescribeInstances listed InstanceId {inst['InstanceId']!r}"
                )
                groups = frozenset(g["GroupId"] for g in inst.get("SecurityGroups", []))
                found[inst["InstanceId"]] = (inst["State"]["Name"], groups)
    return found


def _state(ec2, instance_id: str) -> str:
    """One instance's state, read by id: a terminated instance no longer lists its groups."""
    reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return reservations[0]["Instances"][0]["State"]["Name"]


def _security_group(ctx, ec2, vpc_id: str, label: str) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    sg = ec2.create_security_group(
        GroupName=name,
        Description="sim2real login node group",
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


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Updating a login node group's security groups makes PCS replace its running EC2 instance
    with one launched in the new groups, and deleting the group terminates that instance.

    Reference: https://docs.aws.amazon.com/pcs/latest/userguide/working-with_login-nodes_compute-node-group-for-login.html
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
    # Groups are deleted after the cluster and before the profile: their teardown waits for
    # every instance and interface that uses them to go.
    cluster_sg = _security_group(ctx, ec2, net.vpc_id, "pcsctl")
    ec2.authorize_security_group_ingress(
        GroupId=cluster_sg, IpPermissions=[{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": cluster_sg}]}]
    )
    first_sg = _security_group(ctx, ec2, net.vpc_id, "login-a")
    second_sg = _security_group(ctx, ec2, net.vpc_id, "login-b")

    until = _deadline(ctx, _BUDGET_S)
    cluster_name = ctx.unique_name("sim2real-xsvc-login-").replace("_", "-")[:40]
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

    group = _create_node_group(
        pcs,
        until,
        clusterIdentifier=cluster_id,
        computeNodeGroupName="sim2real-login",
        launchTemplateMode="MANAGED",
        amiId=ami_id,
        securityGroupIds=[cluster_sg, first_sg],
        subnetIds=[subnet_id],
        iamInstanceProfileArn=profile_arn,
        scalingConfiguration={"minInstanceCount": 1, "maxInstanceCount": 1},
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

    _poll(lambda: group_state()["status"], lambda s: s in ("ACTIVE", "CREATE_FAILED"),
          "login node group creating", until, 10.0)
    assert group_state()["status"] == "ACTIVE", f"login node group ended {group_state()['status']!r}"

    running = _poll(
        lambda: _instances(ec2, first_sg),
        lambda found: any(s == "running" for s, _ in found.values()),
        "a running instance in the first security group",
        until,
        10.0,
    )
    original = {i for i, (s, _) in running.items() if s in _LIVE}
    assert len(original) == 1, f"a one-instance login group has {len(original)} live instances"
    (original_id,) = original
    assert running[original_id][1] == {cluster_sg, first_sg}, (
        f"the login instance carries {len(running[original_id][1])} groups, not the two requested"
    )

    pcs.update_compute_node_group(
        clusterIdentifier=cluster_id,
        computeNodeGroupIdentifier=group_id,
        securityGroupIds=[cluster_sg, second_sg],
    )
    settled = _poll(group_state, lambda g: g["status"] in ("ACTIVE", "UPDATE_FAILED"),
                    "login node group updating", until, 5.0)
    assert settled["status"] == "ACTIVE", f"the update ended {settled['status']!r}, expected ACTIVE"
    assert set(settled["securityGroupIds"]) == {cluster_sg, second_sg}, (
        "GetComputeNodeGroup does not list the updated security groups after the update"
    )

    def replaced():
        return _state(ec2, original_id), _instances(ec2, second_sg)

    _, new = _poll(
        replaced,
        lambda on: on[0] in _GONE and any(s == "running" for s, _ in on[1].values()),
        "the original instance leaving and a replacement running",
        until,
        10.0,
    )
    old = _instances(ec2, first_sg)
    live_new = {i for i, (s, _) in new.items() if s in _LIVE}
    assert original_id not in live_new, "the original instance moved groups instead of being replaced"
    assert len(live_new) == 1, f"the updated login group has {len(live_new)} live instances, expected 1"
    (replacement_id,) = live_new
    assert new[replacement_id][1] == {cluster_sg, second_sg}, (
        "the replacement instance was not launched in exactly the updated security groups"
    )
    still_old = {i for i, (s, _) in old.items() if s in _LIVE}
    assert not still_old, f"{len(still_old)} instance(s) still live in the replaced security group"

    pcs.delete_compute_node_group(clusterIdentifier=cluster_id, computeNodeGroupIdentifier=group_id)
    _pcs_gone(lambda: group_state()["status"], "login node group after its delete", until)
    final = _poll(
        lambda: _state(ec2, replacement_id),
        lambda state: state == "terminated",
        "the replacement instance after its node group was deleted",
        until,
        10.0,
    )
    assert final == "terminated", f"the replacement is {final!r} after its node group was deleted"
    assert _state(ec2, original_id) == "terminated", "the replaced instance did not end terminated"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
