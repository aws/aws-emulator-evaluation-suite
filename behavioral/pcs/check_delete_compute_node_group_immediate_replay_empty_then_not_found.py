"""delete-compute-node-group-immediate-replay-empty-then-not-found."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-compute-node-group-immediate-replay-empty-then-not-found"
GROUP = "idempotency"
SERVICES = ["pcs"]

_NODE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["pcs:RegisterComputeNodeGroupInstance"], "Resource": "*"}],
}
_EC2_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, default_s: float) -> float:
    left = ctx.time_left()
    return default_s if left is None else max(30.0, min(default_s, left - 60.0))


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done(value)``, backing off from 2 s; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last value {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)


def _cluster_or_none(pcs, cluster_id):
    try:
        return pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _delete_cluster(pcs, cluster_id) -> None:
    """Delete once the cluster leaves CREATING, since PCS refuses to delete a cluster still creating."""
    deadline = time.monotonic() + 900.0
    while True:
        cluster = _cluster_or_none(pcs, cluster_id)
        if cluster is None:
            return
        if cluster["status"] != "CREATING" or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    _teardown(lambda: pcs.delete_cluster(clusterIdentifier=cluster_id), "ResourceNotFoundException")()


def _node_group_or_none(pcs, cluster_id, group_id):
    try:
        group = pcs.get_compute_node_group(clusterIdentifier=cluster_id, computeNodeGroupIdentifier=group_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise
    group = group["computeNodeGroup"]
    return None if group["status"] == "DELETED" else group


def _delete_node_group(pcs, cluster_id, group_id) -> None:
    """Delete the node group and wait until it is gone, so its role can be removed after it."""
    _teardown(
        lambda: pcs.delete_compute_node_group(clusterIdentifier=cluster_id, computeNodeGroupIdentifier=group_id),
        "ResourceNotFoundException",
    )()
    _poll(lambda: _node_group_or_none(pcs, cluster_id, group_id), lambda g: g is None, 900.0, "node group gone")


def _instance_profile(ctx, iam) -> str:
    """An instance profile under the /aws-pcs/ path, whose role may only register PCS instances."""
    name = ctx.unique_name("sim2real-pcs-node")[:60]
    iam.create_role(
        RoleName=name, Path="/aws-pcs/", AssumeRolePolicyDocument=json.dumps(_EC2_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="register-node", PolicyDocument=json.dumps(_NODE_POLICY))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="register-node"), "NoSuchEntity")
    )
    profile = iam.create_instance_profile(
        InstanceProfileName=name, Path="/aws-pcs/", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["InstanceProfile"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(
        _teardown(lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name), "NoSuchEntity")
    )
    return profile["Arn"]


def _launch_template(ctx, ec2, ssm, sg_id) -> str:
    image = ssm.get_parameter(Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64")
    name = ctx.unique_name("sim2real-pcs-lt")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": image["Parameter"]["Value"], "SecurityGroupIds": [sg_id]},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id), "InvalidLaunchTemplateId.NotFound")
    )
    return lt_id


def _active_node_group(ctx, pcs, cluster_id, request) -> dict:
    """Create the node group, retrying while a new instance profile is not yet visible to PCS."""
    for attempt in range(6):
        try:
            group = pcs.create_compute_node_group(clusterIdentifier=cluster_id, **request)["computeNodeGroup"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 5:
                raise
            time.sleep(2.0 * 2**attempt)
            continue
        group_id = group["id"]
        ctx.on_cleanup(lambda gid=group_id: _delete_node_group(pcs, cluster_id, gid))
        assert group_id.startswith("pcs_"), f"node group id {group_id!r} is not a pcs_ id"
        group = _poll(
            lambda gid=group_id: pcs.get_compute_node_group(
                clusterIdentifier=cluster_id, computeNodeGroupIdentifier=gid
            )["computeNodeGroup"],
            lambda g: g["status"] in ("ACTIVE", "CREATE_FAILED"),
            _budget(ctx, 900.0),
            "node group ACTIVE",
        )
        codes = {e.get("code") for e in group.get("errorInfo") or []}
        if group["status"] == "ACTIVE" or codes != {"IamInstanceProfileNotFound"} or attempt == 5:
            return group
        _delete_node_group(pcs, cluster_id, group_id)
    raise AssertionError("node group creation retries exhausted")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteComputeNodeGroup replayed at once with the same clientToken succeeds with the same empty
    result; once the group is gone, a delete with that token or a fresh one gets ResourceNotFoundException.
    """
    pcs = ctx.client("pcs")
    iam = ctx.client("iam")
    net = ctx.network()
    subnet_id, sg_id = net.subnet_ids[0], net.security_group_id
    name = ctx.unique_name("sim2real-pcs-cngidem").replace("_", "-")[:40]
    created = pcs.create_cluster(
        clusterName=name,
        scheduler={"type": "SLURM", "version": "25.05"},
        size="SMALL",
        networking={"subnetIds": [subnet_id], "securityGroupIds": [sg_id]},
        tags={"sim2real": CHECK},
    )["cluster"]
    cluster_id = created["id"]
    ctx.on_cleanup(lambda: _delete_cluster(pcs, cluster_id))
    assert cluster_id.startswith("pcs_"), f"cluster id {cluster_id!r} is not a pcs_ id"

    profile_arn = _instance_profile(ctx, iam)
    assert profile_arn.split(":")[-1].startswith("instance-profile/aws-pcs/"), f"profile ARN form {profile_arn!r}"
    lt_id = _launch_template(ctx, ctx.client("ec2"), ctx.client("ssm"), sg_id)

    cluster = _poll(
        lambda: pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "CREATE_FAILED"),
        _budget(ctx, 1500.0),
        "cluster ACTIVE",
    )
    assert cluster["status"] == "ACTIVE", f"cluster ended {cluster['status']!r}: {cluster.get('errorInfo')!r}"

    group_name = ctx.unique_name("sim2real-ng").replace("_", "-")[:25]
    group = _active_node_group(ctx, pcs, cluster_id, {
        "computeNodeGroupName": group_name,
        "subnetIds": [subnet_id],
        "customLaunchTemplate": {"id": lt_id, "version": "1"},
        "iamInstanceProfileArn": profile_arn,
        "scalingConfiguration": {"minInstanceCount": 0, "maxInstanceCount": 0},
        "instanceConfigs": [{"instanceType": "c5.large"}],
        "tags": {"sim2real": CHECK},
    })
    assert group["status"] == "ACTIVE", f"node group ended {group['status']!r}: {group.get('errorInfo')!r}"
    group_id = group["id"]

    def delete(token):
        resp = pcs.delete_compute_node_group(
            clusterIdentifier=cluster_id, computeNodeGroupIdentifier=group_id, clientToken=token
        )
        return {k: v for k, v in resp.items() if k != "ResponseMetadata"}

    token = str(uuid.uuid4())
    first = delete(token)
    assert first == {}, f"the first delete returned {first!r}"
    replay = delete(token)
    assert replay == first, f"the replayed delete returned {replay!r}, the first {first!r}"

    _poll(lambda: _node_group_or_none(pcs, cluster_id, group_id), lambda g: g is None, _budget(ctx, 900.0),
          "node group gone")
    listed = [g["id"] for page in pcs.get_paginator("list_compute_node_groups").paginate(clusterIdentifier=cluster_id)
              for g in page["computeNodeGroups"] if g["status"] != "DELETED"]
    assert group_id not in listed, f"the deleted node group is still listed among {len(listed)} groups"

    gone = "AWS PCS couldn't find the compute node group you specified."
    for label, again in (("the original token", token), ("a fresh token", str(uuid.uuid4()))):
        try:
            resp = delete(again)
            raise AssertionError(f"a delete of the gone node group with {label} succeeded: {resp!r}")
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert got == ("ResourceNotFoundException", gone), f"a delete of the gone node group with {label} gave {got!r}"

    pcs.delete_cluster(clusterIdentifier=cluster_id)
    _poll(lambda: _cluster_or_none(pcs, cluster_id), lambda c: c is None, _budget(ctx, 1200.0), "cluster deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
