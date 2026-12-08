"""delete-network-rejected-while-a-cluster-references-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-network-rejected-while-a-cluster-references-it"
GROUP = "dependency"
SERVICES = ["medialive"]

_TAGS = {"sim2real": "network-in-use"}


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _poll(ctx, read, done, what, *, floor_s=30.0, cap_s=300.0):
    """Read until ``done(value)`` holds, within the check's remaining time; raise on timeout."""
    deadline = time.monotonic() + max(floor_s, min(cap_s, ctx.time_left() - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle; last read {value!r}")
        time.sleep(2.0)


def _cluster_state(ml, cluster_id):
    try:
        return ml.describe_cluster(ClusterId=cluster_id)["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "NOT_FOUND"
        raise


def _delete_cluster(ctx, ml, cluster_id):
    """Delete the cluster and wait until it reads deleted or not found."""
    try:
        ml.delete_cluster(ClusterId=cluster_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    _poll(ctx, lambda: _cluster_state(ml, cluster_id), lambda s: s in ("DELETED", "NOT_FOUND"),
          f"cluster deletion ({cluster_id!r})")


def _delete_network(ml, network_id):
    try:
        ml.delete_network(NetworkId=network_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _delete_role(iam, name):
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_cluster(ml, name, role_arn, network_id):
    """CreateCluster, retrying only while the new role is not yet visible to MediaLive."""
    for attempt in range(8):
        try:
            return ml.create_cluster(
                Name=name,
                ClusterType="ON_PREMISES",
                InstanceRoleArn=role_arn,
                NetworkSettings={
                    "DefaultRoute": "eth0",
                    "InterfaceMappings": [{"LogicalInterfaceName": "eth0", "NetworkId": network_id}],
                },
                Tags=_TAGS,
            )
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "").lower()
            if attempt == 7 or "role" not in msg:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 15.0))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteNetwork is refused while a cluster's interface mapping names the network, which
    leaves it IDLE with its pools; once the cluster is deleted the same delete succeeds.
    """
    ml = ctx.client("medialive")
    iam = ctx.client("iam")

    net = ml.create_network(
        Name=ctx.unique_name("sim2real-behav-mlnet-"),
        IpPools=[{"Cidr": "198.51.100.16/28"}],
        Routes=[{"Cidr": "203.0.113.0/24", "Gateway": "198.51.100.17"}],
        Tags=_TAGS,
    )
    network_id = net["Id"]
    ctx.on_cleanup(lambda nid=network_id: _delete_network(ml, nid))
    assert network_id.isdigit(), f"network id {network_id!r} is not numeric"
    assert net["Arn"] == f"arn:aws:medialive:{ctx.region}:{ctx.account}:network:{network_id}", (
        f"network ARN {net['Arn']!r} does not name this account, region and id"
    )

    role_name = ctx.unique_name("sim2real-behav-mlnode-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "medialive.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "network-in-use"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda rn=role_name: _delete_role(iam, rn))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", (
        f"role ARN {role_arn!r} does not name this account and role"
    )

    cluster = _create_cluster(ml, ctx.unique_name("sim2real-behav-mlcl-"), role_arn, network_id)
    cluster_id = cluster["Id"]
    ctx.on_cleanup(lambda cid=cluster_id: _delete_cluster(ctx, ml, cid))
    assert cluster_id.isdigit(), f"cluster id {cluster_id!r} is not numeric"
    assert cluster["NetworkSettings"]["InterfaceMappings"] == [
        {"LogicalInterfaceName": "eth0", "NetworkId": network_id}
    ], f"cluster interface mappings came back as {cluster['NetworkSettings']!r}"
    _poll(ctx, lambda: _cluster_state(ml, cluster_id), lambda s: s == "ACTIVE",
          "cluster creation")

    got = _refusal(lambda: ml.delete_network(NetworkId=network_id))
    assert got == ("ConflictException", "network cannot be deleted because it is still in use"), (
        f"deleting a network a cluster references gave {got!r}"
    )

    after = ml.describe_network(NetworkId=network_id)
    assert after["State"] == "IDLE", f"the refused delete left the network {after['State']!r}"
    assert after["IpPools"] == [{"Cidr": "198.51.100.16/28"}], (
        f"network IP pools changed to {after['IpPools']!r}"
    )

    _delete_cluster(ctx, ml, cluster_id)
    deleted = ml.delete_network(NetworkId=network_id)
    assert deleted["Id"] == network_id and deleted["State"] in ("DELETING", "DELETED"), (
        f"DeleteNetwork after the cluster was gone answered id/state "
        f"{deleted.get('Id')!r}/{deleted.get('State')!r}"
    )
    final = _poll(ctx, lambda: ml.describe_network(NetworkId=network_id),
                  lambda n: n["State"] == "DELETED", "network deletion")
    assert final["Name"] == net["Name"], f"deleted network reads name {final['Name']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
