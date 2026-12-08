"""cluster-remap-releases-previous-network."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-remap-releases-previous-network"
GROUP = "lifecycle"
SERVICES = ["medialive"]

_IN_USE = "network cannot be deleted because it is still in use"
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "ssm.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what: str, floor_s: float = 60.0):
    """Read every 2 s until ``done(result)``; fail quoting the last read when time runs out."""
    deadline = time.monotonic() + max(floor_s, min(300.0, ctx.time_left() - 120.0))
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {got!r}")
        time.sleep(2)


def _state(read) -> str:
    try:
        return read()["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "DELETED"
        raise


def _delete_cluster(ctx, ml, cluster_id: str) -> None:
    _teardown(lambda: ml.delete_cluster(ClusterId=cluster_id), "NotFoundException")()
    _until(ctx, lambda: _state(lambda: ml.describe_cluster(ClusterId=cluster_id)),
           lambda s: s == "DELETED", f"cluster {cluster_id} never reached DELETED")


def _delete_network(ctx, ml, network_id: str) -> None:
    _teardown(lambda: ml.delete_network(NetworkId=network_id), "NotFoundException")()
    _until(ctx, lambda: _state(lambda: ml.describe_network(NetworkId=network_id)),
           lambda s: s == "DELETED", f"network {network_id} never reached DELETED")


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _new_network(ctx, ml, label: str, host_octet: int) -> str:
    net = ml.create_network(
        Name=ctx.unique_name(f"sim2real-behav-mlrm-{label}-"), RequestId=str(uuid.uuid4()),
        IpPools=[{"Cidr": f"203.0.113.{host_octet}/28"}], Tags={"sim2real": CHECK},
    )
    network_id = net["Id"]
    ctx.on_cleanup(lambda nid=network_id: _delete_network(ctx, ml, nid))
    assert network_id.isdigit(), f"CreateNetwork Id {network_id!r} is not a numeric id"
    return network_id


def _mapping(network_id: str) -> dict:
    return {"DefaultRoute": "encode",
            "InterfaceMappings": [{"LogicalInterfaceName": "encode", "NetworkId": network_id}]}


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Remapping a cluster's interface to a second network moves the in-use hold with it: the
    first network, refused while mapped, becomes deletable; the second refuses deletion until the
    cluster is gone.
    """
    ml = ctx.client("medialive")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-behav-mlrm-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    first = _new_network(ctx, ml, "a", 16)
    second = _new_network(ctx, ml, "b", 32)

    name = ctx.unique_name("sim2real-behav-mlrm-")
    created = ml.create_cluster(
        ClusterType="ON_PREMISES", InstanceRoleArn=role_arn, Name=name,
        NetworkSettings=_mapping(first), RequestId=str(uuid.uuid4()), Tags={"sim2real": CHECK},
    )
    cluster_id = created["Id"]
    ctx.on_cleanup(lambda cid=cluster_id: _delete_cluster(ctx, ml, cid))
    want_arn = f"arn:aws:medialive:{ctx.region}:{ctx.account}:cluster:{cluster_id}"
    assert cluster_id.isdigit() and created["Arn"] == want_arn, (
        f"CreateCluster Id/Arn not of the cluster ARN form: {cluster_id!r} {created['Arn']!r}"
    )
    _until(ctx, lambda: ml.describe_cluster(ClusterId=cluster_id)["State"],
           lambda s: s == "ACTIVE", "cluster never reached ACTIVE")

    before = _refusal(lambda: ml.delete_network(NetworkId=first))
    assert before == ("ConflictException", _IN_USE), (
        f"deleting the network the cluster maps before the remap answered {before!r}"
    )
    assert ml.describe_network(NetworkId=first)["State"] == "IDLE", (
        "the first network no longer reads IDLE after its refused delete"
    )

    renamed = f"{name}-moved"
    updated = ml.update_cluster(ClusterId=cluster_id, Name=renamed, NetworkSettings=_mapping(second))
    assert (updated["Name"], updated["NetworkSettings"]) == (renamed, _mapping(second)), (
        f"UpdateCluster answered {updated['Name']!r} {updated['NetworkSettings']!r}"
    )

    read = ml.describe_cluster(ClusterId=cluster_id)
    got = (read["Name"], read["NetworkSettings"], read["InstanceRoleArn"], read["ClusterType"])
    assert got == (renamed, _mapping(second), role_arn, "ON_PREMISES"), (
        f"DescribeCluster after the remap read {got!r}"
    )
    listed = [c for page in ml.get_paginator("list_clusters").paginate()
              for c in page["Clusters"] if c["Id"] == cluster_id]
    assert [(c["Name"], c["NetworkSettings"]) for c in listed] == [(renamed, _mapping(second))], (
        f"ListClusters entries for the cluster: {listed!r}"
    )

    # The remap answered with the second network mapped, so the first is free from that answer on.
    ml.delete_network(NetworkId=first)
    _until(ctx, lambda: _state(lambda: ml.describe_network(NetworkId=first)),
           lambda s: s == "DELETED", "the released first network never reached DELETED")

    refused = _refusal(lambda: ml.delete_network(NetworkId=second))
    assert refused == ("ConflictException", _IN_USE), (
        f"deleting the network the cluster now maps answered {refused!r}"
    )
    held = ml.describe_network(NetworkId=second)
    assert held["State"] == "IDLE", f"the refused network reads State {held['State']!r}"

    ml.delete_cluster(ClusterId=cluster_id)
    _until(ctx, lambda: _state(lambda: ml.describe_cluster(ClusterId=cluster_id)),
           lambda s: s == "DELETED", "cluster never reached DELETED")
    ml.delete_network(NetworkId=second)
    _until(ctx, lambda: _state(lambda: ml.describe_network(NetworkId=second)),
           lambda s: s == "DELETED", "the second network never reached DELETED")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
