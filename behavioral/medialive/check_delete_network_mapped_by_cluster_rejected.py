"""delete-network-mapped-by-cluster-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-network-mapped-by-cluster-rejected"
GROUP = "dependency"
SERVICES = ["medialive"]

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


def _wait(ctx, read, done, what: str):
    """Poll ``read`` every 2 s until ``done``; raise quoting the last value at the deadline."""
    deadline = time.monotonic() + max(60.0, min(300.0, ctx.time_left() - 120.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; last read {value!r}")
        time.sleep(2)


def _lifecycle_state(describe) -> str:
    """The resource's State, with a not-found read counted as DELETED."""
    try:
        return describe()["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "DELETED"
        raise


def _remove_network(ctx, ml, network_id: str) -> None:
    _teardown(lambda: ml.delete_network(NetworkId=network_id), "NotFoundException")()
    _wait(ctx, lambda: _lifecycle_state(lambda: ml.describe_network(NetworkId=network_id)),
          lambda s: s == "DELETED", f"network {network_id} did not reach DELETED")


def _remove_cluster(ctx, ml, cluster_id: str) -> None:
    _teardown(lambda: ml.delete_cluster(ClusterId=cluster_id), "NotFoundException")()
    _wait(ctx, lambda: _lifecycle_state(lambda: ml.describe_cluster(ClusterId=cluster_id)),
          lambda s: s == "DELETED", f"cluster {cluster_id} did not reach DELETED")


def _error(fn) -> tuple:
    """The ``(code, message, http status)`` ``fn`` is refused with; success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message"),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _network(ctx, ml, cidr: str) -> str:
    made = ml.create_network(
        Name=ctx.unique_name("sim2real-behav-mldn-net-"), RequestId=str(uuid.uuid4()),
        IpPools=[{"Cidr": cidr}], Tags={"sim2real": CHECK},
    )
    network_id = made["Id"]
    ctx.on_cleanup(lambda nid=network_id: _remove_network(ctx, ml, nid))
    assert network_id.isdigit() and made["State"] == "IDLE", (
        f"CreateNetwork answered Id {network_id!r} State {made['State']!r}"
    )
    return network_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteNetwork on a network a cluster's interface mapping names is refused with 409 and
    the network stays; an unmapped twin deletes, and the same call succeeds once the cluster is gone.
    """
    ml = ctx.client("medialive")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-behav-mldn-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    mapped = _network(ctx, ml, "192.0.2.0/27")
    twin = _network(ctx, ml, "192.0.2.64/27")

    settings = {"DefaultRoute": "media",
                "InterfaceMappings": [{"LogicalInterfaceName": "media", "NetworkId": mapped}]}
    cluster = ml.create_cluster(
        ClusterType="ON_PREMISES", InstanceRoleArn=role_arn,
        Name=ctx.unique_name("sim2real-behav-mldn-"), NetworkSettings=settings,
        RequestId=str(uuid.uuid4()), Tags={"sim2real": CHECK},
    )
    cluster_id = cluster["Id"]
    ctx.on_cleanup(lambda cid=cluster_id: _remove_cluster(ctx, ml, cid))
    assert cluster_id.isdigit(), f"CreateCluster Id {cluster_id!r} is not a numeric id"
    _wait(ctx, lambda: ml.describe_cluster(ClusterId=cluster_id)["State"],
          lambda s: s == "ACTIVE", "cluster did not reach ACTIVE")

    ml.delete_network(NetworkId=twin)
    _wait(ctx, lambda: _lifecycle_state(lambda: ml.describe_network(NetworkId=twin)),
          lambda s: s == "DELETED", "the unmapped twin network did not reach DELETED")

    got = _error(lambda: ml.delete_network(NetworkId=mapped))
    assert got == ("ConflictException",
                   "network cannot be deleted because it is still in use", 409), (
        f"deleting the mapped network answered {got!r}"
    )
    kept = ml.describe_network(NetworkId=mapped)
    assert (kept["State"], kept["IpPools"]) == ("IDLE", [{"Cidr": "192.0.2.0/27"}]), (
        f"the refused network reads {kept['State']!r} {kept['IpPools']!r}"
    )
    holder = ml.describe_cluster(ClusterId=cluster_id)
    assert (holder["State"], holder["NetworkSettings"]) == ("ACTIVE", settings), (
        f"the cluster after the refusal reads {holder['State']!r} {holder['NetworkSettings']!r}"
    )

    ml.delete_cluster(ClusterId=cluster_id)
    _wait(ctx, lambda: _lifecycle_state(lambda: ml.describe_cluster(ClusterId=cluster_id)),
          lambda s: s == "DELETED", "cluster did not reach DELETED")
    # A cluster that reads DELETED holds no network, so the identical delete is accepted at once.
    ml.delete_network(NetworkId=mapped)
    _wait(ctx, lambda: _lifecycle_state(lambda: ml.describe_network(NetworkId=mapped)),
          lambda s: s == "DELETED", "the released network did not reach DELETED")
    gone = ml.describe_network(NetworkId=mapped)
    got = (gone["Id"], gone["State"], gone["IpPools"], gone["AssociatedClusterIds"])
    assert got == (mapped, "DELETED", [{"Cidr": "192.0.2.0/27"}], []), (
        f"the released network reads State {got[1]!r} IpPools {got[2]!r} clusters {got[3]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
