"""create-cluster-reusing-a-live-cluster-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-reusing-a-live-cluster-name-rejected"
GROUP = "cluster-identity"
SERVICES = ["memorydb"]

_NODE_TYPE = "db.t4g.small"
_FIRST_DESCRIPTION = "sim2real first holder of the name"
_SECOND_DESCRIPTION = "sim2real refused second holder"


def _left(ctx, reserve: float) -> float:
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return max(30.0, left - reserve)


def _wait(probe, done, budget_s: float, what: str):
    """Poll ``probe`` until ``done`` holds; raise naming the last answer when the budget ends."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} within {budget_s:.0f}s; last answer {last!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return _code(exc), exc.response.get("Error", {}).get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _clusters(mdb, name: str, details: bool = False) -> list[dict]:
    try:
        return mdb.describe_clusters(ClusterName=name, ShowShardDetails=details)["Clusters"]
    except ClientError as exc:
        if _code(exc) == "ClusterNotFoundFault":
            return []
        raise


def _retire_cluster(ctx, mdb, name: str) -> None:
    """Delete the cluster once it can be deleted and wait until MemoryDB reports it gone."""
    found = _clusters(mdb, name)
    if not found:
        return
    if found[0]["Status"] != "deleting":
        if found[0]["Status"] != "available":
            found = _wait(lambda: _clusters(mdb, name),
                          lambda c: not c or c[0]["Status"] in ("available", "deleting"),
                          _left(ctx, 60), f"cluster {name} never settled before its delete")
        if found and found[0]["Status"] == "available":
            try:
                mdb.delete_cluster(ClusterName=name)
            except ClientError as exc:
                if _code(exc) != "ClusterNotFoundFault":
                    raise
    _wait(lambda: _clusters(mdb, name), lambda c: not c, _left(ctx, 30),
          f"cluster {name} was still listed after its delete")


def _drop(mdb, name: str) -> None:
    try:
        mdb.delete_subnet_group(SubnetGroupName=name)
    except ClientError as exc:
        if _code(exc) != "SubnetGroupNotFoundFault":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster naming an existing cluster is refused with ClusterAlreadyExistsFault right after
    the first create and once it is available, and the first keeps its node type, ACL, TLS, subnet
    group, shards, replicas and description; deleted, it answers ClusterNotFoundFault."""
    mdb = ctx.client("memorydb")
    net = ctx.network()
    name = ctx.unique_name("sim2real-mdbdup-")
    res_tags = [{"Key": "sim2real", "Value": CHECK}]

    mdb.create_subnet_group(SubnetGroupName=name, Description="sim2real duplicate cluster name",
                            SubnetIds=net.subnet_ids, Tags=res_tags)
    ctx.on_cleanup(lambda n=name: _drop(mdb, n))
    request = {
        "ClusterName": name, "NodeType": _NODE_TYPE, "NumShards": 1, "NumReplicasPerShard": 0,
        "ACLName": "open-access", "SubnetGroupName": name,
        "SecurityGroupIds": [net.security_group_id], "TLSEnabled": True,
        "SnapshotRetentionLimit": 0, "Tags": res_tags,
    }
    ctx.on_cleanup(lambda n=name: _retire_cluster(ctx, mdb, n))
    first = mdb.create_cluster(Description=_FIRST_DESCRIPTION, **request)["Cluster"]
    assert re.fullmatch(
        rf"arn:[^:]+:memorydb:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(name)}",
        first["ARN"]), f"the new cluster's ARN has an unexpected form: {first['ARN']!r}"
    assert first["Status"] in ("creating", "available"), (
        f"the new cluster answered as {first['Status']!r}")

    right_after = _refusal(
        lambda: mdb.create_cluster(Description=_SECOND_DESCRIPTION, **request))
    ready = _wait(lambda: _clusters(mdb, name),
                  lambda c: len(c) == 1 and c[0]["Status"] not in ("creating", "updating"),
                  _left(ctx, 600), f"cluster {name} never left creating")
    once_available = _refusal(
        lambda: mdb.create_cluster(Description=_SECOND_DESCRIPTION, **request))
    after = _clusters(mdb, name, details=True)

    refused = ("ClusterAlreadyExistsFault", "Cluster with specified name already exists.")
    assert right_after == refused, f"a create reusing a just-created cluster's name gave {right_after!r}"
    assert once_available == refused, f"a create reusing an available cluster's name gave {once_available!r}"
    held = [(c["Name"], c["Status"], c["Description"], c["NodeType"], c["ACLName"], c["TLSEnabled"],
             c["SubnetGroupName"], c["NumberOfShards"], [s["NumberOfNodes"] for s in c["Shards"]])
            for c in after]
    expected = [(name, "available", _FIRST_DESCRIPTION, _NODE_TYPE, "open-access", True, name, 1, [1])]
    assert held == expected, (
        f"after the refused creates DescribeClusters held {held!r}; the first cluster read "
        f"{ready[0]['Status']!r} when it settled"
    )

    mdb.delete_cluster(ClusterName=name)
    _wait(lambda: _clusters(mdb, name), lambda c: not c, _left(ctx, 60),
          f"cluster {name} was still listed after its delete")
    gone = _refusal(lambda: mdb.describe_clusters(ClusterName=name))
    assert gone == ("ClusterNotFoundFault", f"Cluster {name} not found."), (
        f"DescribeClusters on the deleted cluster gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
