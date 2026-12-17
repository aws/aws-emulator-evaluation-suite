"""list-nodes-of-a-cluster-never-created-answers-an-empty-page."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-nodes-of-a-cluster-never-created-answers-an-empty-page"
GROUP = "anywhere-nodes"
SERVICES = ["medialive"]

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "medialive.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_IFACE = "uplink0"
_MAPPING = [{"LogicalInterfaceName": _IFACE, "NetworkInterfaceMode": "NAT",
             "PhysicalInterfaceName": "ens5"}]


def _wait_budget(ctx, cap_s: float) -> float:
    """Seconds a wait may take: the runner's remaining time less a margin, floored at 30 s."""
    left = ctx.time_left()
    return max(30.0, min(cap_s, (cap_s if left is None else left) - 30.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_state(read, wanted: set, budget_s: float) -> dict:
    """Poll ``read()`` until its State is in ``wanted``; raise naming the last State otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got["State"] in wanted:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"State {got['State']!r} not in {sorted(wanted)} "
                                 f"after {budget_s:.0f}s")
        time.sleep(2)


def _shaped(kind: str, created: dict) -> None:
    """A create's Id, asserted numeric and the resource-id portion of its ``kind`` ARN."""
    rid, arn = created["Id"], created["Arn"]
    pattern = rf"arn:aws[a-z-]*:medialive:[a-z0-9-]+:\d{{12}}:{kind}:{re.escape(rid)}"
    assert rid.isdigit() and re.fullmatch(pattern, arn), (
        f"{kind} Id/Arn {rid!r}/{arn!r}, expected a numeric Id ending an ARN like {pattern!r}"
    )


def _converge(read, want, budget_s: float, what: str):
    """Poll ``read()`` until it equals ``want``; raise naming the last value after ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} read {got!r}, expected {want!r} within {budget_s:.0f}s")
        time.sleep(2)


def _cluster(ctx, iam, ml, cidr: str) -> dict:
    """A node-less ON_PREMISES cluster on its own network, with an instance role it owns."""
    role = ctx.unique_name("sim2real-mlanode-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUME,
                               Tags=[{"Key": "sim2real", "Value": role}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    network = ml.create_network(Name=ctx.unique_name("sim2real-mlanode-net-"),
                                IpPools=[{"Cidr": cidr}], RequestId=str(uuid.uuid4()),
                                Tags={"sim2real": role})
    network_id = network["Id"]

    def drop_network() -> None:
        ml.delete_network(NetworkId=network_id)
        _until_state(lambda: ml.describe_network(NetworkId=network_id), {"DELETED"},
                     _wait_budget(ctx, 180.0))

    ctx.on_cleanup(_teardown(drop_network, "NotFoundException"))
    _shaped("network", network)
    _until_state(lambda: ml.describe_network(NetworkId=network_id), {"IDLE", "ACTIVE"},
                 _wait_budget(ctx, 180.0))

    settings = {"DefaultRoute": _IFACE,
                "InterfaceMappings": [{"LogicalInterfaceName": _IFACE, "NetworkId": network_id}]}
    for attempt in range(6):
        try:
            cluster = ml.create_cluster(Name=ctx.unique_name("sim2real-mlanode-cl-"),
                                        ClusterType="ON_PREMISES", InstanceRoleArn=role_arn,
                                        NetworkSettings=settings, RequestId=str(uuid.uuid4()),
                                        Tags={"sim2real": role})
            break
        except ClientError as exc:
            # A just-created role can take a few seconds to become assumable by the service.
            if exc.response["Error"]["Code"] != "UnprocessableEntityException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    cluster_id = cluster["Id"]

    def drop_cluster() -> None:
        ml.delete_cluster(ClusterId=cluster_id)
        _until_state(lambda: ml.describe_cluster(ClusterId=cluster_id), {"DELETED"},
                     _wait_budget(ctx, 180.0))

    ctx.on_cleanup(_teardown(drop_cluster, "NotFoundException"), holds_earlier=True)
    _shaped("cluster", cluster)
    return _until_state(lambda: ml.describe_cluster(ClusterId=cluster_id), {"ACTIVE"},
                        _wait_budget(ctx, 240.0))


def _nodes(ml, cluster_id: str) -> list:
    """Every node ListNodes returns for the cluster, across pages."""
    pages = ml.get_paginator("list_nodes").paginate(ClusterId=cluster_id)
    return [n for page in pages for n in page["Nodes"]]


def _refusal(fn) -> tuple:
    """(HTTP status, code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _node(ctx, ml, cluster_id: str) -> dict:
    """One node in the cluster, deleted and waited out to DEREGISTERED at the end."""
    name = ctx.unique_name("sim2real-mlanode-")
    created = ml.create_node(ClusterId=cluster_id, Name=name, Role="ACTIVE",
                             NodeInterfaceMappings=_MAPPING, RequestId=str(uuid.uuid4()),
                             Tags={"sim2real": name})
    node_id = created["Id"]

    def drop_node() -> None:
        ml.delete_node(ClusterId=cluster_id, NodeId=node_id)
        _until_state(lambda: ml.describe_node(ClusterId=cluster_id, NodeId=node_id),
                     {"DEREGISTERED"}, _wait_budget(ctx, 180.0))

    ctx.on_cleanup(_teardown(drop_node, "NotFoundException"), holds_earlier=True)
    assert node_id.isdigit(), f"CreateNode Id {node_id!r} is not a numeric id"
    assert created["Name"] == name, f"CreateNode Name {created['Name']!r}, expected {name!r}"
    return created


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListNodes of a cluster id never created answers 200 with no nodes, though DescribeCluster and
    CreateNode refuse that id with 404, while ListNodes of the caller's own cluster lists its node.
    """
    iam = ctx.client("iam")
    ml = ctx.client("medialive")
    cluster = _cluster(ctx, iam, ml, "172.20.5.0/24")
    cluster_id = cluster["Id"]
    node = _node(ctx, ml, cluster_id)

    _converge(lambda: [(n["Id"], n["ClusterId"]) for n in _nodes(ml, cluster_id)],
              [(node["Id"], cluster_id)], _wait_budget(ctx, 60.0), "ListNodes of the own cluster")

    missing = "0000000"
    page = ml.list_nodes(ClusterId=missing)
    got = (page["ResponseMetadata"]["HTTPStatusCode"], page["Nodes"], page.get("NextToken", ""))
    assert got == (200, [], ""), f"ListNodes of a cluster never created answered {got!r}"

    missing_arn = cluster["Arn"].rsplit(":", 1)[0] + f":{missing}"
    want = (404, "NotFoundException", f"Cluster {missing_arn} not found")
    got = _refusal(lambda: ml.describe_cluster(ClusterId=missing))
    assert got == want, f"DescribeCluster of a cluster never created answered {got!r}"
    got = _refusal(lambda: ml.create_node(ClusterId=missing, Role="ACTIVE",
                                          Name=ctx.unique_name("sim2real-mlanode-orphan-"),
                                          RequestId=str(uuid.uuid4())))
    assert got == want, f"CreateNode in a cluster never created answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
