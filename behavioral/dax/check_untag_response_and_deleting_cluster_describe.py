"""untag-response-and-deleting-cluster-describe."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-response-and-deleting-cluster-describe"
GROUP = "cluster-lifecycle"
SERVICES = ["dax"]

_NODE_TYPE = "dax.t3.small"
_AVAILABLE_BUDGET_S = 1200.0
_GONE_BUDGET_S = 1200.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _make_role(ctx, iam) -> str:
    """A role DAX can assume, allowed only reads on a table name this run owns."""
    name = ctx.unique_name("sim2real-daxut-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "dax.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    table_arn = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{name}"
    reads = {"Version": "2012-10-17",
             "Statement": [{"Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:Query"],
                            "Resource": table_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="reads", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="reads"), "NoSuchEntity"))
    return arn


def _describe(dax, name):
    """The cluster's description, or None once DescribeClusters answers ClusterNotFoundFault."""
    try:
        clusters = dax.describe_clusters(ClusterNames=[name])["Clusters"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFoundFault":
            return None
        raise
    assert len(clusters) == 1, f"DescribeClusters for one name returned {len(clusters)} clusters"
    return clusters[0]


def _delete_and_wait(dax, name, budget_s):
    """Delete the cluster once it leaves a state DeleteCluster refuses, and wait until it is gone."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    view = _describe(dax, name)
    while view is not None:
        if view["Status"] == "available":
            dax.delete_cluster(ClusterName=name)
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} still {view['Status']!r} after {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)
        view = _describe(dax, name)


def _poll(read, done, budget_s):
    """Read until ``done(value)``, backing off from 2 s to 30 s; the last value on timeout raises."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)


def _create_cluster(dax, **kwargs):
    """CreateCluster, retried while a new role is not yet assumable by DAX."""
    delay = 2.0
    for attempt in range(10):
        try:
            return dax.create_cluster(**kwargs)["Cluster"]
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                    or "role" not in msg.lower() or attempt == 9):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("unreachable")


def _events(dax, since, **scope):
    """Every event since ``since`` for ``scope``, as (SourceName, SourceType, Message, Date)."""
    found = set()
    token = None
    while True:
        page = dax.describe_events(StartTime=since, MaxResults=100, **scope,
                                   **({"NextToken": token} if token else {}))
        found.update((e.get("SourceName"), e.get("SourceType"), e.get("Message"), e.get("Date"))
                     for e in page["Events"])
        token = page.get("NextToken")
        if not token:
            return found


def _tag_map(dax, arn):
    return {t["Key"]: t["Value"] for t in dax.list_tags(ResourceName=arn)["Tags"]}


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UntagResource answers with the tags left on the cluster, a deleting cluster
    describes without node detail, and DescribeEvents with no SourceName lists its events.
    """
    dax = ctx.client("dax")
    iam = ctx.client("iam")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    role_arn = _make_role(ctx, iam)

    group = ctx.unique_name("sim2real-daxut-sng-")
    dax.create_subnet_group(SubnetGroupName=group, SubnetIds=list(ctx.network().subnet_ids))
    ctx.on_cleanup(_teardown(lambda g=group: dax.delete_subnet_group(SubnetGroupName=g),
                             "SubnetGroupNotFoundFault"))

    # DAX cluster names are at most 20 characters.
    name = ctx.unique_name("sim2real-")[:20]
    initial = {"sim2real": CHECK, "stage": "alpha", "owner": "cache-team", "tier": "gold"}
    cluster = _create_cluster(
        dax, ClusterName=name, NodeType=_NODE_TYPE, ReplicationFactor=1, IamRoleArn=role_arn,
        SubnetGroupName=group, Tags=[{"Key": k, "Value": v} for k, v in initial.items()],
    )
    ctx.on_cleanup(lambda n=name: _delete_and_wait(dax, n, _cap(ctx, _GONE_BUDGET_S)))
    arn = cluster["ClusterArn"]

    current = _poll(lambda: _describe(dax, name),
                    lambda c: c is not None and c["Status"] == "available",
                    _cap(ctx, _AVAILABLE_BUDGET_S))
    nodes = current.get("Nodes") or []
    assert len(nodes) == 1 and nodes[0].get("Endpoint", {}).get("Address"), (
        f"an available one-node cluster should list its node with an endpoint, got {nodes!r}"
    )
    created_tags = _poll(lambda: _tag_map(dax, arn), lambda t: t == initial, 60.0)
    assert created_tags == initial, f"create-time tags read back as {created_tags!r}"

    removed = dax.untag_resource(ResourceName=arn, TagKeys=["stage", "tier"])["Tags"]
    remaining = {"sim2real": CHECK, "owner": "cache-team"}
    answered = {t["Key"]: t.get("Value") for t in removed}
    # The response lists the tags still attached, not the keys removed.
    assert answered == remaining, f"UntagResource of stage and tier answered Tags {answered!r}"
    after = _poll(lambda: _tag_map(dax, arn), lambda t: "stage" not in t and "tier" not in t, 60.0)
    assert after == remaining, f"after untagging stage and tier ListTags returned {after!r}"

    deleting = dax.delete_cluster(ClusterName=name)["Cluster"]
    assert deleting["Status"] == "deleting", (
        f"DeleteCluster answered status {deleting['Status']!r}, expected 'deleting'"
    )
    # Removing a cluster's node takes minutes, so the read straight after DeleteCluster is deleting.
    first = _describe(dax, name)
    assert first is not None and first["Status"] == "deleting", (
        f"DescribeClusters straight after DeleteCluster returned {first!r}, expected a deleting cluster"
    )
    deleting_views = [first]

    def gone_or_record(view):
        if view is not None and view["Status"] == "deleting":
            deleting_views.append(view)
        return view is None

    _poll(lambda: _describe(dax, name), gone_or_record, _cap(ctx, _GONE_BUDGET_S))
    for view in deleting_views:
        assert view["ClusterName"] == name and view["ClusterArn"] == arn, (
            f"a deleting cluster described as {view.get('ClusterName')!r}"
        )
        assert not view.get("Nodes"), (
            f"a deleting cluster still listed node-level detail: {view.get('Nodes')!r}"
        )

    # Unscoped DescribeEvents includes this cluster's events; naming another source excludes them.
    # A SourceName is accepted only together with its SourceType.
    unscoped = _poll(lambda: _events(dax, since),
                     lambda evs: any(e[0] == name for e in evs), _cap(ctx, 300.0))
    own = {e for e in unscoped if e[0] == name}
    assert {e[1] for e in own} == {"CLUSTER"}, f"the cluster's events had types {own!r}"
    scoped = _events(dax, since, SourceName=name, SourceType="CLUSTER")
    assert own <= scoped, f"events listed unscoped but not under SourceName: {sorted(own - scoped, key=str)!r}"
    assert {e[0] for e in scoped} == {name}, (
        f"DescribeEvents naming the cluster returned sources {sorted({str(e[0]) for e in scoped})!r}"
    )
    other = _events(dax, since, SourceName=group, SourceType="SUBNET_GROUP")
    assert not any(e[0] == name for e in other), (
        f"DescribeEvents naming the subnet group returned the cluster's events: {sorted(other, key=str)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
