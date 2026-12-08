"""deploy-memorydb-cluster-reads-back-through-describe-clusters-then-stack-delete-removes-it."""
from __future__ import annotations

import json
import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-memorydb-cluster-reads-back-through-describe-clusters-then-stack-delete-removes-it"
GROUP = "deploy"
SERVICES = ["cloudformation", "memorydb"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 1500.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_NODE_TYPE = "db.t4g.small"
_PORT = 6390
_WINDOW = "sun:23:00-mon:01:30"
_PROVISION_S = 1500.0  # a single-node cluster provisions in well under this


def _settle(cf, stack_id, terminal, timeout_s):
    """Poll DescribeStacks from 2 s, doubling to 30 s, until a status in ``terminal``; return it.

    A cluster takes minutes, so the backoff keeps the poll to a few dozen reads.
    """
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {timeout_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _secret(n=28):
    pool = string.ascii_letters + string.digits
    return "".join(secrets.choice(pool) for _ in range(n))


def _doc(names, description):
    """A private two-subnet network, a valkey user and ACL, and one single-node TLS cluster."""
    tag = lambda v: [{"Key": "Name", "Value": v}]  # noqa: E731
    res = {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {
            "CidrBlock": "10.71.0.0/16", "Tags": tag(names["stack"])}},
        "SubnetOne": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.71.10.0/24",
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
            "Tags": tag(names["stack"])}},
        "SubnetTwo": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.71.20.0/24",
            "AvailabilityZone": {"Fn::Select": [1, {"Fn::GetAZs": ""}]},
            "Tags": tag(names["stack"])}},
        # No ingress at all: nothing reaches the cluster, which this check never dials.
        "Guard": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "sim2real memorydb cluster, no ingress",
            "VpcId": {"Ref": "Net"}, "Tags": tag(names["stack"])}},
        "Subnets": {"Type": "AWS::MemoryDB::SubnetGroup", "Properties": {
            "SubnetGroupName": names["subnets"],
            "SubnetIds": [{"Ref": "SubnetOne"}, {"Ref": "SubnetTwo"}]}},
        "Operator": {"Type": "AWS::MemoryDB::User", "Properties": {
            "UserName": names["user"], "AccessString": "on ~app:* +@read",
            "AuthenticationMode": {"Type": "password", "Passwords": [{"Ref": "OperatorSecret"}]}}},
        "Access": {"Type": "AWS::MemoryDB::ACL", "Properties": {
            "ACLName": names["acl"], "UserNames": [{"Ref": "Operator"}]}},
        "Cluster": {"Type": "AWS::MemoryDB::Cluster", "Properties": {
            "ClusterName": names["cluster"],
            "Description": description,
            "NodeType": _NODE_TYPE,
            "Engine": "valkey",
            "NumShards": 1,
            "NumReplicasPerShard": 0,
            "ACLName": {"Ref": "Access"},
            "SubnetGroupName": {"Ref": "Subnets"},
            "SecurityGroupIds": [{"Fn::GetAtt": ["Guard", "GroupId"]}],
            "TLSEnabled": True,
            "Port": _PORT,
            "MaintenanceWindow": _WINDOW,
            "SnapshotRetentionLimit": 0,
            "Tags": [{"Key": "sim2real-role", "Value": "cfn-cluster"}],
        }},
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"OperatorSecret": {"Type": "String", "NoEcho": True}},
        "Resources": res,
        "Outputs": {
            "Name": {"Value": {"Ref": "Cluster"}},
            "Arn": {"Value": {"Fn::GetAtt": ["Cluster", "ARN"]}},
            "Address": {"Value": {"Fn::GetAtt": ["Cluster", "ClusterEndpoint.Address"]}},
            "GuardId": {"Value": {"Fn::GetAtt": ["Guard", "GroupId"]}},
        },
    })


def _listed(md, name):
    return [c for c in paginate(md, "describe_clusters", "Clusters") if c["Name"] == name]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation MemoryDB cluster is the cluster DescribeClusters lists, with the template's
    settings, Ref, ARN and endpoint; an in-place update keeps the same cluster, and deleting the
    stack leaves DescribeClusters answering ClusterNotFound for its name.
    """
    cf = ctx.client("cloudformation")
    md = ctx.client("memorydb")
    names = {
        "stack": ctx.unique_name("sim2real-cfnmdbc-"),
        "cluster": ctx.unique_name("sim2real-mdbc-"),
        "subnets": ctx.unique_name("sim2real-mdbc-sn-"),
        "user": ctx.unique_name("sim2real-mdbc-u-"),
        "acl": ctx.unique_name("sim2real-mdbc-a-"),
    }
    cluster = names["cluster"]
    params = [{"ParameterKey": "OperatorSecret", "ParameterValue": _secret()}]

    stack_id = create_stack(ctx, cf, names["stack"], _doc(names, "first description"),
                            Parameters=params)
    status = _settle(cf, stack_id, _TERMINAL, _PROVISION_S)
    assert status == "CREATE_COMPLETE", (
        f"cluster stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    # The endpoint host carries the cluster's name as a label, then the service and Region labels.
    host = re.compile(
        rf"(?:[a-z0-9-]+\.)*{re.escape(cluster)}\.(?:[a-z0-9-]+\.)*"
        rf"memorydb\.{re.escape(ctx.region)}(?:\.[a-z0-9-]+)+"
    )
    assert host.fullmatch(out["Address"]), (
        f"GetAtt ClusterEndpoint.Address {out['Address']!r} lacks the label {cluster!r}"
        f" followed by memorydb.{ctx.region}"
    )
    partition = stack_id.split(":")[1]
    want_arn = f"arn:{partition}:memorydb:{ctx.region}:{ctx.account}:cluster/{cluster}"

    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Cluster"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert (out["Name"], physical) == (cluster, cluster), (
        f"Ref {out['Name']!r} and physical id {physical!r}, expected the name {cluster!r}"
    )

    # The Ref names a cluster the unfiltered, paginated listing holds, not only a keyed read.
    rows = _listed(md, cluster)
    assert len(rows) == 1, f"DescribeClusters lists {len(rows)} clusters named {cluster!r}"
    got = rows[0]
    assert (out["Arn"], got["ARN"]) == (want_arn, want_arn), (
        f"GetAtt ARN {out['Arn']!r} and listed ARN {got['ARN']!r}, expected {want_arn!r}"
    )
    settings = {k: got.get(k) for k in (
        "Status", "Description", "NodeType", "Engine", "NumberOfShards", "ACLName",
        "SubnetGroupName", "TLSEnabled", "MaintenanceWindow", "SnapshotRetentionLimit")}
    want = {
        "Status": "available", "Description": "first description", "NodeType": _NODE_TYPE,
        "Engine": "valkey", "NumberOfShards": 1, "ACLName": names["acl"],
        "SubnetGroupName": names["subnets"], "TLSEnabled": True,
        "MaintenanceWindow": _WINDOW, "SnapshotRetentionLimit": 0,
    }
    assert settings == want, f"cluster settings {settings!r}, expected {want!r}"
    groups = [g["SecurityGroupId"] for g in got["SecurityGroups"]]
    assert groups == [out["GuardId"]], f"security groups {groups!r}, expected the stack's own"
    endpoint = got["ClusterEndpoint"]
    assert endpoint["Port"] == _PORT, f"listed endpoint port {endpoint['Port']!r}, expected {_PORT}"
    assert endpoint["Address"] == out["Address"], "listed endpoint address differs from GetAtt"

    shards = md.describe_clusters(ClusterName=cluster, ShowShardDetails=True)["Clusters"][0]
    nodes = [s["NumberOfNodes"] for s in shards["Shards"]]
    assert nodes == [1], f"nodes per shard {nodes!r}, expected one shard of one node"

    own_tags = {t["Key"]: t["Value"] for t in md.list_tags(ResourceArn=want_arn)["TagList"]
                if not t["Key"].startswith("aws:")}
    assert own_tags == {"sim2real": names["stack"], "sim2real-role": "cfn-cluster"}, (
        f"cluster tags {own_tags!r}"
    )

    # Description updates with no interruption: the same cluster carries the new text.
    cf.update_stack(StackName=stack_id, TemplateBody=_doc(names, "second description"),
                    Parameters=params)
    status = _settle(cf, stack_id, _TERMINAL, 900.0)
    assert status == "UPDATE_COMPLETE", (
        f"description update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    later = md.describe_clusters(ClusterName=cluster)["Clusters"][0]
    moved = (later["ARN"], later["Description"], later["Status"])
    assert moved == (want_arn, "second description", "available"), (
        f"after the update the cluster reads {moved[1:]!r}, same ARN: {moved[0] == want_arn}"
    )

    cf.delete_stack(StackName=stack_id)
    status = _settle(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, _PROVISION_S)
    assert status == "DELETE_COMPLETE", (
        f"stack delete ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    gone = ("ClusterNotFoundFault", f"Cluster {cluster} not found.")
    expect_error(lambda: md.describe_clusters(ClusterName=cluster), *gone)
    left = _listed(md, cluster)
    assert left == [], f"the deleted cluster is still listed: {[c['Status'] for c in left]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
