"""deploy-sagemaker-cfn-hyperpod-cluster-read-back-tags-updated-then-gone."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-sagemaker-cfn-hyperpod-cluster-read-back-tags-updated-then-gone"
GROUP = "deploy"
SERVICES = ["cloudformation", "sagemaker"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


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


def expect_error_like(fn, code, pattern, undo=None):
    """Assert ``fn()`` raises ``code`` exactly with a message ``pattern`` fully matches."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        code_got, message = err.get("Code"), err.get("Message") or ""
        assert code_got == code, f"expected code {code!r}, got {code_got!r}: {message!r}"
        assert re.fullmatch(pattern, message), f"{code} message {message!r} !~ {pattern!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_CREATE_BUDGET_S = 1500.0  # a HyperPod cluster reports InService only after its nodes provision
_GROUPS = (("head", "Controller", 1), ("compute", "Compute", 0))


def _node_role(cluster):
    """A role HyperPod nodes assume, allowed only this cluster's logs and metrics namespace."""
    return {"Type": "AWS::IAM::Role", "Properties": {
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
            "Action": "sts:AssumeRole"}]},
        "Policies": [{"PolicyName": "hyperpod-node", "PolicyDocument": {
            "Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": ["logs:CreateLogGroup"], "Resource": {"Fn::Sub":
                    f"arn:${{AWS::Partition}}:logs:*:*:log-group:/aws/sagemaker/Clusters/{cluster}/*"}},
                {"Effect": "Allow",
                 "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
                 "Resource": {"Fn::Sub": "arn:${AWS::Partition}:logs:*:*:log-group:"
                              f"/aws/sagemaker/Clusters/{cluster}/*:log-stream:*"}},
                {"Effect": "Allow", "Action": ["cloudwatch:PutMetricData"], "Resource": "*",
                 "Condition": {"StringEquals": {"cloudwatch:namespace": "/aws/sagemaker/Clusters"}}},
                {"Effect": "Allow", "Action": ["ssmmessages:CreateControlChannel",
                 "ssmmessages:CreateDataChannel", "ssmmessages:OpenControlChannel",
                 "ssmmessages:OpenDataChannel"], "Resource": "*"},
            ]}}],
        "Tags": [{"Key": "sim2real-cluster", "Value": cluster}],
    }}


def _template(cluster, label):
    groups = [{
        "InstanceGroupName": name, "InstanceType": "ml.t3.medium", "InstanceCount": count,
        "ExecutionRole": {"Fn::GetAtt": ["NodeRole", "Arn"]}, "SlurmConfig": {"NodeType": kind},
    } for name, kind, count in _GROUPS]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "NodeRole": _node_role(cluster),
            "Cluster": {"Type": "AWS::SageMaker::Cluster", "Properties": {
                "ClusterName": cluster,
                "Orchestrator": {"Slurm": {}},
                "NodeRecovery": "None",
                "InstanceGroups": groups,
                "Tags": [{"Key": "sim2real-cluster", "Value": label}],
            }},
        },
        "Outputs": {
            "ClusterRef": {"Value": {"Ref": "Cluster"}},
            "ClusterArn": {"Value": {"Fn::GetAtt": ["Cluster", "ClusterArn"]}},
            "ClusterStatus": {"Value": {"Fn::GetAtt": ["Cluster", "ClusterStatus"]}},
            "RoleArn": {"Value": {"Fn::GetAtt": ["NodeRole", "Arn"]}},
        },
    })


def _reap_cluster_logs(logs, cluster, *, clean_reads=3, budget_s=120.0):
    """Delete every log group HyperPod opened under this cluster's prefix until reads stay empty."""
    prefix = f"/aws/sagemaker/Clusters/{cluster}/"
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < clean_reads:
        names = [g["logGroupName"] for g in
                 paginate(logs, "describe_log_groups", "logGroups", logGroupNamePrefix=prefix)]
        absent = 0 if names else absent + 1
        for name in names:
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if absent < clean_reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups under {prefix} keep returning: {names!r}")
            time.sleep(2)


def _listed_arns(sm, cluster):
    return [c["ClusterArn"] for c in paginate(sm, "list_clusters", "ClusterSummaries",
                                              NameContains=cluster)
            if c["ClusterName"] == cluster]


def _own_tags(sm, arn):
    pairs = paginate(sm, "list_tags", "Tags", ResourceArn=arn)
    return {t["Key"]: t["Value"] for t in pairs if not t["Key"].startswith("aws:")}


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A stack's HyperPod cluster reads back through SageMaker with its groups, nodes and tags.

    A tag-only update keeps the same cluster; deleting the stack makes it unknown to SageMaker.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sagemaker-cluster.html
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("sagemaker")
    logs = ctx.client("logs")
    stack = ctx.unique_name("sim2real-cfnhp-")
    cluster = ctx.unique_name("sim2real-hp-")

    # Registered first so LIFO runs it after the stack, and the cluster, are gone.
    ctx.on_cleanup(lambda: _reap_cluster_logs(logs, cluster))
    stack_id = create_stack(ctx, cf, stack, _template(cluster, "first"),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_CREATE_BUDGET_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]

    listed = until(lambda: _listed_arns(sm, cluster), bool)
    assert listed == [out["ClusterRef"]], f"ListClusters has {listed!r}, Ref {out['ClusterRef']!r}"
    arn = listed[0]
    shape = rf"arn:{partition}:sagemaker:{re.escape(ctx.region)}:{ctx.account}:cluster/[a-z0-9]{{12}}"
    assert re.fullmatch(shape, arn), f"cluster ARN has an unexpected shape: {len(arn)} chars"
    assert out["ClusterArn"] == arn, "GetAtt ClusterArn differs from the Ref and ListClusters"

    described = sm.describe_cluster(ClusterName=cluster)
    head = {k: described.get(k) for k in ("ClusterArn", "ClusterName", "ClusterStatus",
                                          "NodeRecovery")}
    want = {"ClusterArn": arn, "ClusterName": cluster, "ClusterStatus": "InService",
            "NodeRecovery": "None"}
    assert head == want, f"DescribeCluster {head!r}, expected {want!r}"
    assert out["ClusterStatus"] == "InService", f"GetAtt ClusterStatus {out['ClusterStatus']!r}"
    orchestrator = sorted(described.get("Orchestrator") or {})
    assert orchestrator == ["Slurm"], f"Orchestrator keys {orchestrator!r}"
    groups = sorted(
        (g["InstanceGroupName"], g["InstanceType"], g["ExecutionRole"] == out["RoleArn"],
         g["TargetCount"], g["CurrentCount"], g.get("SlurmConfig", {}).get("NodeType"))
        for g in described["InstanceGroups"]
    )
    want_groups = sorted((n, "ml.t3.medium", True, c, c, k) for n, k, c in _GROUPS)
    assert groups == want_groups, f"instance groups {groups!r}, expected {want_groups!r}"

    nodes = paginate(sm, "list_cluster_nodes", "ClusterNodeSummaries", ClusterName=cluster)
    per_group = sorted((n["InstanceGroupName"], n["InstanceType"]) for n in nodes)
    want_nodes = sorted((n, "ml.t3.medium") for n, _, c in _GROUPS for _ in range(c))
    assert per_group == want_nodes, f"cluster nodes {per_group!r}, expected {want_nodes!r}"

    got_tags = until(lambda: _own_tags(sm, arn), lambda t: "sim2real-cluster" in t)
    assert got_tags == {"sim2real": stack, "sim2real-cluster": "first"}, f"tags {got_tags!r}"

    # Tags update in place: the same cluster ARN carries the new value.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(cluster, "second"),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_CREATE_BUDGET_S)
    assert status == "UPDATE_COMPLETE", (
        f"tag update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["ClusterRef"] == arn, "the tag update replaced the cluster"
    got_tags = until(lambda: _own_tags(sm, arn), lambda t: t.get("sim2real-cluster") == "second")
    assert got_tags == {"sim2real": stack, "sim2real-cluster": "second"}, f"tags {got_tags!r}"

    delete_stack(cf, stack_id)
    # The message names the cluster; its shape is graded, not the run's name.
    gone = ("ResourceNotFound", r"Cluster with name [A-Za-z0-9-]{1,63} not found")
    until_raises(lambda: sm.describe_cluster(ClusterName=cluster))
    expect_error_like(lambda: sm.describe_cluster(ClusterName=cluster), *gone)
    expect_error_like(lambda: sm.batch_add_cluster_nodes(
        ClusterName=cluster,
        NodesToAdd=[{"InstanceGroupName": "compute", "IncrementTargetCountBy": 1}],
    ), *gone)
    remaining = until(lambda: _listed_arns(sm, cluster), lambda a: not a)
    assert remaining == [], f"ListClusters still lists the deleted cluster: {len(remaining)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
