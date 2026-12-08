"""deploy-sagemaker-cfn-hyperpod-cluster-duplicate-name-rejected-original-untouched."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-sagemaker-cfn-hyperpod-cluster-duplicate-name-rejected-original-untouched"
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
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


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


def expect_masked_error(fn, code, shape, account, *names):
    """Assert ``fn()`` raises ``code`` exactly, its message equal to ``shape`` once masked."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), masked(err.get("Message") or "", account, *names))
        assert got == (code, shape), f"expected {(code, shape)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_CREATE_BUDGET_S = 1500.0  # the holder's head node provisions before the cluster is InService
_REFUSED = ("Resource of type 'AWS::SageMaker::Cluster' with identifier '<name>' already exists.",
            "AlreadyExists")


def _template(cluster, owner):
    """One head node and an empty compute group; ``owner`` labels which stack declared it."""
    statements = [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents", "logs:DescribeLogStreams"],
         "Resource": {"Fn::Sub": "arn:${AWS::Partition}:logs:*:*:log-group:"
                      f"/aws/sagemaker/Clusters/{cluster}/*"}},
        {"Effect": "Allow", "Action": ["cloudwatch:PutMetricData"], "Resource": "*",
         "Condition": {"StringEquals": {"cloudwatch:namespace": "/aws/sagemaker/Clusters"}}},
        {"Effect": "Allow", "Action": ["ssmmessages:CreateControlChannel",
                                       "ssmmessages:CreateDataChannel",
                                       "ssmmessages:OpenControlChannel",
                                       "ssmmessages:OpenDataChannel"], "Resource": "*"},
    ]
    role = {"Type": "AWS::IAM::Role", "Properties": {
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
            "Action": "sts:AssumeRole"}]},
        "Policies": [{"PolicyName": "nodes", "PolicyDocument": {
            "Version": "2012-10-17", "Statement": statements}}],
        "Tags": [{"Key": "sim2real-owner", "Value": owner}],
    }}
    groups = [
        {"InstanceGroupName": "ctl", "InstanceType": "ml.t3.medium", "InstanceCount": 1,
         "ExecutionRole": {"Fn::GetAtt": ["Nodes", "Arn"]}, "SlurmConfig": {"NodeType": "Controller"}},
        {"InstanceGroupName": "work", "InstanceType": "ml.t3.medium", "InstanceCount": 0,
         "ExecutionRole": {"Fn::GetAtt": ["Nodes", "Arn"]}, "SlurmConfig": {"NodeType": "Compute"}},
    ]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Nodes": role,
            "Hp": {"Type": "AWS::SageMaker::Cluster", "Properties": {
                "ClusterName": cluster, "Orchestrator": {"Slurm": {}},
                "InstanceGroups": groups,
                "Tags": [{"Key": "sim2real-owner", "Value": owner}],
            }},
        },
        "Outputs": {"Arn": {"Value": {"Ref": "Hp"}}},
    })


def _drop_logs(logs, cluster, *, settled=3, budget_s=120.0):
    """Remove the log groups HyperPod made for this cluster; raise if they keep reappearing."""
    prefix = f"/aws/sagemaker/Clusters/{cluster}/"
    deadline = time.monotonic() + budget_s
    quiet = 0
    while quiet < settled:
        found = [g["logGroupName"] for g in
                 paginate(logs, "describe_log_groups", "logGroups", logGroupNamePrefix=prefix)]
        quiet = quiet + 1 if not found else 0
        for name in found:
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if quiet < settled:
            if time.monotonic() > deadline:
                raise AssertionError(f"{prefix} log groups still present: {found!r}")
            time.sleep(2)


def _arns_named(sm, cluster):
    return [c["ClusterArn"] for c in paginate(sm, "list_clusters", "ClusterSummaries",
                                              NameContains=cluster)
            if c["ClusterName"] == cluster]


def _owner(sm, arn):
    pairs = paginate(sm, "list_tags", "Tags", ResourceArn=arn)
    return [t["Value"] for t in pairs if t["Key"] == "sim2real-owner"]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second stack naming an existing HyperPod cluster fails AlreadyExists and rolls back.

    The first stack's cluster keeps its ARN, status and tags, and stays the only one by that name.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sagemaker-cluster.html
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("sagemaker")
    logs = ctx.client("logs")
    cluster = ctx.unique_name("sim2real-hpdup-")
    holder_stack = ctx.unique_name("sim2real-cfnhpdup-a-")
    rival_stack = ctx.unique_name("sim2real-cfnhpdup-b-")

    ctx.on_cleanup(lambda: _drop_logs(logs, cluster))
    holder_id = create_stack(ctx, cf, holder_stack, _template(cluster, "holder"),
                             Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, holder_id, timeout_s=_CREATE_BUDGET_S)
    assert status == "CREATE_COMPLETE", (
        f"holder stack ended {status!r}: {decisive_rows(stack_events(cf, holder_id))!r}"
    )
    arn = stack_outputs(cf, holder_id)["Arn"]
    partition = holder_id.split(":")[1]
    arn_shape = (rf"arn:{re.escape(partition)}:sagemaker:{re.escape(ctx.region)}:"
                 rf"{ctx.account}:cluster/[a-z0-9]{{12}}")
    assert re.fullmatch(arn_shape, arn), f"holder Ref is not a cluster ARN: {len(arn)} chars"
    before = sm.describe_cluster(ClusterName=cluster)
    assert (before["ClusterArn"] == arn, before["ClusterStatus"]) == (True, "InService"), (
        f"holder cluster reads status {before['ClusterStatus']!r}, ARN match "
        f"{before['ClusterArn'] == arn}"
    )

    rival_id = create_stack(ctx, cf, rival_stack, _template(cluster, "rival"),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, rival_id, timeout_s=_CREATE_BUDGET_S)
    assert status == "ROLLBACK_COMPLETE", f"rival stack ended {status!r}"
    rows = validation_rows(cf, rival_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, rival_id), "Hp")
    got = handler_reason(reason, ctx.account, cluster)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"

    # The rollback must not touch the cluster the name already belonged to.
    after = sm.describe_cluster(ClusterName=cluster)
    kept = (after["ClusterArn"] == arn, after["ClusterStatus"], after["CreationTime"])
    assert kept == (True, "InService", before["CreationTime"]), f"holder cluster now {kept!r}"
    owners = until(lambda: _owner(sm, arn), bool)
    assert owners == ["holder"], f"holder cluster's owner tag reads {owners!r}"
    listed = _arns_named(sm, cluster)
    assert listed == [arn], f"{len(listed)} cluster(s) listed by the contested name"

    delete_stack(cf, rival_id)
    still = sm.describe_cluster(ClusterName=cluster)
    assert (still["ClusterArn"] == arn, still["ClusterStatus"]) == (True, "InService"), (
        f"deleting the rolled-back stack changed the holder cluster: {still['ClusterStatus']!r}"
    )
    delete_stack(cf, holder_id)
    until_raises(lambda: sm.describe_cluster(ClusterName=cluster))
    expect_masked_error(lambda: sm.describe_cluster(ClusterName=cluster), "ResourceNotFound",
                        "Cluster with name <name> not found", ctx.account, cluster)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
