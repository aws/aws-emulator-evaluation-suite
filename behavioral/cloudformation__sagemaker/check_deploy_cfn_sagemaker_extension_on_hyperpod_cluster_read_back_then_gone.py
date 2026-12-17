"""deploy-cfn-sagemaker-extension-on-hyperpod-cluster-read-back-then-gone."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-sagemaker-extension-on-hyperpod-cluster-read-back-then-gone"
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


# ---- Check-specific: the HyperPod cluster the extension installs onto, the template, run(). ----

_EXTENSION = "sagemaker-observability"
_CLUSTER_READY_WAIT_S = 1500.0  # one controller node boots and joins Slurm
_CLUSTER_GONE_WAIT_S = 900.0
_EXTENSION_CREATE_WAIT_S = 600.0
_EXTENSION_ACTIVE_WAIT_S = 900.0  # the install runs on the node after the stack completes
_CLUSTER_GONE = ("ResourceNotFound", "Specified cluster not found")


def _backoff_poll(read, done, timeout_s):
    """Read at once, then back off from 2 s to 30 s until ``done(value)``; return the value."""
    deadline = time.monotonic() + timeout_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"still {value!r} after {timeout_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _node_role(ctx, iam, name):
    """A role HyperPod nodes assume: cluster log streams and CloudWatch metrics, nothing else."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Role"]["Arn"]
    partition = arn.split(":")[1]
    groups = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/sagemaker/Clusters/"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "logs:CreateLogGroup", "Resource": groups + "*"},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
         "Resource": groups + "*:log-stream:*"},
        {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"},
        {"Effect": "Allow", "Action": [
            "ssmmessages:CreateControlChannel", "ssmmessages:CreateDataChannel",
            "ssmmessages:OpenControlChannel", "ssmmessages:OpenDataChannel"], "Resource": "*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="node", PolicyDocument=json.dumps(policy))

    def drop():
        for undo in (lambda: iam.delete_role_policy(RoleName=name, PolicyName="node"),
                     lambda: iam.delete_role(RoleName=name)):
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise

    ctx.on_cleanup(drop)
    return arn


def _reap_cluster_logs(logs, prefix, budget_s=180.0):
    """Delete every log group under ``prefix`` until three reads in a row find none."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        names = [g["logGroupName"] for g in paginate(
            logs, "describe_log_groups", "logGroups", logGroupNamePrefix=prefix)]
        clean = 0 if names else clean + 1
        for name in names:
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups under {prefix!r} still present: {names!r}")
            time.sleep(2)


def _delete_cluster(sm, name):
    """Delete the cluster and wait until DescribeCluster no longer finds it."""
    try:
        sm.delete_cluster(ClusterName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return
        raise
    deadline = time.monotonic() + _CLUSTER_GONE_WAIT_S
    delay = 2.0
    while True:
        try:
            status = sm.describe_cluster(ClusterName=name)["ClusterStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} still {status!r} after its delete")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _create_cluster(sm, name, role_arn):
    """A Slurm cluster in continuous provisioning: one controller node, an empty compute group."""
    groups = [
        {"InstanceGroupName": "head", "InstanceType": "ml.t3.medium", "InstanceCount": 1,
         "ExecutionRole": role_arn, "SlurmConfig": {"NodeType": "Controller"}},
        {"InstanceGroupName": "work", "InstanceType": "ml.t3.medium", "InstanceCount": 0,
         "ExecutionRole": role_arn,
         "SlurmConfig": {"NodeType": "Compute", "PartitionNames": ["work"]}},
    ]
    # A role created moments ago may not yet be assumable by SageMaker; bounded retries only.
    for attempt in range(8):
        try:
            return sm.create_cluster(
                ClusterName=name, InstanceGroups=groups, Orchestrator={"Slurm": {}},
                NodeProvisioningMode="Continuous", Tags=[{"Key": "sim2real", "Value": name}],
            )["ClusterArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _template(cluster_arn, version, tag_value):
    config = {"metricsProvider": {
        "nodeMetrics": {"level": "BASIC", "collectionIntervalSeconds": 60},
        "jobMetrics": {"level": "DISABLED"},
    }}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Ext": {"Type": "AWS::SageMaker::Extension", "Properties": {
            "ClusterArn": cluster_arn,
            "ExtensionName": _EXTENSION,
            "ExtensionVersion": version,
            "ConfigurationValues": json.dumps(config),
            "Tags": [{"Key": "sim2real-ext", "Value": tag_value}],
        }}},
        "Outputs": {
            "ExtRef": {"Value": {"Ref": "Ext"}},
            "ExtArn": {"Value": {"Fn::GetAtt": ["Ext", "ExtensionArn"]}},
        },
    })


def _semver(text):
    return tuple(int(p) for p in text.split("."))


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CloudFormation SageMaker Extension installs on a HyperPod Slurm cluster's node and reads back.

    SageMaker returns the templated version, merged configuration, tags and ARN; a tag update keeps
    the same extension, and deleting the stack removes it while the cluster still answers.
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("sagemaker")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    cluster = ctx.unique_name("sim2real-xsvc-hpx-")
    stack = ctx.unique_name("sim2real-xsvc-hpx-stack-")

    role_arn = _node_role(ctx, iam, ctx.unique_name("sim2real-xsvc-hpx-node-"))
    # LIFO: the cluster's log groups go after the cluster, and the role after both.
    ctx.on_cleanup(lambda: _reap_cluster_logs(logs, f"/aws/sagemaker/Clusters/{cluster}/"))
    cluster_arn = _create_cluster(sm, cluster, role_arn)
    ctx.on_cleanup(lambda: _delete_cluster(sm, cluster))
    status = _backoff_poll(
        lambda: sm.describe_cluster(ClusterName=cluster)["ClusterStatus"],
        lambda s: s in ("InService", "Failed"), _CLUSTER_READY_WAIT_S)
    assert status == "InService", f"cluster ended {status!r}"

    offered = [v["ExtensionVersion"] for v in paginate(
        sm, "list_cluster_extension_versions", "ExtensionVersions", ExtensionName=_EXTENSION)]
    assert offered, f"no installable version of {_EXTENSION} is offered: {offered!r}"
    version = max(offered, key=_semver)

    tag_value = ctx.unique_name("v1-")
    stack_id = create_stack(ctx, cf, stack, _template(cluster_arn, version, tag_value))
    status = wait_stack(cf, stack_id, timeout_s=_EXTENSION_CREATE_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    ext_arn = out["ExtRef"]
    partition = stack_id.split(":")[1]
    cluster_id = cluster_arn.rsplit("/", 1)[1]
    arn_form = (rf"arn:{partition}:sagemaker:{re.escape(ctx.region)}:{ctx.account}:"
                rf"extension/sagemaker-{cluster_id}/{_EXTENSION}/[a-z0-9]+")
    assert re.fullmatch(arn_form, ext_arn), f"Ref {ext_arn!r} is not of the form {arn_form!r}"

    # Ref against the cluster's own paginated listing, never only a read keyed by the Ref. The
    # stack completes once the install is accepted; the install itself finishes on the node later.
    listed = _backoff_poll(
        lambda: [e for e in paginate(sm, "list_cluster_extensions", "Extensions",
                                     ClusterArn=cluster_arn) if e["ExtensionName"] == _EXTENSION],
        lambda rows: bool(rows) and all(e["Status"] != "Creating" for e in rows),
        _EXTENSION_ACTIVE_WAIT_S)
    got_listed = [(e["ExtensionArn"], e["ExtensionVersion"], e["Status"]) for e in listed]
    assert got_listed == [(ext_arn, version, "Active")], f"listed {got_listed!r}"

    # The extension reaches the one node; the stored configuration merges in every default.
    described = _backoff_poll(
        lambda: sm.describe_cluster_extension(ClusterArn=cluster_arn, ExtensionArn=ext_arn),
        lambda d: d.get("NodeSummary", {}).get("ActiveCount") == 1, _EXTENSION_ACTIVE_WAIT_S)
    details = described["ExtensionDetails"]
    stored = json.loads(details.get("ConfigurationValues", "null"))
    metrics = (stored or {}).get("metricsProvider", {})
    got = {
        "identity": (details["ClusterArn"], details["ExtensionArn"], details["ExtensionName"],
                     details["ExtensionVersion"], details["Status"]),
        "nodes": described["NodeSummary"],
        "getatt": out["ExtArn"],
        "nodeMetrics": metrics.get("nodeMetrics"),
        "jobMetrics": metrics.get("jobMetrics"),
        "clusterMetrics": metrics.get("clusterMetrics"),
        "prometheus": "prometheus" in (stored or {}),
        "tags": {t["Key"]: t["Value"] for t in paginate(sm, "list_tags", "Tags",
                                                         ResourceArn=ext_arn)},
    }
    want = {
        "identity": (cluster_arn, ext_arn, _EXTENSION, version, "Active"),
        "nodes": {"TotalCount": 1, "ActiveCount": 1},
        "getatt": ext_arn,
        "nodeMetrics": {"level": "BASIC", "collectionIntervalSeconds": 60},
        "jobMetrics": {"level": "DISABLED", "collectionIntervalSeconds": 30},
        "clusterMetrics": {"level": "ENABLED", "collectionIntervalSeconds": 30},
        "prometheus": False,
        "tags": {"sim2real-ext": tag_value, "sim2real": stack},
    }
    assert got == want, f"SageMaker reads {got!r}, expected {want!r}"

    # A tag change updates in place: the same extension ARN carries the new value.
    tag_value2 = ctx.unique_name("v2-")
    cf.update_stack(StackName=stack_id, TemplateBody=_template(cluster_arn, version, tag_value2))
    status = wait_stack(cf, stack_id, timeout_s=_EXTENSION_CREATE_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"
    assert stack_outputs(cf, stack_id)["ExtRef"] == ext_arn, "the tag update replaced the extension"
    retagged = until(
        lambda: {t["Key"]: t["Value"] for t in paginate(sm, "list_tags", "Tags",
                                                        ResourceArn=ext_arn)},
        lambda t: t.get("sim2real-ext") != tag_value)
    assert retagged == {"sim2real-ext": tag_value2, "sim2real": stack}, f"tags {retagged!r}"

    # The stack delete removes the extension; the cluster still answers, so the NotFound is its own.
    delete_stack(cf, stack_id)
    until_raises(lambda: sm.describe_cluster_extension(ClusterArn=cluster_arn,
                                                       ExtensionArn=ext_arn), timeout_s=300.0)
    gone = ("ResourceNotFound", f"Extension {_EXTENSION} not found on cluster {cluster_arn}")
    expect_error(lambda: sm.describe_cluster_extension(ClusterArn=cluster_arn,
                                                       ExtensionArn=ext_arn), *gone)
    remaining = [e["ExtensionArn"] for e in paginate(
        sm, "list_cluster_extensions", "Extensions", ClusterArn=cluster_arn)]
    assert remaining == [], f"the cluster still lists extensions {remaining!r}"

    _delete_cluster(sm, cluster)
    expect_error(lambda: sm.list_cluster_extensions(ClusterArn=cluster_arn), *_CLUSTER_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
