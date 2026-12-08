"""deploy-connect-metric-round-trip-update-then-child-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-metric-round-trip-update-then-child-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "connect"]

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


# ---- Check-specific: the templates, the stack role, then run(). ----

_TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "cloudformation.amazonaws.com"},
    "Action": "sts:AssumeRole"}]}
_METRIC_ACTIONS = ["connect:CreateMetric", "connect:DescribeMetric", "connect:UpdateMetricMetadata",
                   "connect:UpdateMetricContent", "connect:DeleteMetric", "connect:TagResource",
                   "connect:UntagResource"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _instance_template(alias):
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Center": {"Type": "AWS::Connect::Instance", "Properties": {
            "IdentityManagementType": "CONNECT_MANAGED",
            "InstanceAlias": alias,
            "Attributes": {"InboundCalls": False, "OutboundCalls": False},
        }}}, "Outputs": {
        "InstanceId": {"Value": {"Fn::GetAtt": ["Center", "Id"]}},
        "InstanceArn": {"Value": {"Fn::GetAtt": ["Center", "Arn"]}},
    }})


_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _instance_outputs(cf, base_id, account):
    """The base stack's instance id and ARN, each checked against its documented shape."""
    base = stack_outputs(cf, base_id)
    instance_id, instance_arn = base["InstanceId"], base["InstanceArn"]
    assert _UUID.fullmatch(instance_id), f"instance id output is not a UUID ({len(instance_id)} chars)"
    arn_shape = rf"arn:aws[a-z-]*:connect:[a-z0-9-]+:{account}:instance/{instance_id}"
    assert re.fullmatch(arn_shape, instance_arn), "instance ARN output is not the instance's ARN"
    return instance_id, instance_arn


def _failures(cf, stack_id):
    """(logical id, reason) of every failed resource event, oldest first."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id) if e["ResourceStatus"].endswith("_FAILED")]


def _stack_role(ctx, iam, instance_arn):
    """A role CloudFormation assumes for the metric stack, limited to metrics on one instance."""
    name = ctx.unique_name("sim2real-cfnmetric-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": _METRIC_ACTIONS,
        "Resource": [instance_arn, f"{instance_arn}/metric/*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="metrics", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="metrics"),
                             "NoSuchEntity"))
    return arn


def _create_as_role(ctx, cf, name, template, role_arn):
    """create_stack through the stack role; a role IAM has not propagated yet is retried, bounded."""
    for attempt in range(8):
        try:
            return create_stack(ctx, cf, name, template, RoleARN=role_arn)
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Code") != "ValidationError" or "cannot be assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"CloudFormation never accepted the stack role {role_arn!r}")


_COMPONENT = {"Alias": "handled", "MetricName": "CONTACTS_HANDLED"}
_CALCULATION = {"Calculation": "SUM(handled)", "CalculationComponents": [_COMPONENT]}


def _metric_template(instance_arn, metric_name, description, trend, include_metric=True):
    """One customer-managed metric on the instance, or only a placeholder once it is dropped."""
    resources = {"Keep": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}
    outputs = {}
    if include_metric:
        resources["HandledCount"] = {"Type": "AWS::Connect::Metric", "Properties": {
            "InstanceArn": instance_arn,
            "Name": metric_name,
            "Description": description,
            "MetricCalculation": _CALCULATION,
            "Unit": "INTEGER",
            "Status": "PUBLISHED",
            "PositiveTrendIndicator": trend,
            "Tags": [{"Key": "metric-owner", "Value": metric_name}],
        }}
        outputs = {"MetricRef": {"Value": {"Ref": "HandledCount"}},
                   "MetricArn": {"Value": {"Fn::GetAtt": ["HandledCount", "MetricArn"]}},
                   "MetricType": {"Value": {"Fn::GetAtt": ["HandledCount", "Type"]}}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _metric_gone(metric_id):
    """The exact refusal DescribeMetric gives for a metric id that no longer exists."""
    return ("ResourceNotFoundException", f"Cannot find metric with ID: {metric_id}:$LATEST")


def _customer_metrics_named(connect, instance_id, name):
    rows = paginate(connect, "list_metrics", "MetricSummaryList",
                    InstanceId=instance_id, Type="CUSTOMER_MANAGED")
    return [r for r in rows if r["Name"] == name]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Connect custom metric reads back through Connect, updates in place, then goes.

    Ref and GetAtt match the listed metric; dropping it leaves the instance; the base delete ends that.
    """
    cf = ctx.client("cloudformation")
    connect = ctx.client("connect")
    iam = ctx.client("iam")
    metric_name = ctx.unique_name("sim2real-handled-")

    base_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnconnmetric-base-"),
                           _instance_template(ctx.unique_name("sim2real-cm-")))
    status = wait_stack(cf, base_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", f"instance stack ended {status!r}: {_failures(cf, base_id)!r}"
    instance_id, instance_arn = _instance_outputs(cf, base_id, ctx.account)
    role_arn = _stack_role(ctx, iam, instance_arn)

    stack = ctx.unique_name("sim2real-cfnconnmetric-")
    stack_id = _create_as_role(
        ctx, cf, stack, _metric_template(instance_arn, metric_name, "contacts handled", "POSITIVE"),
        role_arn)
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"metric stack ended {status!r}: {_failures(cf, stack_id)!r}"
    out = stack_outputs(cf, stack_id)

    listed = until(lambda: _customer_metrics_named(connect, instance_id, metric_name), bool)
    assert len(listed) == 1, f"ListMetrics found {len(listed)} metrics named the template's name"
    summary = listed[0]
    assert _UUID.fullmatch(summary["Id"]), f"listed metric id is not a UUID ({len(summary['Id'])} chars)"
    assert summary["Arn"] == f"{instance_arn}/metric/{summary['Id']}", (
        f"listed ARN {summary['Arn']!r} is not the instance ARN plus /metric/<id>"
    )
    assert (out["MetricRef"], out["MetricArn"]) == (summary["Arn"], summary["Arn"]), (
        f"Ref {out['MetricRef']!r} and GetAtt MetricArn {out['MetricArn']!r} differ from the list"
    )
    assert (summary["Status"], summary["Type"]) == ("PUBLISHED", "CUSTOMER_MANAGED"), (
        f"listed status/type {(summary['Status'], summary['Type'])!r}"
    )

    metric = connect.describe_metric(InstanceId=instance_id, MetricId=summary["Id"])["Metric"]
    got = {k: metric.get(k) for k in ("Id", "Name", "Description", "MetricCalculation", "Unit",
                                      "Status", "Type", "PositiveTrendIndicator", "Tags")}
    want = {"Id": summary["Id"], "Name": metric_name, "Description": "contacts handled",
            "MetricCalculation": _CALCULATION, "Unit": "INTEGER", "Status": "PUBLISHED",
            "Type": "CUSTOMER_MANAGED", "PositiveTrendIndicator": "POSITIVE",
            "Tags": {"metric-owner": metric_name, "sim2real": stack}}
    assert got == want, f"DescribeMetric returned {got!r}, expected {want!r}"
    assert out["MetricType"] == metric["Type"], f"GetAtt Type {out['MetricType']!r}"

    # In-place update of two mutable properties keeps the same metric id.
    cf.update_stack(StackName=stack_id, TemplateBody=_metric_template(
        instance_arn, metric_name, "handled per period", "NEGATIVE"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"in-place update ended {status!r}: {_failures(cf, stack_id)!r}"
    after = until(
        lambda: connect.describe_metric(InstanceId=instance_id, MetricId=summary["Id"])["Metric"],
        lambda m: m.get("Description") == "handled per period",
    )
    assert (after["Id"], after.get("PositiveTrendIndicator")) == (summary["Id"], "NEGATIVE"), (
        f"after update: same id {after['Id'] == summary['Id']}, "
        f"trend {after.get('PositiveTrendIndicator')!r}"
    )

    # Child before parent: an update dropping the metric deletes it while the instance answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_metric_template(
        instance_arn, metric_name, "", "", include_metric=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"metric-dropping update ended {status!r}"
    until_raises(lambda: connect.describe_metric(InstanceId=instance_id, MetricId=summary["Id"]))
    expect_error(lambda: connect.describe_metric(InstanceId=instance_id, MetricId=summary["Id"]),
                 *_metric_gone(summary["Id"]))
    remaining = until(lambda: _customer_metrics_named(connect, instance_id, metric_name),
                      lambda rows: rows == [])
    assert remaining == [], f"ListMetrics still lists {len(remaining)} dropped metric(s)"
    state = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
    assert state == "ACTIVE", f"instance reads {state!r} after the metric was dropped"

    delete_stack(cf, stack_id)
    delete_stack(cf, base_id)
    until_raises(lambda: connect.describe_instance(InstanceId=instance_id), timeout_s=300.0)
    instance_gone = ("ResourceNotFoundException", f"Instance {instance_id} not found")
    expect_error(lambda: connect.describe_instance(InstanceId=instance_id), *instance_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
