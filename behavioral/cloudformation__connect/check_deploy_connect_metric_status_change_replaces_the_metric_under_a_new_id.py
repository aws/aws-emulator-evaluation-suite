"""deploy-connect-metric-status-change-replaces-the-metric-under-a-new-id."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-metric-status-change-replaces-the-metric-under-a-new-id"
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


_CALCULATION = {"Calculation": "SUM(answered)",
                "CalculationComponents": [{"Alias": "answered", "MetricName": "CONTACTS_HANDLED"}]}


def _metric_template(instance_arn, metric_name, status):
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Draft": {"Type": "AWS::Connect::Metric", "Properties": {
            "InstanceArn": instance_arn,
            "Name": metric_name,
            "MetricCalculation": _CALCULATION,
            "Unit": "INTEGER",
            "Status": status,
        }}}, "Outputs": {"MetricRef": {"Value": {"Ref": "Draft"}}}})


def _metric_gone(qualified_id):
    """The exact refusal DescribeMetric gives for a qualified metric id that does not exist."""
    return ("ResourceNotFoundException", f"Cannot find metric with ID: {qualified_id}")


def _no_metric_to_delete(metric_id, instance_id):
    """The exact refusal DeleteMetric gives for a metric id the instance no longer holds."""
    return ("ResourceNotFoundException", f"Metric {metric_id} does not exist on instance {instance_id}")


def _customer_metrics(connect, instance_id):
    rows = paginate(connect, "list_metrics", "MetricSummaryList",
                    InstanceId=instance_id, Type="CUSTOMER_MANAGED")
    return sorted((r["Name"], r["Status"], r["Id"]) for r in rows)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing a Connect metric's create-only Status from SAVED to PUBLISHED replaces the metric.

    The update mints a new metric id under the new name, and the old id stops answering.
    """
    cf = ctx.client("cloudformation")
    connect = ctx.client("connect")
    iam = ctx.client("iam")
    draft_name = ctx.unique_name("sim2real-draft-")
    final_name = ctx.unique_name("sim2real-final-")

    base_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnconnstatus-base-"),
                           _instance_template(ctx.unique_name("sim2real-cs-")))
    status = wait_stack(cf, base_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", f"instance stack ended {status!r}: {_failures(cf, base_id)!r}"
    instance_id, instance_arn = _instance_outputs(cf, base_id, ctx.account)
    role_arn = _stack_role(ctx, iam, instance_arn)

    stack_id = _create_as_role(ctx, cf, ctx.unique_name("sim2real-cfnconnstatus-"),
                               _metric_template(instance_arn, draft_name, "SAVED"), role_arn)
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"metric stack ended {status!r}: {_failures(cf, stack_id)!r}"
    drafts = until(lambda: _customer_metrics(connect, instance_id), bool)
    assert [(n, s) for n, s, _ in drafts] == [(draft_name, "SAVED")], f"listed {drafts!r}"
    old_id = drafts[0][2]
    assert _UUID.fullmatch(old_id), f"listed draft id is not a UUID ({len(old_id)} chars)"
    # A metric that was only ever SAVED is read through its $SAVED qualifier.
    draft = connect.describe_metric(InstanceId=instance_id, MetricId=f"{old_id}:$SAVED")["Metric"]
    assert (draft["Name"], draft["Status"]) == (draft_name, "SAVED"), (
        f"the draft reads {(draft['Name'], draft['Status'])!r}"
    )

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_metric_template(instance_arn, final_name, "PUBLISHED"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"status update ended {status!r}: {_failures(cf, stack_id)!r}"
    replaced = [e for e in stack_events(cf, stack_id) if e["LogicalResourceId"] == "Draft"
                and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"
                and e.get("ResourceStatusReason") == "Requested update requires the creation of a "
                                                     "new physical resource; hence creating one."]
    assert len(replaced) == 1, f"{len(replaced)} replacement events for the metric"

    finals = until(lambda: _customer_metrics(connect, instance_id), lambda rows: len(rows) == 1
                   and rows[0][0] == final_name)
    new_name, new_status, new_id = finals[0]
    assert _UUID.fullmatch(new_id), f"listed replacement id is not a UUID ({len(new_id)} chars)"
    assert (new_status, new_id != old_id) == ("PUBLISHED", True), (
        f"replacement lists status {new_status!r}, new id minted {new_id != old_id}"
    )
    out = stack_outputs(cf, stack_id)
    assert out["MetricRef"] == f"{instance_arn}/metric/{new_id}", (
        f"Ref {out['MetricRef']!r} is not the replacement's ARN"
    )
    published = connect.describe_metric(InstanceId=instance_id, MetricId=new_id)["Metric"]
    assert (published["Name"], published["Status"]) == (final_name, "PUBLISHED"), (
        f"the replacement reads {(published['Name'], published['Status'])!r}"
    )
    expect_error(lambda: connect.describe_metric(InstanceId=instance_id,
                                                 MetricId=f"{old_id}:$SAVED"),
                 *_metric_gone(f"{old_id}:$SAVED"))

    delete_stack(cf, stack_id)
    until_raises(lambda: connect.describe_metric(InstanceId=instance_id, MetricId=new_id))
    expect_error(lambda: connect.describe_metric(InstanceId=instance_id, MetricId=new_id),
                 *_metric_gone(f"{new_id}:$LATEST"))
    # The dead id refuses a mutation too, not only a read.
    expect_error(lambda: connect.delete_metric(InstanceId=instance_id, MetricId=new_id),
                 *_no_metric_to_delete(new_id, instance_id))
    delete_stack(cf, base_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
