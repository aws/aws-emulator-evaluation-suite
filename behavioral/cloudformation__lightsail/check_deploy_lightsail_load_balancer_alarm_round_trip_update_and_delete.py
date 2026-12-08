"""deploy-lightsail-load-balancer-alarm-round-trip-update-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lightsail-load-balancer-alarm-round-trip-update-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "lightsail"]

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


# ---- Check-specific: the template, then run(). ----

def _lb_template(lb_name, alarm_name, threshold, with_alarm=True):
    resources = {
        "Balancer": {
            "Type": "AWS::Lightsail::LoadBalancer",
            "Properties": {
                "LoadBalancerName": lb_name,
                "InstancePort": 8080,
                "IpAddressType": "ipv4",
                "HealthCheckPath": "/healthz",
            },
        },
    }
    outputs = {"BalancerRef": {"Value": {"Ref": "Balancer"}}}
    if with_alarm:
        resources["Watch"] = {
            "Type": "AWS::Lightsail::Alarm",
            "Properties": {
                "AlarmName": alarm_name,
                "MonitoredResourceName": {"Ref": "Balancer"},
                "MetricName": "UnhealthyHostCount",
                "ComparisonOperator": "GreaterThanOrEqualToThreshold",
                "Threshold": threshold,
                "EvaluationPeriods": 3,
                "DatapointsToAlarm": 2,
                "TreatMissingData": "notBreaching",
                "NotificationEnabled": False,
            },
        }
        outputs.update({
            "WatchRef": {"Value": {"Ref": "Watch"}},
            "WatchArn": {"Value": {"Fn::GetAtt": ["Watch", "AlarmArn"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _alarms_on(lightsail, lb_name):
    """Every GetAlarms entry for the monitored load balancer, read across all pages."""
    found, kw = [], {"monitoredResourceName": lb_name}
    while True:
        page = lightsail.get_alarms(**kw)
        found += page["alarms"]
        if not page.get("nextPageToken"):
            return found
        kw = {"monitoredResourceName": lb_name, "pageToken": page["nextPageToken"]}


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A stack's Lightsail alarm monitors its load balancer with every templated setting; an update
    changes the threshold in place, and dropping the alarm deletes it while the balancer remains.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lightsail-alarm.html
    """
    cfn = ctx.client("cloudformation")
    lightsail = ctx.client("lightsail")
    lb_name = ctx.unique_name("sim2real-lslb-")
    alarm_name = ctx.unique_name("sim2real-lslbwatch-")
    stack = ctx.unique_name("sim2real-lslbstack-")

    stack_id = create_stack(ctx, cfn, stack, _lb_template(lb_name, alarm_name, 1))
    status = wait_stack(cfn, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    out = stack_outputs(cfn, stack_id)
    partition = stack_id.split(":")[1]
    arn_head = f"arn:{partition}:lightsail:{ctx.region}:{ctx.account}:"

    # The load balancer: Ref is a name in the paginated GetLoadBalancers list.
    balancers = [b for b in paginate(lightsail, "get_load_balancers", "loadBalancers")
                 if b["name"] == lb_name]
    assert [b["name"] for b in balancers] == [out["BalancerRef"]] == [lb_name], (
        f"GetLoadBalancers lists {[b['name'] for b in balancers]!r}, Ref {out['BalancerRef']!r}"
    )
    lb_got = {k: balancers[0].get(k) for k in ("instancePort", "ipAddressType", "healthCheckPath")}
    lb_want = {"instancePort": 8080, "ipAddressType": "ipv4", "healthCheckPath": "/healthz"}
    assert lb_got == lb_want, f"load balancer reads {lb_got!r}, expected {lb_want!r}"

    # The alarm: listed on the load balancer it monitors, with every templated setting.
    alarms = until(lambda: [a for a in _alarms_on(lightsail, lb_name)
                            if a["name"] == alarm_name], bool)
    assert len(alarms) == 1, f"GetAlarms lists {len(alarms)} alarms named {alarm_name!r}"
    alarm = alarms[0]
    assert out["WatchRef"] == alarm_name, f"alarm Ref {out['WatchRef']!r} != {alarm_name!r}"
    assert out["WatchArn"] == alarm["arn"] and alarm["arn"].startswith(f"{arn_head}Alarm/"), (
        f"GetAtt AlarmArn {out['WatchArn']!r}, Lightsail arn {alarm['arn']!r}"
    )
    got = {k: alarm.get(k) for k in (
        "metricName", "comparisonOperator", "threshold", "evaluationPeriods",
        "datapointsToAlarm", "treatMissingData", "notificationEnabled")}
    want = {"metricName": "UnhealthyHostCount",
            "comparisonOperator": "GreaterThanOrEqualToThreshold", "threshold": 1.0,
            "evaluationPeriods": 3, "datapointsToAlarm": 2, "treatMissingData": "notBreaching",
            "notificationEnabled": False}
    assert got == want, f"alarm reads {got!r}, expected {want!r}"
    monitored = alarm["monitoredResourceInfo"]
    assert (monitored["name"], monitored["resourceType"], monitored["arn"]) == (
        lb_name, "LoadBalancer", balancers[0]["arn"]), f"alarm monitors {monitored!r}"

    # An in-place update of the threshold keeps the same alarm.
    cfn.update_stack(StackName=stack_id,
                     TemplateBody=_lb_template(lb_name, alarm_name, 4))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"threshold update ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    updated = until(
        lambda: lightsail.get_alarms(alarmName=alarm_name)["alarms"],
        lambda rows: len(rows) == 1 and rows[0]["threshold"] == 4.0,
    )[0]
    assert updated["arn"] == alarm["arn"], f"the update replaced the alarm: {updated['arn']!r}"

    # Child first: dropping the alarm deletes it while the load balancer still answers.
    cfn.update_stack(StackName=stack_id, TemplateBody=_lb_template(
        lb_name, alarm_name, 4, with_alarm=False))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"alarm-dropping update ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    until_raises(lambda: lightsail.get_alarms(alarmName=alarm_name))
    alarm_gone = ("NotFoundException", (
        f"The specified resource {alarm_name} does not exist within types [Alarm]. "
        "Please provide a valid resource name."))
    expect_error(lambda: lightsail.get_alarms(alarmName=alarm_name), *alarm_gone)
    left = [a["name"] for a in _alarms_on(lightsail, lb_name)]
    assert alarm_name not in left, f"alarms still on the load balancer: {left!r}"
    still = lightsail.get_load_balancer(loadBalancerName=lb_name)["loadBalancer"]
    assert still["arn"] == balancers[0]["arn"], f"load balancer now reads {still['arn']!r}"

    delete_stack(cfn, stack_id)
    until_raises(lambda: lightsail.get_load_balancer(loadBalancerName=lb_name))
    lb_gone = ("NotFoundException", f"The LoadBalancer does not exist: {lb_name}")
    expect_error(lambda: lightsail.get_load_balancer(loadBalancerName=lb_name), *lb_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
