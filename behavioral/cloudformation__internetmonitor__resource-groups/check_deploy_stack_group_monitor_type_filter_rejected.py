"""deploy-stack-group-monitor-type-filter-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stack-group-monitor-type-filter-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "internetmonitor", "resource-groups"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; an undeclared ``key`` fails."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline, waiting out a create or update first; raise unless
    DELETE_COMPLETE, naming each failed resource."""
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


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)``; return it, failing past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId of ``name``; a stack never created is
    nothing to delete."""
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
    """CreateStack tagged sim2real=<name>, its delete registered before the call so an accepted
    stack is deleted even if the call raises."""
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
    """Assert ``fn()`` raises exactly ``(code, message)``; on success ``undo(result)`` first."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# The template and the check

_MONITOR_TYPE = "AWS::InternetMonitor::Monitor"
_GROUP_TYPE = "AWS::ResourceGroups::Group"
_TYPE_REFUSED = (
    "BadRequestException",
    f"Query not valid: One or more resource types are not valid: {_MONITOR_TYPE}",
)
_GROUP_ABSENT = ("NotFoundException", "The specified group does not exist")


def _template(monitor, inner_group, marker):
    """A stack holding one monitor and one tag-query group, so a stack query has a supported member."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Monitor": {"Type": _MONITOR_TYPE, "Properties": {
                "MonitorName": monitor, "TrafficPercentageToMonitor": 1,
            }},
            "Inner": {"Type": _GROUP_TYPE, "Properties": {
                "Name": inner_group,
                "ResourceQuery": {"Type": "TAG_FILTERS_1_0", "Query": {
                    "ResourceTypeFilters": ["AWS::AllSupported"],
                    "TagFilters": [{"Key": "selector", "Values": [marker]}],
                }},
            }},
        },
        "Outputs": {
            "MonitorRef": {"Value": {"Ref": "Monitor"}},
            "MonitorArn": {"Value": {"Fn::GetAtt": ["Monitor", "MonitorArn"]}},
            "InnerArn": {"Value": {"Fn::GetAtt": ["Inner", "Arn"]}},
        },
    })


def _stack_query(stack_id, types):
    return {"Type": "CLOUDFORMATION_STACK_1_0",
            "Query": json.dumps({"ResourceTypeFilters": types, "StackIdentifier": stack_id})}


def _clear_measurement_logs(logs, monitor, budget_s=60.0):
    """Delete the per-monitor log groups Internet Monitor creates and keeps after the monitor is
    deleted; done once three reads in a row find none under the monitor's prefix."""
    prefix = f"/aws/internet-monitor/{monitor}/"
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        names = [g["logGroupName"]
                 for page in logs.get_paginator("describe_log_groups").paginate(
                     logGroupNamePrefix=prefix)
                 for g in page["logGroups"]]
        clean = 0 if names else clean + 1
        for name in names:
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups under {prefix} still present: {names!r}")
            time.sleep(2)


def _drop_group(rg, name):
    try:
        rg.delete_group(Group=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _members(rg, group):
    found = set()
    for page in rg.get_paginator("list_group_resources").paginate(Group=group):
        errors = page.get("QueryErrors", [])
        assert errors == [], f"group query reported errors: {errors!r}"
        found |= {(r["Identifier"]["ResourceArn"], r["Identifier"]["ResourceType"])
                  for r in page.get("Resources", [])}
    return found


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack-based group whose type filter names Internet Monitor monitors is refused, though the
    stack deploys a monitor; the same query filtered to a supported type in that stack is accepted.

    Reference: https://docs.aws.amazon.com/ARG/latest/userguide/supported-resources.html
    """
    cf = ctx.client("cloudformation")
    im = ctx.client("internetmonitor")
    rg = ctx.client("resource-groups")
    logs = ctx.client("logs")
    stack = ctx.unique_name("sim2real-xsvc-imstk-")
    monitor = ctx.unique_name("sim2real-xsvc-imstk-mon-")
    inner = ctx.unique_name("sim2real-xsvc-imstk-in-")
    # Registered before the stack, so it runs after the stack delete removes the monitor.
    ctx.on_cleanup(lambda n=monitor: _clear_measurement_logs(logs, n))

    stack_id = create_stack(ctx, cf, stack, _template(monitor, inner, ctx.unique_name("m")))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert out["MonitorRef"] == monitor, f"Ref {out['MonitorRef']!r} != {monitor!r}"
    region, account = re.escape(ctx.region), re.escape(ctx.account)
    monitor_form = rf"arn:[^:]+:internetmonitor:{region}:{account}:monitor/{re.escape(monitor)}"
    assert re.fullmatch(monitor_form, out["MonitorArn"]), f"MonitorArn {out['MonitorArn']!r}"
    live = im.get_monitor(MonitorName=monitor)
    assert live["MonitorArn"] == out["MonitorArn"], (
        f"GetMonitor ARN {live['MonitorArn']!r} != GetAtt {out['MonitorArn']!r}"
    )
    inner_arn = rg.get_group(Group=inner)["Group"]["GroupArn"]
    group_form = rf"arn:[^:]+:resource-groups:{region}:{account}:group/{re.escape(inner)}"
    assert re.fullmatch(group_form, inner_arn), f"GetGroup GroupArn {inner_arn!r}"
    assert inner_arn == out["InnerArn"], f"GetGroup ARN {inner_arn!r} != {out['InnerArn']!r}"

    # Positive control: the legal neighbour filter, a type stack-based groups support.
    control = ctx.unique_name("sim2real-xsvc-imstk-ok-")
    ctx.on_cleanup(lambda g=control: _drop_group(rg, g))
    rg.create_group(Name=control, Tags={"sim2real": control},
                    ResourceQuery=_stack_query(stack_id, [_GROUP_TYPE]))
    want = {(inner_arn, _GROUP_TYPE)}
    got = until(lambda: _members(rg, control), lambda m: m == want, timeout_s=120.0)
    assert got == want, f"control group holds {sorted(got)!r}"

    refused = ctx.unique_name("sim2real-xsvc-imstk-bad-")
    ctx.on_cleanup(lambda g=refused: _drop_group(rg, g))
    expect_error(
        lambda: rg.create_group(Name=refused, Tags={"sim2real": refused},
                                ResourceQuery=_stack_query(stack_id, [_MONITOR_TYPE])),
        *_TYPE_REFUSED,
    )
    expect_error(lambda: rg.get_group(Group=refused), *_GROUP_ABSENT)
    expect_error(
        lambda: rg.search_resources(ResourceQuery=_stack_query(stack_id, [_MONITOR_TYPE])),
        *_TYPE_REFUSED,
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
