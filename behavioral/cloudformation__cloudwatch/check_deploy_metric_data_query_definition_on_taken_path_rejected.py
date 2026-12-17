"""deploy-metric-data-query-definition-on-taken-path-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-metric-data-query-definition-on-taken-path-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudwatch"]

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



# ---- Check-specific: the template, then run(). ----

_HOLDER_EXPR = 'SELECT AVG(NetworkIn) FROM SCHEMA("AWS/EC2", InstanceId)'
_CLAIMANT_EXPR = 'SELECT MIN(NetworkOut) FROM SCHEMA("AWS/EC2", InstanceId)'
_REJECTED = (
    "A query with path '<name>' already exists. Response body: "
    '{"__type":"com.amazonaws.cloudwatch.v2010_08_01#ConflictException"} '
    "(Service: CloudWatch; Operation: PutMetricDataQueryDefinition; Status Code: 400; "
    "Error Code: ConflictException; Request ID: <id>)",
    "AlreadyExists",
)


def _template(path, expression):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Saved": {"Type": "AWS::CloudWatch::MetricDataQueryDefinition",
                                "Properties": {"Path": path, "Expression": expression,
                                               "Type": "SQL"}}},
        "Outputs": {"SavedId": {"Value": {"Fn::GetAtt": ["Saved", "Id"]}}},
    })


def _ids_on(cw, path):
    """Ids of every listed saved query on ``path``, across all pages."""
    items = paginate(cw, "list_metric_data_query_definitions", "Items")
    return sorted(i["Id"] for i in items if i["Path"] == path)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack declaring a saved metric query on a path another definition holds fails and rolls back.

    The handler fails the resource with HandlerErrorCode AlreadyExists, wrapping CloudWatch's
    duplicate-path message; the holder is untouched, while the same template on a free path deploys.
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    holder_stack = ctx.unique_name("sim2real-cfnmqd-hold-")
    taken = f"{holder_stack}/shared/network"
    free = f"{holder_stack}/spare/network"

    holder_id = create_stack(ctx, cf, holder_stack, _template(taken, _HOLDER_EXPR))
    status = wait_stack(cf, holder_id)
    assert status == "CREATE_COMPLETE", (
        f"holder stack ended {status!r}: {decisive_rows(stack_events(cf, holder_id))!r}"
    )
    holder_def = stack_outputs(cf, holder_id)["SavedId"]
    on_taken = until(lambda: _ids_on(cw, taken), bool)
    assert on_taken == [holder_def], f"ids on the taken path {on_taken!r}, holder {holder_def!r}"

    bad_name = ctx.unique_name("sim2real-cfnmqd-claim-")
    bad_id = create_stack(ctx, cf, bad_name, _template(taken, _CLAIMANT_EXPR))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", (
        f"claimant stack ended {status!r}: {decisive_rows(stack_events(cf, bad_id))!r}"
    )
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Saved")
    got = handler_reason(reason, ctx.account, taken, holder_stack, bad_name)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # The holder keeps the path and its own expression; no second definition was left behind.
    on_taken = _ids_on(cw, taken)
    assert on_taken == [holder_def], f"after the refusal the taken path lists {on_taken!r}"
    held = cw.get_metric_data_query_definition(Id=holder_def)
    assert (held["Path"], held["Expression"]) == (taken, _HOLDER_EXPR), (
        f"holder reads {(held['Path'], held['Expression'])!r}"
    )

    # Positive control: the claimant's template with only the path made free deploys.
    good_name = ctx.unique_name("sim2real-cfnmqd-free-")
    good_id = create_stack(ctx, cf, good_name, _template(free, _CLAIMANT_EXPR))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"free-path stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    good_def = stack_outputs(cf, good_id)["SavedId"]
    read = until(lambda: cw.get_metric_data_query_definition(Id=good_def),
                 lambda r: r["Path"] == free)
    assert (read["Path"], read["Expression"]) == (free, _CLAIMANT_EXPR), (
        f"free-path definition reads {(read['Path'], read['Expression'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
