"""deploy-deadline-queuelimitassociation-round-trip-and-child-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-deadline-queuelimitassociation-round-trip-and-child-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "deadline"]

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


# ---- Check-specific: the template, then run(). ----


_DEADLINE_ID = re.compile(r"\b(farm|queueenv|queue|budget|limit)-[0-9a-f]{32}\b")


def _deadline_id(value, kind):
    """``value``, asserted to have the model's id pattern: ``<kind>-`` then 32 hex digits."""
    assert isinstance(value, str) and re.fullmatch(rf"{kind}-[0-9a-f]{{32}}", value), (
        f"the {kind} id output is not {kind}- plus 32 lowercase hex digits")
    return value


def _expect_gone(fn, code, message):
    """Assert ``fn()`` raises ``code`` with ``message``, where each Deadline id reads ``<kind-id>``.

    The ids differ per run, so they are masked by their model pattern and the rest compared exactly.
    """
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), _DEADLINE_ID.sub(r"<\1-id>", err.get("Message", "")))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out: declare it in
    cleanup.leftovers rather than pretend it converged.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _reap_queue_log_groups(logs, names):
    """Reap the log group Deadline creates for each queue; its delete leaves the group behind."""
    for name in list(names):
        _reap_log_group(logs, name)


def _stack_body(label, amount, with_association=True):
    farm = {"Fn::GetAtt": ["Farm", "FarmId"]}
    resources = {
        "Farm": {"Type": "AWS::Deadline::Farm", "Properties": {"DisplayName": label}},
        "Queue": {"Type": "AWS::Deadline::Queue", "Properties": {
            "FarmId": farm, "DisplayName": label}},
        "Slots": {"Type": "AWS::Deadline::Limit", "Properties": {
            "FarmId": farm, "DisplayName": label, "AmountRequirementName": amount,
            "MaxCount": 4}},
    }
    outputs = {
        "FarmId": {"Value": farm},
        "QueueId": {"Value": {"Fn::GetAtt": ["Queue", "QueueId"]}},
        "LimitId": {"Value": {"Fn::GetAtt": ["Slots", "LimitId"]}},
    }
    if with_association:
        resources["Binding"] = {"Type": "AWS::Deadline::QueueLimitAssociation", "Properties": {
            "FarmId": farm,
            "QueueId": {"Fn::GetAtt": ["Queue", "QueueId"]},
            "LimitId": {"Fn::GetAtt": ["Slots", "LimitId"]},
        }}
        outputs["BindingRef"] = {"Value": {"Ref": "Binding"}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _bindings(dl, farm_id, **scope):
    rows = paginate(dl, "list_queue_limit_associations", "queueLimitAssociations",
                    farmId=farm_id, **scope)
    return sorted((r["queueId"], r["limitId"], r["status"]) for r in rows)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation queue-limit association reads back through Deadline as an ACTIVE pairing
    of the stack's queue and limit; dropping it from the stack removes the pairing while the queue
    and the limit remain.
    """
    cfn = ctx.client("cloudformation")
    dl = ctx.client("deadline")
    logs = ctx.client("logs")
    label = ctx.unique_name("sim2real-dlqla-")
    amount = "amount." + label.replace("-", "_")
    queue_log_groups = []
    # Registered before the stack, so it runs after the stack's delete has removed the queue.
    ctx.on_cleanup(lambda: _reap_queue_log_groups(logs, queue_log_groups))
    stack_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-dlqla-stk-"),
                            _stack_body(label, amount))
    status = wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}")
    out = stack_outputs(cfn, stack_id)
    farm_id = _deadline_id(out["FarmId"], "farm")
    queue_id = _deadline_id(out["QueueId"], "queue")
    limit_id = _deadline_id(out["LimitId"], "limit")
    queue_log_groups.append(f"/aws/deadline/{farm_id}/{queue_id}")

    # Seen from both ends: listed under the queue and under the limit, exactly once each.
    want = [(queue_id, limit_id, "ACTIVE")]
    by_queue = until(lambda: _bindings(dl, farm_id, queueId=queue_id), bool)
    assert by_queue == want, f"the queue's associations are {by_queue!r}, expected {want!r}"
    by_limit = until(lambda: _bindings(dl, farm_id, limitId=limit_id), bool)
    assert by_limit == want, f"the limit's associations are {by_limit!r}, expected {want!r}"
    assert out["BindingRef"] == f"{farm_id}|{limit_id}|{queue_id}", (
        f"Ref of the association is {out['BindingRef']!r}, expected FarmId|LimitId|QueueId")

    got = dl.get_queue_limit_association(farmId=farm_id, queueId=queue_id, limitId=limit_id)
    seen = {k: got.get(k) for k in ("queueId", "limitId", "status")}
    assert seen == {"queueId": queue_id, "limitId": limit_id, "status": "ACTIVE"}, (
        f"GetQueueLimitAssociation reports {seen!r}")
    limit = dl.get_limit(farmId=farm_id, limitId=limit_id)
    assert (limit["amountRequirementName"], limit["maxCount"]) == (amount, 4), (
        f"GetLimit reports {(limit['amountRequirementName'], limit['maxCount'])!r}")

    # Child before parents: the update drops only the association; queue and limit still answer.
    cfn.update_stack(StackName=stack_id,
                     TemplateBody=_stack_body(label, amount, with_association=False))
    status = wait_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"association-removing update ended {status!r}"
    assert dl.get_queue(farmId=farm_id, queueId=queue_id)["displayName"] == label, (
        "the queue should survive the association's removal")
    assert dl.get_limit(farmId=farm_id, limitId=limit_id)["limitId"] == limit_id, (
        "the limit should survive the association's removal")
    binding_gone = (
        "ResourceNotFoundException",
        "Resource of type queue-limit-association with id <farm-id>, <queue-id> and "
        "<limit-id> does not exist.",
    )
    _expect_gone(lambda: dl.get_queue_limit_association(
        farmId=farm_id, queueId=queue_id, limitId=limit_id), *binding_gone)
    left = until(lambda: _bindings(dl, farm_id, queueId=queue_id), lambda r: r == [])
    assert left == [], f"the queue still lists associations {left!r}"

    delete_stack(cfn, stack_id)
    farm_gone = ("ResourceNotFoundException",
                 "Resource of type farm with id <farm-id> does not exist.")
    _expect_gone(lambda: dl.get_farm(farmId=farm_id), *farm_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
