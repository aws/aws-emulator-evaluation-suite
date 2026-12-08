"""stack-refactor-refused-for-stack-with-stack-policy."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "stack-refactor-refused-for-stack-with-stack-policy"
GROUP = "error-semantics"
SERVICES = ["cloudformation"]

# ---- CloudFormation helpers. ----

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


# ---- Check-specific. ----

# Allows every update: the refusal is about a policy being attached, not about what it permits.
_ALLOW_ALL_POLICY = json.dumps({
    "Statement": [{"Effect": "Allow", "Action": "Update:*", "Principal": "*", "Resource": "*"}],
})


def _params_template(params: dict[str, str]) -> str:
    """A template declaring one String SSM parameter per ``logical id -> parameter name``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            logical: {"Type": "AWS::SSM::Parameter",
                      "Properties": {"Name": name, "Type": "String", "Value": "refactor-probe"}}
            for logical, name in params.items()
        },
    })


def _validated(cf, definitions):
    """(refactor id, settled Status, StatusReason): CreateStackRefactor validates in the background.

    A synchronous refusal raises its ClientError, which fails the check with its code and message.
    """
    refactor_id = cf.create_stack_refactor(StackDefinitions=definitions)["StackRefactorId"]
    described = until(
        lambda: cf.describe_stack_refactor(StackRefactorId=refactor_id),
        lambda d: d["Status"] in ("CREATE_COMPLETE", "CREATE_FAILED"),
        timeout_s=240.0,
    )
    return refactor_id, described["Status"], described.get("StatusReason")


def _moves(cf, refactor_id):
    """(action, physical id, source stack, source id, destination stack, destination id) rows."""
    return sorted(
        (a["Action"], a.get("PhysicalResourceId"),
         a["ResourceMapping"]["Source"]["StackName"],
         a["ResourceMapping"]["Source"]["LogicalResourceId"],
         a["ResourceMapping"]["Destination"]["StackName"],
         a["ResourceMapping"]["Destination"]["LogicalResourceId"])
        for a in paginate(cf, "list_stack_refactor_actions", "StackRefactorActions",
                          StackRefactorId=refactor_id)
        if a.get("Entity") == "RESOURCE"
    )


def _logical_ids(cf, stack_id):
    return sorted(r["LogicalResourceId"]
                  for r in cf.describe_stack_resources(StackName=stack_id)["StackResources"])


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStackRefactor refuses a refactor naming a stack that has a stack policy, even one
    allowing every update, while the same move between two policy-free stacks validates.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stack-refactoring.html
    """
    cf = ctx.client("cloudformation")
    pairs = {}
    for variant in ("open", "guarded"):
        keep = ctx.unique_name(f"sim2real-rfpol-{variant}-keep-")
        moved = ctx.unique_name(f"sim2real-rfpol-{variant}-moved-")
        anchor = ctx.unique_name(f"sim2real-rfpol-{variant}-anchor-")
        src = ctx.unique_name(f"sim2real-rfpol-{variant}-src-")
        dst = ctx.unique_name(f"sim2real-rfpol-{variant}-dst-")
        extra = {"StackPolicyBody": _ALLOW_ALL_POLICY} if variant == "guarded" else {}
        src_id = create_stack(ctx, cf, src,
                              _params_template({"Keep": keep, "Moved": moved}), **extra)
        dst_id = create_stack(ctx, cf, dst, _params_template({"Anchor": anchor}))
        pairs[variant] = (src, src_id, dst, dst_id, keep, moved, anchor)

    for _, src_id, _, dst_id, *_ in pairs.values():
        for stack_id in (src_id, dst_id):
            status = wait_stack(cf, stack_id)
            assert status == "CREATE_COMPLETE", (
                f"setup stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
            )

    def definitions(variant):
        src, _, dst, _, keep, moved, anchor = pairs[variant]
        return [
            {"StackName": src, "TemplateBody": _params_template({"Keep": keep})},
            {"StackName": dst, "TemplateBody": _params_template({"Anchor": anchor,
                                                                 "Moved": moved})},
        ]

    # Twin control: the identical move between two policy-free stacks validates, as one MOVE.
    _, o_src_id, _, o_dst_id, _, o_moved, _ = pairs["open"]
    control_id, status, reason = _validated(cf, definitions("open"))
    assert status == "CREATE_COMPLETE", (
        f"the refactor between policy-free stacks ended {status!r}: {reason!r}"
    )
    moves = _moves(cf, control_id)
    assert moves == [("MOVE", o_moved, o_src_id, "Moved", o_dst_id, "Moved")], (
        f"control refactor plans {moves!r}"
    )

    src, src_id, _, dst_id, *_ = pairs["guarded"]
    attached = json.loads(cf.get_stack_policy(StackName=src_id).get("StackPolicyBody") or "null")
    assert attached == json.loads(_ALLOW_ALL_POLICY), f"guarded stack policy reads {attached!r}"
    _, status, reason = _validated(cf, definitions("guarded"))
    # The reason names the guarded source stack (not the destination), then a constant refusal.
    named = f"Stacks [{src}] "
    assert (reason or "").startswith(named), (
        f"refusal reason should start {named!r}, got {reason!r}"
    )
    want = ("are assigned a stack policy; "
            "stack refactors do not support stacks with stack policies")
    assert (status, reason.removeprefix(named)) == ("CREATE_FAILED", want), (
        f"refactor naming a stack with a stack policy ended {(status, reason)!r}"
    )

    # Nothing moved: both guarded stacks still hold exactly what they were created with.
    assert _logical_ids(cf, src_id) == ["Keep", "Moved"], _logical_ids(cf, src_id)
    assert _logical_ids(cf, dst_id) == ["Anchor"], _logical_ids(cf, dst_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
