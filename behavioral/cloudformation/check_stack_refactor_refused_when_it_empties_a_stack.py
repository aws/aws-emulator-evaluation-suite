"""stack-refactor-refused-when-it-empties-a-stack."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "stack-refactor-refused-when-it-empties-a-stack"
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


def _params_template(params: dict[str, str]) -> str:
    """A template declaring one String SSM parameter per ``logical id -> parameter name``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            logical: {"Type": "AWS::SSM::Parameter",
                      "Properties": {"Name": name, "Type": "String", "Value": "emptied-probe"}}
            for logical, name in params.items()
        },
    })


def _empty_template() -> str:
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {}})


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
    """CreateStackRefactor refuses a move that would leave its source stack with no resources,
    while moving one of two resources out of an otherwise identical stack validates.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stack-refactoring.html
    """
    cf = ctx.client("cloudformation")
    names = {k: ctx.unique_name(f"sim2real-rfempty-{k}-")
             for k in ("partsrc", "partdst", "solesrc", "soledst")}
    params = {k: ctx.unique_name(f"sim2real-rfempty-{k}-")
              for k in ("stay", "go", "lone", "dstanchor", "soleanchor")}
    templates = {
        "partsrc": _params_template({"Stay": params["stay"], "Go": params["go"]}),
        "partdst": _params_template({"Anchor": params["dstanchor"]}),
        "solesrc": _params_template({"Lone": params["lone"]}),
        "soledst": _params_template({"Anchor": params["soleanchor"]}),
    }
    ids = {k: create_stack(ctx, cf, names[k], templates[k]) for k in names}
    for stack_id in ids.values():
        status = wait_stack(cf, stack_id)
        assert status == "CREATE_COMPLETE", (
            f"setup stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
        )

    # Twin control: moving one of two parameters out leaves the source non-empty and validates.
    control_id, status, reason = _validated(cf, [
        {"StackName": names["partsrc"], "TemplateBody": _params_template({"Stay": params["stay"]})},
        {"StackName": names["partdst"], "TemplateBody": _params_template(
            {"Anchor": params["dstanchor"], "Go": params["go"]})},
    ])
    assert status == "CREATE_COMPLETE", f"the partial move ended {status!r}: {reason!r}"
    moves = _moves(cf, control_id)
    assert moves == [("MOVE", params["go"], ids["partsrc"], "Go", ids["partdst"], "Go")], (
        f"control refactor plans {moves!r}"
    )

    _, status, reason = _validated(cf, [
        {"StackName": names["solesrc"], "TemplateBody": _empty_template()},
        {"StackName": names["soledst"], "TemplateBody": _params_template(
            {"Anchor": params["soleanchor"], "Lone": params["lone"]})},
    ])
    # The reason names the emptied source stack by its id, then a constant template error.
    named = f"{ids['solesrc']}: "
    assert (reason or "").startswith(named), (
        f"refusal reason should start {named!r}, got {reason!r}"
    )
    want = "Template format error: At least one Resources member must be defined."
    assert (status, reason.removeprefix(named)) == ("CREATE_FAILED", want), (
        f"refactor emptying its source stack ended {(status, reason)!r}"
    )

    # Nothing moved: the source still holds its one parameter and the destination its anchor.
    assert _logical_ids(cf, ids["solesrc"]) == ["Lone"], _logical_ids(cf, ids["solesrc"])
    assert _logical_ids(cf, ids["soledst"]) == ["Anchor"], _logical_ids(cf, ids["soledst"])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
