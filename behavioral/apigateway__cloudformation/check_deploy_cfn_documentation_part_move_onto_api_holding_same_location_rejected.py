"""deploy-cfn-documentation-part-move-onto-api-holding-same-location-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-documentation-part-move-onto-api-holding-same-location-rejected"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

# CloudFormation helpers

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
    """CreateStack with a tag naming the stack; the delete is registered before the call."""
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


def _refusal(fn, undo=None):
    """``(code, message)`` of the ClientError ``fn()`` raises; an unexpected success fails.

    On that success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


# The template and the check

_CONFLICT = "Documentation part already exists for the specified location: type 'API'."


def _template(names, host, with_anchor):
    """Two REST APIs, a movable API-level part on ``host`` and, optionally, one fixed on Second."""
    resources = {
        "First": {"Type": "AWS::ApiGateway::RestApi", "Properties": {"Name": names["first"]}},
        "Second": {"Type": "AWS::ApiGateway::RestApi", "Properties": {"Name": names["second"]}},
        "Mover": {"Type": "AWS::ApiGateway::DocumentationPart", "Properties": {
            "RestApiId": {"Ref": host},
            "Location": {"Type": "API"},
            "Properties": json.dumps({"description": names["mover"]}),
        }},
    }
    if with_anchor:
        resources["Anchor"] = {"Type": "AWS::ApiGateway::DocumentationPart", "Properties": {
            "RestApiId": {"Ref": "Second"},
            "Location": {"Type": "API"},
            "Properties": json.dumps({"description": names["anchor"]}),
        }}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {
            "FirstId": {"Value": {"Ref": "First"}},
            "SecondId": {"Value": {"Ref": "Second"}},
            "MoverId": {"Value": {"Ref": "Mover"}},
        },
    })


def _descriptions(agw, api_id):
    """(id, description) of every documentation part on ``api_id``, sorted."""
    return sorted((p["id"], json.loads(p["properties"])["description"])
                  for p in paginate(agw, "get_documentation_parts", "items", restApiId=api_id))


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DocumentationPart moved onto an API that already documents the same location is refused:
    the update rolls back with the part still on its first API, and succeeds once the slot is free.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigateway-documentationpart.html
    """
    cf = ctx.client("cloudformation")
    agw = ctx.client("apigateway")
    names = {
        "first": ctx.unique_name("sim2real-xsvc-docclash-a-"),
        "second": ctx.unique_name("sim2real-xsvc-docclash-b-"),
        "mover": ctx.unique_name("mover-"),
        "anchor": ctx.unique_name("anchor-"),
    }

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-docclash-"),
                            _template(names, "First", with_anchor=True))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    first, second, mover = out["FirstId"], out["SecondId"], out["MoverId"]
    anchor = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Anchor"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert until(lambda: _descriptions(agw, first), bool) == [(mover, names["mover"])], (
        "the first API does not hold exactly the mover part"
    )
    assert until(lambda: _descriptions(agw, second), bool) == [(anchor, names["anchor"])], (
        "the second API does not hold exactly the anchor part"
    )

    # The API itself refuses a second part at a location that already has one.
    got = _refusal(
        lambda: agw.create_documentation_part(
            restApiId=second, location={"type": "API"},
            properties=json.dumps({"description": names["mover"]})),
        undo=lambda part: ctx.on_cleanup(lambda pid=part["id"]: agw.delete_documentation_part(
            restApiId=second, documentationPartId=pid)),
    )
    assert got == ("ConflictException", _CONFLICT), (
        f"a second API-level part on the second API answered {got!r}"
    )

    cf.update_stack(StackName=stack_id, TemplateBody=_template(names, "Second", with_anchor=True))
    status = wait_stack(cf, stack_id)
    events = stack_events(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"clashing move ended {status!r}: {decisive_rows(events, 'Mover')!r}"
    )
    # Exactly one refused update of the mover, refused for the location the second API holds.
    reason = failed_reason(events, "Mover", "UPDATE_FAILED") or ""
    assert _CONFLICT in reason, f"the mover's update failed for another reason: {reason[:300]!r}"

    # Rolled back: the mover keeps its id on the first API, the second API holds only the anchor.
    assert stack_outputs(cf, stack_id)["MoverId"] == mover, "the rollback changed the mover's id"
    assert until(lambda: _descriptions(agw, first), bool) == [(mover, names["mover"])], (
        "the mover left the first API"
    )
    assert until(lambda: _descriptions(agw, second), bool) == [(anchor, names["anchor"])], (
        "the refused move left a part on the second API"
    )

    # Free the slot, then the same move succeeds and replaces the part onto the second API.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(names, "First", with_anchor=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"dropping the anchor ended {status!r}"
    until(lambda: _descriptions(agw, second), lambda parts: parts == [])
    got = _refusal(lambda: agw.get_documentation_part(restApiId=second, documentationPartId=anchor))
    assert got == ("NotFoundException", "Invalid Documentation part identifier specified"), (
        f"GetDocumentationPart on the dropped anchor answered {got!r}"
    )
    cf.update_stack(StackName=stack_id, TemplateBody=_template(names, "Second", with_anchor=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"the move onto the freed API ended {status!r}"
    moved = stack_outputs(cf, stack_id)["MoverId"]
    assert until(lambda: _descriptions(agw, second), bool) == [(moved, names["mover"])], (
        "the second API does not hold exactly the moved part"
    )
    assert until(lambda: _descriptions(agw, first), lambda parts: parts == []) == [], (
        "the first API still holds a part after the move"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
