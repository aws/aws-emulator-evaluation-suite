"""deploy-component-version-inline-recipe-same-version-update-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-component-version-inline-recipe-same-version-update-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "greengrassv2"]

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


# The template and the check

def _recipe(name, version, note):
    """A minimal Linux recipe; ``note`` is the description the update changes."""
    return json.dumps({
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": name,
        "ComponentVersion": version,
        "ComponentDescription": note,
        "ComponentPublisher": "sim2real",
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {"run": "echo ready"}}],
    }, sort_keys=True)


def _template(name, version, note):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Component": {"Type": "AWS::GreengrassV2::ComponentVersion", "Properties": {
            "InlineRecipe": _recipe(name, version, note),
            "Tags": {"sim2real-component": name},
        }}},
        "Outputs": {
            "Ref": {"Value": {"Ref": "Component"}},
            "Arn": {"Value": {"Fn::GetAtt": ["Component", "Arn"]}},
            "ComponentVersion": {"Value": {"Fn::GetAtt": ["Component", "ComponentVersion"]}},
        },
    })


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _listed_versions(gg, arn):
    return [v["arn"] for v in paginate(gg, "list_component_versions", "componentVersions", arn=arn)]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack update that changes the inline recipe but keeps its version fails on the component and
    rolls back leaving the version untouched, while bumping the version replaces the resource with
    a new ARN and deletes the old version.
    """
    cf = ctx.client("cloudformation")
    gg = ctx.client("greengrassv2")
    stack = ctx.unique_name("sim2real-xsvc-ggcv-")
    name = ctx.unique_name("sim2real-xsvc-ggcv-c-")

    stack_id = create_stack(ctx, cf, stack, _template(name, "1.0.0", "first"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    old_arn = f"arn:{partition}:greengrass:{ctx.region}:{ctx.account}:components:{name}:versions:1.0.0"
    assert (out["Ref"], out["Arn"], out["ComponentVersion"]) == (old_arn, old_arn, "1.0.0"), (
        f"Ref/Arn/ComponentVersion outputs {out!r}, expected {old_arn!r} and '1.0.0'"
    )
    listed = until(lambda: _listed_versions(gg, old_arn), lambda v: old_arn in v)
    assert listed == [old_arn], f"ListComponentVersions lists {listed!r}"
    first = gg.describe_component(arn=old_arn)
    assert (first["componentVersion"], first["description"]) == ("1.0.0", "first"), (
        f"DescribeComponent reads {(first['componentVersion'], first['description'])!r}"
    )
    assert first["tags"].get("sim2real-component") == name, f"component tags {first['tags']!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(name, "1.0.0", "second"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"same-version recipe update ended {status!r}"
    rows = decisive_rows(stack_events(cf, stack_id), "Component")
    assert rows.count(("Component", "UPDATE_FAILED")) == 1, (
        f"the same-version replacement should fail once on the component, rows {rows!r}"
    )
    kept = gg.describe_component(arn=old_arn)
    assert (kept["description"], kept["creationTimestamp"]) == (
        "first", first["creationTimestamp"]), (
        f"the refused update changed the version: {(kept['description'], kept['creationTimestamp'])!r}"
    )
    assert stack_outputs(cf, stack_id)["Ref"] == old_arn, "the rolled-back stack moved its Ref"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(name, "1.0.1", "second"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"version-bumping recipe update ended {status!r}"
    new_arn = old_arn[: -len("1.0.0")] + "1.0.1"
    out = stack_outputs(cf, stack_id)
    assert (out["Ref"], out["ComponentVersion"]) == (new_arn, "1.0.1"), (
        f"after replacement the outputs are {out!r}, expected {new_arn!r}"
    )
    second = gg.describe_component(arn=new_arn)
    assert (second["componentVersion"], second["description"]) == ("1.0.1", "second"), (
        f"the replacement reads {(second['componentVersion'], second['description'])!r}"
    )
    until_raises(lambda: gg.describe_component(arn=old_arn))
    gone = _refusal(lambda: gg.describe_component(arn=old_arn))
    assert gone == ("ResourceNotFoundException",
                    f"Component ({name}:1.0.0) does not exist in account {ctx.account}."), (
        f"the replaced version reads {gone!r}"
    )
    remaining = until(lambda: _listed_versions(gg, new_arn), lambda v: v == [new_arn])
    assert remaining == [new_arn], f"after replacement ListComponentVersions lists {remaining!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: gg.describe_component(arn=new_arn))
    gone = _refusal(lambda: gg.describe_component(arn=new_arn))
    assert gone == ("ResourceNotFoundException",
                    f"Component ({name}:1.0.1) does not exist in account {ctx.account}."), (
        f"after the stack delete the version reads {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
