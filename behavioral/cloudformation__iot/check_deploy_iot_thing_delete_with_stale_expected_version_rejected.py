"""deploy-iot-thing-delete-with-stale-expected-version-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-iot-thing-delete-with-stale-expected-version-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "iot"]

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


def _template(thing_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Thing": {"Type": "AWS::IoT::Thing", "Properties": {
                "ThingName": thing_name,
                "AttributePayload": {"Attributes": {"site": "line-four"}},
            }},
        },
        "Outputs": {
            "ThingRef": {"Value": {"Ref": "Thing"}},
            "ThingArn": {"Value": {"Fn::GetAtt": ["Thing", "Arn"]}},
        },
    })


def _not_found(account, name):
    return "ResourceNotFoundException", f"Thing {account}:{name} not found."


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """DeleteThing on a stack-declared thing with a stale expectedVersion is refused; it survives.

    The same call with the thing's current version deletes a twin, and once the stack is deleted
    the thing reads not found and DeleteThing of its name answers as the registry defines.
    """
    cf = ctx.client("cloudformation")
    iot = ctx.client("iot")
    stack = ctx.unique_name("sim2real-xsvc-iotdv-")
    thing = ctx.unique_name("sim2real-xsvc-iotdv-thing-")
    twin = ctx.unique_name("sim2real-xsvc-iotdv-twin-")

    stack_id = create_stack(ctx, cf, stack, _template(thing))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert out["ThingRef"] == thing, f"Ref {out['ThingRef']!r} != {thing!r}"
    before = iot.describe_thing(thingName=thing)
    assert (before["thingArn"], before["attributes"]) == (out["ThingArn"], {"site": "line-four"}), (
        f"DescribeThing arn/attributes {before['thingArn']!r}, {before['attributes']!r}"
    )
    version = before["version"]

    # Positive control: a twin of the same shape deletes with its own current version.
    made = iot.create_thing(thingName=twin, attributePayload={"attributes": {"site": "line-four"}})
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=twin)))
    twin_version = iot.describe_thing(thingName=twin)["version"]
    assert made["thingName"] == twin, f"CreateThing answered {made['thingName']!r}"
    iot.delete_thing(thingName=twin, expectedVersion=twin_version)
    expect_error(lambda: iot.describe_thing(thingName=twin), *_not_found(ctx.account, twin))

    # The one break: a version one past the thing's current version.
    stale = version + 1
    conflict = ("VersionConflictException",
                f"The version for thing {thing} does not match the expected version.")
    expect_error(lambda: iot.delete_thing(thingName=thing, expectedVersion=stale), *conflict)
    after = iot.describe_thing(thingName=thing)
    assert (after["version"], after["attributes"]) == (version, before["attributes"]), (
        f"after the refused delete the thing reads {after['version']!r}, {after['attributes']!r}"
    )

    delete_stack(cf, stack_id)
    expect_error(lambda: iot.describe_thing(thingName=thing), *_not_found(ctx.account, thing))
    # DeleteThing of a name the registry no longer holds succeeds without an error.
    gone = iot.delete_thing(thingName=thing)
    status = gone["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"DeleteThing of a deleted thing answered HTTP {status!r}"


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
