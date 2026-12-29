"""deploy-amplifyuibuilder-component-move-into-app-holding-its-name-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-amplifyuibuilder-component-move-into-app-holding-its-name-rejected"
GROUP = "deploy"
SERVICES = ["amplifyuibuilder", "cloudformation"]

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

_ENV = "staging"
_GONE = ("404", "The item specified was not found")
# The stable parts of a handler failure: the service's text and status, and the handler code.
_HANDLER_REASON = re.compile(
    r'Resource handler returned message: "(?P<message>.+) \(Service: AmplifyUiBuilder, '
    r"Status Code: (?P<status>\d+), Request ID: [0-9a-f-]+\) \(SDK Attempt Count: \d+\)\" "
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)"
)
# A Component Id is "c-" and 18 letters or digits.
_COMPONENT_ID = re.compile(r"c-[A-Za-z0-9]{18}")


def _entity_name(ctx, prefix):
    """A unique UI Builder entity name: letters and digits only, leading capital."""
    raw = ctx.unique_name(prefix).replace("-", "")
    return raw[0].upper() + raw[1:]


def _component(app_id, name, label):
    return {"Type": "AWS::AmplifyUIBuilder::Component", "Properties": {
        "AppId": app_id,
        "EnvironmentName": _ENV,
        "Name": name,
        "ComponentType": "Text",
        "Properties": {"children": {"Value": label}},
        "Variants": [],
        "Overrides": {},
        "BindingProperties": {},
    }}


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


def _own_app(ctx, amp, prefix):
    """A new Amplify app, deleted at cleanup after every stack that uses it."""
    name = ctx.unique_name(prefix)
    app_id = amp.create_app(name=name, tags={"sim2real": name})["app"]["appId"]
    ctx.on_cleanup(_teardown(lambda a=app_id: amp.delete_app(appId=a), "NotFoundException"))
    return app_id


def _template(mover_app, mover_name, resident_app, resident_name):
    """``Mover`` in app ``mover_app``; ``Resident`` in app ``resident_app``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Mover": _component(mover_app, mover_name, "moving"),
            "Resident": _component(resident_app, resident_name, "staying"),
        },
        "Outputs": {
            "MoverId": {"Value": {"Fn::GetAtt": ["Mover", "Id"]}},
            "ResidentId": {"Value": {"Fn::GetAtt": ["Resident", "Id"]}},
        },
    })


def _components_named(uib, app_id, name):
    """Ids of the components called ``name`` in ``app_id``'s environment, over every page."""
    return [e["id"] for e in paginate(uib, "list_components", "entities", appId=app_id,
                                      environmentName=_ENV) if e["name"] == name]


def _update(cf, stack_id, template):
    cf.update_stack(StackName=stack_id, TemplateBody=template)
    return wait_stack(cf, stack_id)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Replacing a Component into an app that already holds its name fails and rolls back intact.

    The handler fails AlreadyExists; once the holder is renamed, the identical move replaces it.
    """
    cf = ctx.client("cloudformation")
    uib = ctx.client("amplifyuibuilder")
    amp = ctx.client("amplify")
    first_id = _own_app(ctx, amp, "sim2real-xsvc-uibdup-a-")
    second_id = _own_app(ctx, amp, "sim2real-xsvc-uibdup-b-")
    shared = _entity_name(ctx, "sim2real-xsvc-uibdup-")
    renamed = _entity_name(ctx, "sim2real-xsvc-uibdup-r-")

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-uibdup-stack-"),
                            _template(first_id, shared, second_id, shared))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"one name in two apps ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    mover_id, resident_id = out["MoverId"], out["ResidentId"]
    for label, entity_id in (("Mover", mover_id), ("Resident", resident_id)):
        assert _COMPONENT_ID.fullmatch(entity_id), f"{label} Id {entity_id!r}"

    # The move's replacement would be created under a name the second app already holds.
    status = _update(cf, stack_id, _template(second_id, shared, second_id, shared))
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"the colliding move ended {status!r}"
    reasons = [e.get("ResourceStatusReason") or "" for e in stack_events(cf, stack_id)
               if e["LogicalResourceId"] == "Mover" and e["ResourceStatus"] == "UPDATE_FAILED"]
    parsed = [m and (m["code"], m["status"], m["message"])
              for m in map(_HANDLER_REASON.fullmatch, reasons)]
    assert parsed == [("AlreadyExists", "409", "Item name already exists")], (
        f"Mover UPDATE_FAILED reasons {reasons!r}"
    )
    assert stack_outputs(cf, stack_id)["MoverId"] == mover_id, "rollback changed Mover's Id"
    kept = uib.get_component(appId=first_id, environmentName=_ENV, id=mover_id)["component"]
    assert (kept["appId"], kept["name"]) == (first_id, shared), (
        f"the original component reads {(kept['appId'], kept['name'])!r} after the rollback"
    )
    holders = until(lambda: _components_named(uib, second_id, shared), lambda r: r != [])
    assert holders == [resident_id], f"the second app holds {holders!r} under the shared name"

    # Restore: rename the holder in place, then the identical move replaces the component.
    status = _update(cf, stack_id, _template(first_id, shared, second_id, renamed))
    assert status == "UPDATE_COMPLETE", f"renaming the holder ended {status!r}"
    out = stack_outputs(cf, stack_id)
    assert out["ResidentId"] == resident_id, "renaming the holder replaced it"
    status = _update(cf, stack_id, _template(second_id, shared, second_id, renamed))
    assert status == "UPDATE_COMPLETE", (
        f"the move after the rename ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    moved_id = stack_outputs(cf, stack_id)["MoverId"]
    assert _COMPONENT_ID.fullmatch(moved_id), f"moved Mover Id {moved_id!r}"
    assert moved_id != mover_id, "the moved component kept its Id"
    holders = until(lambda: _components_named(uib, second_id, shared), lambda r: r != [])
    assert holders == [moved_id], f"the second app holds {holders!r} under the shared name"
    until_raises(lambda: uib.get_component(appId=first_id, environmentName=_ENV, id=mover_id))
    expect_error(lambda: uib.get_component(appId=first_id, environmentName=_ENV, id=mover_id),
                 *_GONE)

    delete_stack(cf, stack_id)
    for entity_id in (moved_id, resident_id):
        until_raises(lambda e=entity_id: uib.get_component(appId=second_id,
                                                           environmentName=_ENV, id=e))
        expect_error(lambda e=entity_id: uib.get_component(appId=second_id,
                                                           environmentName=_ENV, id=e), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
