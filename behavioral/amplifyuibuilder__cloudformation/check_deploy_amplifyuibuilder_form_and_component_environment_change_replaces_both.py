"""deploy-amplifyuibuilder-form-and-component-environment-change-replaces-both."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-amplifyuibuilder-form-and-component-environment-change-replaces-both"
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

_GONE = ("404", "The item specified was not found")
# A Form Id is "f-" and a Component Id "c-", each followed by 18 letters or digits.
_ID = {"Feedback": re.compile(r"f-[A-Za-z0-9]{18}"),
       "Caption": re.compile(r"c-[A-Za-z0-9]{18}")}


def _entity_name(ctx, prefix):
    """A unique UI Builder entity name: letters and digits only, leading capital."""
    raw = ctx.unique_name(prefix).replace("-", "")
    return raw[0].upper() + raw[1:]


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


def _template(app_id, form_name, component_name, env):
    """A form and a component of Amplify app ``app_id``, both in backend environment ``env``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Feedback": {"Type": "AWS::AmplifyUIBuilder::Form", "Properties": {
                "AppId": app_id,
                "EnvironmentName": env,
                "Name": form_name,
                "DataType": {"DataSourceType": "Custom", "DataTypeName": "Feedback"},
                "FormActionType": "create",
                "SchemaVersion": "1.0",
                "Fields": {"comment": {"Label": "Comment"}},
                "Style": {"VerticalGap": {"Value": "6px"}},
                "SectionalElements": {},
            }},
            "Caption": {"Type": "AWS::AmplifyUIBuilder::Component", "Properties": {
                "AppId": app_id,
                "EnvironmentName": env,
                "Name": component_name,
                "ComponentType": "Text",
                "Properties": {"children": {"Value": "Thanks for writing"}},
                "Variants": [],
                "Overrides": {},
                "BindingProperties": {},
            }},
        },
        "Outputs": {
            "FeedbackRef": {"Value": {"Ref": "Feedback"}},
            "FeedbackId": {"Value": {"Fn::GetAtt": ["Feedback", "Id"]}},
            "CaptionRef": {"Value": {"Ref": "Caption"}},
            "CaptionId": {"Value": {"Fn::GetAtt": ["Caption", "Id"]}},
        },
    })


def _named(uib, op, app_id, env, name):
    """Ids of the ``op`` entities called ``name`` in ``app_id``'s ``env``, over every page."""
    return [e["id"] for e in paginate(uib, op, "entities", appId=app_id, environmentName=env)
            if e["name"] == name]


def _rows_since_update(cf, stack_id, logical_id):
    """``(status, physical id)`` of ``logical_id``'s rows after the stack's last update began."""
    events = stack_events(cf, stack_id)
    starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
              and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"]
    assert starts, "the stack's events hold no UPDATE_IN_PROGRESS row"
    return [(e["ResourceStatus"], e.get("PhysicalResourceId")) for e in events[starts[-1]:]
            if e["LogicalResourceId"] == logical_id
            and not e["ResourceStatus"].endswith("_IN_PROGRESS")]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing EnvironmentName on a CloudFormation Form and Component replaces both in the same app.

    Each gets a new Id listed under the new environment, and the old environment holds neither.
    """
    cf = ctx.client("cloudformation")
    uib = ctx.client("amplifyuibuilder")
    amp = ctx.client("amplify")
    app_id = _own_app(ctx, amp, "sim2real-xsvc-uibenv-")
    form = _entity_name(ctx, "sim2real-xsvc-uibenv-f-")
    component = _entity_name(ctx, "sim2real-xsvc-uibenv-c-")
    old_env, new_env = "develop", "release"

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-uibenv-stack-"),
                            _template(app_id, form, component, old_env))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = stack_outputs(cf, stack_id)
    old = {"Feedback": before["FeedbackId"], "Caption": before["CaptionId"]}
    for logical, op, name in (("Feedback", "list_forms", form),
                              ("Caption", "list_components", component)):
        assert _ID[logical].fullmatch(old[logical]), f"{logical} Id {old[logical]!r}"
        ref = f"{app_id}|{old_env}|{old[logical]}"
        assert before[f"{logical}Ref"] == ref, f"{logical} Ref {before[f'{logical}Ref']!r}"
        listed = until(lambda o=op, n=name: _named(uib, o, app_id, old_env, n), bool)
        assert listed == [old[logical]], f"{op} under {old_env!r} found {listed!r}"

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(app_id, form, component, new_env))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"environment-changing update ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = stack_outputs(cf, stack_id)
    new = {"Feedback": after["FeedbackId"], "Caption": after["CaptionId"]}
    for logical, op, name in (("Feedback", "list_forms", form),
                              ("Caption", "list_components", component)):
        assert _ID[logical].fullmatch(new[logical]), (
            f"replacement {logical} Id {new[logical]!r}"
        )
        assert new[logical] != old[logical], f"{logical} kept its Id across the environment change"
        new_ref = f"{app_id}|{new_env}|{new[logical]}"
        old_ref = f"{app_id}|{old_env}|{old[logical]}"
        assert after[f"{logical}Ref"] == new_ref, f"{logical} Ref {after[f'{logical}Ref']!r}"
        rows = _rows_since_update(cf, stack_id, logical)
        assert rows == [("UPDATE_COMPLETE", new_ref), ("DELETE_COMPLETE", old_ref)], (
            f"{logical} rows since the update were {rows!r}, expected a replacement"
        )
        listed = until(lambda o=op, n=name: _named(uib, o, app_id, new_env, n), bool)
        assert listed == [new[logical]], f"{op} under {new_env!r} found {listed!r}"
        gone = until(lambda o=op, n=name: _named(uib, o, app_id, old_env, n), lambda r: r == [])
        assert gone == [], f"{op} under {old_env!r} still lists {gone!r}"

    got_form = uib.get_form(appId=app_id, environmentName=new_env, id=new["Feedback"])["form"]
    form_shape = (got_form["environmentName"], got_form["name"],
                  got_form["fields"]["comment"].get("label"))
    assert form_shape == (new_env, form, "Comment"), f"GetForm read {form_shape!r}"
    got_comp = uib.get_component(appId=app_id, environmentName=new_env,
                                 id=new["Caption"])["component"]
    comp_shape = (got_comp["environmentName"], got_comp["name"],
                  got_comp["properties"]["children"].get("value"))
    assert comp_shape == (new_env, component, "Thanks for writing"), (
        f"GetComponent read {comp_shape!r}"
    )
    until_raises(lambda: uib.get_form(appId=app_id, environmentName=old_env,
                                      id=old["Feedback"]))
    expect_error(lambda: uib.get_form(appId=app_id, environmentName=old_env,
                                      id=old["Feedback"]), *_GONE)
    until_raises(lambda: uib.get_component(appId=app_id, environmentName=old_env,
                                           id=old["Caption"]))
    expect_error(lambda: uib.get_component(appId=app_id, environmentName=old_env,
                                           id=old["Caption"]), *_GONE)

    delete_stack(cf, stack_id)
    until_raises(lambda: uib.get_form(appId=app_id, environmentName=new_env,
                                      id=new["Feedback"]))
    expect_error(lambda: uib.get_form(appId=app_id, environmentName=new_env,
                                      id=new["Feedback"]), *_GONE)
    until_raises(lambda: uib.get_component(appId=app_id, environmentName=new_env,
                                           id=new["Caption"]))
    expect_error(lambda: uib.get_component(appId=app_id, environmentName=new_env,
                                           id=new["Caption"]), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
