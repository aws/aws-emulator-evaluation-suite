"""deploy-amplifyuibuilder-theme-component-form-app-id-change-replaces-each."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-amplifyuibuilder-theme-component-form-app-id-change-replaces-each"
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
# A Theme, Component or Form Id is "t-", "c-" or "f-" and 18 letters or digits.
_ID = {"Palette": re.compile(r"t-[A-Za-z0-9]{18}"),
       "Banner": re.compile(r"c-[A-Za-z0-9]{18}"),
       "Signup": re.compile(r"f-[A-Za-z0-9]{18}")}
_READ = {"Palette": "get_theme", "Banner": "get_component", "Signup": "get_form"}
_LIST = {"Palette": "list_themes", "Banner": "list_components", "Signup": "list_forms"}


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


def _template(app_id, names):
    """A theme, a component and a form, all in the Amplify app ``app_id``."""
    common = {"AppId": app_id, "EnvironmentName": _ENV}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Palette": {"Type": "AWS::AmplifyUIBuilder::Theme", "Properties": {
                **common,
                "Name": names["Palette"],
                "Values": [{"Key": "colors", "Value": {"Children": [
                    {"Key": "accent", "Value": {"Value": "#3366cc"}},
                ]}}],
            }},
            "Banner": {"Type": "AWS::AmplifyUIBuilder::Component", "Properties": {
                **common,
                "Name": names["Banner"],
                "ComponentType": "Heading",
                "Properties": {"children": {"Value": "Quarterly report"}},
                "Variants": [],
                "Overrides": {},
                "BindingProperties": {},
            }},
            "Signup": {"Type": "AWS::AmplifyUIBuilder::Form", "Properties": {
                **common,
                "Name": names["Signup"],
                "DataType": {"DataSourceType": "Custom", "DataTypeName": "Signup"},
                "FormActionType": "create",
                "SchemaVersion": "1.0",
                "Fields": {"email": {"Label": "Email address"}},
                "Style": {"OuterPadding": {"Value": "12px"}},
                "SectionalElements": {},
            }},
        },
        "Outputs": {
            **{f"{k}Ref": {"Value": {"Ref": k}} for k in _READ},
            **{f"{k}Id": {"Value": {"Fn::GetAtt": [k, "Id"]}} for k in _READ},
        },
    })


def _named(uib, logical, app_id, name):
    """Ids of the entities of ``logical``'s kind called ``name`` in ``app_id``, over every page."""
    return [e["id"] for e in paginate(uib, _LIST[logical], "entities", appId=app_id,
                                      environmentName=_ENV) if e["name"] == name]


def _read(uib, logical, app_id, entity_id):
    """The entity GetTheme, GetComponent or GetForm returns for ``logical``'s kind."""
    resp = getattr(uib, _READ[logical])(appId=app_id, environmentName=_ENV, id=entity_id)
    return resp[{"Palette": "theme", "Banner": "component", "Signup": "form"}[logical]]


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
    """Changing AppId on a CloudFormation Theme, Component and Form replaces each in the new app.

    Every Id and Ref changes, each property carries over, and the first app holds none of them.
    """
    cf = ctx.client("cloudformation")
    uib = ctx.client("amplifyuibuilder")
    amp = ctx.client("amplify")
    first_id = _own_app(ctx, amp, "sim2real-xsvc-uibmv-a-")
    second_id = _own_app(ctx, amp, "sim2real-xsvc-uibmv-b-")
    names = {k: _entity_name(ctx, f"sim2real-xsvc-uibmv-{k[0].lower()}-") for k in _READ}

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-uibmv-stack-"),
                            _template(first_id, names))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = stack_outputs(cf, stack_id)
    old = {k: before[f"{k}Id"] for k in _READ}
    for k in _READ:
        assert _ID[k].fullmatch(old[k]), f"{k} Id {old[k]!r}"
        ref = f"{first_id}|{_ENV}|{old[k]}"
        assert before[f"{k}Ref"] == ref, f"{k} Ref {before[f'{k}Ref']!r}, expected {ref!r}"
        listed = until(lambda k=k: _named(uib, k, first_id, names[k]), bool)
        assert listed == [old[k]], f"{_LIST[k]} in the first app found {listed!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(second_id, names))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"AppId-changing update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = stack_outputs(cf, stack_id)
    new = {k: after[f"{k}Id"] for k in _READ}
    for k in _READ:
        assert _ID[k].fullmatch(new[k]), f"replacement {k} Id {new[k]!r}"
        new_ref, old_ref = f"{second_id}|{_ENV}|{new[k]}", f"{first_id}|{_ENV}|{old[k]}"
        assert new[k] != old[k], f"{k} kept its Id across an AppId change"
        assert after[f"{k}Ref"] == new_ref, f"{k} Ref {after[f'{k}Ref']!r}, expected {new_ref!r}"
        rows = _rows_since_update(cf, stack_id, k)
        assert rows == [("UPDATE_COMPLETE", new_ref), ("DELETE_COMPLETE", old_ref)], (
            f"{k} rows since the update were {rows!r}, expected a replacement"
        )
        listed = until(lambda k=k: _named(uib, k, second_id, names[k]), bool)
        assert listed == [new[k]], f"{_LIST[k]} in the second app found {listed!r}"
        gone = until(lambda k=k: _named(uib, k, first_id, names[k]), lambda r: r == [])
        assert gone == [], f"{_LIST[k]} in the first app still finds {gone!r}"
        until_raises(lambda k=k: _read(uib, k, first_id, old[k]))
        expect_error(lambda k=k: _read(uib, k, first_id, old[k]), *_GONE)

    theme = _read(uib, "Palette", second_id, new["Palette"])
    got = (theme["appId"], theme["name"], theme["values"])
    want = (second_id, names["Palette"], [{"key": "colors", "value": {"children": [
        {"key": "accent", "value": {"value": "#3366cc", "children": []}}]}}])
    assert got == want, f"GetTheme on the replacement read {got!r}, expected {want!r}"
    component = _read(uib, "Banner", second_id, new["Banner"])
    got = (component["appId"], component["name"], component["componentType"],
           component["properties"])
    # The service fills the property's empty bindings and concat members on read.
    want = (second_id, names["Banner"], "Heading",
            {"children": {"value": "Quarterly report", "bindings": {}, "concat": []}})
    assert got == want, f"GetComponent on the replacement read {got!r}, expected {want!r}"
    form = _read(uib, "Signup", second_id, new["Signup"])
    got = (form["appId"], form["name"], form["formActionType"], form["dataType"],
           form["fields"]["email"].get("label"))
    want = (second_id, names["Signup"], "create",
            {"dataSourceType": "Custom", "dataTypeName": "Signup"}, "Email address")
    assert got == want, f"GetForm on the replacement read {got!r}, expected {want!r}"

    delete_stack(cf, stack_id)
    for k in _READ:
        until_raises(lambda k=k: _read(uib, k, second_id, new[k]))
        expect_error(lambda k=k: _read(uib, k, second_id, new[k]), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
