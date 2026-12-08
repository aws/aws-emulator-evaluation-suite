"""deploy-connect-view-version-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-view-version-round-trip-then-child-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "connect"]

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


def expect_error(fn, code, message, undo=None, mask=()):
    """Assert ``fn()`` raises exactly ``(code, message)``, each run id in ``mask`` read as ``<id>``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message")
        for run_id in mask:
            text = text.replace(run_id, "<id>") if isinstance(text, str) else text
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_PAGE = {
    "Head": {"Title": "Callback form", "Configuration": {"Layout": {"Columns": ["12"]}}},
    "Body": [
        {"_id": "form_box", "Type": "Container", "Props": {}, "Content": [
            {"_id": "submit_button", "Type": "Button", "Props": {"Action": "Submit"},
             "Content": ["Submit"]},
        ]},
    ],
}


def _body(alias, view, note, with_version=True):
    """An instance, a published customer-managed view, and unless dropped one version of it."""
    resources = {
        "Center": {
            "Type": "AWS::Connect::Instance",
            "Properties": {
                "IdentityManagementType": "CONNECT_MANAGED",
                "InstanceAlias": alias,
                "Attributes": {"InboundCalls": False, "OutboundCalls": False},
            },
        },
        "Form": {
            "Type": "AWS::Connect::View",
            "Properties": {
                "InstanceArn": {"Fn::GetAtt": ["Center", "Arn"]},
                "Name": view,
                "Template": _PAGE,
                "Actions": ["Submit"],
            },
        },
    }
    outputs = {
        "CenterId": {"Value": {"Fn::GetAtt": ["Center", "Id"]}},
        "FormArn": {"Value": {"Fn::GetAtt": ["Form", "ViewArn"]}},
        "FormId": {"Value": {"Fn::GetAtt": ["Form", "ViewId"]}},
        "FormSha": {"Value": {"Fn::GetAtt": ["Form", "ViewContentSha256"]}},
    }
    if with_version:
        resources["FormV1"] = {
            "Type": "AWS::Connect::ViewVersion",
            "Properties": {"ViewArn": {"Fn::GetAtt": ["Form", "ViewArn"]},
                           "VersionDescription": note},
        }
        outputs.update({
            "FormV1Ref": {"Value": {"Ref": "FormV1"}},
            "FormV1Arn": {"Value": {"Fn::GetAtt": ["FormV1", "ViewVersionArn"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _versions(connect, instance_id, view_id):
    """``(Version, Arn, VersionDescription)`` of every numbered version ListViewVersions reports."""
    rows = paginate(connect, "list_view_versions", "ViewVersionSummaryList",
                    InstanceId=instance_id, ViewId=view_id)
    return sorted((r.get("Version"), r.get("Arn"), r.get("VersionDescription"))
                  for r in rows if r.get("Version"))


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Connect view version is version 1 of its view, as Connect reports it.

    ListViewVersions and DescribeView of the qualified id match its Ref, ARN, number and note;
    an update dropping it makes the qualified id unreadable while the view still answers.
    """
    cfn = ctx.client("cloudformation")
    connect = ctx.client("connect")
    alias = ctx.unique_name("sim2real-vver-")
    view = ctx.unique_name("sim2real-form-")
    note = "first approved layout"

    stack_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-cfnvver-"),
                            _body(alias, view, note))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {[(e['LogicalResourceId'], e.get('ResourceStatusReason')) for e in stack_events(cfn, stack_id) if e.get('ResourceStatusReason')]!r}"
    )
    out = stack_outputs(cfn, stack_id)
    instance_id, view_id = out["CenterId"], out["FormId"]
    version_arn = f"{out['FormArn']}:1"

    listed = until(lambda: _versions(connect, instance_id, view_id), bool)
    assert listed == [(1, version_arn, note)], (
        f"ListViewVersions read {listed!r}, expected version 1 of the view with its note"
    )
    assert (out["FormV1Ref"], out["FormV1Arn"]) == (version_arn, version_arn), (
        f"Ref {out['FormV1Ref']!r}, ViewVersionArn {out['FormV1Arn']!r}; expected {version_arn!r}"
    )

    got = connect.describe_view(InstanceId=instance_id, ViewId=f"{view_id}:1")["View"]
    seen = {k: got.get(k) for k in ("Arn", "Name", "Version", "VersionDescription", "Status",
                                    "ViewContentSha256")}
    want = {"Arn": version_arn, "Name": view, "Version": 1, "VersionDescription": note,
            "Status": "PUBLISHED", "ViewContentSha256": out["FormSha"]}
    assert seen == want, f"DescribeView of version 1 read {seen!r}, expected {want!r}"
    content = got.get("Content") or {}
    assert (json.loads(content.get("Template", "null")), content.get("Actions")) == (
        _PAGE, ["Submit"]), f"version 1 content {content!r}"

    # Child before parent: an update dropping the version deletes it while the view answers.
    cfn.update_stack(StackName=stack_id, TemplateBody=_body(alias, view, note, with_version=False))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"version-dropping update ended {status!r}"
    until_raises(lambda: connect.describe_view(InstanceId=instance_id, ViewId=f"{view_id}:1"))
    # A read of the dead qualified id is a not-found that carries no message member.
    expect_error(lambda: connect.describe_view(InstanceId=instance_id, ViewId=f"{view_id}:1"),
                 "ResourceNotFoundException", None)
    # The dead version refuses a mutation by its number with the service's own not-found.
    version_gone = ("ResourceNotFoundException", "View version not found")
    expect_error(lambda: connect.delete_view_version(InstanceId=instance_id, ViewId=view_id,
                                                     ViewVersion=1), *version_gone)
    remaining = until(lambda: _versions(connect, instance_id, view_id), lambda r: r == [])
    assert remaining == [], f"ListViewVersions still lists {remaining!r}"
    live = connect.describe_view(InstanceId=instance_id, ViewId=view_id)["View"]
    # The unqualified id resolves to the view's $LATEST content.
    assert (live.get("Arn"), live.get("Name")) == (f"{out['FormArn']}:$LATEST", view), (
        f"the view itself read {live.get('Arn')!r} / {live.get('Name')!r} after the version went"
    )

    delete_stack(cfn, stack_id)
    until_raises(lambda: connect.describe_instance(InstanceId=instance_id))
    instance_gone = ("ResourceNotFoundException", "Instance <id> not found")
    expect_error(lambda: connect.describe_instance(InstanceId=instance_id), *instance_gone,
                 mask=(instance_id,))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
