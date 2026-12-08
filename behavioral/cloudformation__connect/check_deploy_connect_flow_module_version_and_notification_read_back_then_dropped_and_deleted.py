"""deploy-connect-flow-module-version-and-notification-read-back-then-dropped-and-deleted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-flow-module-version-and-notification-read-back-then-dropped-and-deleted"
GROUP = "deploy"
SERVICES = ["cloudformation", "connect"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # each stack delete is bounded at 600 s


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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def expect_masked_error(fn, code, message, account, *names):
    """Assert ``fn()`` raises ``code`` with a message equal to ``message`` once masked."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), masked(err.get("Message") or "", account, *names))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

_START = "5c0e6a1d-7f2b-4c38-9e41-0d2a8b6f3c90"
_MODULE_BODY = json.dumps({
    "Version": "2019-10-30",
    "StartAction": _START,
    "Metadata": {},
    "Actions": [{"Identifier": _START, "Type": "DisconnectParticipant",
                 "Parameters": {}, "Transitions": {}}],
    "Settings": {},
}, separators=(",", ":"))
_SNAPSHOT_NOTE = "first frozen snapshot of the module"
_NOTE_GONE = ("ResourceNotFoundException", "Notification not found")
_TEXT_EN = "The queue closes at noon on Friday."
_TEXT_FR = "La file ferme vendredi a midi."
_TEXT_EN_LATER = "The queue now closes at two on Friday."


def _template(alias, module_name, note_tag, text_en, keep_children=True):
    """Instance and module always; the version and notification only with ``keep_children``."""
    instance_arn = {"Fn::GetAtt": ["Instance", "Arn"]}
    resources = {
        "Instance": {"Type": "AWS::Connect::Instance", "Properties": {
            "IdentityManagementType": "CONNECT_MANAGED",
            "InstanceAlias": alias,
            "Attributes": {"InboundCalls": False, "OutboundCalls": False},
        }},
        "Module": {"Type": "AWS::Connect::ContactFlowModule", "Properties": {
            "InstanceArn": instance_arn, "Name": module_name, "Content": _MODULE_BODY,
        }},
    }
    outputs = {
        "InstanceArn": {"Value": instance_arn},
        "ModuleArn": {"Value": {"Ref": "Module"}},
    }
    if keep_children:
        resources["Snapshot"] = {"Type": "AWS::Connect::ContactFlowModuleVersion", "Properties": {
            "ContactFlowModuleId": {"Ref": "Module"}, "Description": _SNAPSHOT_NOTE,
        }}
        resources["Notice"] = {"Type": "AWS::Connect::Notification", "Properties": {
            "InstanceArn": instance_arn,
            "Content": {"EnUS": text_en, "FrFR": _TEXT_FR},
            "Priority": "LOW",
            "Recipients": [instance_arn],
            "Tags": [{"Key": "sim2real-notice", "Value": note_tag}],
        }}
        outputs.update({
            "SnapshotRef": {"Value": {"Ref": "Snapshot"}},
            "SnapshotSha": {"Value": {"Fn::GetAtt": ["Snapshot", "FlowModuleContentSha256"]}},
            "NoticeRef": {"Value": {"Ref": "Notice"}},
            "NoticeId": {"Value": {"Fn::GetAtt": ["Notice", "Id"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _all_notifications(connect, instance_id):
    """Every ListNotifications row of the instance, following NextToken (no paginator exists)."""
    rows, token = [], None
    while True:
        kw = {"InstanceId": instance_id, **({"NextToken": token} if token else {})}
        page = connect.list_notifications(**kw)
        rows.extend(page.get("NotificationSummaryList", []))
        token = page.get("NextToken")
        if not token:
            return rows


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's flow module version and notification read back through Connect, then go.

    Both match the template; the notification's content updates in place, an update dropping
    both removes them from the live instance, and deleting the stack removes the instance.
    """
    cfn = ctx.client("cloudformation")
    connect = ctx.client("connect")
    stack = ctx.unique_name("sim2real-cfncmv-")
    alias = ctx.unique_name("sim2real-cmv-")
    module_name = ctx.unique_name("sim2real-cmv-mod-")
    note_tag = ctx.unique_name("sim2real-cmv-note-")

    stack_id = create_stack(ctx, cfn, stack, _template(alias, module_name, note_tag, _TEXT_EN))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    out = stack_outputs(cfn, stack_id)
    partition = stack_id.split(":")[1]
    instance_arn = out["InstanceArn"]
    arn_head = re.escape(f"arn:{partition}:connect:{ctx.region}:{ctx.account}:instance/")
    assert re.fullmatch(arn_head + _UUID, instance_arn), (
        f"instance ARN output is not arn:{partition}:connect:<region>:<account>:instance/<uuid>"
    )
    instance_id = instance_arn.rsplit("/", 1)[1]
    module_arn = out["ModuleArn"]
    assert re.fullmatch(re.escape(f"{instance_arn}/flow-module/") + _UUID, module_arn), (
        "module Ref is not <instance ARN>/flow-module/<uuid>"
    )
    module_id = module_arn.rsplit("/", 1)[1]
    assert re.fullmatch(_UUID, out["NoticeId"]), "notification Id output is not a uuid"
    assert re.fullmatch("[0-9a-f]{64}", out["SnapshotSha"]), (
        f"GetAtt FlowModuleContentSha256 {out['SnapshotSha']!r} is not 64 hex characters"
    )

    # The version: Ref is the versioned module ARN, listed among the module's versions.
    want_ref = f"{module_arn}:1"
    assert out["SnapshotRef"] == want_ref, f"version Ref {out['SnapshotRef']!r} != {want_ref!r}"
    versions = until(lambda: paginate(
        connect, "list_contact_flow_module_versions", "ContactFlowModuleVersionSummaryList",
        InstanceId=instance_id, ContactFlowModuleId=module_id), bool)
    got = [(v.get("Arn"), v.get("Version"), v.get("VersionDescription")) for v in versions]
    assert got == [(want_ref, 1, _SNAPSHOT_NOTE)], f"module versions listed {got!r}"
    frozen = connect.describe_contact_flow_module(
        InstanceId=instance_id, ContactFlowModuleId=out["SnapshotRef"])["ContactFlowModule"]
    got = {k: frozen.get(k) for k in ("Arn", "Id", "Name", "Version", "VersionDescription")}
    # Described by its versioned ARN, the snapshot names the module's own ARN plus Version 1.
    want = {"Arn": module_arn, "Id": module_id, "Name": module_name, "Version": 1,
            "VersionDescription": _SNAPSHOT_NOTE}
    assert got == want, f"described version {got!r}, expected {want!r}"
    assert json.loads(frozen["Content"]) == json.loads(_MODULE_BODY), (
        f"the version's content {frozen['Content']!r} is not the module's"
    )
    sha = frozen.get("FlowModuleContentSha256")
    assert out["SnapshotSha"] == sha, f"GetAtt FlowModuleContentSha256 {out['SnapshotSha']!r} != {sha!r}"

    # The notification: Ref is its ARN, listed by the instance and described by its Id.
    notes = until(lambda: [n for n in _all_notifications(connect, instance_id)
                           if n.get("Arn") == out["NoticeRef"]], bool)
    assert [n.get("Id") for n in notes] == [out["NoticeId"]], (
        f"ListNotifications rows for the Ref: {[n.get('Id') for n in notes]!r}"
    )
    want_arn = f"{instance_arn}/notification/{out['NoticeId']}"
    assert out["NoticeRef"] == want_arn, f"notification Ref {out['NoticeRef']!r} != {want_arn!r}"
    note = connect.describe_notification(
        InstanceId=instance_id, NotificationId=out["NoticeId"])["Notification"]
    got = {k: note.get(k) for k in ("Arn", "Id", "Content", "Priority", "Recipients")}
    want = {"Arn": want_arn, "Id": out["NoticeId"],
            "Content": {"en_US": _TEXT_EN, "fr_FR": _TEXT_FR},
            "Priority": "LOW", "Recipients": [instance_arn]}
    assert got == want, f"described notification {got!r}, expected {want!r}"
    note_tags = connect.list_tags_for_resource(resourceArn=want_arn).get("tags", {})
    # The type takes CloudFormation's system tags beside the template's and the stack's tag.
    want_tags = {"sim2real-notice": note_tag, "sim2real": stack,
                 "aws:cloudformation:logical-id": "Notice",
                 "aws:cloudformation:stack-id": stack_id,
                 "aws:cloudformation:stack-name": stack}
    assert note_tags == want_tags, f"notification tags {note_tags!r}, expected {want_tags!r}"

    # Content updates in place: the same notification Id now carries the new English text.
    cfn.update_stack(StackName=stack_id,
                     TemplateBody=_template(alias, module_name, note_tag, _TEXT_EN_LATER))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"content update ended {status!r}"
    assert stack_outputs(cfn, stack_id)["NoticeId"] == out["NoticeId"], "notification replaced"
    later = until(lambda: connect.describe_notification(
        InstanceId=instance_id, NotificationId=out["NoticeId"])["Notification"],
        lambda n: n.get("Content", {}).get("en_US") != _TEXT_EN)
    assert later.get("Content") == {"en_US": _TEXT_EN_LATER, "fr_FR": _TEXT_FR}, (
        f"updated notification content {later.get('Content')!r}"
    )

    # Children first: dropping both leaves the instance and module, while each child is gone.
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(
        alias, module_name, note_tag, _TEXT_EN_LATER, keep_children=False))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"child-dropping update ended {status!r}"
    module = connect.describe_contact_flow_module(
        InstanceId=instance_id, ContactFlowModuleId=module_id)["ContactFlowModule"]
    assert module.get("Name") == module_name, f"the module reads {module.get('Name')!r}"
    left = until(lambda: paginate(
        connect, "list_contact_flow_module_versions", "ContactFlowModuleVersionSummaryList",
        InstanceId=instance_id, ContactFlowModuleId=module_id), lambda v: v == [])
    assert left == [], f"versions left {left!r}"
    until_raises(lambda: connect.describe_contact_flow_module(
        InstanceId=instance_id, ContactFlowModuleId=want_ref))
    version_gone = (f"Record not found for resourceArn arn:{partition}:connect:{ctx.region}:"
                    "<account>:instance/<name>/flow-module/<name>")
    expect_masked_error(lambda: connect.describe_contact_flow_module(
        InstanceId=instance_id, ContactFlowModuleId=want_ref), "ResourceNotFoundException",
        version_gone, ctx.account, instance_id, module_id)
    until_raises(lambda: connect.describe_notification(
        InstanceId=instance_id, NotificationId=out["NoticeId"]))
    expect_error(lambda: connect.describe_notification(
        InstanceId=instance_id, NotificationId=out["NoticeId"]), *_NOTE_GONE)
    listed = [n for n in _all_notifications(connect, instance_id) if n.get("Arn") == want_arn]
    assert listed == [], f"the dropped notification is still listed: {listed!r}"

    delete_stack(cfn, stack_id)
    until_raises(lambda: connect.describe_instance(InstanceId=instance_id))
    expect_masked_error(lambda: connect.describe_instance(InstanceId=instance_id),
                        "ResourceNotFoundException", "Instance <name> not found",
                        ctx.account, instance_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
