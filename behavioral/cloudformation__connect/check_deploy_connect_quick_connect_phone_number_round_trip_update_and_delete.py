"""deploy-connect-quick-connect-phone-number-round-trip-update-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-quick-connect-phone-number-round-trip-update-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "connect"]

# ---- CloudFormation and Connect helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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


def masked_error(fn, *run_values):
    """``(code, message)`` of the ClientError ``fn()`` raises, each run value read as ``<id>``.

    A call that succeeds fails here, so a refusal is never read from a success.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for value in sorted(run_values, key=len, reverse=True):
            text = text.replace(value, "<id>")
        return exc.response["Error"].get("Code"), text
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def assert_uuid(label, value):
    """Fail unless ``value`` is a lowercase UUID; the message gives its shape, never the value."""
    shape = re.sub(r"[0-9A-Za-z]", "x", value or "")
    assert _UUID.match(value or ""), f"{label} is not a UUID: shape {shape!r} ({len(value or '')} chars)"


# ---- Check-specific: the template, then run(). ----

_FIRST_NUMBER = "+12065550142"
_SECOND_NUMBER = "+12065550187"


def _template(alias, qc_name, qc_description, number, with_quick_connect=True):
    resources = {
        "Center": {
            "Type": "AWS::Connect::Instance",
            "Properties": {
                "IdentityManagementType": "CONNECT_MANAGED",
                "InstanceAlias": alias,
                "Attributes": {"InboundCalls": False, "OutboundCalls": False},
            },
        },
    }
    outputs = {
        "CenterArn": {"Value": {"Fn::GetAtt": ["Center", "Arn"]}},
    }
    if with_quick_connect:
        resources["ExternalTransfer"] = {
            "Type": "AWS::Connect::QuickConnect",
            "Properties": {
                "InstanceArn": {"Fn::GetAtt": ["Center", "Arn"]},
                "Name": qc_name,
                "Description": qc_description,
                "QuickConnectConfig": {
                    "QuickConnectType": "PHONE_NUMBER",
                    "PhoneConfig": {"PhoneNumber": number},
                },
                "Tags": [{"Key": "sim2real-transfer", "Value": qc_name}],
            },
        }
        outputs["TransferRef"] = {"Value": {"Ref": "ExternalTransfer"}}
        outputs["TransferArn"] = {"Value": {"Fn::GetAtt": ["ExternalTransfer", "QuickConnectArn"]}}
        outputs["TransferType"] = {"Value": {"Fn::GetAtt": ["ExternalTransfer", "QuickConnectType"]}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _listed_by_name(connect, instance_id, name):
    """Every PHONE_NUMBER quick connect summary of the instance carrying ``name``."""
    rows = paginate(connect, "list_quick_connects", "QuickConnectSummaryList",
                    InstanceId=instance_id, QuickConnectTypes=["PHONE_NUMBER"])
    return [r for r in rows if r["Name"] == name]


def _shape(qc):
    """The templated fields of a DescribeQuickConnect answer."""
    return (qc["Name"], qc.get("Description"), qc["QuickConnectConfig"], qc.get("Tags"))


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation phone-number quick connect reads back through Connect and updates in place.

    Ref, ARN and type match the Connect list and describe; a number and name update keeps the same
    id, a stack update dropping it makes Connect report it absent, and the stack delete ends it.
    """
    cfn = ctx.client("cloudformation")
    connect = ctx.client("connect")
    alias = ctx.unique_name("sim2real-qcx-")
    stack = ctx.unique_name("sim2real-cfnqc-")
    first_name = ctx.unique_name("sim2real-qc-ext-")
    renamed = ctx.unique_name("sim2real-qc-moved-")
    description = "External transfer to the overflow desk"

    stack_id = create_stack(ctx, cfn, stack,
                            _template(alias, first_name, description, _FIRST_NUMBER))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    out = stack_outputs(cfn, stack_id)
    # CloudFormation stamps its system tags beside the stack tag and the template's own.
    system_tags = {"aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
                   "aws:cloudformation:logical-id": "ExternalTransfer", "sim2real": stack}
    instance_id = out["CenterArn"].rsplit("/", 1)[1]
    assert_uuid("instance id in the CenterArn GetAtt", instance_id)

    # Ref and the ARN GetAtt against the ListQuickConnects entry found by its templated name.
    listed = until(lambda: _listed_by_name(connect, instance_id, first_name), bool)
    assert len(listed) == 1, f"ListQuickConnects rows named {first_name!r}: {listed!r}"
    summary = listed[0]
    assert (out["TransferRef"], out["TransferArn"]) == (summary["Arn"], summary["Arn"]), (
        f"Ref {out['TransferRef']!r} and GetAtt {out['TransferArn']!r} vs listed {summary['Arn']!r}"
    )
    assert summary["QuickConnectType"] == out["TransferType"] == "PHONE_NUMBER", (
        f"listed type {summary['QuickConnectType']!r}, GetAtt type {out['TransferType']!r}"
    )
    qc_id = summary["Id"]
    assert_uuid("listed quick connect Id", qc_id)
    assert summary["Arn"] == f"{out['CenterArn']}/transfer-destination/{qc_id}", (
        f"quick connect ARN {summary['Arn']!r} is not under the instance with id {qc_id!r}"
    )

    # Every templated property and the tags (template tag + propagated stack tag).
    qc = connect.describe_quick_connect(InstanceId=instance_id, QuickConnectId=qc_id)["QuickConnect"]
    want = (first_name, description,
            {"QuickConnectType": "PHONE_NUMBER", "PhoneConfig": {"PhoneNumber": _FIRST_NUMBER}},
            dict(system_tags, **{"sim2real-transfer": first_name}))
    assert _shape(qc) == want, f"DescribeQuickConnect {_shape(qc)!r}, expected {want!r}"
    assert (qc["QuickConnectId"], qc["QuickConnectARN"]) == (qc_id, summary["Arn"]), (
        f"described id/ARN {qc['QuickConnectId']!r}/{qc['QuickConnectARN']!r}"
    )

    # Name and number are updatable without replacement: the same id answers the new values.
    cfn.update_stack(StackName=stack_id,
                     TemplateBody=_template(alias, renamed, description, _SECOND_NUMBER))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"rename and renumber update ended {status!r}"
    assert stack_outputs(cfn, stack_id)["TransferArn"] == summary["Arn"], "update replaced it"
    want = (renamed, description,
            {"QuickConnectType": "PHONE_NUMBER", "PhoneConfig": {"PhoneNumber": _SECOND_NUMBER}},
            dict(system_tags, **{"sim2real-transfer": renamed}))
    moved = until(
        lambda: _shape(connect.describe_quick_connect(
            InstanceId=instance_id, QuickConnectId=qc_id)["QuickConnect"]),
        lambda got: got == want,
    )
    assert moved == want, f"after update DescribeQuickConnect {moved!r}"
    renamed_rows = until(lambda: _listed_by_name(connect, instance_id, renamed), bool)
    assert [r["Id"] for r in renamed_rows] == [qc_id], f"renamed rows {renamed_rows!r}"

    # Child before parent: dropping only the quick connect deletes it while the instance answers.
    cfn.update_stack(StackName=stack_id,
                     TemplateBody=_template(alias, renamed, description, _SECOND_NUMBER,
                                            with_quick_connect=False))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"quick-connect-removing update ended {status!r}"
    until_raises(lambda: connect.describe_quick_connect(InstanceId=instance_id,
                                                       QuickConnectId=qc_id))
    qc_gone = ("ResourceNotFoundException", "Resource not found")
    expect_error(
        lambda: connect.describe_quick_connect(InstanceId=instance_id, QuickConnectId=qc_id),
        *qc_gone,
    )
    instance = connect.describe_instance(InstanceId=instance_id)["Instance"]
    assert instance["InstanceStatus"] == "ACTIVE", f"instance after child delete {instance!r}"

    delete_stack(cfn, stack_id)
    until_raises(lambda: connect.describe_instance(InstanceId=instance_id))
    got = masked_error(lambda: connect.describe_instance(InstanceId=instance_id), instance_id)
    assert got == ("ResourceNotFoundException", "Instance <id> not found"), (
        f"DescribeInstance after the stack delete answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
