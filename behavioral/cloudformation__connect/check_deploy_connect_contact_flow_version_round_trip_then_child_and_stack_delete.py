"""deploy-connect-contact-flow-version-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-contact-flow-version-round-trip-then-child-and-stack-delete"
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


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, undo=None, mask=()):
    """Assert ``fn()`` raises exactly ``(code, message)``, each ``mask`` value reading ``<id>``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for value in sorted(mask, key=len, reverse=True):
            text = text.replace(value, "<id>")
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_ENDER_ID = "5f0c2a4e-7b1d-4c39-9a6e-0d2b8e41c7a3"


def _flow_body():
    """A flow whose only action ends the contact."""
    ender = {"Identifier": _ENDER_ID, "Type": "DisconnectParticipant",
             "Parameters": {}, "Transitions": {}}
    return {"Version": "2019-10-30", "StartAction": _ENDER_ID, "Actions": [ender]}


def _stack_template(alias, flow_name, version_note, keep_version=True):
    """An instance, one flow and, while ``keep_version``, a published version of that flow."""
    instance_arn = {"Fn::GetAtt": ["Inst", "Arn"]}
    body = {
        "Inst": {"Type": "AWS::Connect::Instance", "Properties": {
            "IdentityManagementType": "CONNECT_MANAGED",
            "InstanceAlias": alias,
            "Attributes": {"InboundCalls": False, "OutboundCalls": False},
        }},
        "Flow": {"Type": "AWS::Connect::ContactFlow", "Properties": {
            "InstanceArn": instance_arn,
            "Name": flow_name,
            "Type": "CONTACT_FLOW",
            "Content": json.dumps(_flow_body()),
        }},
    }
    outputs = {"FlowRef": {"Value": {"Ref": "Flow"}}}
    if keep_version:
        body["FlowV"] = {"Type": "AWS::Connect::ContactFlowVersion", "Properties": {
            "ContactFlowId": {"Ref": "Flow"},
            "Description": version_note,
        }}
        outputs.update({
            "VersionRef": {"Value": {"Ref": "FlowV"}},
            "VersionArnAtt": {"Value": {"Fn::GetAtt": ["FlowV", "ContactFlowVersionARN"]}},
            "VersionSha": {"Value": {"Fn::GetAtt": ["FlowV", "FlowContentSha256"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": body,
                       "Outputs": outputs})


def _last_segment(arn):
    return arn.rsplit("/", 1)[-1]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation contact flow version reads back through Connect, then goes child-first.

    Ref, ARN, number and content hash match Connect's version list and versioned describe; an
    update dropping the version removes it while the flow stays, and the stack delete removes all.
    """
    cfn = ctx.client("cloudformation")
    connect = ctx.client("connect")
    alias = ctx.unique_name("sim2real-cfv-")
    flow_name = ctx.unique_name("sim2real-cfv-flow-")
    note = ctx.unique_name("sim2real-cfv-note-")

    stack_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-cfv-stack-"),
                            _stack_template(alias, flow_name, note))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    out = stack_outputs(cfn, stack_id)

    found = [i for i in paginate(connect, "list_instances", "InstanceSummaryList")
             if i.get("InstanceAlias") == alias]
    assert len(found) == 1, f"ListInstances entries with the stack's alias: {found!r}"
    instance_id = found[0]["Id"]

    flow_arn = out["FlowRef"]
    flows = [f["Arn"] for f in paginate(connect, "list_contact_flows", "ContactFlowSummaryList",
                                        InstanceId=instance_id) if f["Name"] == flow_name]
    assert flows == [flow_arn], f"ListContactFlows named {flow_name!r}: {flows!r} vs Ref {flow_arn!r}"
    flow_id = _last_segment(flow_arn)

    # Ref and the ARN GetAtt against the flow's own version list, polled until the version lists.
    # The integer Version attribute cannot be a stack output; the ARN's qualifier carries it.
    version_ref = out["VersionRef"]
    base, _, qualifier = version_ref.rpartition(":")
    assert (base, qualifier.isdigit(), out["VersionArnAtt"]) == (flow_arn, True, version_ref), (
        f"Ref {version_ref!r}, GetAtt ContactFlowVersionARN {out['VersionArnAtt']!r}, "
        f"flow {flow_arn!r}"
    )
    number = int(qualifier)

    def _versions():
        return paginate(connect, "list_contact_flow_versions", "ContactFlowVersionSummaryList",
                        InstanceId=instance_id, ContactFlowId=flow_id)

    listed = until(_versions, lambda rows: any(r.get("VersionDescription") == note for r in rows))
    mine = [(r["Arn"], r["Version"]) for r in listed if r.get("VersionDescription") == note]
    assert mine == [(version_ref, number)], f"ListContactFlowVersions rows for the note: {mine!r}"

    # The versioned describe carries the template's content and the GetAtt content hash.
    pinned = connect.describe_contact_flow(InstanceId=instance_id,
                                           ContactFlowId=f"{flow_id}:{number}")["ContactFlow"]
    got = (pinned["Name"], pinned["Version"], pinned["VersionDescription"],
           pinned["FlowContentSha256"], json.loads(pinned["Content"]))
    want = (flow_name, number, note, out["VersionSha"], _flow_body())
    assert got == want, f"versioned DescribeContactFlow {got!r}, expected {want!r}"

    # Child first: the update drops only the version; the same flow answers, the version is gone.
    cfn.update_stack(StackName=stack_id,
                     TemplateBody=_stack_template(alias, flow_name, note, keep_version=False))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"version-dropping update ended {status!r}"
    left = until(_versions, lambda rows: all(r.get("VersionDescription") != note for r in rows))
    assert [r["Arn"] for r in left if r["Arn"] == version_ref] == [], f"versions left {left!r}"
    still = connect.describe_contact_flow(InstanceId=instance_id,
                                          ContactFlowId=flow_id)["ContactFlow"]
    assert (still["Arn"], still["Name"]) == (flow_arn, flow_name), f"flow after update {still!r}"
    version_gone = ("ResourceNotFoundException", "Resource not found")
    expect_error(lambda: connect.describe_contact_flow(InstanceId=instance_id,
                                                       ContactFlowId=f"{flow_id}:{number}"),
                 *version_gone)

    delete_stack(cfn, stack_id)
    until_raises(lambda: connect.describe_instance(InstanceId=instance_id))
    instance_gone = ("ResourceNotFoundException", "Instance <id> not found")
    expect_error(lambda: connect.describe_instance(InstanceId=instance_id), *instance_gone,
                 mask=(instance_id,))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
