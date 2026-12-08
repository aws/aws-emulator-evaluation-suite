"""deploy-connect-flow-module-version-of-unknown-module-rejected-leaving-the-real-one."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-flow-module-version-of-unknown-module-rejected-leaving-the-real-one"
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
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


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

_ENTRY = "a3f19c42-0b6e-4d7a-8c15-62e9d0b4f7a1"
_FLOW_JSON = json.dumps({
    "Version": "2019-10-30",
    "StartAction": _ENTRY,
    "Metadata": {},
    "Actions": [{"Identifier": _ENTRY, "Type": "DisconnectParticipant",
                 "Parameters": {}, "Transitions": {}}],
    "Settings": {},
}, separators=(",", ":"))
_LABEL = "snapshot requested by the stack"


def _version(module_ref):
    return {"Type": "AWS::Connect::ContactFlowModuleVersion", "Properties": {
        "ContactFlowModuleId": module_ref, "Description": _LABEL,
    }}


def _control_template(alias, module_name):
    """Instance, module and a version of that module: the legal neighbour of the refused stack."""
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Instance": {"Type": "AWS::Connect::Instance", "Properties": {
            "IdentityManagementType": "CONNECT_MANAGED",
            "InstanceAlias": alias,
            "Attributes": {"InboundCalls": False, "OutboundCalls": False},
        }},
        "Module": {"Type": "AWS::Connect::ContactFlowModule", "Properties": {
            "InstanceArn": {"Fn::GetAtt": ["Instance", "Arn"]},
            "Name": module_name, "Content": _FLOW_JSON,
        }},
        "Snapshot": _version({"Ref": "Module"}),
    }, "Outputs": {
        "InstanceArn": {"Value": {"Fn::GetAtt": ["Instance", "Arn"]}},
        "ModuleArn": {"Value": {"Ref": "Module"}},
        "SnapshotRef": {"Value": {"Ref": "Snapshot"}},
    }})


def _versions(connect, instance_id, module_id):
    return paginate(connect, "list_contact_flow_module_versions",
                    "ContactFlowModuleVersionSummaryList",
                    InstanceId=instance_id, ContactFlowModuleId=module_id)


@tags("axis:rejection", "cap:c7", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack versioning a flow module the instance does not hold fails and rolls back.

    The handler refuses the unknown module id and no version appears, while the same version
    resource pointing at the instance's real module deploys and stays the module's only version.
    """
    cfn = ctx.client("cloudformation")
    connect = ctx.client("connect")
    alias = ctx.unique_name("sim2real-cmvbad-")
    module_name = ctx.unique_name("sim2real-cmvbad-mod-")

    good_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-cfncmvbad-good-"),
                           _control_template(alias, module_name))
    status = wait_stack(cfn, good_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cfn, good_id))!r}"
    )
    out = stack_outputs(cfn, good_id)
    partition = good_id.split(":")[1]
    arn_head = re.escape(f"arn:{partition}:connect:{ctx.region}:{ctx.account}:instance/")
    assert re.fullmatch(arn_head + _UUID, out["InstanceArn"]), (
        f"instance ARN output is not arn:{partition}:connect:<region>:<account>:instance/<uuid>"
    )
    instance_id = out["InstanceArn"].rsplit("/", 1)[1]
    assert re.fullmatch(re.escape(f"{out['InstanceArn']}/flow-module/") + _UUID,
                        out["ModuleArn"]), "module Ref is not <instance ARN>/flow-module/<uuid>"
    module_id = out["ModuleArn"].rsplit("/", 1)[1]
    listed = until(lambda: _versions(connect, instance_id, module_id), bool)
    got = [(v.get("Arn"), v.get("Version"), v.get("VersionDescription")) for v in listed]
    assert got == [(out["SnapshotRef"], 1, _LABEL)], f"control module versions {got!r}"

    # Break exactly one thing: the module id names a well-formed module this instance lacks.
    ghost_id = str(uuid.uuid4())
    ghost_arn = f"{out['InstanceArn']}/flow-module/{ghost_id}"
    bad_template = json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                               "Resources": {"Snapshot": _version(ghost_arn)}})
    bad_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-cfncmvbad-bad-"), bad_template)
    status = wait_stack(cfn, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"refused stack ended {status!r}"
    reason = failed_reason(stack_events(cfn, bad_id), "Snapshot")
    got = handler_reason(reason, ctx.account, ghost_id, instance_id)
    want = (f"Record not found for resourceArn arn:{partition}:connect:{ctx.region}:<account>:"
            "instance/<name>/flow-module/<name> (Service: Connect, Status Code: 404, "
            "Request ID: <id>) (SDK Attempt Count: <n>)", "NotFound")
    assert got == want, f"handler reason {got!r}, expected {want!r}"

    # Nothing was versioned: Connect knows no such module, and the real module still has
    # exactly the control's version.
    expect_masked_error(lambda: _versions(connect, instance_id, ghost_id),
                        "ResourceNotFoundException",
                        f"Record not found for resourceArn arn:{partition}:connect:{ctx.region}:"
                        "<account>:instance/<name>/flow-module/<name>",
                        ctx.account, ghost_id, instance_id)
    still = [(v.get("Arn"), v.get("Version")) for v in _versions(connect, instance_id, module_id)]
    assert still == [(out["SnapshotRef"], 1)], f"real module versions after the refusal {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
