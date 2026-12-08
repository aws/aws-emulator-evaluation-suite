"""deploy-connect-flow-module-alias-repoint-to-unpublished-version-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-connect-flow-module-alias-repoint-to-unpublished-version-rejected"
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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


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


# ---- Check-specific: the template, then run(). ----

_END_ID = "9b3d70e2-41c8-4a5f-8e17-b6c02d5f9a48"
_SUFFIX = "(Service: Connect, Status Code: 404, Request ID: <id>) (SDK Attempt Count: <n>)"


def _module_doc():
    """A flow module that ends the contact in its single action."""
    end = {"Identifier": _END_ID, "Type": "DisconnectParticipant",
           "Parameters": {}, "Transitions": {}}
    return {"Version": "2019-10-30", "StartAction": _END_ID, "Actions": [end], "Settings": {}}


def _stack_template(alias, module_name, pointer, target_version):
    """An instance, a module with one version, and an alias at ``target_version`` (None: the
    version the stack publishes)."""
    target = {"Fn::GetAtt": ["Release", "Version"]} if target_version is None else target_version
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Inst": {"Type": "AWS::Connect::Instance", "Properties": {
            "IdentityManagementType": "CONNECT_MANAGED",
            "InstanceAlias": alias,
            "Attributes": {"InboundCalls": False, "OutboundCalls": False},
        }},
        "Module": {"Type": "AWS::Connect::ContactFlowModule", "Properties": {
            "InstanceArn": {"Fn::GetAtt": ["Inst", "Arn"]},
            "Name": module_name,
            "Content": json.dumps(_module_doc()),
        }},
        "Release": {"Type": "AWS::Connect::ContactFlowModuleVersion", "Properties": {
            "ContactFlowModuleId": {"Ref": "Module"},
        }},
        "Live": {"Type": "AWS::Connect::ContactFlowModuleAlias", "Properties": {
            "ContactFlowModuleId": {"Ref": "Module"},
            "ContactFlowModuleVersion": target,
            "Name": pointer,
        }},
    }, "Outputs": {
        "ModuleArn": {"Value": {"Ref": "Module"}},
        "ReleaseArn": {"Value": {"Ref": "Release"}},
        "LiveId": {"Value": {"Fn::GetAtt": ["Live", "AliasId"]}},
    }})


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Repointing a CloudFormation flow module alias at an unpublished version is refused.

    The alias first deploys on the published version; the update naming a version the module never
    published fails and rolls back, and Connect still resolves the alias to the published one.
    """
    cfn = ctx.client("cloudformation")
    connect = ctx.client("connect")
    alias = ctx.unique_name("sim2real-cmn-")
    module_name = ctx.unique_name("sim2real-cmn-mod-")
    pointer = ctx.unique_name("sim2real-cmn-ptr-")

    # Positive control: the alias on the version the stack itself publishes.
    stack_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-cmn-stack-"),
                            _stack_template(alias, module_name, pointer, None))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    out = stack_outputs(cfn, stack_id)
    found = [i for i in paginate(connect, "list_instances", "InstanceSummaryList")
             if i.get("InstanceAlias") == alias]
    assert len(found) == 1, f"ListInstances entries with the stack's alias: {found!r}"
    instance_id = found[0]["Id"]
    module_arn = out["ModuleArn"]
    module_id = module_arn.rsplit("/", 1)[-1]
    head, _, published = out["ReleaseArn"].rpartition(":")
    assert (head, published.isdigit()) == (module_arn, True), f"version Ref {out['ReleaseArn']!r}"
    published = int(published)

    def _resolve():
        return connect.describe_contact_flow_module_alias(
            InstanceId=instance_id, ContactFlowModuleId=module_id, AliasId=out["LiveId"],
        )["ContactFlowModuleAlias"]

    before = _resolve()
    assert (before["Name"], before["Version"]) == (pointer, published), f"alias {before!r}"

    # The one break: a version number past every version the module has published.
    unpublished = published + 7
    cfn.update_stack(StackName=stack_id,
                     TemplateBody=_stack_template(alias, module_name, pointer, unpublished))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"repointing update ended {status!r}"
    rows = validation_rows(cfn, stack_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cfn, stack_id), "Live", status="UPDATE_FAILED")
    # The handler's NotFound names the module the missing version would belong to.
    want = (f"Record not found for resourceArn arn:aws:connect:{ctx.region}:<account>:"
            f"instance/<name>/flow-module/<name> {_SUFFIX}", "NotFound")
    got = handler_reason(reason, ctx.account, instance_id, module_id)
    assert got == want, f"handler reason {got!r}, expected {want!r}"

    # The refused repoint left the alias where it was, and the module lists only that version.
    after = _resolve()
    assert (after["AliasId"], after["Name"], after["Version"]) == (
        out["LiveId"], pointer, published), f"alias after the refused update {after!r}"
    versions = [v["Version"] for v in paginate(
        connect, "list_contact_flow_module_versions", "ContactFlowModuleVersionSummaryList",
        InstanceId=instance_id, ContactFlowModuleId=module_id)]
    assert unpublished not in versions and published in versions, f"module versions {versions!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
