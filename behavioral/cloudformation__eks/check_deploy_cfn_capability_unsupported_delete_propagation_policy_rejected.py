"""deploy-cfn-capability-unsupported-delete-propagation-policy-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-capability-unsupported-delete-propagation-policy-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "eks"]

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

# The stack-level reason early validation writes when one property fails its schema.
_VALIDATION_STACK_REASON = (
    "Validation failed with 1 error(s). Call DescribeEvents to retrieve the full list of issues "
    "with resource and property details, resolve each error, then retry the operation."
)


def _kro_stack_template(cluster_name, capability_name, propagation):
    """A capability role trusted by EKS capabilities and one KRO capability on ``cluster_name``."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "capabilities.eks.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession"]}]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "KroRole": {"Type": "AWS::IAM::Role",
                        "Properties": {"AssumeRolePolicyDocument": trust}},
            "KroCapability": {"Type": "AWS::EKS::Capability", "Properties": {
                "ClusterName": cluster_name,
                "CapabilityName": capability_name,
                "Type": "KRO",
                "RoleArn": {"Fn::GetAtt": ["KroRole", "Arn"]},
                "DeletePropagationPolicy": propagation,
            }},
        },
    })


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A capability whose DeletePropagationPolicy is not RETAIN fails validation before any create.

    The same template with RETAIN passes validation, creates its role and reaches the EKS handler.
    """
    cf = ctx.client("cloudformation")

    # Control: RETAIN, the one allowed value. Its cluster is a name no cluster carries, so the
    # stack provisions the role and stops at the EKS handler's refusal of the cluster.
    ok_cluster = ctx.unique_name("sim2real-xsvc-cfncap-dpp-nocl-")
    ok_cap = ctx.unique_name("sim2real-xsvc-cfncap-dpp-ok-")
    ok_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cfncap-dpp-okstack-"),
                         _kro_stack_template(ok_cluster, ok_cap, "RETAIN"),
                         Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, ok_id)
    assert status == "ROLLBACK_COMPLETE", f"control stack ended {status!r}"
    assert validation_rows(cf, ok_id) == [], (
        f"RETAIN failed validation: {validation_rows(cf, ok_id)!r}"
    )
    ok_events = stack_events(cf, ok_id)
    want_rows = [("KroRole", "CREATE_COMPLETE"), ("KroCapability", "CREATE_FAILED")]
    got_rows = decisive_rows(ok_events, "KroRole", "KroCapability")[:2]
    assert got_rows == want_rows, f"control resource rows {got_rows!r}, expected {want_rows!r}"
    got = handler_reason(failed_reason(ok_events, "KroCapability"), ctx.account, ok_cluster)
    want = ("No cluster found for name: <name>. (Service: Eks, Status Code: 404, "
            "Request ID: <id>) (SDK Attempt Count: <n>)", "NotFound")
    assert got == want, f"control handler reason {got!r}, expected {want!r}"

    # The one break: DeletePropagationPolicy DELETE, outside the property's enum.
    bad_cluster = ctx.unique_name("sim2real-xsvc-cfncap-dpp-nocl-")
    bad_cap = ctx.unique_name("sim2real-xsvc-cfncap-dpp-bad-")
    bad_stack = ctx.unique_name("sim2real-xsvc-cfncap-dpp-badstack-")
    bad_id = create_stack(ctx, cf, bad_stack,
                          _kro_stack_template(bad_cluster, bad_cap, "DELETE"),
                          Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"refused stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    want_rows = [("KroCapability", "PROPERTY_VALIDATION", "FAILED", "FAIL",
                  "DELETE is not a valid enum value. Supported values: [RETAIN]",
                  "/Resources/KroCapability/Properties/DeletePropagationPolicy")]
    assert rows == want_rows, f"validation rows {rows!r}, expected {want_rows!r}"
    bad_events = stack_events(cf, bad_id)
    reason = failed_reason(bad_events, bad_stack)
    assert reason == _VALIDATION_STACK_REASON, f"stack CREATE_FAILED reason {reason!r}"

    # Nothing was provisioned: no resource row at all, and the stack lists no resource.
    touched = decisive_rows(bad_events, "KroRole", "KroCapability")
    assert touched == [], f"a refused stack provisioned resources: {touched!r}"
    listed = paginate(cf, "list_stack_resources", "StackResourceSummaries", StackName=bad_id)
    assert listed == [], f"the refused stack lists resources: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
