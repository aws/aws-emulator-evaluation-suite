"""deploy-cfn-ec2-fca-policy-nat-type-with-instance-document-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-ec2-fca-policy-nat-type-with-instance-document-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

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

_DOC = {"ReportingGranularity": ["eni"], "Dimensions": ["data-transfer"]}
_REJECTED = (
    "The parameter InstanceFcaPolicyDocument cannot be used when NetworkResourceType is natgw. "
    "(Service: EC2; Operation: CreateNetworkingFlexCostAllocationPolicy; Status Code: 400; "
    "Error Code: InvalidParameterCombination; Request ID: <id>)",
    "InvalidRequest",
)


def _template(document_property, label):
    """A natgw FCA policy whose one document sits under ``document_property``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Fca": {"Type": "AWS::EC2::FcaPolicy", "Properties": {
            "NetworkResourceType": "natgw",
            document_property: _DOC,
            "Tags": [{"Key": "sim2real-fca-label", "Value": label}],
        }}},
    })


def _natgw_policies(ec2):
    """Every natgw FCA policy in the Region, across every page."""
    return paginate(
        ec2, "describe_networking_flex_cost_allocation_policies", "FlexCostAllocationPolicies",
        Filters=[{"Name": "network-resource-type", "Values": ["natgw"]}],
    )


def _natgw_policies_labelled(ec2, label):
    """Every natgw FCA policy whose label tag carries ``label``."""
    return [p for p in _natgw_policies(ec2)
            if {"Key": "sim2real-fca-label", "Value": label} in p.get("Tags", [])]


def _stack_tag(policy):
    """The value of the policy's propagated ``sim2real`` stack tag, or None without one."""
    return next((t["Value"] for t in policy.get("Tags", []) if t["Key"] == "sim2real"), None)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A natgw FCA policy given an instance policy document is refused and leaves no policy.

    The same template with the document under NatFcaPolicyDocument deploys, reads back in EC2 and
    leaves the listing when its stack is deleted.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    good_label = ctx.unique_name("sim2real-fca-good-")
    bad_label = ctx.unique_name("sim2real-fca-bad-")

    good_name = ctx.unique_name("sim2real-cfnfca-goodstack-")
    good_id = create_stack(ctx, cf, good_name, _template("NatFcaPolicyDocument", good_label))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    good = until(lambda: _natgw_policies_labelled(ec2, good_label), bool)
    got = [(p.get("NatFcaPolicyDocument"), p.get("InstanceFcaPolicyDocument"), _stack_tag(p))
           for p in good]
    assert got == [(_DOC, None, good_name)], (
        f"control policy reads {got!r}, expected the NAT document and the stack's tag"
    )
    before = {p["FcaPolicyId"] for p in _natgw_policies(ec2)}

    bad_name = ctx.unique_name("sim2real-cfnfca-badstack-")
    bad_id = create_stack(ctx, cf, bad_name, _template("InstanceFcaPolicyDocument", bad_label))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"mismatched-document stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Fca")
    got = handler_reason(reason, ctx.account, bad_label, bad_name)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # The refusal left no policy behind: every natgw policy new since the snapshot carries another
    # stack's propagated tag, as the control's does; an untagged or bad-stack one is the leak.
    new = [p for p in _natgw_policies(ec2) if p["FcaPolicyId"] not in before]
    leaked = [(_stack_tag(p), p.get("InstanceFcaPolicyDocument") is not None) for p in new
              if _stack_tag(p) in (None, bad_name)
              or {"Key": "sim2real-fca-label", "Value": bad_label} in p.get("Tags", [])]
    assert leaked == [], f"policies left by the refused stack (stack tag, instance doc): {leaked!r}"

    # The control's delete removes its policy from the listing.
    delete_stack(cf, good_id)
    gone = until(lambda: _natgw_policies_labelled(ec2, good_label), lambda r: not r)
    assert gone == [], f"the control policy is still listed: {len(gone)} row(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
