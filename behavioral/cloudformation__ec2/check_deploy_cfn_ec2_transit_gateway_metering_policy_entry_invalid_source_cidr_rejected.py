"""deploy-cfn-ec2-transit-gateway-metering-policy-entry-invalid-source-cidr-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-ec2-transit-gateway-metering-policy-entry-invalid-source-cidr-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack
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

_RULE = 230
_CATCH_ALL = "32767"
_GOOD_CIDR = "10.86.0.0/16"
# A /33 prefix does not exist in IPv4; EC2 itself refuses it when the entry is created.
_BAD_CIDR = "10.86.0.0/33"
_REJECTED = (
    "SourceCidrBlock is not a valid IPv4 or IPv6 CIDR "
    "(Service: Ec2, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _template(label, source_cidr=None):
    resources = {
        "Tgw": {"Type": "AWS::EC2::TransitGateway", "Properties": {
            "Description": f"{label} bad cidr probe",
            "DefaultRouteTableAssociation": "disable",
            "DefaultRouteTablePropagation": "disable",
            "Tags": [{"Key": "Name", "Value": label}],
        }},
        "Policy": {"Type": "AWS::EC2::TransitGatewayMeteringPolicy", "Properties": {
            "TransitGatewayId": {"Ref": "Tgw"},
        }},
    }
    if source_cidr is not None:
        resources["Rule"] = {"Type": "AWS::EC2::TransitGatewayMeteringPolicyEntry", "Properties": {
            "TransitGatewayMeteringPolicyId": {"Ref": "Policy"},
            "PolicyRuleNumber": _RULE,
            "MeteredAccount": "source-attachment-owner",
            "SourceCidrBlock": source_cidr,
            "Protocol": "6",
        }}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": {"PolicyId": {"Value": {"Ref": "Policy"}}}})


def _entries_by_rule(ec2, policy_id):
    """Entries of the policy that EC2 does not report as deleted, keyed by rule number."""
    rows, token = [], None
    while True:
        kw = {"NextToken": token} if token else {}
        page = ec2.get_transit_gateway_metering_policy_entries(
            TransitGatewayMeteringPolicyId=policy_id, MaxResults=100, **kw)
        rows.extend(page["TransitGatewayMeteringPolicyEntries"])
        token = page.get("NextToken")
        if not token:
            break
    return {str(r["PolicyRuleNumber"]): r for r in rows if r.get("State") != "deleted"}


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stacked metering entry with a /33 source CIDR is refused by EC2 and the update rolls back.

    The policy keeps only its catch-all entry, and the same update with a /16 then adds the entry.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-cfntgwcidr-")

    stack_id = create_stack(ctx, cf, stack, _template(stack))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    policy_id = stack_outputs(cf, stack_id)["PolicyId"]
    before = until(lambda: _entries_by_rule(ec2, policy_id), lambda e: _CATCH_ALL in e)
    assert sorted(before) == [_CATCH_ALL], f"a fresh policy holds {sorted(before)!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, _BAD_CIDR))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"bad-CIDR update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    got = handler_reason(failed_reason(stack_events(cf, stack_id), "Rule"), ctx.account, stack)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"
    refused = _entries_by_rule(ec2, policy_id)
    assert sorted(refused) == [_CATCH_ALL], f"after the refusal the policy holds {sorted(refused)!r}"

    # The identical update with a legal prefix length is accepted.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, _GOOD_CIDR))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"valid-CIDR update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    added = until(lambda: _entries_by_rule(ec2, policy_id), lambda e: str(_RULE) in e)
    rule = added[str(_RULE)].get("MeteringPolicyRule")
    assert rule == {"SourceCidrBlock": _GOOD_CIDR, "Protocol": "6"}, f"entry rule {rule!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: _entries_by_rule(ec2, policy_id), timeout_s=300.0)
    absent = ("InvalidTransitGatewayMeteringPolicyId.NotFound",
              f"Transit Gateway Metering Policy Id {policy_id} was deleted or does not exist.")
    expect_error(lambda: _entries_by_rule(ec2, policy_id), *absent)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
