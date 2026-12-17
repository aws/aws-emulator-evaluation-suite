"""deploy-route53-delegationset-template-id-ignored-then-delete-refused-on-the-model-mismatch."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53-delegationset-template-id-ignored-then-delete-refused-on-the-model-mismatch"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53"]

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

def handler_reason(reason):
    """``(message, HandlerErrorCode)`` of a resource-handler failure reason."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return m["message"], m["code"]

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

def _template(declared_id):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Servers": {"Type": "AWS::Route53::DelegationSet",
                                  "Properties": {"Id": declared_id}}},
        "Outputs": {
            "ServersRef": {"Value": {"Ref": "Servers"}},
            "ServersId": {"Value": {"Fn::GetAtt": ["Servers", "Id"]}},
            "ServersNameServers": {"Value": {"Fn::Join": [
                ",", {"Fn::GetAtt": ["Servers", "NameServers"]}]}},
        },
    })


def _all_delegation_set_ids(route53):
    """Every reusable delegation set id, across every Marker page."""
    ids, kwargs = [], {}
    while True:
        page = route53.list_reusable_delegation_sets(**kwargs)
        ids += [d["Id"].rsplit("/", 1)[-1] for d in page["DelegationSets"]]
        if not page.get("IsTruncated"):
            return ids
        kwargs = {"Marker": page["NextMarker"]}


def _delete_set(route53, set_id):
    """Delete the delegation set directly; an already deleted one is gone."""
    try:
        route53.delete_reusable_delegation_set(Id=set_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchDelegationSet":
            raise


def _remove(cf, route53, stack_id, made):
    """Delete the stack, retaining a set whose delete the handler refused, then the set itself."""
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        wait_stack(cf, stack_id)
    if status != "DELETE_COMPLETE":
        cf.delete_stack(StackName=stack_id)
        status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if status == "DELETE_FAILED":
        cf.delete_stack(StackName=stack_id, RetainResources=["Servers"])
        status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} delete ended {status!r}")
    if made.get("set_id"):
        _delete_set(route53, made["set_id"])


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A template Id on a delegation set is ignored at create but kept in the resource model.

    GetAtt Id reports the set Route 53 made; the stack delete is then refused on the mismatch.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-route53-delegationset.html
    """
    cf = ctx.client("cloudformation")
    route53 = ctx.client("route53")
    stack = ctx.unique_name("sim2real-xsvc-r53ds-id-")
    declared = "N" + hashlib.sha256(stack.encode()).hexdigest()[:20].upper()

    made = {}
    ctx.on_cleanup(lambda: _remove(cf, route53, made["stack_id"], made) if made else None)
    made["stack_id"] = cf.create_stack(
        StackName=stack, TemplateBody=_template(declared),
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    stack_id = made["stack_id"]
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    service_id = out["ServersId"]
    made["set_id"] = service_id
    assert service_id != declared, "Route 53 adopted the delegation set id the template declared"
    listed = until(lambda: _all_delegation_set_ids(route53), lambda ids: service_id in ids)
    assert declared not in listed, "a delegation set with the declared id is listed"

    deleg = route53.get_reusable_delegation_set(Id=service_id)["DelegationSet"]
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:route53:::delegationset/{service_id}"
    got = (deleg["Id"].rsplit("/", 1)[-1], out["ServersRef"], out["ServersNameServers"].split(","))
    want = (service_id, arn, deleg["NameServers"])
    assert got == want, f"(Id, Ref, NameServers) {got!r}, expected {want!r}"
    expect_error(lambda: route53.get_reusable_delegation_set(Id=declared),
                 *("NoSuchDelegationSet", declared))

    # The delete handler compares the model's Id with the one in the physical ARN and refuses.
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    assert status == "DELETE_FAILED", f"stack delete ended {status!r}"
    reason = failed_reason(stack_events(cf, stack_id), "Servers", "DELETE_FAILED")
    message, code = handler_reason(reason)
    assert code == "InvalidRequest", f"delete handler code {code!r}, expected 'InvalidRequest'"
    named = (declared in message, service_id in message)
    assert named == (True, True), (
        f"(declared id, service id) named in the delete refusal {named!r}: {message!r}"
    )
    kept = route53.get_reusable_delegation_set(Id=service_id)["DelegationSet"]["Id"]
    assert kept.rsplit("/", 1)[-1] == service_id, f"after the refused delete the set reads {kept!r}"

    # Retaining the set lets the stack go; the set is then deleted through Route 53.
    _remove(cf, route53, stack_id, made)
    expect_error(lambda: route53.get_reusable_delegation_set(Id=service_id),
                 *("NoSuchDelegationSet", service_id))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
