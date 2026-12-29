"""deploy-sharing-policy-move-to-unknown-product-rejected-and-grant-kept."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-sharing-policy-move-to-unknown-product-rejected-and-grant-kept"
GROUP = "deploy"
SERVICES = ["apiportal", "cloudformation"]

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


_PRODUCT_GONE = ("ResourceNotFoundException", "Product not found")
_REJECTED = (
    "Product not found (Service: ApiPortal, Status Code: 404, Request ID: <id>) "
    "(SDK Attempt Count: <n>)",
    "NotFound",
)
_ID = re.compile(r"[a-z0-9]{1,30}")
_MISSING = "missingproduct00"
_ACTIONS = ["apiportal:GetProduct"]


def _document(resource):
    """A grant to this account's root of GetProduct on ``resource``, as a template string."""
    return {"Fn::Sub": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"},
            "Action": list(_ACTIONS),
            "Resource": resource,
        }],
    })}


def _template(label, product_id, resource):
    """Two products and a grant of ``resource`` whose create-only ProductId is ``product_id``."""
    resources = {
        logical: {"Type": "AWS::APIPortal::Product", "Properties": {
            "DisplayName": f"{label}-{logical.lower()}",
            "Description": "Unpublished product readable by its own account",
        }}
        for logical in ("Shared", "Spare")
    }
    resources["Grant"] = {"Type": "AWS::APIPortal::ProductSharingPolicy", "Properties": {
        "ProductId": product_id,
        "PolicyDocument": _document(resource),
    }}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {
            "SharedId": {"Value": {"Fn::GetAtt": ["Shared", "ProductId"]}},
            "SpareId": {"Value": {"Fn::GetAtt": ["Spare", "ProductId"]}},
            "GrantRef": {"Value": {"Ref": "Grant"}},
        },
    })


def _resources(document):
    return [st["Resource"] for st in json.loads(document)["Statement"]]


def _held_or_none(ap, product_id):
    """The product's sharing policy, or None while GetProductSharingPolicy answers not-found."""
    try:
        return ap.get_product_sharing_policy(productId=product_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _poll(fn, done, timeout_s=90.0):
    """Call ``fn()`` every 2 s until ``done(value)``; return that value, or fail at the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = fn()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"still {value!r} after {timeout_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Moving a CloudFormation sharing policy to a product id that does not exist is refused.

    The update rolls back and the grant stays on its product; the same update naming an existing
    product then completes and the grant reads back under that product.
    """
    cf = ctx.client("cloudformation")
    ap = ctx.client("apiportal")
    stack = ctx.unique_name("sim2real-xsvc-apshbad-")

    home = {"Fn::GetAtt": ["Shared", "ProductId"]}
    stack_id = create_stack(ctx, cf, stack, _template(stack, home, "${Shared.ProductArn}"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    out = stack_outputs(cf, stack_id)
    product, spare = out["SharedId"], out["SpareId"]
    for value in (product, spare):
        assert _ID.fullmatch(value), f"product id {value!r} is not 1-30 lowercase alphanumerics"
    assert product != spare, f"both products read the id {product!r}"
    assert out["GrantRef"] == product, f"policy Ref {out['GrantRef']!r}, expected {product!r}"
    arn = f"arn:{partition}:apiportal:{ctx.region}:{ctx.account}:products/{product}"
    held = ap.get_product_sharing_policy(productId=product)
    assert _resources(held["policyDocument"]) == [arn], f"grant reads {held['policyDocument']!r}"
    expect_error(lambda: ap.get_product(productId=_MISSING), *_PRODUCT_GONE)

    # Only ProductId changes; the grant still names the existing product's ARN, and the missing
    # id is refused before the policy's Resource is compared with it.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(stack, _MISSING, "${Shared.ProductArn}"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"move to a missing product ended {status!r}"
    events = stack_events(cf, stack_id)
    got = handler_reason(failed_reason(events, "Grant", "UPDATE_FAILED"), ctx.account, stack)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"
    after = stack_outputs(cf, stack_id)
    assert after == out, f"rolled-back outputs {after!r}, expected {out!r}"
    kept = ap.get_product_sharing_policy(productId=product)
    assert (kept["productId"], _resources(kept["policyDocument"])) == (product, [arn]), (
        f"grant after rollback reads {kept['productId']!r} {kept['policyDocument']!r}"
    )
    expect_error(lambda: ap.get_product_sharing_policy(productId=_MISSING), *_PRODUCT_GONE)

    # The legal neighbour: the same move to a product that exists. A sharing policy refuses a
    # Resource other than its own product's ARN (InvalidPolicy), so the grant names Spare too.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(
        stack, {"Fn::GetAtt": ["Spare", "ProductId"]}, "${Spare.ProductArn}"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"move to an existing product ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id), 'Grant')!r}"
    )
    moved_out = stack_outputs(cf, stack_id)
    assert moved_out == {**out, "GrantRef": spare}, f"after the move the outputs read {moved_out!r}"
    moved = _poll(lambda: _held_or_none(ap, spare), lambda p: p is not None)
    spare_arn = f"arn:{partition}:apiportal:{ctx.region}:{ctx.account}:products/{spare}"
    assert (moved["productId"], _resources(moved["policyDocument"])) == (spare, [spare_arn]), (
        f"moved grant reads {moved['productId']!r} {moved['policyDocument']!r}"
    )

    delete_stack(cf, stack_id)
    for pid in (product, spare):
        until_raises(lambda p=pid: ap.get_product(productId=p))
        expect_error(lambda p=pid: ap.get_product(productId=p), *_PRODUCT_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
