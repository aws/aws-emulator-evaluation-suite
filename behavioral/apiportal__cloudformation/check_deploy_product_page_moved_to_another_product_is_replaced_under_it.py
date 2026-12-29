"""deploy-product-page-moved-to-another-product-is-replaced-under-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-product-page-moved-to-another-product-is-replaced-under-it"
GROUP = "deploy"
SERVICES = ["apiportal", "cloudformation"]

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


_PAGE_GONE = ("ResourceNotFoundException", "ProductPage not found")
_PRODUCT_GONE = ("ResourceNotFoundException", "Product not found")
_GUIDE = {"Title": "Rate limits", "Body": "## Limits\n\nEach key may send ten requests a second."}
_ID = re.compile(r"[a-z0-9]{1,30}")


def _template(label, home):
    """Two products and one page whose create-only ProductId names the product ``home``."""
    resources = {
        logical: {"Type": "AWS::APIPortal::Product", "Properties": {
            "DisplayName": f"{label}-{logical.lower()}",
            "Description": "Unpublished product a page may move to",
        }}
        for logical in ("Origin", "Target")
    }
    resources["Guide"] = {"Type": "AWS::APIPortal::ProductPage", "Properties": {
        "ProductId": {"Fn::GetAtt": [home, "ProductId"]},
        "DisplayContent": dict(_GUIDE),
    }}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {
            "OriginId": {"Value": {"Fn::GetAtt": ["Origin", "ProductId"]}},
            "TargetId": {"Value": {"Fn::GetAtt": ["Target", "ProductId"]}},
            "GuideRef": {"Value": {"Ref": "Guide"}},
            "GuideArn": {"Value": {"Fn::GetAtt": ["Guide", "ProductPageArn"]}},
            "GuideId": {"Value": {"Fn::GetAtt": ["Guide", "ProductPageId"]}},
        },
    })


def _page_ids(ap, product_id):
    return [p["productPageId"] for p in
            paginate(ap, "list_product_pages", "items", productId=product_id)]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing a CloudFormation product page's create-only ProductId replaces the page.

    A new page with the same content answers under the new product, and the old page is gone
    from the old product, which stays; deleting the stack removes both products.
    """
    cf = ctx.client("cloudformation")
    ap = ctx.client("apiportal")
    stack = ctx.unique_name("sim2real-xsvc-appgmove-")

    stack_id = create_stack(ctx, cf, stack, _template(stack, "Origin"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    first = stack_outputs(cf, stack_id)
    origin, target, old_page = first["OriginId"], first["TargetId"], first["GuideId"]
    for value in (origin, target, old_page):
        assert _ID.fullmatch(value), f"identifier {value!r} is not 1-30 lowercase alphanumerics"
    assert origin != target, f"both products share the id {origin!r}"
    old_arn = (f"arn:{partition}:apiportal:{ctx.region}:{ctx.account}"
               f":products/{origin}/productpages/{old_page}")
    assert (first["GuideRef"], first["GuideArn"]) == (old_arn, old_arn), (
        f"Ref {first['GuideRef']!r} and GetAtt {first['GuideArn']!r}, expected {old_arn!r}"
    )
    listed = until(lambda: _page_ids(ap, origin), lambda ids: old_page in ids)
    assert listed == [old_page], f"origin product lists pages {listed!r}"
    got = ap.get_product_page(productId=origin, productPageId=old_page)
    want = {"title": _GUIDE["Title"], "body": _GUIDE["Body"]}
    assert (got["productPageArn"], got["displayContent"]) == (old_arn, want), (
        f"page reads {got['productPageArn']!r} {got['displayContent']!r}"
    )

    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, "Target"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"moving update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Guide')!r}"
    )
    second = stack_outputs(cf, stack_id)
    new_page = second["GuideId"]
    assert _ID.fullmatch(new_page), f"new page id {new_page!r} is not 1-30 lowercase alphanumerics"
    assert (second["OriginId"], second["TargetId"]) == (origin, target), (
        f"products changed to {second['OriginId']!r}, {second['TargetId']!r}"
    )
    new_arn = (f"arn:{partition}:apiportal:{ctx.region}:{ctx.account}"
               f":products/{target}/productpages/{new_page}")
    assert (second["GuideRef"], second["GuideArn"]) == (new_arn, new_arn), (
        f"Ref {second['GuideRef']!r} and GetAtt {second['GuideArn']!r}, expected {new_arn!r}"
    )
    # Replacement: CloudFormation removes the old physical page once the new one is complete.
    deleted = [e.get("PhysicalResourceId") for e in stack_events(cf, stack_id)
               if e["LogicalResourceId"] == "Guide" and e["ResourceStatus"] == "DELETE_COMPLETE"]
    assert deleted == [old_arn], f"Guide DELETE_COMPLETE rows name {deleted!r}"

    moved = until(lambda: _page_ids(ap, target), lambda ids: new_page in ids)
    assert moved == [new_page], f"target product lists pages {moved!r}"
    got = ap.get_product_page(productId=target, productPageId=new_page)
    assert (got["productPageArn"], got["displayContent"]) == (new_arn, want), (
        f"moved page reads {got['productPageArn']!r} {got['displayContent']!r}"
    )
    left = until(lambda: _page_ids(ap, origin), lambda ids: not ids)
    assert left == [], f"origin product still lists {left!r}"
    until_raises(lambda: ap.get_product_page(productId=origin, productPageId=old_page))
    expect_error(lambda: ap.get_product_page(productId=origin, productPageId=old_page),
                 *_PAGE_GONE)
    kept = ap.get_product(productId=origin)
    assert kept["productId"] == origin, f"origin product reads {kept['productId']!r}"

    delete_stack(cf, stack_id)
    for product in (origin, target):
        until_raises(lambda p=product: ap.get_product(productId=p))
        expect_error(lambda p=product: ap.get_product(productId=p), *_PRODUCT_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
