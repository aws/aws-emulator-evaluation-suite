"""deploy-apiportal-product-and-page-read-back-then-page-drop-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-apiportal-product-and-page-read-back-then-page-drop-and-stack-delete"
GROUP = "deploy"
SERVICES = ["apiportal", "cloudformation"]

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

_PRODUCT_GONE = ("ResourceNotFoundException", "Product not found")
_PAGE_GONE = ("ResourceNotFoundException", "ProductPage not found")
# ProductId and ProductPageId: lowercase alphanumerics, 10 to 30 long.
_ID_SHAPE = re.compile(r"[a-z0-9]{10,30}")
_PAGE_BODY = "# Getting started\n\nCall the catalogue endpoints with a signed request."


def _template(display_name, description, with_page=True):
    resources = {"Product": {"Type": "AWS::APIPortal::Product", "Properties": {
        "DisplayName": display_name,
        "Description": description,
        "ApiSelectionConfiguration": {"ApiSelectionMode": "CUSTOM"},
        "Tags": [{"Key": "sim2real-product", "Value": display_name}],
    }}}
    outputs = {
        "ProductRef": {"Value": {"Ref": "Product"}},
        "ProductArn": {"Value": {"Fn::GetAtt": ["Product", "ProductArn"]}},
        "ProductId": {"Value": {"Fn::GetAtt": ["Product", "ProductId"]}},
    }
    if with_page:
        resources["Page"] = {"Type": "AWS::APIPortal::ProductPage", "Properties": {
            "ProductId": {"Fn::GetAtt": ["Product", "ProductId"]},
            "DisplayContent": {"Title": "Getting started", "Body": _PAGE_BODY},
            "Tags": [{"Key": "sim2real-page", "Value": display_name}],
        }}
        outputs["PageRef"] = {"Value": {"Ref": "Page"}}
        outputs["PageId"] = {"Value": {"Fn::GetAtt": ["Page", "ProductPageId"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _listed_products(portal, display_name):
    return [p for p in paginate(portal, "list_products", "items")
            if p["displayName"] == display_name]


def _error(fn):
    """The (code, message) ``fn()`` raised; an unexpected success fails with what it returned."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation API Portal product and its page read back through API Portal.

    Ref, GetAtt and every templated property match; an update dropping the page removes only the
    page from the same product, and deleting the stack removes the product.
    """
    cf = ctx.client("cloudformation")
    portal = ctx.client("apiportal")
    stack = ctx.unique_name("sim2real-cfnportal-rt-")
    name = ctx.unique_name("sim2real-cfnportal-prod-")

    stack_id = create_stack(ctx, cf, stack, _template(name, "Catalogue APIs for partners"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    product_id = out["ProductId"]
    assert _ID_SHAPE.fullmatch(product_id), f"GetAtt ProductId {product_id!r} is not a product id"
    arn = f"arn:{partition}:apiportal:{ctx.region}:{ctx.account}:products/{product_id}"

    # Ref against an independent, paginated list by the templated name, polled until it settles.
    listed = until(lambda: _listed_products(portal, name), bool)
    assert [(p["productArn"], p["productId"]) for p in listed] == [(arn, product_id)], (
        f"ListProducts holds {listed!r} for product id {product_id!r}"
    )
    assert (out["ProductRef"], out["ProductArn"]) == (arn, arn), (
        f"Ref {out['ProductRef']!r} and GetAtt ProductArn {out['ProductArn']!r}, expected {arn!r}"
    )

    product = portal.get_product(productId=product_id)
    got = {k: product.get(k) for k in ("productArn", "displayName", "description",
                                       "apiSelectionConfiguration")}
    assert got == {"productArn": arn, "displayName": name,
                   "description": "Catalogue APIs for partners",
                   "apiSelectionConfiguration": {"apiSelectionMode": "CUSTOM"}}, (
        f"GetProduct read {got!r}"
    )
    product_tags = {k: v for k, v in product.get("tags", {}).items()
                    if not k.startswith("aws:")}
    assert product_tags == {"sim2real": stack, "sim2real-product": name}, (
        f"product tags {product.get('tags')!r}"
    )

    # The page: its Ref against ListProductPages of that product, its content through GetProductPage.
    page_id = out["PageId"]
    assert _ID_SHAPE.fullmatch(page_id), f"GetAtt ProductPageId {page_id!r} is not a page id"
    page_arn = f"{arn}/productpages/{page_id}"
    pages = until(lambda: paginate(portal, "list_product_pages", "items", productId=product_id),
                  bool)
    assert [(p["productPageArn"], p["pageTitle"]) for p in pages] == [
        (page_arn, "Getting started")], f"ListProductPages holds {pages!r}"
    assert out["PageRef"] == page_arn, f"page Ref {out['PageRef']!r}, expected {page_arn!r}"
    page = portal.get_product_page(productId=product_id, productPageId=page_id)
    got = {k: page.get(k) for k in ("productPageId", "productPageArn", "displayContent")}
    assert got == {"productPageId": page_id, "productPageArn": page_arn,
                   "displayContent": {"title": "Getting started", "body": _PAGE_BODY}}, (
        f"GetProductPage read {got!r}"
    )
    page_tags = {k: v for k, v in page.get("tags", {}).items() if not k.startswith("aws:")}
    assert page_tags == {"sim2real": stack, "sim2real-page": name}, (
        f"page tags {page.get('tags')!r}"
    )

    # Child before parent: the update drops the page and edits the description in place.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(name, "Catalogue APIs, revised", with_page=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"page-dropping update ended {status!r}"
    until_raises(lambda: portal.get_product_page(productId=product_id, productPageId=page_id))
    got = _error(lambda: portal.get_product_page(productId=product_id, productPageId=page_id))
    assert got == _PAGE_GONE, f"reading the dropped page gave {got!r}"
    remaining = until(
        lambda: paginate(portal, "list_product_pages", "items", productId=product_id),
        lambda items: not items)
    assert remaining == [], f"the product still lists pages {remaining!r}"
    after = until(lambda: portal.get_product(productId=product_id),
                  lambda p: p["description"] == "Catalogue APIs, revised")
    assert (after["productArn"], after["description"]) == (arn, "Catalogue APIs, revised"), (
        f"after the update the product reads {after['productArn']!r}, {after['description']!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: portal.get_product(productId=product_id))
    expect_error(lambda: portal.get_product(productId=product_id), *_PRODUCT_GONE)
    gone = until(lambda: _listed_products(portal, name), lambda items: not items)
    assert gone == [], f"ListProducts still holds the deleted product: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
