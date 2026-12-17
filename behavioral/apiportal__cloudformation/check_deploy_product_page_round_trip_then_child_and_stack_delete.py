"""deploy-product-page-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-product-page-round-trip-then-child-and-stack-delete"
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

_PAGE_GONE = ("ResourceNotFoundException", "ProductPage not found")
_PRODUCT_GONE = ("ResourceNotFoundException", "Product not found")
_FIRST = {"Title": "Quick start", "Body": "# Quick start\n\nEvery request is signed with SigV4."}
_SECOND = {"Title": "Error reference", "Body": "## Errors\n\nAn unknown page answers 404."}


def _template(product_name, content, with_page=True):
    resources = {"Product": {"Type": "AWS::APIPortal::Product", "Properties": {
        "DisplayName": product_name,
        "Description": "Unpublished product that holds one documentation page",
        "ApiSelectionConfiguration": {"ApiSelectionMode": "CUSTOM"},
    }}}
    outputs = {"ProductId": {"Value": {"Fn::GetAtt": ["Product", "ProductId"]}}}
    if with_page:
        resources["Page"] = {"Type": "AWS::APIPortal::ProductPage", "Properties": {
            "ProductId": {"Fn::GetAtt": ["Product", "ProductId"]},
            "DisplayContent": dict(content),
            "Tags": [{"Key": "sim2real-page", "Value": "quick-start"}],
        }}
        outputs.update({
            "PageRef": {"Value": {"Ref": "Page"}},
            "PageArn": {"Value": {"Fn::GetAtt": ["Page", "ProductPageArn"]}},
            "PageId": {"Value": {"Fn::GetAtt": ["Page", "ProductPageId"]}},
        })
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _page_summaries(portal, product_id):
    return paginate(portal, "list_product_pages", "items", productId=product_id, maxResults=1)


@tags("axis:happy-path", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation product page reads back through apiportal, updates in place, then goes.

    Page Ref, GetAtt, content and tags and product id and name match the service; dropping the
    page removes it while its product stays, and deleting the stack removes the product.
    """
    cf = ctx.client("cloudformation")
    portal = ctx.client("apiportal")
    stack = ctx.unique_name("sim2real-cfnportal-page-")
    product_name = ctx.unique_name("sim2real-cfnportal-prod-")

    stack_id = create_stack(ctx, cf, stack, _template(product_name, _FIRST))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    product_id = out["ProductId"]
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Page"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == out["PageRef"], f"physical id {physical!r} != Ref {out['PageRef']!r}"

    # Ref against an independent, paginated list of the product's pages, polled until it settles.
    listed = until(lambda: _page_summaries(portal, product_id), bool)
    assert [p["productPageArn"] for p in listed] == [out["PageRef"]], (
        f"ListProductPages holds {listed!r} for Ref {out['PageRef']!r}"
    )
    page_id = listed[0]["productPageId"]
    arn = f"arn:{partition}:apiportal:{ctx.region}:{ctx.account}:products/{product_id}/productpages/{page_id}"
    assert (out["PageArn"], out["PageId"], out["PageRef"]) == (arn, page_id, arn), (
        f"GetAtt ProductPageArn {out['PageArn']!r}, ProductPageId {out['PageId']!r}, "
        f"Ref {out['PageRef']!r}; expected {arn!r} and {page_id!r}"
    )
    assert listed[0].get("pageTitle") == _FIRST["Title"], f"summary {listed[0]!r}"

    page = portal.get_product_page(productId=product_id, productPageId=page_id)
    got = (page["productPageArn"], page["productPageId"], page["displayContent"])
    want = (arn, page_id, {"title": _FIRST["Title"], "body": _FIRST["Body"]})
    assert got == want, f"GetProductPage returned {got!r}, expected {want!r}"
    # The template tag, the propagated stack tag and CloudFormation's own system tags.
    page_tags = page.get("tags", {})
    want_tags = {
        "sim2real": stack, "sim2real-page": "quick-start",
        "aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
        "aws:cloudformation:logical-id": "Page",
    }
    assert page_tags == want_tags, f"tags {page_tags!r}, expected {want_tags!r}"

    # DisplayContent is mutable: the update keeps the same page id and replaces its content.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(product_name, _SECOND))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"content update ended {status!r}"
    assert stack_outputs(cf, stack_id)["PageRef"] == arn, "the content update replaced the page"
    updated = until(
        lambda: portal.get_product_page(productId=product_id, productPageId=page_id),
        lambda p: p["displayContent"]["title"] == _SECOND["Title"],
    )
    want_content = {"title": _SECOND["Title"], "body": _SECOND["Body"]}
    assert updated["displayContent"] == want_content, f"updated page {updated['displayContent']!r}"

    # Child before parent: dropping the page deletes it while its product still answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(product_name, _SECOND, False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"page-removing update ended {status!r}"
    until_raises(lambda: portal.get_product_page(productId=product_id, productPageId=page_id))
    expect_error(lambda: portal.get_product_page(productId=product_id, productPageId=page_id),
                 *_PAGE_GONE)
    product = portal.get_product(productId=product_id)
    assert (product["productId"], product["displayName"]) == (product_id, product_name), (
        f"product after the page was dropped reads {product!r}"
    )
    remaining = until(lambda: _page_summaries(portal, product_id), lambda items: not items)
    assert remaining == [], f"ListProductPages after the drop holds {remaining!r}"

    # Stack delete: the product goes, and the same page read now names the missing product.
    delete_stack(cf, stack_id)
    until_raises(lambda: portal.get_product(productId=product_id))
    expect_error(lambda: portal.get_product(productId=product_id), *_PRODUCT_GONE)
    expect_error(lambda: portal.get_product_page(productId=product_id, productPageId=page_id),
                 *_PRODUCT_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
