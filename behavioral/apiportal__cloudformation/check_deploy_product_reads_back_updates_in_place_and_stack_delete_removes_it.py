"""deploy-product-reads-back-updates-in-place-and-stack-delete-removes-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-product-reads-back-updates-in-place-and-stack-delete-removes-it"
GROUP = "deploy"
SERVICES = ["apiportal", "cloudformation"]

# CloudFormation helpers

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

_GONE = ("ResourceNotFoundException", "Product not found")


def _product_template(display_name, description, owner_tag):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Catalog": {"Type": "AWS::APIPortal::Product", "Properties": {
            "DisplayName": display_name,
            "Description": description,
            "ApiSelectionConfiguration": {"ApiSelectionMode": "CUSTOM"},
            "Tags": [{"Key": "sim2real-catalog", "Value": owner_tag}],
        }}},
        "Outputs": {
            "CatalogRef": {"Value": {"Ref": "Catalog"}},
            "CatalogArn": {"Value": {"Fn::GetAtt": ["Catalog", "ProductArn"]}},
            "CatalogId": {"Value": {"Fn::GetAtt": ["Catalog", "ProductId"]}},
        },
    })


def _listed(portal, product_id):
    return [p for p in paginate(portal, "list_products", "items") if p["productId"] == product_id]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation API Portal product reads back through API Portal with every templated value.

    A description update keeps the same product, and deleting the stack makes the product unreadable.
    """
    cf = ctx.client("cloudformation")
    portal = ctx.client("apiportal")
    stack = ctx.unique_name("sim2real-cfnapp-prod-")
    label = ctx.unique_name("sim2real-catalog-")

    stack_id = create_stack(ctx, cf, stack, _product_template(label, "first revision", label))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    product_id = out["CatalogId"]
    arn = f"arn:{partition}:apiportal:{ctx.region}:{ctx.account}:products/{product_id}"

    # The Ref and the ARN GetAtt against an independent, paginated ListProducts entry.
    listed = until(lambda: _listed(portal, product_id), bool)
    assert len(listed) == 1, f"ListProducts holds {len(listed)} entries for the stack's product"
    assert (out["CatalogRef"], out["CatalogArn"], listed[0]["productArn"]) == (arn, arn, arn), (
        f"Ref {out['CatalogRef']!r}, GetAtt {out['CatalogArn']!r}, listed "
        f"{listed[0]['productArn']!r}, expected {arn!r}"
    )

    got = portal.get_product(productId=product_id)
    seen = {k: got.get(k) for k in ("productArn", "displayName", "description",
                                    "apiSelectionConfiguration", "status")}
    want = {"productArn": arn, "displayName": label, "description": "first revision",
            "apiSelectionConfiguration": {"apiSelectionMode": "CUSTOM"}, "status": "ACTIVE"}
    assert seen == want, f"GetProduct reads {seen!r}, expected {want!r}"
    # Template tag, propagated stack tag and the three CloudFormation system tags.
    product_tags = portal.list_tags_for_resource(resourceArn=arn).get("tags")
    want_tags = {"sim2real": stack, "sim2real-catalog": label,
                 "aws:cloudformation:stack-name": stack,
                 "aws:cloudformation:stack-id": stack_id,
                 "aws:cloudformation:logical-id": "Catalog"}
    assert product_tags == want_tags, f"product tags {product_tags!r}, expected {want_tags!r}"

    # An in-place update: the same product id answers with the new description.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_product_template(label, "second revision", label))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"description update ended {status!r}"
    assert stack_outputs(cf, stack_id)["CatalogId"] == product_id, "the update replaced the product"
    after = portal.get_product(productId=product_id)
    assert (after["productArn"], after["description"]) == (arn, "second revision"), (
        f"after the update GetProduct reads {after.get('description')!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: portal.get_product(productId=product_id))
    expect_error(lambda: portal.get_product(productId=product_id), *_GONE)
    expect_error(lambda: portal.update_product(productId=product_id, description="after delete"),
                 *_GONE)
    gone = until(lambda: _listed(portal, product_id), lambda r: r == [])
    assert gone == [], "ListProducts still holds the deleted product"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
