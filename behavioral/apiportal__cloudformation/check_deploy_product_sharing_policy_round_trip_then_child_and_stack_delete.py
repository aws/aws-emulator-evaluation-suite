"""deploy-product-sharing-policy-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-product-sharing-policy-round-trip-then-child-and-stack-delete"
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

_NO_POLICY = ("ResourceNotFoundException", "Sharing policy does not exist")
_PRODUCT_GONE = ("ResourceNotFoundException", "Product not found")


def _grant_document(actions):
    """A sharing grant to this account's root on the stack's product, as the template's string."""
    return {"Fn::Sub": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnAccountReads",
            "Effect": "Allow",
            "Principal": {"AWS": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"},
            "Action": list(actions),
            "Resource": "${Catalog.ProductArn}",
        }],
    })}


def _template(product_name, actions=None):
    resources = {"Catalog": {"Type": "AWS::APIPortal::Product", "Properties": {
        "DisplayName": product_name,
        "Description": "Catalog shared by its own sharing policy",
    }}}
    outputs = {
        "CatalogId": {"Value": {"Fn::GetAtt": ["Catalog", "ProductId"]}},
        "CatalogArn": {"Value": {"Fn::GetAtt": ["Catalog", "ProductArn"]}},
    }
    if actions is not None:
        resources["Sharing"] = {"Type": "AWS::APIPortal::ProductSharingPolicy", "Properties": {
            "ProductId": {"Fn::GetAtt": ["Catalog", "ProductId"]},
            "PolicyDocument": _grant_document(actions),
            "Tags": [{"Key": "sim2real-sharing-label", "Value": product_name}],
        }}
        outputs["SharingRef"] = {"Value": {"Ref": "Sharing"}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _statements(document):
    """Each statement as (sid, effect, principal, sorted actions, resource)."""
    rows = []
    for st in json.loads(document)["Statement"]:
        actions = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
        rows.append((st.get("Sid"), st["Effect"], st["Principal"], sorted(actions), st["Resource"]))
    return rows


def _listed(ap, product_id):
    return [p["productId"] for p in paginate(ap, "list_products", "items")
            if p["productId"] == product_id]


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation product sharing policy reads back through GetProductSharingPolicy as declared.

    An update replaces the grant in place; an update dropping it leaves the product with no policy,
    and deleting the stack removes the product.
    """
    cf = ctx.client("cloudformation")
    ap = ctx.client("apiportal")
    stack = ctx.unique_name("sim2real-cfnap-share-")
    product_name = ctx.unique_name("sim2real-cfnap-shared-")
    first = ["apiportal:GetProduct"]
    second = ["apiportal:GetProduct", "apiportal:GetProductPage"]

    stack_id = create_stack(ctx, cf, stack, _template(product_name, first))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    product_id = out["CatalogId"]
    product_arn = f"arn:{partition}:apiportal:{ctx.region}:{ctx.account}:products/{product_id}"
    assert out["CatalogArn"] == product_arn, f"GetAtt ProductArn {out['CatalogArn']!r}"
    # The policy's Ref is its product id; it must name a product the paginated listing holds.
    assert out["SharingRef"] == product_id, (
        f"sharing policy Ref {out['SharingRef']!r} is not the product id {product_id!r}"
    )
    listed = until(lambda: _listed(ap, product_id), bool)
    assert listed == [product_id], f"ListProducts holds {len(listed)} entry(ies) for the product"

    principal = f"arn:{partition}:iam::{ctx.account}:root"
    policy = ap.get_product_sharing_policy(productId=product_id)
    assert policy["productId"] == product_id, "GetProductSharingPolicy answered for another product"
    got = _statements(policy["policyDocument"])
    want = [("OwnAccountReads", "Allow", {"AWS": principal}, sorted(first), product_arn)]
    assert got == want, f"stored grant {got!r}, expected {want!r}"
    own_tags = {k: v for k, v in policy.get("tags", {}).items() if not k.startswith("aws:")}
    assert own_tags == {"sim2real": stack, "sim2real-sharing-label": product_name}, (
        f"sharing policy tags read {own_tags!r}"
    )

    cf.update_stack(StackName=stack_id, TemplateBody=_template(product_name, second))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"grant-widening update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    want = [("OwnAccountReads", "Allow", {"AWS": principal}, sorted(second), product_arn)]
    got = until(lambda: _statements(ap.get_product_sharing_policy(productId=product_id)
                                    ["policyDocument"]), lambda r: r == want)
    assert got == want, f"after the update the grant reads {got!r}"

    # Child before parent: dropping the policy leaves the same product with no policy to read.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(product_name))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"policy-dropping update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    expect_error(lambda: ap.get_product_sharing_policy(productId=product_id), *_NO_POLICY)
    kept = ap.get_product(productId=product_id)
    assert (kept["productArn"], kept["displayName"]) == (product_arn, product_name), (
        f"after dropping the policy the product reads {kept['productArn']!r}, "
        f"{kept['displayName']!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: ap.get_product(productId=product_id))
    expect_error(lambda: ap.get_product(productId=product_id), *_PRODUCT_GONE)
    expect_error(lambda: ap.get_product_sharing_policy(productId=product_id), *_PRODUCT_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
