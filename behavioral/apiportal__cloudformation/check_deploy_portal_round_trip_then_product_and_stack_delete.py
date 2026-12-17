"""deploy-portal-round-trip-then-product-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-portal-round-trip-then-product-and-stack-delete"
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

_PORTAL_GONE = ("ResourceNotFoundException", "Portal not found")
_PRODUCT_GONE = ("ResourceNotFoundException", "Product not found")

# Six theme colours a portal must carry; the values are arbitrary legal hex strings.
_PALETTE = {
    "AccentColor": "#0B5FFF",
    "BackgroundColor": "#FAFAF7",
    "ErrorValidationColor": "#C62828",
    "HeaderColor": "#20313F",
    "NavigationColor": "#33475B",
    "TextColor": "#121212",
}


def _camel(key):
    return key[0].lower() + key[1:]


def _template(portal_name, product_name, blurb, with_product=True):
    """A portal with no sign-in and the AWS-owned domain, including one product or, declared, none."""
    portal = {
        "PortalContent": {
            "DisplayName": portal_name,
            "Description": blurb,
            "Theme": {"CustomColors": dict(_PALETTE)},
        },
        "Authorization": {"AuthorizationConfig": {"None": {}}, "FineGrainedAccessControl": "DISABLED"},
        "EndpointConfiguration": {"None": {}},
        "IncludedProductArns": [],
        "Tags": [{"Key": "sim2real-portal-label", "Value": portal_name}],
    }
    resources = {"Portal": {"Type": "AWS::APIPortal::Portal", "Properties": portal}}
    outputs = {
        "PortalRef": {"Value": {"Ref": "Portal"}},
        "PortalId": {"Value": {"Fn::GetAtt": ["Portal", "PortalId"]}},
        "PortalArn": {"Value": {"Fn::GetAtt": ["Portal", "PortalArn"]}},
        "DefaultDomain": {
            "Value": {"Fn::GetAtt": ["Portal", "EndpointConfiguration.PortalDefaultDomainName"]}
        },
    }
    if with_product:
        resources["Catalog"] = {"Type": "AWS::APIPortal::Product", "Properties": {
            "DisplayName": product_name,
            "Description": "Catalog the portal includes",
        }}
        portal["IncludedProductArns"] = [{"Ref": "Catalog"}]
        outputs["CatalogRef"] = {"Value": {"Ref": "Catalog"}}
        outputs["CatalogId"] = {"Value": {"Fn::GetAtt": ["Catalog", "ProductId"]}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _own_portals(ap, arn):
    return [p for p in paginate(ap, "list_portals", "items") if p["portalArn"] == arn]


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation API Portal portal and its included product read back through API Portal.

    Every templated property, Ref and GetAtt match GetPortal; an update dropping the product
    deletes it while the same portal stays, and deleting the stack removes the portal.
    """
    cf = ctx.client("cloudformation")
    ap = ctx.client("apiportal")
    stack = ctx.unique_name("sim2real-cfnap-portal-")
    portal_name = ctx.unique_name("sim2real-cfnap-docs-")
    product_name = ctx.unique_name("sim2real-cfnap-cat-")

    stack_id = create_stack(ctx, cf, stack, _template(portal_name, product_name, "First revision"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    portal_id, catalog_id = out["PortalId"], out["CatalogId"]
    portal_arn = f"arn:{partition}:apiportal:{ctx.region}:{ctx.account}:portals/{portal_id}"
    catalog_arn = f"arn:{partition}:apiportal:{ctx.region}:{ctx.account}:products/{catalog_id}"
    assert (out["PortalRef"], out["PortalArn"]) == (portal_arn, portal_arn), (
        f"portal Ref {out['PortalRef']!r} and GetAtt PortalArn {out['PortalArn']!r}, "
        f"expected {portal_arn!r}"
    )
    assert out["CatalogRef"] == catalog_arn, f"product Ref {out['CatalogRef']!r} != {catalog_arn!r}"

    # Ref against an independent, paginated listing, never only a read keyed by the Ref.
    listed = until(lambda: _own_portals(ap, portal_arn), bool)
    assert [p["portalId"] for p in listed] == [portal_id], (
        f"ListPortals holds {len(listed)} entry(ies) for the stack's portal ARN"
    )

    portal = ap.get_portal(portalId=portal_id)
    assert (portal["portalId"], portal["portalArn"]) == (portal_id, portal_arn), (
        f"GetPortal answered for id {portal['portalId']!r}, ARN {portal['portalArn']!r}"
    )
    content = portal["portalContent"]
    want_colors = {_camel(k): v for k, v in _PALETTE.items()}
    got_content = (content["displayName"], content.get("description"),
                   content["theme"]["customColors"])
    assert got_content == (portal_name, "First revision", want_colors), (
        f"portal content reads {got_content!r}"
    )
    auth = portal["authorization"]
    assert auth == {"authorizationConfig": {"none": {}}, "fineGrainedAccessControl": "DISABLED"}, (
        f"portal authorization reads {auth!r}"
    )
    assert portal["includedProductArns"] == [catalog_arn], (
        f"portal includes {portal['includedProductArns']!r}, expected the stack's product"
    )
    domain = portal["endpointConfiguration"]["portalDefaultDomainName"]
    assert out["DefaultDomain"] == domain, (
        f"GetAtt PortalDefaultDomainName {out['DefaultDomain']!r} != GetPortal {domain!r}"
    )
    own_tags = {k: v for k, v in portal.get("tags", {}).items() if not k.startswith("aws:")}
    assert own_tags == {"sim2real": stack, "sim2real-portal-label": portal_name}, (
        f"portal tags read {own_tags!r}"
    )
    product = ap.get_product(productId=catalog_id)
    assert (product["productArn"], product["displayName"]) == (catalog_arn, product_name), (
        f"GetProduct answered {product['productArn']!r}, {product['displayName']!r}"
    )

    # Child before parent: the update drops the product and its inclusion, and edits the text.
    cf.update_stack(
        StackName=stack_id,
        TemplateBody=_template(portal_name, product_name, "Second revision", with_product=False),
    )
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"product-dropping update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    expect_error(lambda: ap.get_product(productId=catalog_id), *_PRODUCT_GONE)
    after = ap.get_portal(portalId=portal_id)
    got = (after["portalArn"], after["portalContent"].get("description"),
           after["includedProductArns"])
    assert got == (portal_arn, "Second revision", []), (
        f"after the update the portal reads ARN, description, products {got!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: ap.get_portal(portalId=portal_id))
    expect_error(lambda: ap.get_portal(portalId=portal_id), *_PORTAL_GONE)
    gone = until(lambda: _own_portals(ap, portal_arn), lambda r: r == [])
    assert gone == [], f"ListPortals still holds {len(gone)} entry(ies) for the deleted portal"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
