"""deploy-license-manager-license-round-trip-checkout-then-stack-delete."""
from __future__ import annotations

import datetime as dt
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-license-manager-license-round-trip-checkout-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "license-manager"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})

_DELETE_BUDGET_S = 600.0  # per stack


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


# ---- Check-specific: the template, then run(). ----

_ENTITLEMENT = "Seats"


def _lm(fn, attempts=6):
    """Call ``fn()``, backing off on License Manager's request-rate refusal only (bounded)."""
    for i in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RateLimitExceededException" or i == attempts - 1:
                raise
            time.sleep(min(2 ** i, 8))


def _stamp(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _when(text):
    return dt.datetime.fromisoformat(text.replace("Z", "+00:00"))


def _template(names, begin, end):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"License": {"Type": "AWS::LicenseManager::License", "Properties": {
            "LicenseName": names["license"],
            "ProductName": names["product"],
            "ProductSKU": names["sku"],
            "Issuer": {"Name": names["issuer"]},
            "HomeRegion": {"Ref": "AWS::Region"},
            "Beneficiary": {"Ref": "AWS::AccountId"},
            "Validity": {"Begin": begin, "End": end},
            "Entitlements": [{"Name": _ENTITLEMENT, "Unit": "Count", "MaxCount": 3,
                              "Overage": False, "AllowCheckIn": True}],
            "ConsumptionConfiguration": {
                "RenewType": "None",
                "ProvisionalConfiguration": {"MaxTimeToLiveInMinutes": 30},
            },
            "LicenseMetadata": [{"Name": "tier", "Value": "evaluation"}],
            "Tags": [{"Key": "sim2real-license", "Value": names["license"]}],
        }}},
        "Outputs": {
            "LicenseRef": {"Value": {"Ref": "License"}},
            "LicenseArn": {"Value": {"Fn::GetAtt": ["License", "LicenseArn"]}},
            "LicenseVersion": {"Value": {"Fn::GetAtt": ["License", "Version"]}},
        },
    })


def _own_licenses(lm, sku):
    """Every ListLicenses row whose ProductSKU is ``sku``, across all pages."""
    rows, token = [], None
    while True:
        kw = {"Filters": [{"Name": "ProductSKU", "Values": [sku]}], "MaxResults": 100}
        if token:
            kw["NextToken"] = token
        page = _lm(lambda kw=kw: lm.list_licenses(**kw))
        rows += [r for r in page.get("Licenses", []) if r.get("ProductSKU") == sku]
        token = page.get("NextToken")
        if not token:
            return rows


def _seats_used(lm, arn):
    """GetLicenseUsage's (ConsumedValue, MaxCount) for the declared entitlement."""
    usages = _lm(lambda: lm.get_license_usage(LicenseArn=arn))["LicenseUsage"]["EntitlementUsages"]
    rows = [(u["ConsumedValue"], u.get("MaxCount")) for u in usages if u["Name"] == _ENTITLEMENT]
    assert len(rows) == 1, f"GetLicenseUsage entitlement rows {usages!r}"
    return rows[0]


def _checkout(lm, ctx, sku, fingerprint, checked):
    """One PROVISIONAL seat by SKU and issuer fingerprint; a token AWS hands back is checked in."""
    taken = _lm(lambda: lm.checkout_license(
        ProductSKU=sku, CheckoutType="PROVISIONAL", KeyFingerprint=fingerprint,
        Entitlements=[{"Name": _ENTITLEMENT, "Unit": "Count", "Value": "1"}],
        ClientToken=str(uuid.uuid4()), Beneficiary=ctx.account))
    checked["token"] = taken["LicenseConsumptionToken"]
    return taken


# CheckoutLicense against a license whose stack has been deleted.
_DEAD_CHECKOUT = ("NoEntitlementsAllowedException", "No Entitlements Allowed.")


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation-declared License Manager license reads back field for field and is usable.

    A seat checked out by SKU and issuer fingerprint shows on GetLicenseUsage and is released by
    check-in; deleting the stack leaves the license DELETED and the same checkout refused.
    """
    cf = ctx.client("cloudformation")
    lm = ctx.client("license-manager")
    stack = ctx.unique_name("sim2real-cfnlm-lic-")
    names = {k: ctx.unique_name(f"sim2real-cfnlm-{k}-")
             for k in ("license", "product", "sku", "issuer")}
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    begin, end = _stamp(now), _stamp(now + dt.timedelta(days=2))

    stack_id = create_stack(ctx, cf, stack, _template(names, begin, end))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]

    # Ref against an independent list filtered by the template's unique SKU.
    listed = until(lambda: _own_licenses(lm, names["sku"]), bool)
    arns = [r["LicenseArn"] for r in listed]
    assert arns == [out["LicenseRef"]], f"ListLicenses found {arns!r} for Ref {out['LicenseRef']!r}"
    arn = arns[0]
    prefix = f"arn:{partition}:license-manager::{ctx.account}:license:l-"
    assert arn.startswith(prefix) and len(arn) > len(prefix), f"license ARN shape {arn!r}"
    assert out["LicenseArn"] == arn, f"GetAtt LicenseArn {out['LicenseArn']!r} != Ref {arn!r}"

    lic = _lm(lambda: lm.get_license(LicenseArn=arn))["License"]
    assert lic["Version"] == out["LicenseVersion"], (
        f"GetLicense Version {lic['Version']!r} != GetAtt Version {out['LicenseVersion']!r}"
    )
    got = {k: lic.get(k) for k in ("LicenseArn", "LicenseName", "ProductName", "ProductSKU",
                                   "HomeRegion", "Beneficiary", "Status")}
    want = {"LicenseArn": arn, "LicenseName": names["license"], "ProductName": names["product"],
            "ProductSKU": names["sku"], "HomeRegion": ctx.region, "Beneficiary": ctx.account,
            "Status": "AVAILABLE"}
    assert got == want, f"GetLicense fields {got!r}, expected {want!r}"
    assert lic["Issuer"]["Name"] == names["issuer"], f"issuer {lic['Issuer']!r}"
    fingerprint = lic["Issuer"].get("KeyFingerprint")
    assert fingerprint, f"issuer carries no KeyFingerprint: {lic['Issuer']!r}"
    validity = (_when(lic["Validity"]["Begin"]), _when(lic["Validity"]["End"]))
    assert validity == (_when(begin), _when(end)), f"validity {lic['Validity']!r} != {begin}..{end}"
    ents = [{k: e.get(k) for k in ("Name", "Unit", "MaxCount", "Overage", "AllowCheckIn")}
            for e in lic["Entitlements"]]
    assert ents == [{"Name": _ENTITLEMENT, "Unit": "Count", "MaxCount": 3, "Overage": False,
                     "AllowCheckIn": True}], f"entitlements {lic['Entitlements']!r}"
    consumption = lic["ConsumptionConfiguration"]
    assert (consumption.get("RenewType"), consumption.get("ProvisionalConfiguration")) == (
        "None", {"MaxTimeToLiveInMinutes": 30}), f"consumption {consumption!r}"
    assert lic.get("LicenseMetadata") == [{"Name": "tier", "Value": "evaluation"}], (
        f"metadata {lic.get('LicenseMetadata')!r}"
    )
    lic_tags = {t["Key"]: t["Value"] for t in
                _lm(lambda: lm.list_tags_for_resource(ResourceArn=arn)).get("Tags", [])}
    # The template tag, the propagated stack tag and CloudFormation's three system tags.
    want_tags = {"sim2real": stack, "sim2real-license": names["license"],
                 "aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
                 "aws:cloudformation:logical-id": "License"}
    assert lic_tags == want_tags, f"license tags {lic_tags!r}, expected {want_tags!r}"

    # The use: one seat checks out against the declared entitlement, seen on the usage read.
    checked = {}
    ctx.on_cleanup(lambda: checked.get("token") and _lm(
        lambda: lm.check_in_license(LicenseConsumptionToken=checked.pop("token"))))
    taken = _checkout(lm, ctx, names["sku"], fingerprint, checked)
    allowed = [(e["Name"], e["Unit"], e.get("Value")) for e in taken["EntitlementsAllowed"]]
    assert allowed == [(_ENTITLEMENT, "Count", "1")], f"checkout allowed {allowed!r}"
    assert taken["LicenseArn"] == arn, f"checkout drew on {taken['LicenseArn']!r}, not {arn!r}"
    used = until(lambda: _seats_used(lm, arn), lambda u: u[0] != "0")
    assert used == ("1", "3"), f"usage after one checkout {used!r}, expected ('1', '3')"

    # Checking the seat back in releases it on the same usage read.
    _lm(lambda: lm.check_in_license(LicenseConsumptionToken=checked.pop("token")))
    used = until(lambda: _seats_used(lm, arn), lambda u: u[0] != "1")
    assert used == ("0", "3"), f"usage after check-in {used!r}, expected ('0', '3')"

    # Deleting the stack deletes the license: it stays readable, in the DELETED status only.
    delete_stack(cf, stack_id)
    gone = until(lambda: _lm(lambda: lm.get_license(LicenseArn=arn))["License"],
                 lambda r: r["Status"] == "DELETED", timeout_s=120.0)
    assert (gone["LicenseArn"], gone["ProductSKU"]) == (arn, names["sku"]), (
        f"deleted license reads {gone!r}"
    )

    # The checkout that worked before now finds nothing to draw on.
    try:
        _checkout(lm, ctx, names["sku"], fingerprint, checked)
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        err = None
    assert err == _DEAD_CHECKOUT, (
        f"checkout on the deleted license gave {err!r}, expected {_DEAD_CHECKOUT!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
