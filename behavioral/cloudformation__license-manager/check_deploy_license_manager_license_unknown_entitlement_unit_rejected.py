"""deploy-license-manager-license-unknown-entitlement-unit-rejected."""
from __future__ import annotations

import datetime as dt
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-license-manager-license-unknown-entitlement-unit-rejected"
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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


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


# ---- Check-specific: the template, then run(). ----

_REFUSED = (
    "Invalid request provided: Couldn't create AWS::LicenseManager::License due to error: "
    "Invalid parameter value Parsecs for entitlements.1.member.unit "
    "(Service: LicenseManager, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _lm(fn, attempts=6):
    """``fn()`` with up to ``attempts`` tries, backing off on RateLimitExceededException only."""
    for i in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RateLimitExceededException" or i == attempts - 1:
                raise
            time.sleep(min(2 ** i, 8))


def _template(names, unit, begin, end):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Seats": {"Type": "AWS::LicenseManager::License", "Properties": {
            "LicenseName": names["license"],
            "ProductName": names["product"],
            "ProductSKU": names["sku"],
            "Issuer": {"Name": names["issuer"]},
            "HomeRegion": {"Ref": "AWS::Region"},
            "Beneficiary": {"Ref": "AWS::AccountId"},
            "Validity": {"Begin": begin, "End": end},
            "Entitlements": [{"Name": "Storage", "Unit": unit, "MaxCount": 10,
                              "Overage": False, "AllowCheckIn": True}],
            "ConsumptionConfiguration": {
                "RenewType": "Monthly",
                "ProvisionalConfiguration": {"MaxTimeToLiveInMinutes": 45},
            },
        }}},
        "Outputs": {"LicenseArn": {"Value": {"Fn::GetAtt": ["Seats", "LicenseArn"]}}},
    })


def _by_sku(lm, sku):
    """ListLicenses rows filtered to ``sku``, every page read."""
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


def _names(ctx, tag):
    return {k: ctx.unique_name(f"sim2real-cfnlm-u{tag}{k}-")
            for k in ("license", "product", "sku", "issuer")}


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation license whose entitlement Unit is not a License Manager unit rolls back.

    The handler refuses Unit "Parsecs" and no license carries its SKU, while the same template
    with Unit "Gigabytes" deploys and reads that unit back.
    """
    cf = ctx.client("cloudformation")
    lm = ctx.client("license-manager")
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    begin = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    end = (now + dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Positive control: the same template with a valid Unit.
    good = _names(ctx, "g")
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnlm-ugood-"),
                           _template(good, "Gigabytes", begin, end))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}"
    good_arn = stack_outputs(cf, good_id)["LicenseArn"]
    ents = _lm(lambda: lm.get_license(LicenseArn=good_arn))["License"]["Entitlements"]
    assert [(e["Name"], e["Unit"], e.get("MaxCount")) for e in ents] == [
        ("Storage", "Gigabytes", 10)], f"control entitlements {ents!r}"
    # The SKU filter the refusal is read through finds the control license, and only it.
    found = [r["LicenseArn"] for r in until(lambda: _by_sku(lm, good["sku"]), bool)]
    assert found == [good_arn], (
        f"ListLicenses by the control SKU found {len(found)} row(s), not the control license alone"
    )

    bad = _names(ctx, "b")
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnlm-ubad-"),
                          _template(bad, "Parsecs", begin, end))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"rejected stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Seats")
    got = handler_reason(reason, ctx.account, *bad.values())
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"

    # The handler refused the create, so no license with the bad SKU ever existed.
    listed = _by_sku(lm, bad["sku"])
    assert listed == [], f"a license carries the refused SKU: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
