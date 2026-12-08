"""deploy-license-manager-grant-to-own-account-rejected."""
from __future__ import annotations

import datetime as dt
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-license-manager-grant-to-own-account-rejected"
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


def is_subsequence(want, rows):
    """True when ``want`` occurs in ``rows`` in order (gaps allowed)."""
    it = iter(rows)
    return all(w in it for w in want)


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
    "Invalid request provided: Couldn't create AWS::LicenseManager::Grant due to error: "
    "Grantor cannot distribute grant to itself. "
    "(Service: LicenseManager, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _lm(fn, attempts=6):
    """Run ``fn()``; only a RateLimitExceededException is retried, with a capped backoff."""
    for i in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RateLimitExceededException" or i == attempts - 1:
                raise
            time.sleep(min(2 ** i, 8))


def _template(names, begin, end):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Product": {"Type": "AWS::LicenseManager::License", "Properties": {
                "LicenseName": names["license"],
                "ProductName": names["product"],
                "ProductSKU": names["sku"],
                "Issuer": {"Name": names["issuer"]},
                "HomeRegion": {"Ref": "AWS::Region"},
                "Beneficiary": {"Ref": "AWS::AccountId"},
                "Validity": {"Begin": begin, "End": end},
                "Entitlements": [{"Name": "Nodes", "Unit": "Count", "MaxCount": 2,
                                  "Overage": False, "AllowCheckIn": True}],
                "ConsumptionConfiguration": {
                    "RenewType": "None",
                    "ProvisionalConfiguration": {"MaxTimeToLiveInMinutes": 20},
                },
            }},
            "SelfGrant": {"Type": "AWS::LicenseManager::Grant", "Properties": {
                "GrantName": names["grant"],
                "LicenseArn": {"Fn::GetAtt": ["Product", "LicenseArn"]},
                "HomeRegion": {"Ref": "AWS::Region"},
                "Principals": [{"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}],
                "AllowedOperations": ["CheckoutLicense", "CheckInLicense"],
            }},
        },
    })


def _distributed(lm, license_arn):
    """ListDistributedGrants rows on ``license_arn``, every page read."""
    rows, token = [], None
    while True:
        kw = {"Filters": [{"Name": "LicenseArn", "Values": [license_arn]}], "MaxResults": 100}
        if token:
            kw["NextToken"] = token
        page = _lm(lambda kw=kw: lm.list_distributed_grants(**kw))
        rows += [g for g in page.get("Grants", []) if g.get("LicenseArn") == license_arn]
        token = page.get("NextToken")
        if not token:
            return rows


def _received(lm, license_arn):
    """ListReceivedGrants rows on ``license_arn`` (the grantee side), every page read."""
    rows, token = [], None
    while True:
        kw = {"Filters": [{"Name": "LicenseArn", "Values": [license_arn]}], "MaxResults": 100}
        if token:
            kw["NextToken"] = token
        page = _lm(lambda kw=kw: lm.list_received_grants(**kw))
        rows += [g for g in page.get("Grants", []) if g.get("LicenseArn") == license_arn]
        token = page.get("NextToken")
        if not token:
            return rows


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation grant naming the license issuer's own account fails and rolls back.

    The same stack's license is created first, so the refusal is the grant's alone; after
    rollback the license reads DELETED and no distributed or received grant is on it.
    """
    cf = ctx.client("cloudformation")
    lm = ctx.client("license-manager")
    stack = ctx.unique_name("sim2real-cfnlm-self-")
    names = {k: ctx.unique_name(f"sim2real-cfnlm-s{k}-")
             for k in ("license", "product", "sku", "issuer", "grant")}
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    begin = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    end = (now + dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")

    stack_id = create_stack(ctx, cf, stack, _template(names, begin, end))
    status = wait_stack(cf, stack_id)
    assert status == "ROLLBACK_COMPLETE", f"self-grant stack ended {status!r}"
    rows = validation_rows(cf, stack_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    events = stack_events(cf, stack_id)

    # Control: the license half of the same template deployed before the grant was refused.
    order = decisive_rows(events, "Product", "SelfGrant")
    want = [("Product", "CREATE_COMPLETE"), ("SelfGrant", "CREATE_FAILED"),
            ("Product", "DELETE_COMPLETE")]
    assert is_subsequence(want, order), f"resource rows {order!r}, expected {want!r} in order"
    got = handler_reason(failed_reason(events, "SelfGrant"), ctx.account, *names.values())
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"

    # Effect absent: the created license carries no grant and was removed by the rollback.
    created = [e.get("PhysicalResourceId") for e in events
               if e["LogicalResourceId"] == "Product" and e["ResourceStatus"] == "CREATE_COMPLETE"]
    assert len(created) == 1, f"license CREATE_COMPLETE rows: {len(created)}"
    license_arn = created[0]
    prefix = f"arn:{stack_id.split(':')[1]}:license-manager::{ctx.account}:license:l-"
    assert license_arn and license_arn.startswith(prefix) and len(license_arn) > len(prefix), (
        f"license physical id is not a license ARN of this account: {len(license_arn or '')} chars"
    )
    lic = until(lambda: _lm(lambda: lm.get_license(LicenseArn=license_arn))["License"],
                lambda r: r["Status"] == "DELETED", timeout_s=120.0)
    assert (lic["ProductSKU"], lic["Status"]) == (names["sku"], "DELETED"), (
        f"rolled-back license reads {lic['ProductSKU']!r}, {lic['Status']!r}"
    )
    # Neither side of a grant holds one: not the grantor's distributed list, nor the grantee's
    # received list, which the self-grant would have named as principal.
    grants = _distributed(lm, license_arn)
    assert grants == [], f"{len(grants)} distributed grant(s) on the rolled-back license"
    received = _received(lm, license_arn)
    assert received == [], f"{len(received)} received grant(s) on the rolled-back license"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
