"""deploy-distribution-behavior-without-forwarded-values-or-cache-policy-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-distribution-behavior-without-forwarded-values-or-cache-policy-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudfront"]

# ---- CloudFormation helpers ----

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


# ---- Check-specific ----

# CloudFormation fills the MinTTL/DefaultTTL/MaxTTL schema defaults before CloudFront validates,
# so the missing input CloudFront names is ForwardedValues.
_REFUSAL = ("InvalidRequest", "AWS::CloudFront::Distribution", "CloudFront", "400",
            "The parameter ForwardedValues is required.")
_SERVICE_ERROR = re.compile(
    r"^Invalid request provided: (?P<type>[A-Za-z:]+): (?P<message>.+) "
    r"\(Service: (?P<service>\w+), Status Code: (?P<status>\d+), Request ID: <id>\) "
    r"\(SDK Attempt Count: <n>\)$"
)
_GONE = ("NoSuchDistribution", "The specified distribution does not exist.")
_DISTRIBUTION_ID = re.compile(r"E[A-Z0-9]+")


def _template(bucket, comment, forwarded):
    """A disabled distribution on its own private bucket, with or without ForwardedValues."""
    behaviour = {"TargetOriginId": "private-bucket", "ViewerProtocolPolicy": "allow-all"}
    if forwarded:
        behaviour["ForwardedValues"] = {"QueryString": False}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Store": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket,
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True, "BlockPublicPolicy": True,
                    "IgnorePublicAcls": True, "RestrictPublicBuckets": True,
                },
            }},
            "Edge": {"Type": "AWS::CloudFront::Distribution", "Properties": {
                "DistributionConfig": {
                    "Enabled": False,
                    "Comment": comment,
                    "PriceClass": "PriceClass_100",
                    "Origins": [{
                        "Id": "private-bucket",
                        "DomainName": {"Fn::GetAtt": ["Store", "RegionalDomainName"]},
                        "S3OriginConfig": {"OriginAccessIdentity": ""},
                    }],
                    "DefaultCacheBehavior": behaviour,
                },
            }},
        },
        "Outputs": {"EdgeId": {"Value": {"Ref": "Edge"}}},
    })


def _left(ctx, cap_s):
    """At most ``cap_s`` seconds, and never past what the runner leaves less a margin."""
    budget = ctx.time_left()
    return cap_s if budget is None else max(30.0, min(cap_s, budget - 90.0))


def _comments(cloudfront):
    """(Id, Comment) of every distribution, all ListDistributions pages."""
    rows, marker = [], ""
    while True:
        listing = cloudfront.list_distributions(Marker=marker)["DistributionList"]
        rows += [(d["Id"], d["Comment"]) for d in listing.get("Items", [])]
        if not listing["IsTruncated"]:
            return rows
        marker = listing["NextMarker"]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A distribution behaviour with neither ForwardedValues nor CachePolicyId fails CREATE.

    CloudFront answers 400 'The parameter ForwardedValues is required.' and no distribution
    exists; the same template with ForwardedValues deploys and reads back.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudfront-distribution-defaultcachebehavior.html
    """
    cf = ctx.client("cloudformation")
    cloudfront = ctx.client("cloudfront")
    ok_stack = ctx.unique_name("sim2real-cfnnofv-ok-")
    bad_stack = ctx.unique_name("sim2real-cfnnofv-bad-")
    ok_bucket = ctx.unique_name("sim2real-cfnnofv-okb-").lower()
    bad_bucket = ctx.unique_name("sim2real-cfnnofv-badb-").lower()

    ok_id = create_stack(ctx, cf, ok_stack, _template(ok_bucket, ok_stack, True))
    bad_id = create_stack(ctx, cf, bad_stack, _template(bad_bucket, bad_stack, False))

    status = wait_stack(cf, bad_id, timeout_s=_left(ctx, 900.0))
    assert status == "ROLLBACK_COMPLETE", f"stack without either field ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by CloudFront: {rows!r}"
    bad_events = stack_events(cf, bad_id)
    edge_rows = [s for _, s in decisive_rows(bad_events, "Edge")]
    # Rollback closes the failed resource with DELETE_COMPLETE; it never reaches CREATE_COMPLETE.
    assert edge_rows == ["CREATE_FAILED", "DELETE_COMPLETE"], (
        f"refused distribution's decisive rows {edge_rows!r}"
    )
    minted = [e["PhysicalResourceId"] for e in bad_events if e["LogicalResourceId"] == "Edge"
              and _DISTRIBUTION_ID.fullmatch(e.get("PhysicalResourceId") or "")]
    assert minted == [], f"refused distribution carried {len(minted)} distribution-id events"
    reason = failed_reason(bad_events, "Edge")
    text, handler_code = handler_reason(reason, ctx.account, bad_stack, bad_bucket)
    parsed = _SERVICE_ERROR.match(text)
    assert parsed is not None, f"not a CloudFront refusal: {text!r}"
    got = (handler_code, parsed["type"], parsed["service"], parsed["status"], parsed["message"])
    assert got == _REFUSAL, f"handler refusal {got!r}, expected {_REFUSAL!r}"

    # Positive control: only ForwardedValues differs, and it deploys a distribution that reads back.
    status = wait_stack(cf, ok_id, timeout_s=_left(ctx, 1200.0))
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, ok_id))!r}"
    )
    edge_id = stack_outputs(cf, ok_id)["EdgeId"]
    assert _DISTRIBUTION_ID.fullmatch(edge_id), f"EdgeId output not a distribution id: {edge_id!r}"
    listed = until(lambda: _comments(cloudfront), lambda r: (edge_id, ok_stack) in r,
                   timeout_s=_left(ctx, 120.0))
    stray = [i for i, c in listed if c == bad_stack]
    assert stray == [], f"the refused template left distributions {len(stray)} behind"
    fwd = cloudfront.get_distribution_config(Id=edge_id)["DistributionConfig"][
        "DefaultCacheBehavior"]["ForwardedValues"]
    assert fwd["QueryString"] is False, f"control ForwardedValues read {fwd!r}"

    delete_stack(cf, ok_id)
    until_raises(lambda: cloudfront.get_distribution(Id=edge_id))
    expect_error(lambda: cloudfront.get_distribution(Id=edge_id), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
