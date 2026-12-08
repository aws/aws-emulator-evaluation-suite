"""deploy-access-token-expiry-beyond-one-year-rejected."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-access-token-expiry-beyond-one-year-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53globalresolver"]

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
    """Every item under ``key`` across all pages; an undeclared ``key`` fails, never reads []."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]

def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks every 2 s until a status in ``terminal``; every error propagates."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)

def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice."""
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
    """Poll ``fn()`` every 2 s until it raises a ClientError; grade the error afterwards."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)

def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by ``name``; a name never accepted is nothing to delete."""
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
    """CreateStack tagged sim2real=<name>, its delete registered before the call."""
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
    """Assert ``fn()`` raises exactly ``(code, message)``; an unexpected success runs ``undo``."""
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

# Global Resolver resources are created and read only through US East (Ohio); the resolver
# itself serves ctx.region and one more Region, since AWS requires at least two.
_HOME_REGION = "us-east-2"
_PROVISION_S = 1500.0
# The refusal names the server's bound: request time plus one year, in nanosecond ISO 8601.
_MAX_ALLOWED = re.compile(
    r"Maximum allowed expiration time is "
    r"(?P<at>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?Z "
)
_SKEW = datetime.timedelta(minutes=3)


def _years_later(moment):
    """The two readings of "one year" after ``moment``: 365 days and the same calendar date."""
    try:
        calendar = moment.replace(year=moment.year + 1)
    except ValueError:  # Feb 29 has no twin next year
        calendar = moment.replace(year=moment.year + 1, day=28)
    return {moment + datetime.timedelta(days=365), calendar}


def _resolver_template(resolver, regions, view):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Resolver": {"Type": "AWS::Route53GlobalResolver::GlobalResolver", "Properties": {
                "Name": resolver,
                "Description": f"{resolver} token expiry bound",
                "Regions": regions,
            }},
            "View": {"Type": "AWS::Route53GlobalResolver::DnsView", "Properties": {
                "GlobalResolverId": {"Fn::GetAtt": ["Resolver", "GlobalResolverId"]},
                "Name": view,
            }},
        },
        "Outputs": {"ViewId": {"Value": {"Fn::GetAtt": ["View", "DnsViewId"]}},
                    "ResolverId": {"Value": {"Fn::GetAtt": ["Resolver", "GlobalResolverId"]}}},
    })


def _token_template(view_id, token, expires_at):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Token": {"Type": "AWS::Route53GlobalResolver::AccessToken", "Properties": {
            "DnsViewId": view_id, "Name": token, "ExpiresAt": expires_at,
        }}},
        "Outputs": {"TokenRef": {"Value": {"Ref": "Token"}}},
    })


def _stamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation AccessToken expiring more than one year out fails and leaves no token
    in its DNS view, while the same token expiring inside the year deploys and reads back.
    """
    cf = ctx.client("cloudformation", region=_HOME_REGION)
    gr = ctx.client("route53globalresolver", region=_HOME_REGION)
    regions = [ctx.region] + [r for r in (_HOME_REGION, "us-east-1") if r != ctx.region][:1]
    resolver = ctx.unique_name("sim2real-cfngr-exp-res-")
    view = ctx.unique_name("sim2real-cfngr-exp-view-")
    good_token = ctx.unique_name("sim2real-expok-")
    bad_token = ctx.unique_name("sim2real-expbad-")
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    good = now + datetime.timedelta(days=364)
    bad = now + datetime.timedelta(days=368)  # past one year even when it spans Feb 29

    base_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfngr-exp-base-"),
                           _resolver_template(resolver, regions, view))
    status = wait_stack(cf, base_id, timeout_s=_PROVISION_S)
    assert status == "CREATE_COMPLETE", (
        f"resolver stack ended {status!r}: {decisive_rows(stack_events(cf, base_id))!r}"
    )
    base_out = stack_outputs(cf, base_id)
    view_id, resolver_id = base_out["ViewId"], base_out["ResolverId"]

    # Positive control: the same token template, only ExpiresAt moved inside the year.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfngr-exp-good-"),
                           _token_template(view_id, good_token, _stamp(good)))
    status = wait_stack(cf, good_id, timeout_s=_PROVISION_S)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    good_ref = stack_outputs(cf, good_id)["TokenRef"]
    read = gr.get_access_token(accessTokenId=good_ref)
    seen = {k: read.get(k) for k in ("id", "name", "dnsViewId", "expiresAt")}
    assert seen == {"id": good_ref, "name": good_token, "dnsViewId": view_id,
                    "expiresAt": good}, f"control token reads {seen!r}"

    sent = datetime.datetime.now(datetime.timezone.utc)
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfngr-exp-bad-"),
                          _token_template(view_id, bad_token, _stamp(bad)))
    status = wait_stack(cf, bad_id, timeout_s=_PROVISION_S)
    settled = datetime.datetime.now(datetime.timezone.utc)
    assert status == "ROLLBACK_COMPLETE", f"over-long token stack ended {status!r}"
    message, code = handler_reason(failed_reason(stack_events(cf, bad_id), "Token"),
                                   ctx.account, bad_token)
    bound = _MAX_ALLOWED.search(message)
    assert bound is not None, f"the refusal names no ISO 8601 maximum: {message!r}"
    at = datetime.datetime.strptime(bound["at"], "%Y-%m-%dT%H:%M:%S").replace(
        tzinfo=datetime.timezone.utc)
    windows = [(lo - _SKEW, hi + _SKEW)
               for lo, hi in zip(sorted(_years_later(sent)), sorted(_years_later(settled)))]
    assert any(lo <= at <= hi for lo, hi in windows), (
        f"maximum {at.isoformat()} is not one year after the request window "
        f"{sent.isoformat()} .. {settled.isoformat()}"
    )
    message = _MAX_ALLOWED.sub("Maximum allowed expiration time is <max> ", message)
    want = (
        f"Invalid request provided: [GR-ERR07000] The expiration time {_stamp(bad)} cannot be "
        "more than 1 year in the future. Maximum allowed expiration time is <max> "
        "(Service: Route53GlobalResolver, Status Code: 400, Request ID: <id>) "
        "(SDK Attempt Count: <n>)"
    )
    assert (message, code) == (want, "InvalidRequest"), (
        f"handler reason {(message, code)!r}, expected {(want, 'InvalidRequest')!r}"
    )

    # Absence through the view's own token list: only the control token was ever created.
    listed = [(t["id"], t.get("name"))
              for t in paginate(gr, "list_access_tokens", "accessTokens", dnsViewId=view_id)]
    assert listed == [(good_ref, good_token)], f"the view lists {listed!r}"

    # Children first, then the resolver, each delete proven by the service's own read.
    delete_stack(cf, bad_id)
    delete_stack(cf, good_id)
    until_raises(lambda: gr.get_access_token(accessTokenId=good_ref))
    expect_error(lambda: gr.get_access_token(accessTokenId=good_ref),
                 "ResourceNotFoundException",
                 f"[GR-ERR00309] No AccessToken found with the ID: {good_ref}")
    delete_stack(cf, base_id)
    until_raises(lambda: gr.get_dns_view(dnsViewId=view_id))
    expect_error(lambda: gr.get_dns_view(dnsViewId=view_id), "ResourceNotFoundException",
                 f"[GR-ERR00309] No DnsView found with the ID: {view_id}")
    until_raises(lambda: gr.get_global_resolver(globalResolverId=resolver_id), timeout_s=900.0)
    expect_error(lambda: gr.get_global_resolver(globalResolverId=resolver_id),
                 "ResourceNotFoundException",
                 f"[GR-ERR00309] No GlobalResolver found with the ID: {resolver_id}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
