"""deploy-access-token-reads-back-through-global-resolver-then-child-and-stack-delete."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-access-token-reads-back-through-global-resolver-then-child-and-stack-delete"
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


# ---- Check-specific: the template, then run(). ----

# Global Resolver is a global service whose resources are created and read only through US East
# (Ohio), so the stack and every read go there; the resolver itself serves ctx.region.
_HOME_REGION = "us-east-2"
_PROVISION_S = 1500.0
# Smithy ResourceId: 1-64 characters of letters, digits, '-' and '.'.
_RESOURCE_ID = re.compile(r"^[-.a-zA-Z0-9]{1,64}$")
# The only TokenStatus that is neither CREATING nor DELETING.
_LIVE = frozenset({"OPERATIONAL"})
_VALUE_MAX = 100  # Smithy AccessTokenValue length max


def _served_regions(region):
    """The resolver serves ctx.region and one more Region: AWS requires at least two."""
    return [region] + [r for r in (_HOME_REGION, "us-east-1") if r != region][:1]


def _template(resolver, regions, view, token, expires_at, token_tag, with_token=True):
    resources = {
        "Resolver": {"Type": "AWS::Route53GlobalResolver::GlobalResolver", "Properties": {
            "Name": resolver,
            "Description": f"{resolver} access token round trip",
            "Regions": regions,
        }},
        "View": {"Type": "AWS::Route53GlobalResolver::DnsView", "Properties": {
            "GlobalResolverId": {"Fn::GetAtt": ["Resolver", "GlobalResolverId"]},
            "Name": view,
        }},
    }
    outputs = {
        "ResolverId": {"Value": {"Fn::GetAtt": ["Resolver", "GlobalResolverId"]}},
        "ViewId": {"Value": {"Fn::GetAtt": ["View", "DnsViewId"]}},
    }
    if with_token:
        resources["Token"] = {"Type": "AWS::Route53GlobalResolver::AccessToken", "Properties": {
            "DnsViewId": {"Fn::GetAtt": ["View", "DnsViewId"]},
            "Name": token,
            "ExpiresAt": expires_at,
            "Tags": [{"Key": "sim2real-token", "Value": token_tag}],
        }}
        outputs.update({
            "TokenRef": {"Value": {"Ref": "Token"}},
            "TokenId": {"Value": {"Fn::GetAtt": ["Token", "AccessTokenId"]}},
            "TokenArn": {"Value": {"Fn::GetAtt": ["Token", "Arn"]}},
            "TokenResolverId": {"Value": {"Fn::GetAtt": ["Token", "GlobalResolverId"]}},
        })
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _expect_not_found(fn, message):
    """Assert ``fn()`` is refused ResourceNotFoundException with exactly ``message``."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == ("ResourceNotFoundException", message), (
            f"expected {('ResourceNotFoundException', message)!r}, got {got!r}"
        )
        return
    raise AssertionError(f"expected ResourceNotFoundException, the read answered {result!r}")


def _listed_token_ids(gr, view_id):
    return [t["id"] for t in paginate(gr, "list_access_tokens", "accessTokens", dnsViewId=view_id)]


def _own_tags(gr, arn):
    return {k: v for k, v in gr.list_tags_for_resource(resourceArn=arn)["tags"].items()
            if not k.startswith("aws:")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation AccessToken reads back through Global Resolver under its DNS view, renames
    in place, is deleted with the view still answering when an update drops it, and the stack
    delete removes the view.
    """
    cf = ctx.client("cloudformation", region=_HOME_REGION)
    gr = ctx.client("route53globalresolver", region=_HOME_REGION)
    stack = ctx.unique_name("sim2real-cfngr-tok-")
    resolver = ctx.unique_name("sim2real-cfngr-res-")
    view = ctx.unique_name("sim2real-cfngr-view-")
    token = ctx.unique_name("sim2real-tok-")
    renamed = ctx.unique_name("sim2real-tok2-")
    expires = (datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
               + datetime.timedelta(days=90))
    expires_at = expires.strftime("%Y-%m-%dT%H:%M:%SZ")
    regions = _served_regions(ctx.region)

    stack_id = create_stack(ctx, cf, stack,
                            _template(resolver, regions, view, token, expires_at, "first"))
    status = wait_stack(cf, stack_id, timeout_s=_PROVISION_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    for key in ("TokenRef", "ViewId", "ResolverId"):
        assert _RESOURCE_ID.match(out[key]), f"output {key} is not a ResourceId: {len(out[key])} chars"
    # Global Resolver ARNs carry no Region (Service Authorization Reference resource types).
    want_arn = f"arn:aws:route53globalresolver::{ctx.account}:access-token/{out['TokenRef']}"
    assert out["TokenArn"] == want_arn, (
        f"GetAtt Arn has {out['TokenArn'].count(':')} colons and does not read "
        "arn:aws:route53globalresolver::<account>:access-token/<Ref>"
    )

    # Ref against the view's independent, paginated token list, never only a read keyed by Ref.
    listed = until(lambda: _listed_token_ids(gr, out["ViewId"]), lambda ids: bool(ids))
    assert listed == [out["TokenRef"]], f"ListAccessTokens {listed!r} for Ref {out['TokenRef']!r}"
    assert out["TokenId"] == out["TokenRef"], (
        f"GetAtt AccessTokenId {out['TokenId']!r} != Ref {out['TokenRef']!r}"
    )

    got = until(lambda: gr.get_access_token(accessTokenId=out["TokenRef"]),
                lambda t: t["status"] != "CREATING")
    seen = {k: got.get(k) for k in ("id", "arn", "dnsViewId", "globalResolverId", "name",
                                    "expiresAt")}
    want = {"id": out["TokenRef"], "arn": out["TokenArn"], "dnsViewId": out["ViewId"],
            "globalResolverId": out["ResolverId"], "name": token, "expiresAt": expires}
    assert seen == want, f"GetAccessToken reads {seen!r}, expected {want!r}"
    assert got["status"] in _LIVE, f"the token settled in {got['status']!r}"
    assert out["TokenResolverId"] == out["ResolverId"], (
        f"GetAtt GlobalResolverId {out['TokenResolverId']!r} != resolver {out['ResolverId']!r}"
    )
    # The secret is graded by type, length and identity only; it never enters a message.
    value = got.get("value")
    assert isinstance(value, str) and 0 < len(value) <= _VALUE_MAX, (
        f"token value is {type(value).__name__} of length {len(value or '')}, not 1-{_VALUE_MAX}"
    )
    assert value not in (token, out["TokenRef"], out["TokenArn"], out["ViewId"]), (
        "the token value repeats the token's name, id, ARN or view id"
    )
    own = _own_tags(gr, out["TokenArn"])
    assert own == {"sim2real": stack, "sim2real-token": "first"}, f"token tags {own!r}"

    # Name and Tags update without interruption: the same token, renamed and retagged.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(resolver, regions, view, renamed, expires_at, "second"))
    status = wait_stack(cf, stack_id, timeout_s=_PROVISION_S)
    assert status == "UPDATE_COMPLETE", f"rename update ended {status!r}"
    assert stack_outputs(cf, stack_id)["TokenRef"] == out["TokenRef"], "the rename replaced it"
    again = gr.get_access_token(accessTokenId=out["TokenRef"])
    kept = {k: again.get(k) for k in ("id", "name", "createdAt", "expiresAt")}
    assert kept == {"id": out["TokenRef"], "name": renamed, "createdAt": got["createdAt"],
                    "expiresAt": expires}, f"after the rename the token reads {kept!r}"
    assert again.get("value") == value, "the rename changed the token value"
    own = _own_tags(gr, out["TokenArn"])
    assert own == {"sim2real": stack, "sim2real-token": "second"}, f"retagged token {own!r}"

    # Child before parent: an update dropping the token deletes it while its view still answers.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(resolver, regions, view, renamed, expires_at, "second",
                                           with_token=False))
    status = wait_stack(cf, stack_id, timeout_s=_PROVISION_S)
    assert status == "UPDATE_COMPLETE", f"token-dropping update ended {status!r}"
    until_raises(lambda: gr.get_access_token(accessTokenId=out["TokenRef"]))
    token_id = out["TokenRef"]
    _expect_not_found(lambda: gr.get_access_token(accessTokenId=token_id),
                      f"[GR-ERR00309] No AccessToken found with the ID: {token_id}")
    left = _listed_token_ids(gr, out["ViewId"])
    assert left == [], f"the view still lists tokens {left!r} after the token was dropped"
    view_read = gr.get_dns_view(dnsViewId=out["ViewId"])
    assert (view_read["id"], view_read["name"]) == (out["ViewId"], view), (
        f"the parent view reads {(view_read['id'], view_read['name'])!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: gr.get_dns_view(dnsViewId=out["ViewId"]))
    view_id = out["ViewId"]
    _expect_not_found(lambda: gr.get_dns_view(dnsViewId=view_id),
                      f"[GR-ERR00309] No DnsView found with the ID: {view_id}")
    resolver_id = out["ResolverId"]
    until_raises(lambda: gr.get_global_resolver(globalResolverId=resolver_id), timeout_s=900.0)
    _expect_not_found(lambda: gr.get_global_resolver(globalResolverId=resolver_id),
                      f"[GR-ERR00309] No GlobalResolver found with the ID: {resolver_id}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
