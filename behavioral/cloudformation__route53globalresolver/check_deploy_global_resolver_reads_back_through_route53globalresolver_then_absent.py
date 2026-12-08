"""deploy-global-resolver-reads-back-through-route53globalresolver-then-absent."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-global-resolver-reads-back-through-route53globalresolver-then-absent"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53globalresolver"]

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


def expect_error(fn, code, message, undo=None, mask=()):
    """Assert ``fn()`` raises exactly ``(code, message)``, each value in ``mask`` read as ``<id>``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got_message = exc.response["Error"].get("Message") or ""
        for value in mask:
            got_message = got_message.replace(value, "<id>")
        got = (exc.response["Error"].get("Code"), got_message)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

# Global Resolver resources are created and managed only through US East (Ohio), whatever
# Regions the resolver itself serves, so the stack and every read go there.
_HOME = "us-east-2"
_SERVED = ["us-east-2", "us-west-2"]
_PROVISION_S = 1500.0
# The model's ResourceId shape, and a fully qualified DNS name (trailing root dot) within the
# model's 128-character Sni bound.
_RESOLVER_ID = re.compile(r"[-.a-zA-Z0-9]{1,64}")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DNS_NAME = re.compile(rf"(?=.{{1,128}}$){_LABEL}(?:\.{_LABEL})+\.")


def _resolver_template(resolver_name, description):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Resolver": {
            "Type": "AWS::Route53GlobalResolver::GlobalResolver",
            "Properties": {
                "Name": resolver_name,
                "Description": description,
                "Regions": _SERVED,
                "IpAddressType": "IPV4",
                # No public connectivity and no reserved addresses: nothing answers on the internet.
                "PublicIpStatus": "DISABLED_RELEASED",
                "Tags": [{"Key": "sim2real-resolver", "Value": resolver_name}],
            },
        }},
        "Outputs": {
            "ResolverRef": {"Value": {"Ref": "Resolver"}},
            "ResolverArn": {"Value": {"Fn::GetAtt": ["Resolver", "Arn"]}},
            "ResolverId": {"Value": {"Fn::GetAtt": ["Resolver", "GlobalResolverId"]}},
            "ResolverDnsName": {"Value": {"Fn::GetAtt": ["Resolver", "DnsName"]}},
        },
    })


def _resolvers_named(gr, resolver_name):
    """Every ListGlobalResolvers entry, across all pages, carrying ``resolver_name``."""
    return [r for r in paginate(gr, "list_global_resolvers", "globalResolvers")
            if r["name"] == resolver_name]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's Route 53 Global Resolver reads back through its own API, then is gone with it.

    Ref and DnsName are of their documented shapes and, with Arn, match GetGlobalResolver and the
    listing; every templated property and tag reads back; the deleted id answers not-found.
    """
    cf = ctx.client("cloudformation", region=_HOME)
    gr = ctx.client("route53globalresolver", region=_HOME)
    stack = ctx.unique_name("sim2real-cfngr-rt-")
    resolver_name = ctx.unique_name("sim2real-cfngr-rt-r-")
    description = f"sim2real resolver of stack {stack}"

    stack_id = create_stack(ctx, cf, stack, _resolver_template(resolver_name, description))
    status = wait_stack(cf, stack_id, timeout_s=_PROVISION_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    ref = out["ResolverRef"]
    assert _RESOLVER_ID.fullmatch(ref), f"Ref is not a resolver id: {ref!r}"
    dns_name = out["ResolverDnsName"]
    assert _DNS_NAME.fullmatch(dns_name), (
        f"GetAtt DnsName is not a fully qualified DNS name: {dns_name!r}"
    )
    # A global resource: its ARN carries no Region.
    want_arn = f"arn:{partition}:route53globalresolver::{ctx.account}:global-resolver/{ref}"

    # Ref against an independent read: the listing by the templated name, polled until it settles.
    listed = until(lambda: _resolvers_named(gr, resolver_name), bool)
    assert [r["id"] for r in listed] == [ref], (
        f"ListGlobalResolvers holds {[r['id'] for r in listed]!r} for Ref {ref!r}"
    )
    assert out["ResolverId"] == ref, f"GetAtt GlobalResolverId {out['ResolverId']!r} != Ref {ref!r}"

    got = until(lambda: gr.get_global_resolver(globalResolverId=ref),
                lambda r: r["status"] == "OPERATIONAL", timeout_s=_PROVISION_S)
    assert (out["ResolverArn"], got["arn"], listed[0]["arn"]) == (want_arn,) * 3, (
        f"GetAtt Arn {out['ResolverArn']!r}, GetGlobalResolver arn {got['arn']!r}, "
        f"listed arn {listed[0]['arn']!r}, expected {want_arn!r}"
    )
    assert (got["dnsName"], listed[0]["dnsName"]) == (dns_name,) * 2, (
        f"GetGlobalResolver dnsName {got['dnsName']!r}, listed dnsName "
        f"{listed[0]['dnsName']!r}, GetAtt DnsName {dns_name!r}"
    )
    props = {k: got.get(k) for k in ("id", "name", "description", "ipAddressType",
                                     "publicIpStatus")}
    want_props = {"id": ref, "name": resolver_name, "description": description,
                  "ipAddressType": "IPV4", "publicIpStatus": "DISABLED_RELEASED"}
    assert props == want_props, f"GetGlobalResolver reads {props!r}, expected {want_props!r}"
    assert sorted(got["regions"]) == sorted(_SERVED), (
        f"GetGlobalResolver regions {got['regions']!r}, expected {sorted(_SERVED)!r}"
    )

    # The templated tag and the propagated stack tag, beside CloudFormation's own aws: tags.
    resource_tags = gr.list_tags_for_resource(resourceArn=want_arn)["tags"]
    own = {k: v for k, v in resource_tags.items() if not k.startswith("aws:")}
    assert own == {"sim2real": stack, "sim2real-resolver": resolver_name}, (
        f"resolver tags {resource_tags!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: gr.get_global_resolver(globalResolverId=ref), timeout_s=_PROVISION_S)
    not_found = ("ResourceNotFoundException", "[GR-ERR00309] No GlobalResolver found with the ID: <id>")
    expect_error(lambda: gr.get_global_resolver(globalResolverId=ref), *not_found, mask=(ref,))
    gone = until(lambda: _resolvers_named(gr, resolver_name), lambda rows: rows == [])
    assert gone == [], f"the deleted resolver is still listed: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
