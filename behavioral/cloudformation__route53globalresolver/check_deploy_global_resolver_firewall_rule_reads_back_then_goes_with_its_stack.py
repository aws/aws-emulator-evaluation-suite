"""deploy-global-resolver-firewall-rule-reads-back-then-goes-with-its-stack."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-global-resolver-firewall-rule-reads-back-then-goes-with-its-stack"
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
    """CreateStack tagged run=<name>, its delete registered first so an accepted stack is removed."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "run", "Value": name}], **kw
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

# Global Resolver resources are managed only through the US East (Ohio) control plane.
_HOME = "us-east-2"
# A resolver spans at least two Regions.
_SPAN = [_HOME, "us-west-2"]
_RESOLVER_TIMEOUT_S = 1500.0  # the type's create handler allows 30 minutes
_DOMAINS = ["refused-host.example.com", "*.sinkhole.example"]
# The model's ResourceId and ResourceArn patterns.
_RESOURCE_ID = re.compile(r"[-.a-zA-Z0-9]{1,64}")
_RESOURCE_ARN = re.compile(
    r"arn:[-.a-z0-9]{1,63}:[-.a-z0-9]{1,63}:[-.a-z0-9]{0,63}:[-.a-z0-9]{0,63}:[^/].{0,1023}"
)


def _resolver_client(ctx):
    return ctx.client(
        "route53globalresolver",
        region=_HOME,
        endpoint_url=ctx.service_url(f"https://route53globalresolver.{_HOME}.api.aws"),
    )


def _template(base, with_rule=True):
    resources = {
        "Resolver": {"Type": "AWS::Route53GlobalResolver::GlobalResolver", "Properties": {
            "Name": f"{base}-gr",
            "Regions": _SPAN,
        }},
        "View": {"Type": "AWS::Route53GlobalResolver::DnsView", "Properties": {
            "Name": f"{base}-view",
            "GlobalResolverId": {"Ref": "Resolver"},
        }},
        "Blocklist": {"Type": "AWS::Route53GlobalResolver::FirewallDomainList", "Properties": {
            "Name": f"{base}-list",
            "GlobalResolverId": {"Ref": "Resolver"},
            "Domains": _DOMAINS,
        }},
    }
    outputs = {
        "ViewRef": {"Value": {"Ref": "View"}},
        "ViewArn": {"Value": {"Fn::GetAtt": ["View", "Arn"]}},
        "ResolverRef": {"Value": {"Ref": "Resolver"}},
        "ListRef": {"Value": {"Ref": "Blocklist"}},
    }
    if with_rule:
        resources["Rule"] = {"Type": "AWS::Route53GlobalResolver::FirewallRule", "Properties": {
            "Name": f"{base}-rule",
            "Description": "answers NXDOMAIN for the listed names",
            "Action": "BLOCK",
            "BlockResponse": "NXDOMAIN",
            "Priority": 120,
            "DnsViewId": {"Ref": "View"},
            "FirewallDomainListId": {"Ref": "Blocklist"},
        }}
        outputs["RuleRef"] = {"Value": {"Ref": "Rule"}}
        outputs["RuleId"] = {"Value": {"Fn::GetAtt": ["Rule", "FirewallRuleId"]}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _rules_in_view(gr, view_id):
    return paginate(gr, "list_firewall_rules", "firewallRules", dnsViewId=view_id)


def _no_rule(rule_id):
    return "ResourceNotFoundException", f"[GR-ERR04500] No FirewallRule found with ID {rule_id}"


def _shaped_ids(out, base):
    """Each Ref and GetAtt id is a model ResourceId, distinct, and neither a logical id nor a name."""
    keys = {"ResolverRef": "Resolver", "ViewRef": "View", "ListRef": "Blocklist",
            "RuleRef": "Rule", "RuleId": "Rule"}
    for key, logical in keys.items():
        value = out[key]
        assert _RESOURCE_ID.fullmatch(value), f"{key} is not a ResourceId: {len(value)} chars"
        assert value not in (logical, f"{base}-gr", f"{base}-view", f"{base}-list",
                             f"{base}-rule"), f"{key} returned a logical id or a name"
    distinct = {out[k] for k in ("ResolverRef", "ViewRef", "ListRef", "RuleRef")}
    assert len(distinct) == 4, f"the four Refs share values: {len(distinct)} distinct"
    assert _RESOURCE_ARN.fullmatch(out["ViewArn"]), "GetAtt View.Arn is not a ResourceArn"


def _no_such(kind, ident):
    return "ResourceNotFoundException", f"[GR-ERR00309] No {kind} found with the ID: {ident}"


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stacked firewall rule reads back with its template's properties and model-shaped ids.

    Dropping it in an update removes only the rule; the stack delete removes resolver, view and list.
    """
    cf = ctx.client("cloudformation", region=_HOME)
    gr = _resolver_client(ctx)
    stack = ctx.unique_name()

    stack_id = create_stack(ctx, cf, stack, _template(stack))
    status = wait_stack(cf, stack_id, timeout_s=_RESOLVER_TIMEOUT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    _shaped_ids(out, stack)

    resolver = gr.get_global_resolver(globalResolverId=out["ResolverRef"])
    got = (resolver["name"], sorted(resolver["regions"]), resolver["status"])
    assert got == (f"{stack}-gr", sorted(_SPAN), "OPERATIONAL"), f"resolver reads {got!r}"
    view = gr.get_dns_view(dnsViewId=out["ViewRef"])
    got = (view["name"], view["globalResolverId"], view["arn"], view["status"])
    want = (f"{stack}-view", out["ResolverRef"], out["ViewArn"], "OPERATIONAL")
    assert got == want, f"DNS view reads {got!r}, expected {want!r}"
    domains = sorted(paginate(gr, "list_firewall_domains", "domains",
                              firewallDomainListId=out["ListRef"]))
    # Domains come back fully qualified, with the trailing root dot.
    want_domains = sorted(f"{d}." for d in _DOMAINS)
    assert domains == want_domains, f"domain list holds {domains!r}, expected {want_domains!r}"

    # The rule's Ref against the view's paginated listing, found by the templated name.
    listed = until(lambda: [r for r in _rules_in_view(gr, out["ViewRef"])
                            if r["name"] == f"{stack}-rule"], bool)
    assert [r["id"] for r in listed] == [out["RuleRef"]], (
        f"ListFirewallRules ids {[r['id'] for r in listed]!r} for Ref {out['RuleRef']!r}"
    )
    assert out["RuleId"] == out["RuleRef"], f"GetAtt FirewallRuleId {out['RuleId']!r}"
    rule = gr.get_firewall_rule(firewallRuleId=out["RuleRef"])
    got = {k: rule.get(k) for k in ("id", "name", "description", "action", "blockResponse",
                                    "priority", "dnsViewId", "firewallDomainListId", "status")}
    want = {
        "id": out["RuleRef"], "name": f"{stack}-rule",
        "description": "answers NXDOMAIN for the listed names", "action": "BLOCK",
        "blockResponse": "NXDOMAIN", "priority": 120, "dnsViewId": out["ViewRef"],
        "firewallDomainListId": out["ListRef"], "status": "OPERATIONAL",
    }
    assert got == want, f"GetFirewallRule reads {got!r}, expected {want!r}"

    # Child first: an update that drops only the rule removes it while its view still answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, with_rule=False))
    status = wait_stack(cf, stack_id, timeout_s=_RESOLVER_TIMEOUT_S)
    assert status == "UPDATE_COMPLETE", f"rule-dropping update ended {status!r}"
    until_raises(lambda: gr.get_firewall_rule(firewallRuleId=out["RuleRef"]))
    expect_error(lambda: gr.get_firewall_rule(firewallRuleId=out["RuleRef"]),
                 *_no_rule(out["RuleRef"]))
    remaining = until(lambda: [r for r in _rules_in_view(gr, out["ViewRef"])
                               if r["id"] == out["RuleRef"]], lambda rows: rows == [])
    assert remaining == [], f"the dropped rule still lists: {remaining!r}"
    view_after = gr.get_dns_view(dnsViewId=out["ViewRef"])
    assert (view_after["id"], view_after["createdAt"]) == (view["id"], view["createdAt"]), (
        f"the view was replaced: {view_after!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: gr.get_dns_view(dnsViewId=out["ViewRef"]))
    expect_error(lambda: gr.get_dns_view(dnsViewId=out["ViewRef"]),
                 *_no_such("DnsView", out["ViewRef"]))
    expect_error(lambda: gr.get_firewall_rule(firewallRuleId=out["RuleRef"]),
                 *_no_rule(out["RuleRef"]))
    until_raises(lambda: gr.get_firewall_domain_list(firewallDomainListId=out["ListRef"]))
    expect_error(lambda: gr.get_firewall_domain_list(firewallDomainListId=out["ListRef"]),
                 *_no_such("FirewallDomainList", out["ListRef"]))
    until_raises(lambda: gr.get_global_resolver(globalResolverId=out["ResolverRef"]))
    expect_error(lambda: gr.get_global_resolver(globalResolverId=out["ResolverRef"]),
                 *_no_such("GlobalResolver", out["ResolverRef"]))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
