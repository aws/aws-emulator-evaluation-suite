"""deploy-firewall-domain-list-without-name-gets-stack-derived-name."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-firewall-domain-list-without-name-gets-stack-derived-name"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53resolver"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE."""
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
        raise AssertionError(f"stack {stack_id} delete ended {status!r}")


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns."""
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except ClientError as exc:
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


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first."""
    return [(e["LogicalResourceId"], e["ResourceStatus"]) for e in events
            if not e["ResourceStatus"].endswith("_IN_PROGRESS")]


def _expect_masked_error(fn, want):
    """Assert ``fn()`` raises exactly ``want``, a ``(code, message)`` pair, its Trace Id masked."""
    try:
        result = fn()
    except ClientError as exc:
        text = _TRACE_ID.sub('Trace Id: "<trace>"', exc.response["Error"].get("Message", ""))
        got = (exc.response["Error"].get("Code"), text)
        assert got == want, f"expected {want!r}, got {got!r}"
        return
    raise AssertionError(f"expected {want[0]} but the call succeeded: {result!r}")


def _poll_s(ctx):
    """A poll's deadline: up to 180 s, leaving the rest of the check's budget for teardown."""
    return max(30.0, min(180.0, (ctx.time_left() or 900.0) - 180))


def until(fn, done, timeout_s):
    """Poll ``fn()`` every 2 s until ``done(result)``; return it, or fail past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until_raises(fn, timeout_s):
    """Poll ``fn()`` every 2 s until it raises a ClientError; a success past the deadline fails."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)



_TRACE_ID = re.compile(r'Trace Id: "1-[0-9a-f]{8}-[0-9a-f]{24}"$')
_LIST_ID = re.compile(r"^rslvr-fdl-[0-9a-f]{16}$")


def _template():
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Blocklist": {"Type": "AWS::Route53Resolver::FirewallDomainList",
                                    "Properties": {"Domains": ["example.com"]}}},
        "Outputs": {
            "ListRef": {"Value": {"Ref": "Blocklist"}},
            "ListId": {"Value": {"Fn::GetAtt": ["Blocklist", "Id"]}},
            "ListArn": {"Value": {"Fn::GetAtt": ["Blocklist", "Arn"]}},
        },
    })


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A FirewallDomainList declared without Name deploys under a name CloudFormation generates;
    Resolver reads it back by the stack's Ref with that name and its one domain, and the stack
    delete removes it.
    """
    cf = ctx.client("cloudformation")
    resolver = ctx.client("route53resolver")
    stack = ctx.unique_name("sim2real-cfnfdl-")

    stack_id = create_stack(ctx, cf, stack, _template())
    status = wait_stack(cf, stack_id, timeout_s=max(60.0, min(600.0, (ctx.time_left() or 900.0) - 240)))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = {o["OutputKey"]: o["OutputValue"]
           for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    physical = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Blocklist")[
        "StackResourceDetail"]["PhysicalResourceId"]
    list_id = out["ListRef"]
    assert _LIST_ID.match(list_id), f"Ref {list_id!r} is not a domain list id"
    assert (out["ListId"], physical) == (list_id, list_id), (
        f"GetAtt Id {out['ListId']!r} and physical id {physical!r} differ from Ref {list_id!r}"
    )
    partition = stack_id.split(":")[1]
    arn = (f"arn:{partition}:route53resolver:{ctx.region}:{ctx.account}"
           f":firewall-domain-list/{list_id}")
    assert out["ListArn"] == arn, f"GetAtt Arn {out['ListArn']!r}, expected {arn!r}"

    # The generated name: <stack name>-<logical id>-<12 alphanumerics>.
    generated = re.compile(rf"^{re.escape(stack)}-Blocklist-[A-Za-z0-9]{{12}}$")
    listed = until(lambda: [d for d in paginate(resolver, "list_firewall_domain_lists",
                                                "FirewallDomainLists") if d["Id"] == list_id],
                   bool, timeout_s=_poll_s(ctx))
    assert len(listed) == 1, f"ListFirewallDomainLists rows for the Ref: {listed!r}"
    name = listed[0]["Name"]
    assert generated.match(name), f"generated name {name!r} is not <stack>-Blocklist-<suffix>"
    assert listed[0]["Arn"] == arn, f"listed Arn {listed[0]['Arn']!r}, expected {arn!r}"

    # The domain list settles to COMPLETE after the stack reports it created.
    got = until(lambda: resolver.get_firewall_domain_list(
        FirewallDomainListId=list_id)["FirewallDomainList"], lambda d: d["Status"] == "COMPLETE",
        timeout_s=_poll_s(ctx))
    view = {k: got.get(k) for k in ("Id", "Arn", "Name", "DomainCount", "Status")}
    want = {"Id": list_id, "Arn": arn, "Name": name, "DomainCount": 1, "Status": "COMPLETE"}
    assert view == want, f"GetFirewallDomainList {view!r}, expected {want!r}"
    domains = paginate(resolver, "list_firewall_domains", "Domains", FirewallDomainListId=list_id)
    assert domains == ["example.com."], f"ListFirewallDomains {domains!r}"
    list_tags = {t["Key"]: t["Value"] for t in paginate(
        resolver, "list_tags_for_resource", "Tags", ResourceArn=arn)}
    assert list_tags.get("sim2real") == stack, f"stack tag on the list: {list_tags!r}"

    delete_stack(cf, stack_id)
    get_list = lambda: resolver.get_firewall_domain_list(FirewallDomainListId=list_id)  # noqa: E731
    until_raises(get_list, timeout_s=_poll_s(ctx))
    _expect_masked_error(get_list, (
        "ResourceNotFoundException",
        f'[RSLVR-02025] Can\u2019t find the resource with ID "{list_id}". Trace Id: "<trace>"',
    ))
    gone = [d for d in paginate(resolver, "list_firewall_domain_lists", "FirewallDomainLists")
            if d["Id"] == list_id]
    assert gone == [], f"the deleted list is still listed: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
