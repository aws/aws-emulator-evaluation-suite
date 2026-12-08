"""deploy-dns-view-reads-back-then-not-found-after-drop-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-dns-view-reads-back-then-not-found-after-drop-and-stack-delete"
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

# Global Resolver resources are created and read only through US East (Ohio), whatever Regions
# the resolver serves from; the stack lives there too.
_HOME = "us-east-2"
_SERVED_FROM = ["us-east-2", "us-west-2"]
_PROVISION_S = 1500.0


def _resolver_api(ctx):
    """The Global Resolver control plane, which AWS serves at an api.aws host in us-east-2."""
    return ctx.client(
        "route53globalresolver",
        region=_HOME,
        endpoint_url=ctx.service_url(f"https://route53globalresolver.{_HOME}.api.aws"),
    )


def _template(resolver_name, view_name, view_description, with_view=True):
    resources = {"Resolver": {"Type": "AWS::Route53GlobalResolver::GlobalResolver", "Properties": {
        "Name": resolver_name,
        "Description": "sim2real resolver that parents one DNS view",
        "Regions": _SERVED_FROM,
        "PublicIpStatus": "ENABLED_RESERVED",
    }}}
    outputs = {"ResolverRef": {"Value": {"Ref": "Resolver"}}}
    if with_view:
        resources["View"] = {"Type": "AWS::Route53GlobalResolver::DnsView", "Properties": {
            "GlobalResolverId": {"Ref": "Resolver"},
            "Name": view_name,
            "Description": view_description,
            "DnssecValidation": "DISABLED",
            "EdnsClientSubnet": "DISABLED",
            "FirewallRulesFailOpen": "ENABLED",
            "Tags": [{"Key": "sim2real-view", "Value": view_name}],
        }}
        outputs.update({
            "ViewRef": {"Value": {"Ref": "View"}},
            "ViewArn": {"Value": {"Fn::GetAtt": ["View", "Arn"]}},
            "ViewIdAtt": {"Value": {"Fn::GetAtt": ["View", "DnsViewId"]}},
        })
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _views_named(api, resolver_id, name):
    rows = paginate(api, "list_dns_views", "dnsViews", globalResolverId=resolver_id)
    return [v for v in rows if v["name"] == name]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stacked DnsView reads back through Global Resolver with its template values and tags.

    An update dropping the view leaves it not found under a live resolver; the stack delete
    removes the resolver too.
    """
    cf = ctx.client("cloudformation", region=_HOME)
    api = _resolver_api(ctx)
    stack = ctx.unique_name("sim2real-cfngr-view-")
    resolver_name = ctx.unique_name("sim2real-cfngr-rslvr-")
    view_name = ctx.unique_name("sim2real-cfngr-dnsview-")
    description = "sim2real view declared by a stack"

    stack_id = create_stack(ctx, cf, stack, _template(resolver_name, view_name, description))
    status = wait_stack(cf, stack_id, timeout_s=_PROVISION_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    resolver_id, view_id = out["ResolverRef"], out["ViewRef"]
    assert out["ViewIdAtt"] == view_id, f"GetAtt DnsViewId {out['ViewIdAtt']!r} != Ref {view_id!r}"

    # Ref against the paginated listing under the parent resolver, by the declared name.
    listed = until(lambda: _views_named(api, resolver_id, view_name), bool)
    assert [v["id"] for v in listed] == [view_id], (
        f"ListDNSViews has {[v['id'] for v in listed]!r} named like the view, Ref {view_id!r}"
    )

    view = until(lambda: api.get_dns_view(dnsViewId=view_id),
                 lambda v: v["status"] == "OPERATIONAL", timeout_s=600.0)
    got = {k: view.get(k) for k in ("id", "arn", "name", "description", "globalResolverId",
                                    "dnssecValidation", "ednsClientSubnet",
                                    "firewallRulesFailOpen", "status")}
    want = {"id": view_id, "arn": out["ViewArn"], "name": view_name, "description": description,
            "globalResolverId": resolver_id, "dnssecValidation": "DISABLED",
            "ednsClientSubnet": "DISABLED", "firewallRulesFailOpen": "ENABLED",
            "status": "OPERATIONAL"}
    assert got == want, f"GetDNSView reads {got!r}, expected {want!r}"
    assert listed[0]["arn"] == view["arn"], (
        f"ListDNSViews arn {listed[0]['arn']!r} != GetDNSView arn {view['arn']!r}"
    )

    # The template tag and the propagated stack tag, apart from CloudFormation's own aws: tags.
    tag_map = api.list_tags_for_resource(resourceArn=view["arn"]).get("tags", {})
    own = {k: v for k, v in tag_map.items() if not k.startswith("aws:")}
    assert own == {"sim2real": stack, "sim2real-view": view_name}, f"view tags {tag_map!r}"

    resolver = api.get_global_resolver(globalResolverId=resolver_id)
    got = (resolver["name"], sorted(resolver["regions"]), resolver.get("publicIpStatus"))
    assert got == (resolver_name, _SERVED_FROM, "ENABLED_RESERVED"), (
        f"parent resolver reads (name, regions, publicIpStatus) {got!r}"
    )

    # Child before parent: the update drops only the view, which is then not found while the
    # same resolver still answers.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(resolver_name, view_name, description, False))
    status = wait_stack(cf, stack_id, timeout_s=_PROVISION_S)
    assert status == "UPDATE_COMPLETE", f"view-dropping update ended {status!r}"
    view_gone = ("ResourceNotFoundException",
                 f"[GR-ERR00309] No DnsView found with the ID: {view_id}")
    until_raises(lambda: api.get_dns_view(dnsViewId=view_id), timeout_s=300.0)
    expect_error(lambda: api.get_dns_view(dnsViewId=view_id), *view_gone)
    after = api.get_global_resolver(globalResolverId=resolver_id)
    assert (after["id"], after["createdAt"]) == (resolver_id, resolver["createdAt"]), (
        f"resolver after the view drop reads id {after['id']!r}, createdAt {after['createdAt']!r}"
    )
    remaining = until(lambda: _views_named(api, resolver_id, view_name), lambda v: v == [])
    assert remaining == [], f"dropped view still listed: {remaining!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: api.get_global_resolver(globalResolverId=resolver_id), timeout_s=300.0)
    expect_error(lambda: api.get_global_resolver(globalResolverId=resolver_id),
                 "ResourceNotFoundException",
                 f"[GR-ERR00309] No GlobalResolver found with the ID: {resolver_id}")
    expect_error(lambda: api.get_dns_view(dnsViewId=view_id), *view_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
