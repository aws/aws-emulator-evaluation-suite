"""deploy-dns-view-on-resolver-without-public-ips-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-dns-view-on-resolver-without-public-ips-rejected"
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

# Global Resolver resources are created and read only through US East (Ohio); the stack lives there.
_HOME = "us-east-2"
_RESOLVER_REGIONS = ["us-east-2", "us-west-2"]
_STACK_S = 1500.0


def _gr_client(ctx):
    """Global Resolver's control plane, served at an api.aws host in its home Region."""
    return ctx.client(
        "route53globalresolver",
        region=_HOME,
        endpoint_url=ctx.service_url(f"https://route53globalresolver.{_HOME}.api.aws"),
    )


def _template(resolver_name, public_ips, view_name=None):
    resources = {"Resolver": {"Type": "AWS::Route53GlobalResolver::GlobalResolver", "Properties": {
        "Name": resolver_name,
        "Regions": _RESOLVER_REGIONS,
        "PublicIpStatus": public_ips,
    }}}
    outputs = {"ResolverId": {"Value": {"Ref": "Resolver"}}}
    if view_name is not None:
        resources["View"] = {"Type": "AWS::Route53GlobalResolver::DnsView", "Properties": {
            "GlobalResolverId": {"Ref": "Resolver"},
            "Name": view_name,
        }}
        outputs["ViewId"] = {"Value": {"Ref": "View"}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _listed_views(gr, resolver_id, name):
    views = paginate(gr, "list_dns_views", "dnsViews", globalResolverId=resolver_id)
    return [(v["id"], v["status"]) for v in views if v["name"] == name]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stacked DnsView under a resolver with public IPs released is refused by the service.

    No view exists after the rollback; enabling the resolver's public IPs lets the same view create.
    """
    cf = ctx.client("cloudformation", region=_HOME)
    gr = _gr_client(ctx)
    stack = ctx.unique_name("sim2real-cfngr-noip-")
    resolver_name = ctx.unique_name("sim2real-cfngr-noip-r-")
    view_name = ctx.unique_name("sim2real-cfngr-noip-v-")

    stack_id = create_stack(ctx, cf, stack, _template(resolver_name, "DISABLED_RELEASED"))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_S)
    assert status == "CREATE_COMPLETE", (
        f"resolver-only stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    resolver_id = stack_outputs(cf, stack_id)["ResolverId"]
    before = gr.get_global_resolver(globalResolverId=resolver_id)
    assert before["publicIpStatus"] == "DISABLED_RELEASED", (
        f"resolver publicIpStatus {before['publicIpStatus']!r}"
    )

    # The one broken thing: the parent's public IPs are released and it has no core network
    # endpoint, so the service refuses the view to the handler.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(resolver_name, "DISABLED_RELEASED", view_name))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_S)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"view-adding update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    rows = validation_rows(cf, stack_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    got = handler_reason(failed_reason(stack_events(cf, stack_id), "View"), ctx.account)
    want = (
        "Invalid request provided: [GR-ERR01006] Resources cannot be created on the Global "
        f"Resolver with ID {resolver_id} because its public IPs are disabled and it has no Core "
        "Network Endpoint. Enable public IPs or create a Core Network Endpoint first. (Service: "
        "Route53GlobalResolver, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
        "InvalidRequest",
    )
    assert got == want, f"handler reason {got!r}, expected {want!r}"
    # The service refused the create, so no view ever existed for this read to race.
    absent = _listed_views(gr, resolver_id, view_name)
    assert absent == [], f"refused view is listed under the resolver: {absent!r}"

    # Restore the one thing: public IPs enabled on the same resolver, then the same view creates.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(resolver_name, "ENABLED_RESERVED", view_name))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_S)
    assert status == "UPDATE_COMPLETE", (
        f"public-IP-enabling update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    view_id = stack_outputs(cf, stack_id)["ViewId"]
    listed = until(lambda: _listed_views(gr, resolver_id, view_name),
                   lambda r: r == [(view_id, "OPERATIONAL")], timeout_s=600.0)
    assert listed == [(view_id, "OPERATIONAL")], f"restored view lists as {listed!r}"
    after = gr.get_global_resolver(globalResolverId=resolver_id)
    pair = (after["createdAt"], after["publicIpStatus"])
    assert pair == (before["createdAt"], "ENABLED_RESERVED"), (
        f"resolver after the restore reads (createdAt, publicIpStatus) {pair!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: gr.get_global_resolver(globalResolverId=resolver_id), timeout_s=300.0)
    expect_error(lambda: gr.get_global_resolver(globalResolverId=resolver_id),
                 "ResourceNotFoundException",
                 f"[GR-ERR00309] No GlobalResolver found with the ID: {resolver_id}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
