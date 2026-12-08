"""deploy-global-resolver-access-source-name-over-32-characters-rejected-on-update."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-global-resolver-access-source-name-over-32-characters-rejected-on-update"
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

# Global Resolver resources are managed only through US East (Ohio); a resolver serves two Regions.
_HOME = "us-east-2"
_REGIONS = ["us-east-2", "us-west-2"]
_ALLOWED = "198.51.100.32/28"
# The resource schema allows a 64-character Name, the service API only 32.
_REFUSED = (
    "Invalid request provided: 1 validation error detected: Value '<name>' at 'name' failed to "
    "satisfy constraint: Member must have length less than or equal to 32 "
    "(Service: Route53GlobalResolver, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _stack_body(resolver, view, tag_value, source_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Resolver": {"Type": "AWS::Route53GlobalResolver::GlobalResolver", "Properties": {
                "Name": resolver,
                "Regions": _REGIONS,
                # A view needs public IPs or a core network endpoint; the one access source admits
                # a documentation range only, so no client can query the resolver.
                "PublicIpStatus": "ENABLED_RESERVED",
            }},
            "View": {"Type": "AWS::Route53GlobalResolver::DnsView", "Properties": {
                "GlobalResolverId": {"Fn::GetAtt": ["Resolver", "GlobalResolverId"]},
                "Name": view,
            }},
            "Source": {"Type": "AWS::Route53GlobalResolver::AccessSource", "Properties": {
                "DnsViewId": {"Fn::GetAtt": ["View", "DnsViewId"]},
                "Cidr": _ALLOWED,
                "Protocol": "DOH",
                "Name": source_name,
                "Tags": [{"Key": "sim2real-source", "Value": tag_value}],
            }},
        },
        "Outputs": {
            "SourceId": {"Value": {"Ref": "Source"}},
            "ViewId": {"Value": {"Fn::GetAtt": ["View", "DnsViewId"]}},
        },
    })


def _reasons(cf, stack_id):
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id) if e["ResourceStatus"].endswith("_FAILED")]


def _view_sources(gr, view_id):
    return sorted((s.get("id"), s.get("name"))
                  for s in paginate(gr, "list_access_sources", "accessSources")
                  if s.get("dnsViewId") == view_id)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack update naming its access source with 33 characters is refused by the service.

    The source keeps its 32-character name and id after the rollback; a 32-character rename applies.
    """
    cf = ctx.client("cloudformation", region=_HOME)
    gr = ctx.client("route53globalresolver", region=_HOME)
    stack = ctx.unique_name("sim2real-xsvc-grneg-")
    resolver = ctx.unique_name("sim2real-xsvc-grr-")
    view = ctx.unique_name("sim2real-xsvc-grv-")
    base = ctx.unique_name("sim2real-xsvc-gra-")
    at_limit, over_limit, renamed = base + "ok", base + "bad", base + "re"
    assert (len(at_limit), len(over_limit), len(renamed)) == (32, 33, 32), (
        f"name lengths {(len(at_limit), len(over_limit), len(renamed))!r}"
    )

    # Positive control: the same template with a Name at the limit deploys.
    stack_id = create_stack(ctx, cf, stack, _stack_body(resolver, view, base, at_limit))
    status = wait_stack(cf, stack_id, timeout_s=1200.0)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {_reasons(cf, stack_id)!r}"
    )
    out = stack_outputs(cf, stack_id)
    before = gr.get_access_source(accessSourceId=out["SourceId"])
    assert before.get("name") == at_limit, f"the source reads name {before.get('name')!r}"

    # One break: the Name one character past the limit, as an in-place update.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_stack_body(resolver, view, base, over_limit))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"over-limit update ended {status!r}"
    rows = validation_rows(cf, stack_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, stack_id), "Source", "UPDATE_FAILED")
    got = handler_reason(reason, ctx.account, over_limit)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"

    # The refusal left the source as it was: same id, same name, still the view's only source.
    kept = gr.get_access_source(accessSourceId=out["SourceId"])
    pairs = {k: (before.get(k), kept.get(k)) for k in ("id", "name", "createdAt", "protocol")}
    assert all(a == b for a, b in pairs.values()), f"the source changed in the refusal: {pairs!r}"
    listed = until(lambda: _view_sources(gr, out["ViewId"]),
                   lambda r: r == [(out["SourceId"], at_limit)])
    assert listed == [(out["SourceId"], at_limit)], f"the view lists {listed!r}"

    # Restore: a legal 32-character rename through the same stack applies to the same source.
    cf.update_stack(StackName=stack_id, TemplateBody=_stack_body(resolver, view, base, renamed))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", (
        f"legal rename ended {status!r}: {_reasons(cf, stack_id)!r}"
    )
    after = until(lambda: gr.get_access_source(accessSourceId=out["SourceId"]),
                  lambda r: r.get("name") == renamed)
    assert (after.get("id"), after.get("name")) == (out["SourceId"], renamed), (
        f"after the legal rename the source reads {(after.get('id'), after.get('name'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
