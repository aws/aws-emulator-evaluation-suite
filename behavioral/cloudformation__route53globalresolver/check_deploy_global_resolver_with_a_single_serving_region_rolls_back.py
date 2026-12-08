"""deploy-global-resolver-with-a-single-serving-region-rolls-back."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config

from behavioral_harness import tags

CHECK = "deploy-global-resolver-with-a-single-serving-region-rolls-back"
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

# Global Resolver resources are created and managed only through US East (Ohio).
_CONTROL_REGION = "us-east-2"
_STACK_WAIT_S = 1500.0
_REFUSED = (
    "Invalid request provided: [GR-ERR01002] Global resolver must have minimum 2 AWS regions. "
    "Region count from input: 1. (Service: Route53GlobalResolver, Status Code: 400, "
    "Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _resolver_api(ctx):
    """Global Resolver's control plane at its api.aws host, which botocore does not resolve."""
    return ctx.client(
        "route53globalresolver",
        region=_CONTROL_REGION,
        endpoint_url=ctx.service_url(f"https://route53globalresolver.{_CONTROL_REGION}.api.aws"),
        config=Config(retries={"max_attempts": 6, "mode": "standard"}),
    )


def _resolver_stack(name, regions):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Resolver": {"Type": "AWS::Route53GlobalResolver::GlobalResolver",
                                   "Properties": {"Name": name, "Regions": list(regions)}}},
        "Outputs": {"ResolverId": {"Value": {"Fn::GetAtt": ["Resolver", "GlobalResolverId"]}}},
    })


def _named(gr, name):
    return [r for r in paginate(gr, "list_global_resolvers", "globalResolvers")
            if r.get("name") == name]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack GlobalResolver serving one Region is refused by the handler and rolls back with no
    resolver left, while the same template serving two Regions deploys and reads back.
    """
    cf = ctx.client("cloudformation", region=_CONTROL_REGION)
    gr = _resolver_api(ctx)
    good_name = ctx.unique_name("sim2real-grcfn-two-")
    bad_name = ctx.unique_name("sim2real-grcfn-one-")

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-grcfn-onestack-"),
                          _resolver_stack(bad_name, ["us-east-2"]))
    status = wait_stack(cf, bad_id, timeout_s=_STACK_WAIT_S)
    assert status == "ROLLBACK_COMPLETE", f"one-Region stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Resolver")
    got = handler_reason(reason, ctx.account, bad_name)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"
    leftover = _named(gr, bad_name)
    assert leftover == [], f"a resolver named like the refused one exists: {leftover!r}"

    # Positive control: the one property given a legal value, a second serving Region.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-grcfn-twostack-"),
                           _resolver_stack(good_name, ["us-east-2", "us-west-2"]))
    status = wait_stack(cf, good_id, timeout_s=_STACK_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"two-Region stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    outputs = cf.describe_stacks(StackName=good_id)["Stacks"][0].get("Outputs", [])
    resolver_id = {o["OutputKey"]: o["OutputValue"] for o in outputs}["ResolverId"]
    listed = until(lambda: _named(gr, good_name), lambda found: len(found) == 1)
    assert [r["id"] for r in listed] == [resolver_id], (
        f"ListGlobalResolvers by name found {[r.get('id') for r in listed]!r}"
    )
    read = gr.get_global_resolver(globalResolverId=resolver_id)
    assert (read["name"], sorted(read["regions"])) == (good_name, ["us-east-2", "us-west-2"]), (
        f"the resolver reads name {read['name']!r}, regions {read['regions']!r}"
    )
    delete_stack(cf, good_id)
    gone = until(lambda: _named(gr, good_name), lambda found: found == [], timeout_s=300.0)
    assert gone == [], f"the deleted stack's resolver still lists: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
