"""deploy-firewall-domain-list-name-over-64-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-firewall-domain-list-name-over-64-characters-rejected"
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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def _template(name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Blocklist": {"Type": "AWS::Route53Resolver::FirewallDomainList",
                                    "Properties": {"Name": name, "Domains": ["example.com"]}}},
    })


def _named(resolver, name):
    return [d for d in paginate(resolver, "list_firewall_domain_lists", "FirewallDomainLists")
            if d.get("Name") == name]


def _padded(base, length):
    name = base + "n" * (length - len(base))
    assert len(name) == length, f"built a {len(name)}-character name, wanted {length}"
    return name


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A FirewallDomainList Name of 65 characters fails the stack and stores no list, while the
    same template with a 64-character Name deploys a list Resolver reads back under that name.
    """
    cf = ctx.client("cloudformation")
    resolver = ctx.client("route53resolver")
    good_name = _padded(ctx.unique_name("sim2real-cfnfdl-len-ok-"), 64)
    bad_name = _padded(ctx.unique_name("sim2real-cfnfdl-len-no-"), 65)

    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnfdl-len-a-"), _template(good_name))
    status = wait_stack(cf, good_id, timeout_s=max(60.0, min(600.0, (ctx.time_left() or 900.0) - 300)))
    assert status == "CREATE_COMPLETE", (
        f"64-character stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    listed = until(lambda: _named(resolver, good_name), bool, timeout_s=_poll_s(ctx))
    list_id = cf.describe_stack_resource(StackName=good_id, LogicalResourceId="Blocklist")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert [d["Id"] for d in listed] == [list_id], (
        f"lists named with 64 characters: {[d['Id'] for d in listed]!r}, Ref {list_id!r}"
    )

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnfdl-len-b-"), _template(bad_name))
    status = wait_stack(cf, bad_id, timeout_s=max(60.0, min(600.0, (ctx.time_left() or 900.0) - 240)))
    assert status == "ROLLBACK_COMPLETE", f"65-character stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    want = [("Blocklist", "PROPERTY_VALIDATION", "FAILED", "FAIL",
             "#/Name: expected maxLength: 64, actual: 65", "/Resources/Blocklist/Properties/Name")]
    assert rows == want, f"validation rows {rows!r}, expected {want!r}"
    # Refused before provisioning: the resource never started, and Resolver holds no such list.
    attempted = [(e["LogicalResourceId"], e["ResourceStatus"]) for e in stack_events(cf, bad_id)
                 if e["LogicalResourceId"] == "Blocklist"]
    assert attempted == [], f"the refused list has resource events: {attempted!r}"
    assert _named(resolver, bad_name) == [], "a list with the 65-character name is stored"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
