"""deploy-firewall-domain-list-template-arn-past-max-length-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-firewall-domain-list-template-arn-past-max-length-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53resolver"]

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




# ---- Check-specific: the template, then run(). ----

_ARN_MAX = 600  # the resource schema's maxLength for the read-only Arn
_DOMAIN = "refused-host.example.net."




def _arn_of_length(partition, region, account, n):
    """A firewall-domain-list ARN of this account and Region padded to exactly ``n`` characters."""
    head = f"arn:{partition}:route53resolver:{region}:{account}:firewall-domain-list/rslvr-fdl-"
    return head + "0" * (n - len(head))


def _template(name, arn_value):
    """One FirewallDomainList whose template writes the read-only Arn as ``arn_value``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Denylist": {"Type": "AWS::Route53Resolver::FirewallDomainList",
                                   "Properties": {
                                       "Name": name,
                                       "Arn": arn_value,
                                       "Domains": [_DOMAIN],
                                   }}},
    })


def _ids_named(r53r, name):
    """Ids of every domain list of this account whose Name is ``name``."""
    return [d["Id"] for d in paginate(r53r, "list_firewall_domain_lists", "FirewallDomainLists")
            if d["Name"] == name]


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A template writing the FirewallDomainList's read-only Arn one character past its 600 maximum
    fails property validation and creates no list, while the same template at 600 deploys.
    """
    cf = ctx.client("cloudformation")
    r53r = ctx.client("route53resolver")
    bad_name = ctx.unique_name("sim2real-xsvc-fdllen-bad-")
    good_name = ctx.unique_name("sim2real-xsvc-fdllen-ok-")

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    def arn(n):
        return _arn_of_length(partition, ctx.region, ctx.account, n)

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-fdllen-b-"),
                          _template(bad_name, arn(_ARN_MAX + 1)))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"over-long Arn stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    want = [("Denylist", "PROPERTY_VALIDATION", "FAILED", "FAIL",
             f"#/Arn: expected maxLength: {_ARN_MAX}, actual: {_ARN_MAX + 1}",
             "/Resources/Denylist/Properties/Arn")]
    assert rows == want, f"validation rows {rows!r}, expected {want!r}"
    reached = decisive_rows(stack_events(cf, bad_id), "Denylist")
    assert reached == [], f"the refused resource reached the handler: {reached!r}"
    assert _ids_named(r53r, bad_name) == [], f"a domain list named {bad_name!r} exists"

    # Control: the identical template with the Arn exactly at the maximum deploys.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-fdllen-g-"),
                           _template(good_name, arn(_ARN_MAX)))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    assert validation_rows(cf, good_id) == [], "the control stack carries validation failures"
    listed = until(lambda: _ids_named(r53r, good_name), bool)
    assert len(listed) == 1 and listed[0].startswith("rslvr-fdl-"), (
        f"domain lists named {good_name!r}: {listed!r}"
    )
    domains = paginate(r53r, "list_firewall_domains", "Domains", FirewallDomainListId=listed[0])
    assert domains == [_DOMAIN], f"the control list holds {domains!r}, expected {[_DOMAIN]!r}"

    delete_stack(cf, good_id)
    gone = until(lambda: _ids_named(r53r, good_name), lambda ids: ids == [])
    assert gone == [], f"after the control stack delete {gone!r} is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
