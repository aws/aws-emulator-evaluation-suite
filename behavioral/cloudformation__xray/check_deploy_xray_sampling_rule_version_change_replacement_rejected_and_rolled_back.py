"""deploy-xray-sampling-rule-version-change-replacement-rejected-and-rolled-back."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-xray-sampling-rule-version-change-replacement-rejected-and-rolled-back"
GROUP = "deploy"
SERVICES = ["cloudformation", "xray"]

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

_HANDLER_CODE = re.compile(r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$")


def _template(rule, fixed_rate, version):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Rule": {"Type": "AWS::XRay::SamplingRule", "Properties": {
            "SamplingRule": {
                "RuleName": rule, "ResourceARN": "*", "Priority": 9200,
                "FixedRate": fixed_rate, "ReservoirSize": 1, "ServiceName": rule,
                "ServiceType": "*", "Host": "*", "HTTPMethod": "*", "URLPath": "*",
                "Version": version,
            },
        }}},
        "Outputs": {"RuleRef": {"Value": {"Ref": "Rule"}}},
    })


def _records(xray, name):
    """GetSamplingRules records named ``name``, across every page."""
    return [r for r in paginate(xray, "get_sampling_rules", "SamplingRuleRecords")
            if r["SamplingRule"]["RuleName"] == name]


def _update_rows(events):
    """``(logical id, status)`` rows of the Rule from the last stack update onwards."""
    starts = [i for i, e in enumerate(events) if e["LogicalResourceId"] != "Rule"
              and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"]
    tail = events[starts[-1]:] if starts else []
    return tail, decisive_rows(tail, "Rule")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SamplingRule.Version is create-only: changing it makes CloudFormation create a replacement
    rule, which X-Ray refuses, so the stack rolls back and the rule keeps its version, ARN and rate.
    """
    cf = ctx.client("cloudformation")
    xray = ctx.client("xray")
    stack = ctx.unique_name("sim2real-xsvc-srver-")
    rule = ctx.unique_name("sim2real-xsvc-sv-")

    stack_id = create_stack(ctx, cf, stack, _template(rule, 0.1, 1))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    ref = stack_outputs(cf, stack_id)["RuleRef"]
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:xray:{ctx.region}:{ctx.account}:sampling-rule/{rule}"
    assert ref == arn, f"Ref {ref!r}, expected {arn!r}"
    first = until(lambda: _records(xray, rule), bool)
    assert [r["SamplingRule"]["RuleARN"] for r in first] == [arn], f"listed {first!r}"
    created_at = first[0]["CreatedAt"]

    # Control: a FixedRate change is applied in place to the same rule.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(rule, 0.2, 1))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"FixedRate update ended {status!r}"
    _, rows = _update_rows(stack_events(cf, stack_id))
    assert rows == [("Rule", "UPDATE_COMPLETE")], f"FixedRate update rows {rows!r}"
    after = until(lambda: _records(xray, rule),
                  lambda rs: [r["SamplingRule"]["FixedRate"] for r in rs] == [0.2])
    got = (after[0]["SamplingRule"]["RuleARN"], after[0]["SamplingRule"]["Version"],
           after[0]["CreatedAt"])
    assert got == (arn, 1, created_at), f"after the in-place update the rule reads {got!r}"

    # The Version change: a replacement whose create X-Ray refuses; the rollback deletes nothing
    # but the would-be replacement.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(rule, 0.2, 2))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"Version update ended {status!r}"
    tail, rows = _update_rows(stack_events(cf, stack_id))
    want_rows = [("Rule", "UPDATE_FAILED"), ("Rule", "UPDATE_COMPLETE"), ("Rule", "DELETE_COMPLETE")]
    assert rows == want_rows, f"Version update rows {rows!r}, expected {want_rows!r}"
    failed = [e.get("ResourceStatusReason") or "" for e in tail
              if e["LogicalResourceId"] == "Rule" and e["ResourceStatus"] == "UPDATE_FAILED"]
    codes = [m["code"] if m else None for m in (_HANDLER_CODE.search(r) for r in failed)]
    assert codes == ["InvalidRequest"], f"handler error codes {codes!r}, expected ['InvalidRequest']"

    kept = until(lambda: _records(xray, rule), bool)
    got = [(r["SamplingRule"]["RuleARN"], r["SamplingRule"]["Version"],
            r["SamplingRule"]["FixedRate"], r["CreatedAt"]) for r in kept]
    assert got == [(arn, 1, 0.2, created_at)], f"after the rollback the rule reads {got!r}"

    delete_stack(cf, stack_id)
    gone = until(lambda: _records(xray, rule), lambda rs: rs == [])
    assert gone == [], f"the stack's rule is still listed after the stack delete: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
