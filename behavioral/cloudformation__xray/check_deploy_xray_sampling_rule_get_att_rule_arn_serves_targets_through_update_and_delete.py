"""deploy-xray-sampling-rule-get-att-rule-arn-serves-targets-through-update-and-delete."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-xray-sampling-rule-get-att-rule-arn-serves-targets-through-update-and-delete"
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


def until(fn, done, timeout_s=90.0, interval_s=2.0):
    """Poll ``fn()`` every ``interval_s`` until ``done(result)`` (eventually consistent); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(interval_s)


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

_CLIENT_ID = "5ca1ab1e0ddba11c0ffee000"  # a 24-hex-digit sampler id, as the SDKs send


def _rule(name, priority, fixed_rate):
    return {
        "RuleName": name, "ResourceARN": "*", "Priority": priority, "FixedRate": fixed_rate,
        "ReservoirSize": 1, "ServiceName": name, "ServiceType": "*", "Host": "*",
        "HTTPMethod": "GET", "URLPath": "/orders/*", "Version": 1,
    }


def _template(name, priority, fixed_rate):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Sampler": {"Type": "AWS::XRay::SamplingRule", "Properties": {
            "SamplingRule": _rule(name, priority, fixed_rate),
            "Tags": [{"Key": "sim2real-rule", "Value": name}],
        }}},
        "Outputs": {
            "RuleRef": {"Value": {"Ref": "Sampler"}},
            "RuleArnAtt": {"Value": {"Fn::GetAtt": ["Sampler", "RuleARN"]}},
        },
    })


def _records(xray, name):
    """Every GetSamplingRules record, across all pages, whose rule is ``name``."""
    return [r for r in paginate(xray, "get_sampling_rules", "SamplingRuleRecords")
            if r["SamplingRule"]["RuleName"] == name]


def _targets(xray, name):
    """GetSamplingTargets for one statistics report of rule ``name``: (targets, unprocessed)."""
    resp = xray.get_sampling_targets(SamplingStatisticsDocuments=[{
        "RuleName": name, "ClientID": _CLIENT_ID, "Timestamp": datetime.now(timezone.utc),
        "RequestCount": 4, "SampledCount": 1, "BorrowCount": 1,
    }])
    return resp["SamplingTargetDocuments"], resp["UnprocessedStatistics"]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """X-Ray sets an AWS::XRay::SamplingRule's RuleARN: Ref and GetAtt RuleARN equal the listed ARN,
    a sampler's GetSamplingTargets serves the rule's rate, and an in-place update keeps the ARN
    while the targets move to the updated rate.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-xray-samplingrule.html
    """
    cf = ctx.client("cloudformation")
    xray = ctx.client("xray")
    stack = ctx.unique_name("sim2real-xsvc-rstack-")
    name = ctx.unique_name("sim2real-xsvc-r-")

    stack_id = create_stack(ctx, cf, stack, _template(name, 9101, 0.25))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    out = stack_outputs(cf, stack_id)
    want_arn = f"arn:{partition}:xray:{ctx.region}:{ctx.account}:sampling-rule/{name}"
    assert (out["RuleRef"], out["RuleArnAtt"]) == (want_arn, want_arn), (
        f"Ref and GetAtt RuleARN are not the sampling-rule ARN of {name!r}"
    )

    # The independent, paginated listing reports the same ARN and every templated field.
    records = until(lambda: _records(xray, name), bool)
    assert len(records) == 1, f"{len(records)} sampling rules listed under the declared name"
    listed = records[0]["SamplingRule"]
    assert listed["RuleARN"] == want_arn, "GetSamplingRules reports another ARN than GetAtt"
    got = {k: listed.get(k) for k in _rule(name, 9101, 0.25)}
    assert got == _rule(name, 9101, 0.25), f"listed rule {got!r}"
    assert listed.get("Attributes", {}) == {}, f"listed attributes {listed.get('Attributes')!r}"
    rule_tags = {t["Key"]: t["Value"] for t in paginate(
        xray, "list_tags_for_resource", "Tags", ResourceARN=want_arn)
        if not t["Key"].startswith("aws:")}
    assert rule_tags == {"sim2real": stack, "sim2real-rule": name}, (
        f"rule tags {sorted(rule_tags)!r}, expected the stack tag and the template tag"
    )

    # A sampler reporting statistics for the rule receives the rule's fixed rate as its target.
    targets, unprocessed = _targets(xray, name)
    assert unprocessed == [], f"statistics for the deployed rule were refused: {unprocessed!r}"
    assert [(t["RuleName"], t["FixedRate"]) for t in targets] == [(name, 0.25)], (
        f"sampling targets {targets!r}, expected one for the rule at 0.25"
    )

    # FixedRate and Priority update in place: the same ARN and creation time, the new values.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(name, 9102, 0.5))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"rule update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["RuleArnAtt"] == want_arn, "the update changed RuleARN"
    updated = until(lambda: _records(xray, name),
                    lambda rows: len(rows) == 1 and rows[0]["SamplingRule"]["FixedRate"] == 0.5)
    assert updated[0]["SamplingRule"]["Priority"] == 9102, (
        f"updated priority {updated[0]['SamplingRule']['Priority']!r}, expected 9102"
    )
    assert updated[0]["CreatedAt"] == records[0]["CreatedAt"], "the update replaced the rule"

    # The sampler's next statistics report receives the updated fixed rate as its target.
    targets, unprocessed = until(
        lambda: _targets(xray, name),
        lambda got: [t["FixedRate"] for t in got[0]] == [0.5],
        timeout_s=min(300.0, (ctx.time_left() or 900.0) - 120.0), interval_s=10.0)
    assert unprocessed == [], f"statistics for the updated rule were refused: {unprocessed!r}"
    assert [(t["RuleName"], t["FixedRate"]) for t in targets] == [(name, 0.5)], (
        f"sampling targets {targets!r}, expected one for the rule at 0.5 after the update"
    )

    delete_stack(cf, stack_id)
    gone = until(lambda: _records(xray, name), lambda rows: rows == [])
    assert gone == [], f"{len(gone)} rules still listed under the name after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
