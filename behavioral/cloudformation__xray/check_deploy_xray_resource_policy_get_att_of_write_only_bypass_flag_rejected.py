"""deploy-xray-resource-policy-get-att-of-write-only-bypass-flag-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-xray-resource-policy-get-att-of-write-only-bypass-flag-rejected"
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

def _template(name, output):
    document = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "TopicSegments", "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"}, "Action": "xray:PutTraceSegments",
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": "${AWS::AccountId}"}},
        }],
    })
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Grant": {"Type": "AWS::XRay::ResourcePolicy", "Properties": {
            "PolicyName": name,
            "PolicyDocument": {"Fn::Sub": document},
            "BypassPolicyLockoutCheck": False,
        }}},
        "Outputs": {"Exposed": {"Value": output}},
    })


def _named(xray, name):
    """Every ListResourcePolicies entry, across all pages, whose PolicyName is ``name``."""
    return [p for p in paginate(xray, "list_resource_policies", "ResourcePolicies")
            if p["PolicyName"] == name]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack whose output reads Fn::GetAtt of AWS::XRay::ResourcePolicy's write-only
    BypassPolicyLockoutCheck rolls back and leaves no policy; the same template with Ref deploys.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-xray-resourcepolicy.html
    """
    cf = ctx.client("cloudformation")
    xray = ctx.client("xray")

    # Positive control: the identical template exposing the policy through Ref.
    good_name = ctx.unique_name("sim2real-xsvc-pref-")
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-prefstack-"),
                           _template(good_name, {"Ref": "Grant"}))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    assert stack_outputs(cf, good_id)["Exposed"] == good_name, "Ref is not the policy name"
    listed = until(lambda: _named(xray, good_name), bool)
    assert len(listed) == 1, f"{len(listed)} control policies listed under the Ref name"

    # The same template exposing the write-only flag through Fn::GetAtt: the output cannot resolve,
    # so the stack rolls back and deletes the policy it had created.
    bad_name = ctx.unique_name("sim2real-xsvc-patt-")
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-pattstack-"), _template(
        bad_name, {"Fn::GetAtt": ["Grant", "BypassPolicyLockoutCheck"]}))
    status = wait_stack(cf, bad_id)
    events = stack_events(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", (
        f"GetAtt stack ended {status!r}: {decisive_rows(events)!r}"
    )
    rows = decisive_rows(events, "Grant")
    assert rows == [("Grant", "CREATE_COMPLETE"), ("Grant", "DELETE_COMPLETE")], (
        f"policy rows {rows!r}, expected its create rolled back by a delete"
    )
    reasons = [e.get("ResourceStatusReason") or "" for e in events
               if e.get("PhysicalResourceId") == bad_id
               and e["ResourceStatus"] == "ROLLBACK_IN_PROGRESS"]
    assert len(reasons) == 1 and all(
        word in reasons[0] for word in ("BypassPolicyLockoutCheck", "AWS::XRay::ResourcePolicy")
    ), f"rollback reasons {reasons!r} do not name the attribute and the type"
    assert "Outputs" not in cf.describe_stacks(StackName=bad_id)["Stacks"][0], (
        "the rolled-back stack published outputs"
    )
    gone = until(lambda: _named(xray, bad_name), lambda found: found == [])
    assert gone == [], f"{len(gone)} policies left under the rolled-back template's name"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
