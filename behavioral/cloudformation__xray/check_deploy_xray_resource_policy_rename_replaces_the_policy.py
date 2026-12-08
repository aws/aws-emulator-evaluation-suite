"""deploy-xray-resource-policy-rename-replaces-the-policy."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-xray-resource-policy-rename-replaces-the-policy"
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


def _document(account):
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "SamplingForTopics",
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": ["xray:GetSamplingRules", "xray:GetSamplingTargets"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    }


def _template(policy_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Sampling": {"Type": "AWS::XRay::ResourcePolicy", "Properties": {
            "PolicyName": policy_name,
            "PolicyDocument": {"Fn::Sub": json.dumps(_document("${AWS::AccountId}"))},
        }}},
        "Outputs": {"SamplingName": {"Value": {"Ref": "Sampling"}}},
    })


def _by_name(xray):
    """{PolicyName: entry} over every ListResourcePolicies page."""
    pages = paginate(xray, "list_resource_policies", "ResourcePolicies")
    return {p["PolicyName"]: p for p in pages}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming a CloudFormation X-Ray resource policy replaces it: the new name lists with the
    document and becomes Ref and physical id, the old name leaves the account, and the delete ends it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-xray-resourcepolicy.html
    """
    cf = ctx.client("cloudformation")
    xray = ctx.client("xray")
    stack = ctx.unique_name("sim2real-cfnxray-rename-")
    old_name = ctx.unique_name("sim2real-cfnxray-before-")
    new_name = ctx.unique_name("sim2real-cfnxray-after-")
    want = _document(ctx.account)

    stack_id = create_stack(ctx, cf, stack, _template(old_name))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = until(lambda: _by_name(xray), lambda names: old_name in names)
    assert json.loads(before[old_name]["PolicyDocument"]) == want, (
        f"listed document {before[old_name]['PolicyDocument']!r}, expected {want!r}"
    )

    cf.update_stack(StackName=stack_id, TemplateBody=_template(new_name))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"rename update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)["SamplingName"]
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Sampling"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert (out, physical) == (new_name, new_name), (
        f"after the rename Ref is {out!r} and physical id {physical!r}, expected the new name"
    )
    after = until(lambda: _by_name(xray),
                  lambda names: new_name in names and old_name not in names)
    assert json.loads(after[new_name]["PolicyDocument"]) == want, (
        f"replacement document {after[new_name]['PolicyDocument']!r}, expected {want!r}"
    )
    # Replacement: the new policy completes the update, then the old physical resource is deleted.
    events = stack_events(cf, stack_id)
    rows = decisive_rows(events, "Sampling")
    want_rows = [("Sampling", "CREATE_COMPLETE"), ("Sampling", "UPDATE_COMPLETE"),
                 ("Sampling", "DELETE_COMPLETE")]
    assert rows == want_rows, f"resource rows {rows!r}, expected {want_rows!r}"
    deleted = [e.get("PhysicalResourceId") for e in events
               if e["LogicalResourceId"] == "Sampling" and e["ResourceStatus"] == "DELETE_COMPLETE"]
    assert deleted == [old_name], f"{len(deleted)} delete rows; the old name is not the one deleted"

    delete_stack(cf, stack_id)
    final = until(lambda: _by_name(xray), lambda names: new_name not in names)
    left = sorted(n for n in (old_name, new_name) if n in final)
    assert left == [], f"{len(left)} of the stack's two policy names still listed after its delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
