"""deploy-xray-resource-policy-round-trip-then-in-place-update-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-xray-resource-policy-round-trip-then-in-place-update-and-stack-delete"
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

_TRACE_ACTIONS = "xray:PutTraceSegments"
_REVISION = re.compile(r"[1-9][0-9]*")  # X-Ray revision ids are decimal counters
_WIDER_ACTIONS = ["xray:PutTraceSegments", "xray:GetSamplingRules", "xray:GetSamplingTargets"]


def _sns_tracing_document(account, actions):
    """An SNS active-tracing grant scoped to this account, as X-Ray stores it."""
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "TopicTracing",
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": actions,
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    }


def _template(policy_name, actions):
    document = json.dumps(_sns_tracing_document("${AWS::AccountId}", actions))
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"TracingGrant": {"Type": "AWS::XRay::ResourcePolicy", "Properties": {
            "PolicyName": policy_name,
            "PolicyDocument": {"Fn::Sub": document},
            "BypassPolicyLockoutCheck": False,
        }}},
        "Outputs": {"GrantRef": {"Value": {"Ref": "TracingGrant"}}},
    })


def _named(xray, name):
    """Every ListResourcePolicies entry, across all pages, whose PolicyName is ``name``."""
    return [p for p in paginate(xray, "list_resource_policies", "ResourcePolicies")
            if p["PolicyName"] == name]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation X-Ray resource policy lists through X-Ray under its Ref with the template's
    document; a document-only update rewrites the same policy, and deleting the stack removes it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-xray-resourcepolicy.html
    """
    cf = ctx.client("cloudformation")
    xray = ctx.client("xray")
    stack = ctx.unique_name("sim2real-cfnxray-rp-")
    policy_name = ctx.unique_name("sim2real-cfnxray-grant-")

    stack_id = create_stack(ctx, cf, stack, _template(policy_name, _TRACE_ACTIONS))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    ref = stack_outputs(cf, stack_id)["GrantRef"]
    assert ref == policy_name, f"Ref returned {ref!r}, expected the policy name {policy_name!r}"
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="TracingGrant"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == policy_name, f"physical id {physical!r} is not the policy name"

    # Ref against the independent, paginated account listing; polled until the write settles.
    listed = until(lambda: _named(xray, ref), bool)
    assert len(listed) == 1, f"{len(listed)} policies listed under the Ref name: {listed!r}"
    first = listed[0]
    want = _sns_tracing_document(ctx.account, _TRACE_ACTIONS)
    got = json.loads(first["PolicyDocument"])
    assert got == want, f"listed document {got!r}, expected {want!r}"
    revision = first.get("PolicyRevisionId")
    assert isinstance(revision, str) and _REVISION.fullmatch(revision), (
        f"listed revision id {revision!r} is not a positive decimal integer string"
    )

    # PolicyDocument updates without interruption: the same name, the widened document, a new
    # revision, and still exactly one policy by that name.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(policy_name, _WIDER_ACTIONS))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"document update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    want_wide = _sns_tracing_document(ctx.account, _WIDER_ACTIONS)
    updated = until(
        lambda: _named(xray, policy_name),
        lambda rows: len(rows) == 1 and json.loads(rows[0]["PolicyDocument"]) == want_wide,
    )
    new_revision = updated[0].get("PolicyRevisionId")
    assert isinstance(new_revision, str) and _REVISION.fullmatch(new_revision), (
        f"updated revision id {new_revision!r} is not a positive decimal integer string"
    )
    assert new_revision != revision, (
        f"revision id stayed {revision!r} across a document update"
    )
    rows = decisive_rows(stack_events(cf, stack_id), "TracingGrant")
    assert rows.count(("TracingGrant", "CREATE_COMPLETE")) == 1, (
        f"an in-place update must not create the policy again: {rows!r}"
    )
    assert ("TracingGrant", "DELETE_COMPLETE") not in rows, (
        f"an in-place update must not delete the policy: {rows!r}"
    )

    delete_stack(cf, stack_id)
    gone = until(lambda: _named(xray, policy_name), lambda rows: rows == [])
    assert gone == [], f"policy still listed after the stack delete: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
