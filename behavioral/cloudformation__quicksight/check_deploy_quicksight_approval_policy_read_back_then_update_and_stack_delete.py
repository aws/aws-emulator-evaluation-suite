"""deploy-quicksight-approval-policy-read-back-then-update-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-quicksight-approval-policy-read-back-then-update-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "quicksight"]

# CloudFormation helpers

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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


# QuickSight setup, the template and the check


_NOT_FOUND = ("ResourceNotFoundException", "Approval policy not found: <name>")
_SUBSCRIBED = ("ACCOUNT_CREATED", "ENABLED")
_UNSUBSCRIBED = (None, "UNSUBSCRIBED")


def _subscription_status(qs, account):
    """AccountSubscriptionStatus of the account's QuickSight subscription; None when it has none."""
    try:
        info = qs.describe_account_subscription(AwsAccountId=account)["AccountInfo"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise
    return info.get("AccountSubscriptionStatus")


def _await_subscription(ctx, qs, account, wanted, timeout_s):
    """Read the subscription status, backing off from 2 s to 15 s, until it is one of ``wanted``."""
    left = ctx.time_left()
    budget = timeout_s if left is None else min(timeout_s, max(left - 10.0, 1.0))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        status = _subscription_status(qs, account)
        if status in wanted:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"QuickSight subscription still {status!r}, wanted {wanted!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _cancel_own_subscription(ctx, qs, account):
    """Turn termination protection off, cancel this check's subscription, wait for UNSUBSCRIBED."""
    settled = (*_UNSUBSCRIBED, *_SUBSCRIBED, "ACCOUNT_CREATION_FAILED", "UNSUBSCRIBE_IN_PROGRESS")
    status = _await_subscription(ctx, qs, account, settled, 300.0)
    if status in _UNSUBSCRIBED:
        return
    if status in _SUBSCRIBED:
        qs.update_account_settings(AwsAccountId=account, DefaultNamespace="default",
                                   TerminationProtectionEnabled=False)
    if status != "UNSUBSCRIBE_IN_PROGRESS":
        qs.delete_account_subscription(AwsAccountId=account)
    _await_subscription(ctx, qs, account, _UNSUBSCRIBED, 600.0)


def _ensure_subscription(ctx, qs, account):
    """Use the account's QuickSight subscription; with none, subscribe and cancel it at the end."""
    status = _subscription_status(qs, account)
    if status in _SUBSCRIBED:
        return
    if status == "UNSUBSCRIBE_IN_PROGRESS":
        _await_subscription(ctx, qs, account, _UNSUBSCRIBED, 600.0)
    qs.create_account_subscription(
        AwsAccountId=account,
        Edition="ENTERPRISE",
        AuthenticationMethod="IAM_ONLY",
        AccountName=ctx.unique_name("sim2real-cfnqs-apsub-"),
        NotificationEmail="cfn-quicksight-approvals@example.com",
    )
    # Registered first among the teardowns, so LIFO cancels the subscription after the stack.
    ctx.on_cleanup(lambda: _cancel_own_subscription(ctx, qs, account))
    status = _await_subscription(ctx, qs, account, (*_SUBSCRIBED, "ACCOUNT_CREATION_FAILED"),
                                 300.0)
    assert status in _SUBSCRIBED, f"QuickSight subscription ended {status!r}"




def _create_group(ctx, qs, account, name, description):
    """A QuickSight group in the default namespace, deleted before the subscription is cancelled."""
    group_arn = qs.create_group(AwsAccountId=account, Namespace="default", GroupName=name,
                                Description=description)["Group"]["Arn"]
    ctx.on_cleanup(lambda: _drop_group(qs, account, name))
    return group_arn


def _drop_group(qs, account, name):
    try:
        qs.delete_group(AwsAccountId=account, Namespace="default", GroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _failed_reasons(events):
    """``(logical id, reason)`` of every *_FAILED row, oldest first."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events
            if e["ResourceStatus"].endswith("_FAILED")]


def _template(policy_id, description, asset_types, approvers, governed):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Policy": {"Type": "AWS::QuickSight::ApprovalPolicy", "Properties": {
            "PolicyId": policy_id,
            "Name": f"{policy_id} sharing review",
            "Description": description,
            "Actions": ["SHARE"],
            "AssetTypes": asset_types,
            "ApplicableTo": {"Type": "GROUP", "GroupArns": [governed]},
            "ApprovalGroups": [approvers],
        }}},
        "Outputs": {
            "PolicyRef": {"Value": {"Ref": "Policy"}},
            "PolicyArn": {"Value": {"Fn::GetAtt": ["Policy", "PolicyArn"]}},
        },
    })


def _listed(qs, policy_id):
    rows = paginate(qs, "list_approval_policies", "Policies")
    return [r for r in rows if r.get("PolicyId") == policy_id]


def _shown(policy):
    """The DescribeApprovalPolicy fields the template sets, plus the ARN."""
    return {k: policy.get(k) for k in ("PolicyId", "PolicyArn", "Name", "Description", "Actions",
                                       "AssetTypes", "ApplicableTo", "ApprovalGroups")}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation QuickSight approval policy reads back through QuickSight by its policy id.

    Name, description, action, asset types, both group lists and ARN match the template; an
    in-place update keeps the policy's creation time, and deleting the stack removes it.
    """
    cf = ctx.client("cloudformation")
    qs = ctx.client("quicksight")
    account = ctx.account
    _ensure_subscription(ctx, qs, account)
    approvers = _create_group(ctx, qs, account, ctx.unique_name("sim2real-cfnqs-approvers-"),
                              "sim2real sharing approvers")
    governed = _create_group(ctx, qs, account, ctx.unique_name("sim2real-cfnqs-governed-"),
                             "sim2real governed sharers")

    stack = ctx.unique_name("sim2real-cfnqs-ap-")
    policy_id = ctx.unique_name("sim2real-cfnqs-policy-")
    stack_id = create_stack(ctx, cf, stack,
                            _template(policy_id, "agents only", ["AGENT"], approvers, governed))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {_failed_reasons(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:quicksight:{ctx.region}:{account}:approval-policy/{policy_id}"

    listed = until(lambda: _listed(qs, policy_id), bool)
    assert [r.get("PolicyArn") for r in listed] == [arn], f"ListApprovalPolicies rows {listed!r}"
    want_out = {"PolicyRef": policy_id, "PolicyArn": arn}
    assert out == want_out, f"stack outputs {out!r}, expected {want_out!r}"

    policy = qs.describe_approval_policy(PolicyId=policy_id)["Policy"]
    want = {
        "PolicyId": policy_id, "PolicyArn": arn,
        "Name": f"{policy_id} sharing review", "Description": "agents only",
        "Actions": ["SHARE"], "AssetTypes": ["AGENT"],
        "ApplicableTo": {"Type": "GROUP", "GroupArns": [governed]},
        "ApprovalGroups": [approvers],
    }
    shown = _shown(policy)
    assert shown == want, f"DescribeApprovalPolicy read {shown!r}, expected {want!r}"
    created = policy["CreatedAt"]

    cf.update_stack(StackName=stack_id, TemplateBody=_template(
        policy_id, "agents and spaces", ["AGENT", "SPACE"], approvers, governed))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"policy update ended {status!r}: {_failed_reasons(stack_events(cf, stack_id))!r}"
    )
    updated = until(lambda: qs.describe_approval_policy(PolicyId=policy_id)["Policy"],
                    lambda p: p.get("Description") == "agents and spaces")
    # A replaced policy would carry a new creation time; an updated one keeps it.
    assert updated["CreatedAt"] == created, "the update gave the policy a new CreatedAt"
    shown = _shown(updated)
    shown["AssetTypes"] = sorted(shown["AssetTypes"] or [])
    want.update(Description="agents and spaces", AssetTypes=["AGENT", "SPACE"])
    assert shown == want, f"DescribeApprovalPolicy after the update {shown!r}, expected {want!r}"

    delete_stack(cf, stack_id)
    read = lambda: qs.describe_approval_policy(PolicyId=policy_id)  # noqa: E731
    until_raises(read)
    try:
        read()
    except ClientError as exc:
        err = exc.response["Error"]
        got_err = (err.get("Code"), masked(err.get("Message", ""), account, policy_id))
    else:
        raise AssertionError("the deleted approval policy still describes")
    assert got_err == _NOT_FOUND, f"read after delete {got_err!r}, expected {_NOT_FOUND!r}"
    assert _listed(qs, policy_id) == [], "the deleted approval policy is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
