"""deploy-role-policy-from-a-second-stack-rewrites-and-on-delete-strips-the-shared-named-role."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-role-policy-from-a-second-stack-rewrites-and-on-delete-strips-the-shared-named-role"
GROUP = "deploy"
SERVICES = ["cloudformation", "iam"]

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


def _document(sid, action, partition, account, role_name):
    """A one-statement grant scoped to a queue named after the role, which never exists."""
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": sid,
            "Effect": "Allow",
            "Action": action,
            "Resource": f"arn:{partition}:sqs:*:{account}:{role_name}",
        }],
    }


def _templated(doc):
    """``doc`` with its account and partition written as CloudFormation pseudo parameters."""
    statement = dict(doc["Statement"][0])
    arn = statement["Resource"]
    tail = arn.split(":", 5)[5]
    statement["Resource"] = {
        "Fn::Sub": "arn:${AWS::Partition}:sqs:*:${AWS::AccountId}:" + tail}
    return {"Version": doc["Version"], "Statement": [statement]}


def _owner_template(role_name, policy_name, own_doc):
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
            "Action": "sts:AssumeRole",
        }],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Shared": {"Type": "AWS::IAM::Role", "Properties": {
            "RoleName": role_name,
            "AssumeRolePolicyDocument": trust,
            "Policies": [{"PolicyName": policy_name, "PolicyDocument": _templated(own_doc)}],
        }}},
    })


def _borrower_template(role_name, policy_name, doc):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Borrowed": {"Type": "AWS::IAM::RolePolicy", "Properties": {
            "RoleName": role_name,
            "PolicyName": policy_name,
            "PolicyDocument": _templated(doc),
        }}},
    })


def _error(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def _assert_stack_arn(ctx, partition, name, stack_id):
    """``stack_id`` is the ARN of stack ``name`` in this account and Region, ending in a UUID."""
    want = (rf"arn:{re.escape(partition)}:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
            rf"stack/{re.escape(name)}/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-"
            rf"[0-9a-f]{{12}}")
    assert re.fullmatch(want, stack_id), (
        f"StackId of shape {re.sub(r'[0-9]', '9', stack_id)!r} is not the ARN of stack {name}")


def _inline_names(iam, role_name):
    return sorted(paginate(iam, "list_role_policies", "PolicyNames", RoleName=role_name))


def _inline_doc(iam, role_name, policy_name):
    return iam.get_role_policy(RoleName=role_name, PolicyName=policy_name)["PolicyDocument"]


def _untouched(cf, stack_id):
    """``(StackStatus, has LastUpdatedTime)`` of a stack no call of this check has updated."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return stack["StackStatus"], "LastUpdatedTime" in stack


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A custom-named role one stack owns is changed by another stack that names it.

    The second stack's RolePolicy adds, rewrites and, on its delete, removes an inline policy of
    the first stack's role, while the owning stack records no update and keeps its own policy.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/control-access-with-iam.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    owner = ctx.unique_name("sim2real-xsvc-share-own-")
    borrower = ctx.unique_name("sim2real-xsvc-share-use-")
    role_name = ctx.unique_name("sim2real-xsvc-share-r-")
    own_policy, added_policy = "sim2real-owner-grant", "sim2real-borrower-grant"

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    own_doc = _document("OwnerReads", "sqs:GetQueueUrl", partition, ctx.account, role_name)
    first = _document("BorrowerReads", "sqs:GetQueueAttributes", partition, ctx.account,
                      role_name)
    second = _document("BorrowerSends", "sqs:SendMessage", partition, ctx.account, role_name)

    owner_id = create_stack(ctx, cf, owner, _owner_template(role_name, own_policy, own_doc),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    _assert_stack_arn(ctx, partition, owner, owner_id)
    status = wait_stack(cf, owner_id)
    assert status == "CREATE_COMPLETE", (
        f"owning stack ended {status!r}: {decisive_rows(stack_events(cf, owner_id))!r}"
    )
    role_id = iam.get_role(RoleName=role_name)["Role"]["RoleId"]
    assert re.fullmatch(r"AROA[A-Z0-9]{12,}", role_id), (
        f"RoleId of length {len(role_id)} is not a role unique id")
    assert _inline_names(iam, role_name) == [own_policy], "the owning stack's role policies"

    borrower_id = create_stack(ctx, cf, borrower,
                               _borrower_template(role_name, added_policy, first))
    _assert_stack_arn(ctx, partition, borrower, borrower_id)
    status = wait_stack(cf, borrower_id)
    assert status == "CREATE_COMPLETE", (
        f"borrowing stack ended {status!r}: {decisive_rows(stack_events(cf, borrower_id))!r}"
    )
    both = sorted([own_policy, added_policy])
    names = until(lambda: _inline_names(iam, role_name), lambda n: n == both)
    assert names == both, f"shared role inline policies {names!r}"
    doc = until(lambda: _inline_doc(iam, role_name, added_policy), lambda d: d == first)
    assert doc == first, f"borrowed policy {doc!r}, expected {first!r}"

    # An update of the second stack rewrites the policy on the first stack's role.
    cf.update_stack(StackName=borrower_id,
                    TemplateBody=_borrower_template(role_name, added_policy, second))
    status = wait_stack(cf, borrower_id)
    assert status == "UPDATE_COMPLETE", (
        f"borrowing stack update ended {status!r}: {decisive_rows(stack_events(cf, borrower_id))!r}"
    )
    doc = until(lambda: _inline_doc(iam, role_name, added_policy), lambda d: d == second)
    assert doc == second, f"rewritten policy {doc!r}, expected {second!r}"
    kept = _inline_doc(iam, role_name, own_policy)
    assert kept == own_doc, f"the owner's own policy now reads {kept!r}"
    seen = _untouched(cf, owner_id)
    assert seen == ("CREATE_COMPLETE", False), f"owning stack (status, updated) {seen!r}"

    # Deleting the second stack strips its policy from the role the first stack still owns.
    delete_stack(cf, borrower_id)
    names = until(lambda: _inline_names(iam, role_name), lambda n: n == [own_policy])
    assert names == [own_policy], f"inline policies after the borrower's delete {names!r}"
    got = _error(lambda: iam.get_role_policy(RoleName=role_name, PolicyName=added_policy))
    assert got == ("NoSuchEntity", f"The role policy with name {added_policy} cannot be found."), (
        f"reading the stripped policy answered {got!r}")
    after = iam.get_role(RoleName=role_name)["Role"]["RoleId"]
    assert after == role_id, f"the shared role was replaced: RoleId {after!r} != {role_id!r}"
    seen = _untouched(cf, owner_id)
    assert seen == ("CREATE_COMPLETE", False), f"owning stack (status, updated) {seen!r}"
    owned = [(r["LogicalResourceId"], r["ResourceStatus"])
             for r in cf.describe_stack_resources(StackName=owner_id)["StackResources"]]
    assert owned == [("Shared", "CREATE_COMPLETE")], f"owning stack resources {owned!r}"

    delete_stack(cf, owner_id)
    until_raises(lambda: iam.get_role(RoleName=role_name))
    got = _error(lambda: iam.get_role(RoleName=role_name))
    assert got == ("NoSuchEntity", f"The role with name {role_name} cannot be found."), (
        f"reading the deleted role answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
