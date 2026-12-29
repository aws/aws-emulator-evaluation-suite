"""deploy-role-embedded-policy-lands-with-the-role-and-governs-its-session."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-role-embedded-policy-lands-with-the-role-and-governs-its-session"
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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_SESSION = "sim2real-embedded"
_ATTEMPTS = 10  # bounded retries while a new role and its policy reach STS and IAM


def _grant(partition, account, role_name):
    """The embedded document: read access to the role itself and nothing else."""
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ReadOwnRole",
            "Effect": "Allow",
            "Action": ["iam:GetRole", "iam:ListRolePolicies"],
            "Resource": f"arn:{partition}:iam::{account}:role/{role_name}",
        }],
    }


def _template(role_name, policy_name):
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
            "Action": "sts:AssumeRole",
        }],
    }
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ReadOwnRole",
            "Effect": "Allow",
            "Action": ["iam:GetRole", "iam:ListRolePolicies"],
            "Resource": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/"
                                    + role_name},
        }],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Reader": {"Type": "AWS::IAM::Role", "Properties": {
            "RoleName": role_name,
            "AssumeRolePolicyDocument": trust,
            "Policies": [{"PolicyName": policy_name, "PolicyDocument": grant}],
        }}},
        "Outputs": {
            "RoleArn": {"Value": {"Fn::GetAtt": ["Reader", "Arn"]}},
            "RoleId": {"Value": {"Fn::GetAtt": ["Reader", "RoleId"]}},
        },
    })


# An IAM denial may end with a pointer to its authorization details, which carries a per-request
# id; the decision itself is the text before that pointer.
_POINTER = re.compile(
    r"\. Go to https://\S+/authorization-details/(?P<id>[0-9a-z]+) for complete details, or call "
    r"the GetRequestAuthorizationDetails API with the following authorization id: (?P=id)$")


def _denial(fn):
    """``(code, decision text)`` of the refusal ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        code = exc.response["Error"].get("Code")
        message = exc.response["Error"].get("Message") or ""
        found = _POINTER.search(message)
        return code, message[:found.start()] if found else message
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def _retry_denied(fn):
    """``fn()`` retried with backoff while IAM still answers AccessDenied for a new grant."""
    for attempt in range(_ATTEMPTS):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == _ATTEMPTS - 1:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c7", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A role's embedded Policies entry is created with the role, as no stack resource of its own.

    The inline document reads back from IAM, a session of the role may read the role and gets
    AccessDenied for any other role, and deleting the stack removes the role with its policy.
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    stack = ctx.unique_name("sim2real-xsvc-embed-")
    role_name = ctx.unique_name("sim2real-xsvc-embed-r-")
    policy_name = "sim2real-read-own-role"
    outside = ctx.unique_name("sim2real-xsvc-embed-other-")

    stack_id = create_stack(ctx, cf, stack, _template(role_name, policy_name),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    arn = re.fullmatch(
        rf"arn:(?P<partition>[^:]+):cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
        rf"stack/{re.escape(stack)}/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-"
        rf"[0-9a-f]{{12}}", stack_id)
    assert arn, f"StackId of shape {re.sub(r'[0-9]', '9', stack_id)!r} is not this stack's ARN"
    partition = arn["partition"]
    out = stack_outputs(cf, stack_id)

    # The embedded policy is part of the role resource: the stack holds exactly one resource.
    resources = [(r["LogicalResourceId"], r["ResourceType"], r.get("PhysicalResourceId"),
                  r["ResourceStatus"])
                 for r in cf.describe_stack_resources(StackName=stack_id)["StackResources"]]
    assert resources == [("Reader", "AWS::IAM::Role", role_name, "CREATE_COMPLETE")], (
        f"stack resources {resources!r}"
    )
    rows = decisive_rows(stack_events(cf, stack_id), "Reader")
    assert rows == [("Reader", "CREATE_COMPLETE")], f"role event rows {rows!r}"

    role = iam.get_role(RoleName=role_name)["Role"]
    assert re.fullmatch(r"AROA[A-Z0-9]{12,}", role["RoleId"]), (
        f"RoleId of length {len(role['RoleId'])} is not a role unique id"
    )
    want_arn = f"arn:{partition}:iam::{ctx.account}:role/{role_name}"
    assert (role["Arn"], out["RoleArn"]) == (want_arn, want_arn), (
        f"IAM Arn {role['Arn']!r}, GetAtt Arn {out['RoleArn']!r}, expected {want_arn!r}"
    )
    assert role["RoleId"] == out["RoleId"], f"RoleId {role['RoleId']!r} != {out['RoleId']!r}"
    names = until(lambda: paginate(iam, "list_role_policies", "PolicyNames", RoleName=role_name),
                  lambda n: n == [policy_name])
    assert names == [policy_name], f"inline policies {names!r}"
    want_doc = _grant(partition, ctx.account, role_name)
    doc = until(lambda: iam.get_role_policy(
        RoleName=role_name, PolicyName=policy_name)["PolicyDocument"], lambda d: d == want_doc)
    assert doc == want_doc, f"inline document {doc!r}, expected {want_doc!r}"

    # The embedded grant is the one a session of the role is held to.
    creds = _retry_denied(lambda: sts.assume_role(
        RoleArn=role["Arn"], RoleSessionName=_SESSION)["Credentials"])
    for field in ("AccessKeyId", "SecretAccessKey", "SessionToken"):
        assert isinstance(creds.get(field), str) and creds[field], f"session {field} is empty"
    session_iam = ctx.client("iam", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    seen = _retry_denied(lambda: session_iam.get_role(RoleName=role_name)["Role"])
    assert seen["RoleId"] == role["RoleId"], f"session read RoleId {seen['RoleId']!r}"
    listed = session_iam.list_role_policies(RoleName=role_name)["PolicyNames"]
    assert listed == [policy_name], f"session lists {listed!r}"
    principal = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION}"
    got = _denial(lambda: session_iam.get_role(RoleName=outside))
    want = ("AccessDenied",
            f"User: {principal} is not authorized to perform: iam:GetRole on resource: role "
            f"{outside} because no identity-based policy allows the iam:GetRole action")
    assert got == want, f"reading a role outside the grant answered {got!r}, expected {want!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: iam.get_role(RoleName=role_name))
    expect_error(lambda: iam.get_role(RoleName=role_name), "NoSuchEntity",
                 f"The role with name {role_name} cannot be found.")
    expect_error(lambda: iam.list_role_policies(RoleName=role_name), "NoSuchEntity",
                 f"The role with name {role_name} cannot be found.")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
