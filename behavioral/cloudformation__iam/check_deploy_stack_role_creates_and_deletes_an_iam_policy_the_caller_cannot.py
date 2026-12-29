"""deploy-stack-role-creates-and-deletes-an-iam-policy-the-caller-cannot."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stack-role-creates-and-deletes-an-iam-policy-the-caller-cannot"
GROUP = "deploy"
SERVICES = ["cloudformation", "iam"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0
_ATTEMPTS = 10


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
        raise AssertionError(f"stack {stack_id} delete ended {status!r}")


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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with _refusal; a success past the deadline fails.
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


def _refusal(fn, undo=None):
    """``(code, message)`` of the ClientError ``fn()`` raises; an unexpected success fails.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def _denied(fn, undo=None):
    """``(code, message)`` of ``fn()``'s refusal, the message cut at its per-request pointer.

    The pointer carries an authorization id no other read returns, so only its form is graded.
    On an unexpected success ``undo(result)``, when given, registers its cleanup first.
    """
    try:
        result = fn()
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        if undo is not None:
            undo(result)
        raise AssertionError(f"the call was expected to be refused, yet it returned {result!r}")
    head, sep, pointer = message.partition(". Go to ")
    if sep:
        auth_id = pointer.rsplit(" ", 1)[-1]
        tail = (f"/authorization-details/{auth_id} for complete details, or call the "
                f"GetRequestAuthorizationDetails API with the following authorization id: {auth_id}")
        assert auth_id.isalnum() and pointer.endswith(tail), (
            f"authorization pointer of the refusal has an unexpected form: {pointer!r}")
    return code, head


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _read_policy(iam, arn, timeout_s=90.0):
    """GetPolicy polled every 2 s while IAM answers NoSuchEntity for a policy a stack just made."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return iam.get_policy(PolicyArn=arn)["Policy"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity" or time.monotonic() > deadline:
                raise
        time.sleep(2)


def _until_allowed(fn, code="AccessDenied"):
    """Call ``fn()``, retrying a new role's ``code`` refusal with backoff while IAM propagates."""
    delay = 2.0
    for attempt in range(_ATTEMPTS):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == _ATTEMPTS - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _role(ctx, iam, name, trust_principal, statements):
    """A role trusting ``trust_principal`` with one inline policy; its deletion is registered."""
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": trust_principal, "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _policy_document(resource):
    return {"Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "iam:GetUser", "Resource": resource}]}


def _template(policy_name, user_name):
    resource = {"Fn::Sub": f"arn:${{AWS::Partition}}:iam::${{AWS::AccountId}}:user/{user_name}"}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Policy": {"Type": "AWS::IAM::ManagedPolicy", "Properties": {
            "ManagedPolicyName": policy_name, "PolicyDocument": _policy_document(resource)}}},
        "Outputs": {"PolicyArn": {"Value": {"Ref": "Policy"}}},
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """CloudFormation acts as the stack's RoleARN, not as its caller: a caller refused
    iam:CreatePolicy creates the policy through a stack whose role may, and deleting that stack
    removes the policy although the caller holds no iam:DeletePolicy.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-iam-servicerole.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_CreateStack.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    stack = ctx.unique_name("sim2real-svcrole-")
    policy_name = ctx.unique_name("sim2real-svcrole-pol-")
    user_name = ctx.unique_name("sim2real-svcrole-user-")
    service_role = ctx.unique_name("sim2real-svcrole-cfn-")
    caller_role = ctx.unique_name("sim2real-svcrole-caller-")
    policy_arn = f"arn:{partition}:iam::{ctx.account}:policy/{policy_name}"
    stack_arns = f"arn:{partition}:cloudformation:{ctx.region}:{ctx.account}:stack/{stack}/*"

    service_arn = _role(ctx, iam, service_role, {"Service": "cloudformation.amazonaws.com"}, [{
        "Effect": "Allow",
        "Action": ["iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy",
                   "iam:GetPolicyVersion", "iam:ListPolicyVersions", "iam:DeletePolicyVersion",
                   "iam:ListEntitiesForPolicy"],
        "Resource": policy_arn,
    }])
    caller_arn = _role(ctx, iam, caller_role, {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}, [
        {"Effect": "Allow",
         "Action": ["cloudformation:CreateStack", "cloudformation:DeleteStack",
                    "cloudformation:DescribeStacks", "cloudformation:TagResource"],
         "Resource": stack_arns},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": service_arn},
    ])
    session = "sim2real-caller"
    assumed = _until_allowed(lambda: sts.assume_role(
        RoleArn=caller_arn, RoleSessionName=session, DurationSeconds=3600))
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    want_session = f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller_role}/{session}"
    assert session_arn == want_session, f"assumed-role ARN {session_arn!r}, expected {want_session!r}"
    creds = {"aws_access_key_id": assumed["Credentials"]["AccessKeyId"],
             "aws_secret_access_key": assumed["Credentials"]["SecretAccessKey"],
             "aws_session_token": assumed["Credentials"]["SessionToken"]}
    caller_cf = ctx.client("cloudformation", creds=creds)
    caller_iam = ctx.client("iam", creds=creds)

    # The caller itself may not create the policy.
    got = _denied(
        lambda: caller_iam.create_policy(
            PolicyName=policy_name,
            PolicyDocument=json.dumps(_policy_document(
                f"arn:{partition}:iam::{ctx.account}:user/{user_name}"))),
        undo=lambda r: ctx.on_cleanup(_teardown(
            lambda: iam.delete_policy(PolicyArn=policy_arn), "NoSuchEntity")),
    )
    want = ("AccessDenied",
            f"User: {session_arn} is not authorized to perform: iam:CreatePolicy on resource: "
            f"policy {policy_name} because no identity-based policy allows the "
            "iam:CreatePolicy action")
    assert got == want, f"the caller's own CreatePolicy: expected {want!r}, got {got!r}"
    got = _refusal(lambda: iam.get_policy(PolicyArn=policy_arn))
    want = ("NoSuchEntity", f"Policy {policy_arn} was not found.")
    assert got == want, f"expected {want!r}, got {got!r}"

    # Registered before the create: a stack AWS accepted is deleted even if the call raises; it
    # runs before both roles' deletions, since the stack's delete acts as the service role.
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, stack, created.get("StackId")))
    created["StackId"] = stack_id = _until_allowed(lambda: caller_cf.create_stack(
        StackName=stack, TemplateBody=_template(policy_name, user_name),
        Capabilities=["CAPABILITY_NAMED_IAM"], RoleARN=service_arn,
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"])
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack created by the caller ended {status!r}"
    described = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    assert described.get("RoleARN") == service_arn, (
        f"DescribeStacks RoleARN {described.get('RoleARN')!r}, expected {service_arn!r}"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in described.get("Outputs", [])}
    assert outputs.get("PolicyArn") == policy_arn, f"Ref {outputs.get('PolicyArn')!r} != {policy_arn!r}"
    policy = _read_policy(iam, policy_arn)
    assert policy["PolicyName"] == policy_name, f"IAM policy name {policy['PolicyName']!r}"
    version = iam.get_policy_version(PolicyArn=policy_arn, VersionId=policy["DefaultVersionId"])
    doc = version["PolicyVersion"]["Document"]
    doc = json.loads(doc) if isinstance(doc, str) else doc
    want_doc = _policy_document(f"arn:{partition}:iam::{ctx.account}:user/{user_name}")
    assert doc == want_doc, f"IAM reads the stack's policy as {doc!r}, expected {want_doc!r}"

    # The caller itself may not delete the policy the stack made; it stays in IAM.
    got = _denied(lambda: caller_iam.delete_policy(PolicyArn=policy_arn))
    want = ("AccessDenied",
            f"User: {session_arn} is not authorized to perform: iam:DeletePolicy on resource: "
            f"policy {policy_arn} because no identity-based policy allows the "
            "iam:DeletePolicy action")
    assert got == want, f"the caller's own DeletePolicy: expected {want!r}, got {got!r}"
    kept = iam.get_policy(PolicyArn=policy_arn)["Policy"]["PolicyName"]
    assert kept == policy_name, f"IAM names the policy {kept!r} after the refused delete"

    # The caller deletes the stack; the stored role removes what the caller could not.
    caller_cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    assert status == "DELETE_COMPLETE", f"stack deleted by the caller ended {status!r}"
    until_raises(lambda: iam.get_policy(PolicyArn=policy_arn))
    got = _refusal(lambda: iam.get_policy(PolicyArn=policy_arn))
    want = ("NoSuchEntity", f"Policy {policy_arn} was not found.")
    assert got == want, f"expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
