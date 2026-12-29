"""deploy-stack-timeout-and-termination-protection-survive-an-iam-policy-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stack-timeout-and-termination-protection-survive-an-iam-policy-update"
GROUP = "deploy"
SERVICES = ["cloudformation", "iam"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0
_TIMEOUT_MINUTES = 17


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


def _unprotect_and_delete(cf, name, holder):
    """Turn termination protection off, then delete the stack and wait for DELETE_COMPLETE."""
    stack_id = holder.get("StackId")
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.update_termination_protection(StackName=stack_id, EnableTerminationProtection=False)
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} delete ended {status!r}")


def _document(resource, action):
    """A one-statement identity policy on ``resource``."""
    return {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}],
    }


def _templated(user_name, action):
    """The policy as the template declares it, its user ARN resolved by CloudFormation."""
    sub = {"Fn::Sub": f"arn:${{AWS::Partition}}:iam::${{AWS::AccountId}}:user/{user_name}"}
    return _document(sub, action)


def _template(policy_name, document):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Policy": {"Type": "AWS::IAM::ManagedPolicy", "Properties": {
            "ManagedPolicyName": policy_name,
            "PolicyDocument": document,
        }}},
        "Outputs": {"PolicyArn": {"Value": {"Ref": "Policy"}}},
    })


def _default_document(iam, arn):
    """The default version's document of managed policy ``arn``, parsed."""
    policy = iam.get_policy(PolicyArn=arn)["Policy"]
    version = iam.get_policy_version(PolicyArn=arn, VersionId=policy["DefaultVersionId"])
    doc = version["PolicyVersion"]["Document"]
    return json.loads(doc) if isinstance(doc, str) else doc


def _settled_document(iam, arn, want, timeout_s=60.0):
    """The policy's default document, polled until it equals ``want`` or the deadline passes."""
    deadline = time.monotonic() + timeout_s
    while True:
        doc = _default_document(iam, arn)
        if doc == want or time.monotonic() > deadline:
            return doc
        time.sleep(2)


def _stack(cf, stack_id):
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A stack's creation timeout and termination protection, set only at create, persist through
    an update that rewrites its IAM policy in place, so the delete is still refused with
    ValidationError until protection is turned off, and the policy is then removed with the stack.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-console-create-stack.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-protect-stacks.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    stack = ctx.unique_name("sim2real-tpto-")
    policy_name = ctx.unique_name("sim2real-tpto-pol-")
    user_name = ctx.unique_name("sim2real-tpto-user-")

    holder = {}
    ctx.on_cleanup(lambda: _unprotect_and_delete(cf, stack, holder))
    holder["StackId"] = stack_id = cf.create_stack(
        StackName=stack,
        TemplateBody=_template(policy_name, _templated(user_name, "iam:GetUser")),
        Capabilities=["CAPABILITY_NAMED_IAM"],
        TimeoutInMinutes=_TIMEOUT_MINUTES,
        EnableTerminationProtection=True,
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    partition = stack_id.split(":")[1]
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    created = _stack(cf, stack_id)
    got = (created.get("TimeoutInMinutes"), created.get("EnableTerminationProtection"))
    assert got == (_TIMEOUT_MINUTES, True), (
        f"after create: (TimeoutInMinutes, EnableTerminationProtection) {got!r}, "
        f"expected {(_TIMEOUT_MINUTES, True)!r}"
    )
    arn = {o["OutputKey"]: o["OutputValue"] for o in created.get("Outputs", [])}.get("PolicyArn")
    want_arn = f"arn:{partition}:iam::{ctx.account}:policy/{policy_name}"
    assert arn == want_arn, f"Ref of the policy {arn!r}, expected {want_arn!r}"
    user_arn = f"arn:{partition}:iam::{ctx.account}:user/{user_name}"
    v1 = _document(user_arn, "iam:GetUser")
    doc = _settled_document(iam, arn, v1)
    assert doc == v1, f"IAM reads the created policy as {doc!r}, expected {v1!r}"

    # UpdateStack takes neither option, so the stack keeps both while IAM gets the new document.
    v2 = _document(user_arn, "iam:ListUserTags")
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(policy_name, _templated(user_name, "iam:ListUserTags")),
                    Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"stack update ended {status!r}"
    doc = _settled_document(iam, arn, v2)
    assert doc == v2, f"IAM reads the updated policy as {doc!r}, expected {v2!r}"
    updated = _stack(cf, stack_id)
    got = (updated.get("TimeoutInMinutes"), updated.get("EnableTerminationProtection"))
    assert got == (_TIMEOUT_MINUTES, True), (
        f"after update: (TimeoutInMinutes, EnableTerminationProtection) {got!r}, "
        f"expected {(_TIMEOUT_MINUTES, True)!r}"
    )

    # Protection outlived the update: the delete is refused and nothing is removed.
    got = _refusal(lambda: cf.delete_stack(StackName=stack_id))
    want = ("ValidationError", f"Stack [{stack_id}] cannot be deleted while TerminationProtection is enabled")
    assert got == want, f"expected {want!r}, got {got!r}"
    after = _stack(cf, stack_id)["StackStatus"]
    assert after == "UPDATE_COMPLETE", f"refused delete left the stack {after!r}"
    doc = _default_document(iam, arn)
    assert doc == v2, f"refused delete left the policy as {doc!r}, expected {v2!r}"

    cf.update_termination_protection(StackName=stack_id, EnableTerminationProtection=False)
    off = _stack(cf, stack_id).get("EnableTerminationProtection")
    assert off is False, f"EnableTerminationProtection after turning it off: {off!r}"
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    assert status == "DELETE_COMPLETE", f"unprotected delete ended {status!r}"
    until_raises(lambda: iam.get_policy(PolicyArn=arn))
    got = _refusal(lambda: iam.get_policy(PolicyArn=arn))
    want = ("NoSuchEntity", f"Policy {arn} was not found.")
    assert got == want, f"expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
