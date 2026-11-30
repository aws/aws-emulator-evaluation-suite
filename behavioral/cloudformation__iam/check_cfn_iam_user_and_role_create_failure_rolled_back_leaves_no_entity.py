"""cfn-iam-user-and-role-create-failure-rolled-back-leaves-no-entity."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-iam-user-and-role-create-failure-rolled-back-leaves-no-entity"
GROUP = "deploy"
SERVICES = ["cloudformation", "iam"]

#: A create, update or delete on a stack can run for minutes; this only caps a hung wait.
_STACK_S = 600.0
_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_NAMED_IAM = ["CAPABILITY_NAMED_IAM"]
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A User naming a missing group and a Role naming a missing managed policy fail to create; the
    stack ends ROLLBACK_COMPLETE and neither the named user nor the named role exists afterwards.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-describing-stacks.html
    """
    cfn = ctx.client("cloudformation")
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-cfnreal-rbu-")
    role = ctx.unique_name("sim2real-cfnreal-rbr-")
    missing_group = ctx.unique_name("sim2real-cfnreal-nogroup-")
    missing_policy = f"arn:aws:iam::{ctx.account}:policy/{ctx.unique_name('sim2real-cfnreal-nopol-')}"

    for logical, body, getter, name in (
        ("User", _user_template(user, missing_group), lambda: iam.get_user(UserName=user), user),
        ("Role", _role_template(role, missing_policy), lambda: iam.get_role(RoleName=role), role),
    ):
        stack_name = ctx.unique_name(f"sim2real-cfnreal-rb{logical.lower()}-")
        ctx.on_cleanup(lambda n=stack_name: _delete_stack(cfn, n))
        if logical == "User":
            ctx.on_cleanup(lambda: _drop(lambda: iam.delete_user(UserName=user)))
        else:
            ctx.on_cleanup(lambda: _drop(lambda: iam.delete_role(RoleName=role)))
        stack_id = cfn.create_stack(
            StackName=stack_name, Capabilities=_NAMED_IAM, Tags=_TAGS, TemplateBody=body
        )["StackId"]
        stack = _settle(ctx, cfn, stack_id)
        assert stack["StackStatus"] == "ROLLBACK_COMPLETE", (
            f"{logical} stack ended {stack['StackStatus']!r}: {stack.get('StackStatusReason')!r}"
        )
        failed = [e["LogicalResourceId"] for e in _events(cfn, stack_id) if e["ResourceStatus"] == "CREATE_FAILED"]
        assert failed == [logical], f"exactly {logical} must fail to create, got {failed!r}"
        got = _error(getter)
        gone = ("NoSuchEntity", f"The {logical.lower()} with name {name} cannot be found.")
        assert got == gone, (
            f"after ROLLBACK_COMPLETE the {logical.lower()} {name!r} must not exist, IAM answered {got!r}"
        )


def _drop(fn) -> None:
    """Teardown for an entity a correct rollback never leaves: NoSuchEntity means nothing leaked."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _user_template(user: str, group: str) -> str:
    return json.dumps(
        {"Resources": {"User": {"Type": "AWS::IAM::User", "Properties": {"UserName": user, "Groups": [group]}}}}
    )


def _role_template(role: str, policy_arn: str) -> str:
    return json.dumps(
        {
            "Resources": {
                "Role": {
                    "Type": "AWS::IAM::Role",
                    "Properties": {
                        "RoleName": role,
                        "AssumeRolePolicyDocument": _TRUST,
                        "ManagedPolicyArns": [policy_arn],
                    },
                }
            }
        }
    )


# ----- CloudFormation stack lifecycle helpers -----


def _budget_s(ctx, cap_s: float) -> float:
    """Trim cap_s down to what time this run actually has left, holding back a 5 s margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx) -> bool:
    """Whether the run's own clock, rather than the wait's stated deadline, is what cuts it off."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(ctx, probe, done, *, cap_s: float, what: str, interval_s: float = 2.0):
    """Call probe repeatedly until done(result) holds; ctx=None marks an unbudgeted teardown wait."""
    timeout_s = cap_s if ctx is None else _budget_s(ctx, cap_s)
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            if ctx is not None and _budget_spent(ctx):
                raise TimeoutError(f"the run's clock ran out waiting for {what}; left ungraded")
            raise AssertionError(f"{what} did not happen inside {timeout_s:.0f}s; last read {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """The (code, message) pair AWS raised for fn(); a quiet success is itself a failing result."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message") or ""
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _stack(cfn, stack_id: str) -> dict:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]


def _settle(ctx, cfn, stack_id: str) -> dict:
    """The stack's own record once every operation on it, cleanup included, has stopped running."""
    return _poll(
        ctx,
        lambda: _stack(cfn, stack_id),
        lambda s: not s["StackStatus"].endswith("_IN_PROGRESS"),
        cap_s=_STACK_S,
        what=f"stack {stack_id} to settle",
    )


def _events(cfn, stack_id: str) -> list[dict]:
    """All of a stack's events, earliest first; the API itself answers with the newest first."""
    out: list[dict] = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        out.extend(page["StackEvents"])
    return out[::-1]


def _delete_stack(cfn, stack_name: str) -> None:
    """Teardown: look the stack up by name, delete it by id, and wait out DELETE_COMPLETE."""
    try:
        stack_id = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackId"]
    except ClientError as exc:
        if exc.response["Error"].get("Message") == f"Stack with id {stack_name} does not exist":
            return
        raise
    status = _poll(
        None,
        lambda: _stack(cfn, stack_id)["StackStatus"],
        lambda s: not s.endswith("_IN_PROGRESS"),
        cap_s=_STACK_S,
        what=f"stack {stack_id} to finish before teardown deletes it",
    )
    if status == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _poll(
        None,
        lambda: _stack(cfn, stack_id)["StackStatus"],
        lambda s: s in ("DELETE_COMPLETE", "DELETE_FAILED"),
        cap_s=_STACK_S,
        what=f"stack {stack_id} to delete",
    )
    if final != "DELETE_COMPLETE":
        raise AssertionError(
            f"stack {stack_id} ended {final}: {_stack(cfn, stack_id).get('StackStatusReason')!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
