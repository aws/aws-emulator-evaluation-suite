"""drift-ignores-out-of-band-login-profile-password-change-but-reports-reset-flag."""
from __future__ import annotations

import json
import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "drift-ignores-out-of-band-login-profile-password-change-but-reports-reset-flag"
GROUP = "deploy"
SERVICES = ["cloudformation", "iam"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED",
})


def _console_password():
    """A random password holding every character class an account password policy can demand."""
    pools = (string.ascii_uppercase, string.ascii_lowercase, string.digits, "!@#%^*_+=-")
    chars = [secrets.choice(p) for p in pools for _ in range(6)]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _poll_status(cf, stack_id, wanted, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in wanted:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cf, holder):
    """Delete the stack this run created (by StackId) and wait for DELETE_COMPLETE."""
    stack_id = holder.get("id")
    if stack_id is None:
        return
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        _poll_status(cf, stack_id, _TERMINAL, 300)
    cf.delete_stack(StackName=stack_id)
    final = _poll_status(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, 300)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _template(user_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"ConsolePassword": {"Type": "String", "NoEcho": True}},
        "Resources": {"Operator": {"Type": "AWS::IAM::User", "Properties": {
            "UserName": user_name,
            "LoginProfile": {"Password": {"Ref": "ConsolePassword"},
                             "PasswordResetRequired": False},
        }}},
    })


def _drift(cf, stack_id):
    """DetectStackResourceDrift of the user: (status, expected, actual, differences)."""
    row = cf.detect_stack_resource_drift(StackName=stack_id,
                                         LogicalResourceId="Operator")["StackResourceDrift"]
    expected = json.loads(row.get("ExpectedProperties", "{}"))
    actual = json.loads(row.get("ActualProperties", "{}"))
    diffs = sorted((d["PropertyPath"], d["ExpectedValue"], d["ActualValue"], d["DifferenceType"])
                   for d in row.get("PropertyDifferences", []))
    return row["StackResourceDriftStatus"], expected, actual, diffs


def _profile_view(props):
    """(keys, Password is the mask, PasswordResetRequired) of a LoginProfile; no secret printed."""
    profile = props.get("LoginProfile", {})
    return sorted(profile), profile.get("Password") == "****", profile.get("PasswordResetRequired")


def _login_profile_with_retry(iam, user, **kw):
    """UpdateLoginProfile, retried while a just-created login profile is still settling."""
    for attempt in range(6):
        try:
            iam.update_login_profile(UserName=user, **kw)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityTemporarilyUnmodifiable" or attempt == 5:
                raise
        time.sleep(2 * 2 ** attempt)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Drift detection never compares an IAM user's console password: it reads masked on both
    sides, so a password changed in IAM leaves the user IN_SYNC, while a changed
    PasswordResetRequired on the same login profile is reported as a NOT_EQUAL difference.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-stack-drift.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    stack = ctx.unique_name("sim2real-xsvc-pwdrift-")
    user = ctx.unique_name("sim2real-xsvc-pwuser-")

    holder = {}
    ctx.on_cleanup(lambda: _remove_stack(cf, holder))
    holder["id"] = cf.create_stack(
        StackName=stack, TemplateBody=_template(user), Capabilities=["CAPABILITY_NAMED_IAM"],
        Parameters=[{"ParameterKey": "ConsolePassword", "ParameterValue": _console_password()}],
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    stack_id = holder["id"]
    shape = (rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
             rf"stack/{re.escape(stack)}/[0-9a-f-]{{36}}")
    assert re.fullmatch(shape, stack_id), f"CreateStack returned StackId {stack_id!r}"
    status = _poll_status(cf, stack_id, _TERMINAL, 300)
    assert status == "CREATE_COMPLETE", f"the user stack ended {status!r}"

    # The login profile the template declared is what IAM serves for the stack's user.
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Operator")["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == user, f"the user resource's physical id {physical!r} is not {user!r}"
    profile = iam.get_login_profile(UserName=user)["LoginProfile"]
    assert (profile["UserName"], profile.get("PasswordResetRequired")) == (user, False), (
        f"IAM login profile reads {(profile['UserName'], profile.get('PasswordResetRequired'))!r}"
    )

    # Password reads as the "****" mask on both sides, so its value is never compared.
    masked = (["Password", "PasswordResetRequired"], True, False)
    for _ in range(10):  # IAM reads of the new login profile converge
        first = _drift(cf, stack_id)
        if first[0] == "IN_SYNC":
            break
        time.sleep(2)
    assert first[0] == "IN_SYNC", f"a freshly created user drifts: {first[0]!r} {first[3]!r}"
    views = (_profile_view(first[1]), _profile_view(first[2]))
    assert views == (masked, masked), f"(expected, actual) login profile views {views!r}"

    # A new console password set through IAM is invisible to drift detection.
    _login_profile_with_retry(iam, user, Password=_console_password())
    after_password = _drift(cf, stack_id)
    assert (after_password[0], after_password[3]) == ("IN_SYNC", []), (
        f"after a password change the user reads {after_password[0]!r} {after_password[3]!r}"
    )
    views = (_profile_view(after_password[1]), _profile_view(after_password[2]))
    assert views == (masked, masked), f"(expected, actual) login profile views {views!r}"

    # Control: a returned property of the same login profile is compared and reported.
    _login_profile_with_retry(iam, user, PasswordResetRequired=True)
    want = [("/LoginProfile/PasswordResetRequired", "false", "true", "NOT_EQUAL")]
    for _ in range(10):
        reset = _drift(cf, stack_id)
        if reset[0] == "MODIFIED":
            break
        time.sleep(2)
    assert (reset[0], reset[3]) == ("MODIFIED", want), (
        f"after requiring a reset the user reads {reset[0]!r} {reset[3]!r}"
    )
    views = (_profile_view(reset[1]), _profile_view(reset[2]))
    assert views == (masked, masked[:2] + (True,)), (
        f"(expected, actual) login profile views {views!r}"
    )

    _remove_stack(cf, holder)
    err = None
    for _ in range(25):
        try:
            iam.get_user(UserName=user)
        except ClientError as exc:
            err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        time.sleep(2)
    assert err == ("NoSuchEntity", f"The user with name {user} cannot be found."), (
        f"reading the deleted user gave {err!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
