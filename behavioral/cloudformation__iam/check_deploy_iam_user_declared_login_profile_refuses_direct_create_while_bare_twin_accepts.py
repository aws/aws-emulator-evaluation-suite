"""deploy-iam-user-declared-login-profile-refuses-direct-create-while-bare-twin-accepts."""
from __future__ import annotations

import json
import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-iam-user-declared-login-profile-refuses-direct-create-while-bare-twin-accepts"
GROUP = "deploy"
SERVICES = ["cloudformation", "iam"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})


def _password():
    """Twenty-four random characters drawing six from each class a password policy can demand."""
    pools = (string.ascii_uppercase, string.ascii_lowercase, string.digits, "!#%*_+=-")
    chars = [secrets.choice(p) for p in pools for _ in range(6)]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _await_terminal(cf, stack_id, wanted=_TERMINAL, budget_s=300.0):
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in wanted:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cf, holder):
    """Delete this run's stack by StackId and wait for DELETE_COMPLETE."""
    stack_id = holder.get("id")
    if stack_id is None:
        return
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        _await_terminal(cf, stack_id)
    cf.delete_stack(StackName=stack_id)
    final = _await_terminal(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _deploy_user(ctx, cf, stack, user, password):
    """Start a stack holding one named IAM user; a password adds a reset-required LoginProfile."""
    props = {"UserName": user}
    params = []
    template = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": {}}
    if password is not None:
        template["Parameters"] = {"Pw": {"Type": "String", "NoEcho": True}}
        props["LoginProfile"] = {"Password": {"Ref": "Pw"}, "PasswordResetRequired": True}
        params = [{"ParameterKey": "Pw", "ParameterValue": password}]
    template["Resources"]["Member"] = {"Type": "AWS::IAM::User", "Properties": props}
    holder = {}
    ctx.on_cleanup(lambda: _remove_stack(cf, holder))
    holder["id"] = cf.create_stack(
        StackName=stack, Capabilities=["CAPABILITY_NAMED_IAM"],
        TemplateBody=json.dumps(template), Parameters=params,
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    form = (rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
            rf"stack/{re.escape(stack)}/[0-9a-f-]{{36}}")
    assert re.fullmatch(form, holder["id"]), f"CreateStack returned StackId {holder['id']!r}"
    return holder["id"]


def _profile_once_visible(iam, user):
    """GetLoginProfile, retried only on NoSuchEntity while a new profile reaches IAM readers."""
    for _ in range(25):
        try:
            return iam.get_login_profile(UserName=user)["LoginProfile"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        time.sleep(2)
    raise AssertionError(f"no login profile became readable for the stack's user {user!r}")


def _user_gone(iam, user):
    """(code, message) of GetUser once it stops answering; None if it still answers after 50 s."""
    for _ in range(25):
        try:
            iam.get_user(UserName=user)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        time.sleep(2)
    return None


def _drop_profile(iam, user):
    try:
        iam.delete_login_profile(UserName=user)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A login profile declared on a stack's IAM user exists in IAM, so a direct CreateLoginProfile
    for that user is refused with EntityAlreadyExists and the declared profile keeps its reset
    flag, while the same call on a twin stack user declared without one creates its profile.
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    declared_user = ctx.unique_name("sim2real-xsvc-lpdecl-")
    bare_user = ctx.unique_name("sim2real-xsvc-lpbare-")

    declared_id = _deploy_user(ctx, cf, ctx.unique_name("sim2real-xsvc-lpdecl-stack-"),
                               declared_user, _password())
    bare_id = _deploy_user(ctx, cf, ctx.unique_name("sim2real-xsvc-lpbare-stack-"),
                           bare_user, None)
    for label, stack_id in (("declared", declared_id), ("bare", bare_id)):
        status = _await_terminal(cf, stack_id)
        assert status == "CREATE_COMPLETE", f"the {label} stack ended {status!r}"

    declared = _profile_once_visible(iam, declared_user)
    assert (declared["UserName"], declared.get("PasswordResetRequired")) == (declared_user, True), (
        f"the declared profile reads reset-required={declared.get('PasswordResetRequired')!r}"
    )

    # Control: the twin user has no profile, so the direct call creates one.
    ctx.on_cleanup(lambda: _drop_profile(iam, bare_user))
    made = iam.create_login_profile(
        UserName=bare_user, Password=_password(), PasswordResetRequired=False,
    )["LoginProfile"]
    assert (made["UserName"], made["PasswordResetRequired"]) == (bare_user, False), (
        f"CreateLoginProfile on the bare user returned reset-required={made['PasswordResetRequired']!r}"
    )
    read = iam.get_login_profile(UserName=bare_user)["LoginProfile"]
    assert (read["UserName"], read["PasswordResetRequired"]) == (bare_user, False), (
        f"the bare user's new profile reads reset-required={read['PasswordResetRequired']!r}"
    )

    # The identical call on the user whose profile the stack declared is refused.
    try:
        iam.create_login_profile(
            UserName=declared_user, Password=_password(), PasswordResetRequired=False,
        )
    except ClientError as exc:
        err = exc.response["Error"]
        got = (exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"])
    else:
        raise AssertionError("CreateLoginProfile on the declared user succeeded")
    want = (409, "EntityAlreadyExists", f"Login Profile for user {declared_user} already exists.")
    assert got == want, f"CreateLoginProfile on the declared user gave {got!r}"

    # The refusal left the declared profile as the stack wrote it.
    after = iam.get_login_profile(UserName=declared_user)["LoginProfile"]
    assert after.get("PasswordResetRequired") is True, (
        f"after the refusal the declared profile reads "
        f"reset-required={after.get('PasswordResetRequired')!r}"
    )

    # Deleting each stack removes its user; the twin's out-of-band profile goes first.
    _remove_stack(cf, {"id": declared_id})
    got = _user_gone(iam, declared_user)
    assert got == ("NoSuchEntity", f"The user with name {declared_user} cannot be found."), (
        f"reading the declared user after its stack delete gave {got!r}"
    )
    _drop_profile(iam, bare_user)
    _remove_stack(cf, {"id": bare_id})
    got = _user_gone(iam, bare_user)
    assert got == ("NoSuchEntity", f"The user with name {bare_user} cannot be found."), (
        f"reading the bare user after its stack delete gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
